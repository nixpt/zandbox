use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::caps::CapPlan;
use crate::cgroup::{CgroupGuard, CgroupPlan};
use crate::error::{errno, Error};
use crate::landlock::Ruleset;
use crate::profile::{Namespaces, Profile, UserMap};
use crate::seccomp::{self, Architecture};

/// A primitive that was requested but skipped (non-strict mode only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// e.g. `"landlock"`, `"landlock.path"`, `"cgroup"`, `"cgroup.pids"`,
    /// `"seccomp.syscall"`.
    pub primitive: &'static str,
    pub reason: String,
}

/// What [`Profile::prepare`] set up, and what it skipped. Built in the
/// parent; nothing here is known only to the child (see [`Applied`] for that).
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub strict: bool,
    /// Requested primitives that will not be applied. Always empty in strict
    /// mode (strict returns an error instead).
    pub skipped: Vec<Skipped>,
    /// Landlock ABI used, if a ruleset was built.
    pub landlock_abi: Option<u32>,
    /// Number of syscalls the seccomp filter allows, if one was compiled.
    pub seccomp_allowed: Option<usize>,
    /// The per-child cgroup directory, if one was created.
    pub cgroup: Option<PathBuf>,
}

impl Report {
    pub(crate) fn skip(&mut self, primitive: &'static str, reason: impl Into<String>) {
        self.skipped.push(Skipped {
            primitive,
            reason: reason.into(),
        });
    }

    /// Whether everything requested will be applied.
    pub fn complete(&self) -> bool {
        self.skipped.is_empty()
    }
}

/// What [`Prepared::apply_in_child`] did, as seen by the child. Plain flags
/// (no heap data) so it can be built after fork.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Applied {
    /// Namespaces created.
    pub namespaces: Namespaces,
    /// A uid/gid mapping was written for the new user namespace.
    pub user_map_written: bool,
    /// We are the PID-namespace grandchild (PID 1 of the new namespace).
    pub pid_namespace_init: bool,
    /// The task joined its cgroup.
    pub cgroup_joined: bool,
    /// Capabilities were dropped to the keep-list.
    pub capabilities_dropped: bool,
    /// The bounding set was reduced too (needs `CAP_SETPCAP`; see
    /// [`Profile::drop_capabilities`] docs on why `false` is still safe).
    pub bounding_set_reduced: bool,
    /// Every kept capability was raised into the ambient set.
    pub ambient_raised: bool,
    /// Landlock ABI enforced, 0 if no landlock.
    pub landlock_abi: u32,
    /// A seccomp filter was installed.
    pub seccomp_applied: bool,
    /// Every descriptor above 2 that is not in the profile's keep-list was
    /// marked close-on-exec, so none of them reaches the workload.
    pub fds_sealed: bool,
    /// The task became a session leader (`setsid`), detached from the
    /// caller's controlling terminal.
    pub new_session: bool,
}

/// A [`Profile`] with everything that allocates or touches the filesystem
/// already done. Create it **before fork** with [`Profile::prepare`]; call
/// [`Prepared::apply_in_child`] **after fork**, in the child.
///
/// Dropping a `Prepared` closes the landlock ruleset fd and removes the
/// cgroup it created (best effort: removal fails while processes remain in
/// it, so keep the `Prepared` alive until the child has exited, or use
/// [`crate::Command`], which hands the cgroup to its [`crate::Child`]).
#[derive(Debug)]
pub struct Prepared {
    flags: libc::c_int,
    namespaces: Namespaces,
    /// (`uid_map` line, `gid_map` line), precomputed.
    user_map: Option<(Vec<u8>, Vec<u8>)>,
    cgroup: Option<CgroupPlan>,
    caps: Option<CapPlan>,
    landlock: Option<Ruleset>,
    seccomp: Option<Vec<libc::sock_filter>>,
    env_clear: bool,
    env: Vec<(OsString, OsString)>,
    /// Sorted, deduplicated descriptors (>= 3) that stay inheritable.
    keep_fds: Vec<libc::c_int>,
    /// Call `setsid` in the child.
    new_session: bool,
    report: Report,
}

impl Profile {
    /// Do every allocation, probe, path lookup, ruleset build, BPF compile and
    /// cgroup setup — in the parent, before fork.
    ///
    /// In strict mode, returns [`Error::Unavailable`] naming the first
    /// requested primitive this host cannot provide. In non-strict mode those
    /// are listed in [`Prepared::report`] instead.
    pub fn prepare(&self) -> Result<Prepared, Error> {
        let mut report = Report {
            strict: self.strict,
            ..Report::default()
        };
        let mut ns = self.namespaces;

        // SAFETY: trivial getters.
        let (uid, gid, euid) = unsafe { (libc::getuid(), libc::getgid(), libc::geteuid()) };
        if self.strict
            && euid != 0
            && !ns.user
            && (ns.mount || ns.pid || ns.net || ns.ipc || ns.uts)
        {
            return Err(Error::unavailable(
                "namespaces",
                "creating mount/pid/net/ipc/uts namespaces needs root or a user namespace (user_ns(true))",
            ));
        }
        if self.strict && ns.user && !userns_enabled() {
            return Err(Error::unavailable(
                "user_ns",
                "unprivileged user namespaces are disabled (kernel.unprivileged_userns_clone=0 or user.max_user_namespaces=0)",
            ));
        }
        // The sysctl check above cannot see a container seccomp filter, an LSM
        // or a missing capability that refuses `unshare(CLONE_NEWUSER)` while
        // `max_user_namespaces` is non-zero. Ask the kernel by trying. Only
        // when a user namespace was requested: without one, a namespace the
        // caller asked for that fails is a profile mistake and stays a hard
        // spawn error (see `child_side_error_reaches_spawn`).
        if ns.user {
            if let Err(errno) = user_ns_probe() {
                let why = format!(
                    "unshare(CLONE_NEWUSER) is refused (errno {errno}): user namespaces are blocked here (container seccomp profile, LSM, or missing capability)"
                );
                if self.strict {
                    return Err(Error::unavailable("user_ns", why));
                }
                // Every other namespace needs this one when unprivileged, so
                // the whole set goes; the report names what was dropped.
                report.skip("user_ns", format!("{why}; running without any namespace"));
                ns = Namespaces::default();
            }
        }
        let user_map = if ns.user {
            match self.user_map {
                UserMap::Current => Some((
                    format!("{uid} {uid} 1\n").into_bytes(),
                    format!("{gid} {gid} 1\n").into_bytes(),
                )),
                UserMap::Root => Some((
                    format!("0 {uid} 1\n").into_bytes(),
                    format!("0 {gid} 1\n").into_bytes(),
                )),
                UserMap::None => None,
            }
        } else {
            None
        };

        let cgroup = crate::cgroup::prepare(self, &mut report)?;
        let caps = self
            .keep_capabilities
            .as_deref()
            .map(|keep| crate::caps::prepare(keep, self.strict));
        let landlock = crate::landlock::prepare(self, &mut report)?;

        let seccomp = match &self.seccomp {
            None => None,
            Some(spec) => match (Architecture::current(), seccomp::is_supported()) {
                (Some(arch), true) => {
                    let compiled = spec
                        .compile(arch)
                        .map_err(|e| Error::InvalidProfile(format!("seccomp: {e}")))?;
                    if !compiled.unknown.is_empty() {
                        let why = format!("unknown syscall names: {}", compiled.unknown.join(", "));
                        if self.strict {
                            return Err(Error::InvalidProfile(format!("seccomp: {why}")));
                        }
                        report.skip("seccomp.syscall", why);
                    }
                    report.seccomp_allowed = Some(compiled.allowed);
                    Some(compiled.program)
                }
                (arch, _) => {
                    let why = if arch.is_none() {
                        "no syscall table for this architecture"
                    } else {
                        "kernel has no seccomp support"
                    };
                    if self.strict {
                        return Err(Error::unavailable("seccomp", why));
                    }
                    report.skip("seccomp", why);
                    None
                }
            },
        };

        Ok(Prepared {
            flags: ns.clone_flags(),
            namespaces: ns,
            user_map,
            cgroup,
            caps,
            landlock,
            seccomp,
            env_clear: self.env_clear,
            env: self.env.clone(),
            keep_fds: {
                let mut k: Vec<libc::c_int> =
                    self.keep_fds.iter().copied().filter(|&fd| fd > 2).collect();
                k.sort_unstable();
                k.dedup();
                k
            },
            new_session: !self.inherit_session,
            report,
        })
    }
}

/// Can this process create a user namespace right now? `unshare` in a
/// throwaway forked child (it would change this process otherwise); the child
/// makes two syscalls, so it is safe from a multithreaded parent. Cached for
/// the life of the process: neither seccomp nor the sysctls loosen under it.
fn user_ns_probe() -> Result<(), i32> {
    use std::sync::OnceLock;
    static RESULT: OnceLock<Result<(), i32>> = OnceLock::new();
    *RESULT.get_or_init(|| {
        // SAFETY: the child only calls unshare and _exit.
        unsafe {
            let pid = libc::fork();
            if pid < 0 {
                // Cannot probe: do not claim the namespace is blocked.
                return Ok(());
            }
            if pid == 0 {
                let r = libc::unshare(libc::CLONE_NEWUSER);
                libc::_exit(if r == 0 { 0 } else { errno().clamp(1, 255) });
            }
            let mut st = 0;
            if libc::waitpid(pid, &mut st, 0) != pid || !libc::WIFEXITED(st) {
                return Ok(());
            }
            match libc::WEXITSTATUS(st) {
                0 => Ok(()),
                e => Err(e),
            }
        }
    })
}

fn userns_enabled() -> bool {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
    };
    if read("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
        return false;
    }
    read("/proc/sys/user/max_user_namespaces").as_deref() != Some("0")
}

/// Write `data` to the NUL-terminated `path`. Async-signal-safe.
fn write_file(path: &[u8], data: &[u8], step: &'static str) -> Result<(), Error> {
    debug_assert_eq!(path.last(), Some(&0));
    // SAFETY: path is NUL-terminated; data is a valid buffer.
    unsafe {
        let fd = libc::open(path.as_ptr().cast(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(Error::Child {
                step,
                errno: errno(),
            });
        }
        let r = libc::write(fd, data.as_ptr().cast(), data.len());
        let e = errno();
        libc::close(fd);
        if r != data.len() as isize {
            return Err(Error::Child {
                step,
                errno: if r < 0 { e } else { libc::EIO },
            });
        }
    }
    Ok(())
}

impl Prepared {
    /// What will be applied and what was skipped.
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// Whether the child's environment should start empty.
    pub fn env_clear(&self) -> bool {
        self.env_clear
    }

    /// Variables to set in the child's environment. Environment is not
    /// something `pre_exec` can change (std builds `envp` before fork), so
    /// callers wiring their own `Command` must apply these themselves;
    /// [`crate::Command`] does.
    pub fn env_vars(&self) -> &[(OsString, OsString)] {
        &self.env
    }

    /// The per-child cgroup directory, if one was created.
    pub fn cgroup_path(&self) -> Option<&Path> {
        self.cgroup
            .as_ref()
            .and_then(|c| c.guard.as_ref())
            .map(|g| g.path.as_path())
    }

    pub(crate) fn take_cgroup_guard(&mut self) -> Option<CgroupGuard> {
        self.cgroup.as_mut().and_then(|c| c.guard.take())
    }

    /// Apply the sandbox to the calling process. Call it in the child, after
    /// `fork` and before `execve` — e.g. from
    /// [`std::os::unix::process::CommandExt::pre_exec`].
    ///
    /// Async-signal-safe: it performs only syscalls on data prepared earlier
    /// — no allocation, no locks, no logging. The calling process must be
    /// single-threaded (true right after `fork`).
    ///
    /// Order (exosphere's):
    /// 1. **cgroup join** — write `0` to `<cgroup>/cgroup.procs`;
    /// 2. **namespaces** — one `unshare(2)`; then, for a user namespace,
    ///    `setgroups` = `deny` and the uid/gid maps;
    /// 3. **PID-namespace double fork** — if a PID namespace was requested
    ///    the calling process forks again: the grandchild becomes PID 1 of
    ///    the new namespace and continues; the calling process becomes a
    ///    *reaper*: it closes all its fds, waits for the grandchild and exits
    ///    with its status (or re-raises its fatal signal). **The reaper never
    ///    returns from this call.** The grandchild gets
    ///    `PR_SET_PDEATHSIG(SIGKILL)`, so killing the reaper kills the
    ///    workload;
    /// 4. **capabilities** — bounding/ambient/permitted/effective/inheritable
    ///    down to the keep-list, `no_new_privs`;
    /// 5. **landlock** — `landlock_restrict_self` with the prebuilt ruleset;
    /// 6. **seccomp** — last, since it can forbid what comes before it.
    ///
    /// Before step 1 the child also (a) marks every descriptor above 2 that
    /// is not in [`Profile::keep_fd`]'s list close-on-exec, so nothing the
    /// host had open reaches the workload, and (b) starts a new session
    /// (`setsid`) unless [`Profile::new_session`] was turned off.
    ///
    /// Errors carry the failing step and errno ([`Error::Child`]). Through
    /// `std::process::Command::spawn` only the errno survives.
    ///
    /// # Safety
    ///
    /// Call this only in a freshly forked child that is single-threaded, and
    /// that goes on to `execve` (or exits) without returning into code that
    /// shares state with the parent. Specifically:
    ///
    /// * With a PID namespace the call forks again; the original process
    ///   closes every descriptor it holds and never returns. It must be a
    ///   process whose descriptors it owns outright, which is not true of a
    ///   thread in a running multithreaded program.
    /// * The grandchild returns `Ok` as a copy of the calling process. Run it
    ///   to `execve`, not back into the caller's other threads' world.
    /// * Descriptors above 2 are made close-on-exec in the calling process.
    ///
    /// Calling it in a live multithreaded process, or in the parent, is
    /// undefined behaviour in the sense of Rust's I/O-safety rules.
    ///
    /// Safe code cannot call it:
    ///
    /// ```compile_fail
    /// let p = zandbox::Profile::new().prepare().unwrap();
    /// let _ = p.apply_in_child();
    /// ```
    pub unsafe fn apply_in_child(&self) -> Result<Applied, Error> {
        // 0. descriptors and session
        let mut applied = Applied {
            fds_sealed: seal_fds(&self.keep_fds),
            ..Applied::default()
        };
        if !applied.fds_sealed && self.report.strict {
            return Err(Error::Child {
                step: "close inherited descriptors",
                errno: libc::EMFILE,
            });
        }
        if self.new_session {
            // SAFETY: plain syscall.
            if libc::setsid() < 0 {
                // EPERM: already a group leader. A session is the tty
                // isolation; strict mode does not run without it.
                let e = errno();
                if self.report.strict {
                    return Err(Error::Child {
                        step: "setsid",
                        errno: e,
                    });
                }
            } else {
                applied.new_session = true;
            }
        }

        // 1. cgroup
        if let Some(cg) = &self.cgroup {
            applied.cgroup_joined = cg.join()?;
        }

        // 2. namespaces
        if self.flags != 0 {
            // SAFETY: unshare with constant flags.
            if unsafe { libc::unshare(self.flags) } != 0 {
                return Err(Error::Child {
                    step: "unshare",
                    errno: errno(),
                });
            }
            applied.namespaces = self.namespaces;
        }
        if let Some((uid_map, gid_map)) = &self.user_map {
            write_file(
                b"/proc/self/setgroups\0",
                b"deny",
                "write /proc/self/setgroups",
            )?;
            write_file(b"/proc/self/uid_map\0", uid_map, "write /proc/self/uid_map")?;
            write_file(b"/proc/self/gid_map\0", gid_map, "write /proc/self/gid_map")?;
            applied.user_map_written = true;
        }

        // 3. PID namespace: fork so the workload is PID 1 of the new ns.
        if self.namespaces.pid {
            // A pipe whose write end only the reaper keeps: when it is
            // closed the reaper is gone. `getppid` cannot answer that across
            // the namespace boundary (it returns 0).
            let mut life = [-1 as libc::c_int; 2];
            // SAFETY: pipe2 writes two ints.
            if unsafe { libc::pipe2(life.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(Error::Child {
                    step: "pipe (pid namespace)",
                    errno: errno(),
                });
            }
            // SAFETY: fork in a single-threaded process (the caller's
            // contract); the parent branch below only issues
            // async-signal-safe calls and never returns.
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                let e = errno();
                // SAFETY: closing our own pipe ends.
                unsafe {
                    libc::close(life[0]);
                    libc::close(life[1]);
                }
                return Err(Error::Child {
                    step: "fork (pid namespace)",
                    errno: e,
                });
            }
            if pid > 0 {
                // SAFETY: see reap.
                unsafe { reap(pid, life[1]) }
            }
            // SAFETY: closing our copy of the reaper's end; integer prctl;
            // a zero-timeout poll on our own read end.
            unsafe {
                libc::close(life[1]);
                let armed = libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as libc::c_ulong,
                    0,
                    0,
                    0,
                );
                let e = errno();
                // The reaper may have died before the signal was armed;
                // PDEATHSIG only fires for a death after that point.
                let reaper_gone = write_end_closed(life[0]);
                libc::close(life[0]);
                if armed != 0 {
                    return Err(Error::Child {
                        step: "prctl(PR_SET_PDEATHSIG)",
                        errno: e,
                    });
                }
                if reaper_gone {
                    libc::_exit(128 + libc::SIGKILL);
                }
            }
            applied.pid_namespace_init = true;
        }

        // 4. capabilities
        if let Some(caps) = &self.caps {
            let out = caps.apply()?;
            applied.capabilities_dropped = true;
            applied.bounding_set_reduced = out.bounding_reduced;
            applied.ambient_raised = out.ambient_raised;
        }

        // 5. landlock
        if let Some(rs) = &self.landlock {
            rs.restrict_self()?;
            applied.landlock_abi = rs.abi;
        }

        // 6. seccomp (last)
        if let Some(prog) = &self.seccomp {
            let fprog = libc::sock_fprog {
                len: prog.len() as libc::c_ushort,
                filter: prog.as_ptr() as *mut libc::sock_filter,
            };
            // SAFETY: fprog points at a live, correctly sized program.
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(Error::Child {
                        step: "prctl(PR_SET_NO_NEW_PRIVS)",
                        errno: errno(),
                    });
                }
                if libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    0u32,
                    &fprog as *const libc::sock_fprog,
                ) != 0
                {
                    return Err(Error::Child {
                        step: "seccomp(SECCOMP_SET_MODE_FILTER)",
                        errno: errno(),
                    });
                }
            }
            applied.seccomp_applied = true;
        }

        Ok(applied)
    }
}

/// PID-namespace reaper: close every fd (so the parent's exec-status pipe
/// and any stdout pipes see EOF as soon as the workload execs/exits), wait for
/// `child`, and exit with its status.
///
/// # Safety
/// Must run in a single-threaded forked process.
unsafe fn reap(child: libc::pid_t, keep: libc::c_int) -> ! {
    // Close everything except `keep` (the liveness pipe's write end).
    let k = keep as u32;
    let below = if k == 0 {
        0
    } else {
        libc::syscall(libc::SYS_close_range, 0u32, k - 1, 0u32)
    };
    let above = libc::syscall(libc::SYS_close_range, k.saturating_add(1), u32::MAX, 0u32);
    if below != 0 || above != 0 {
        for fd in 0..4096 {
            if fd != keep {
                libc::close(fd);
            }
        }
    }
    let mut status: libc::c_int = 0;
    loop {
        let r = libc::waitpid(child, &mut status, 0);
        if r == child {
            break;
        }
        if r < 0 && errno() != libc::EINTR {
            libc::_exit(127);
        }
    }
    if libc::WIFEXITED(status) {
        libc::_exit(libc::WEXITSTATUS(status));
    }
    if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
        libc::kill(libc::getpid(), sig);
        libc::_exit(128 + sig);
    }
    libc::_exit(127)
}

/// Whether every write end of the pipe whose read end is `rd` is closed.
/// Zero-timeout `poll`; async-signal-safe.
pub(crate) fn write_end_closed(rd: libc::c_int) -> bool {
    let mut p = libc::pollfd {
        fd: rd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: p is a valid pollfd.
    unsafe { libc::poll(&mut p, 1, 0) > 0 && p.revents & libc::POLLHUP != 0 }
}

/// `CLOSE_RANGE_CLOEXEC` (Linux 5.11).
const CLOSE_RANGE_CLOEXEC: u32 = 4;

/// Mark every descriptor above 2 close-on-exec, except `keep` (which is made
/// inheritable). Async-signal-safe. Returns whether every descriptor is
/// covered. Closing is `close_range(2)` with `CLOSE_RANGE_CLOEXEC`; hosts
/// without it (before Linux 5.11) walk `/proc/self/fd`, then fall back to a
/// bounded scan up to `RLIMIT_NOFILE`.
///
/// # Safety
/// Changes descriptor flags of the calling process.
pub(crate) unsafe fn seal_fds(keep: &[libc::c_int]) -> bool {
    let mut covered = true;
    let mut start: u32 = 3;
    for &k in keep.iter().chain(std::iter::once(&-1)) {
        let end = if k < 0 { u32::MAX } else { k as u32 - 1 };
        if k >= 0 && (k as u32) < start {
            continue;
        }
        if end >= start
            && libc::syscall(libc::SYS_close_range, start, end, CLOSE_RANGE_CLOEXEC) != 0
        {
            covered = false;
            break;
        }
        if k >= 0 {
            start = k as u32 + 1;
        }
    }
    if !covered {
        covered = seal_fds_proc(keep) || seal_fds_scan(keep);
    }
    for &k in keep {
        libc::fcntl(k, libc::F_SETFD, 0);
    }
    covered
}

fn is_kept(keep: &[libc::c_int], fd: libc::c_int) -> bool {
    keep.binary_search(&fd).is_ok()
}

/// Walk `/proc/self/fd` with raw `getdents64` into a stack buffer.
pub(crate) unsafe fn seal_fds_proc(keep: &[libc::c_int]) -> bool {
    let dirfd = libc::open(
        c"/proc/self/fd".as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    );
    if dirfd < 0 {
        return false;
    }
    #[repr(C, align(8))]
    struct Buf([u8; 2048]);
    let mut buf = Buf([0; 2048]);
    let mut ok = true;
    loop {
        let n = libc::syscall(libc::SYS_getdents64, dirfd, buf.0.as_mut_ptr(), buf.0.len());
        if n < 0 {
            ok = false;
            break;
        }
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        while off < n as usize {
            // linux_dirent64: ino u64, off i64, reclen u16, type u8, name.
            let reclen = u16::from_ne_bytes([buf.0[off + 16], buf.0[off + 17]]) as usize;
            let name = &buf.0[off + 19..off + reclen];
            let mut fd: libc::c_int = 0;
            let mut digits = false;
            for &c in name {
                if c == 0 {
                    break;
                }
                if !c.is_ascii_digit() {
                    digits = false;
                    break;
                }
                digits = true;
                fd = fd
                    .saturating_mul(10)
                    .saturating_add((c - b'0') as libc::c_int);
            }
            if digits && fd > 2 && fd != dirfd && !is_kept(keep, fd) {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            off += reclen;
        }
    }
    libc::close(dirfd);
    ok
}

/// Last resort: set the flag on every number up to a bounded limit.
pub(crate) unsafe fn seal_fds_scan(keep: &[libc::c_int]) -> bool {
    const CAP: u64 = 65536;
    let mut rl: libc::rlimit = std::mem::zeroed();
    if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
        return false;
    }
    let top = rl.rlim_cur.min(CAP) as libc::c_int;
    for fd in 3..top {
        if !is_kept(keep, fd) {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }
    rl.rlim_cur <= CAP
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_is_send_and_sync_without_unsafe_impls() {
        fn assert<T: Send + Sync>() {}
        assert::<Prepared>();
    }

    /// Run `f` in a forked child; true if it exited 0.
    fn in_child(f: impl FnOnce() -> bool) -> bool {
        // SAFETY: the child runs `f` (plain syscalls) and `_exit`s.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                libc::_exit(if f() { 0 } else { 1 });
            }
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0
        }
    }

    fn flag(fd: libc::c_int) -> libc::c_int {
        unsafe { libc::fcntl(fd, libc::F_GETFD) }
    }

    fn pipe_plain() -> (libc::c_int, libc::c_int) {
        let mut p = [0; 2];
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        (p[0], p[1])
    }

    #[test]
    fn liveness_pipe_reports_a_closed_write_end() {
        let (r, w) = pipe_plain();
        assert!(!write_end_closed(r), "writer still open");
        unsafe { libc::close(w) };
        assert!(write_end_closed(r), "writer closed");
        unsafe { libc::close(r) };
    }

    #[test]
    fn seal_marks_cloexec_and_keeps_listed_fd() {
        assert!(in_child(|| unsafe {
            let (a, b) = pipe_plain();
            let keep = [b];
            let ok = seal_fds(&keep);
            ok && flag(a) & libc::FD_CLOEXEC != 0 && flag(b) & libc::FD_CLOEXEC == 0
        }));
    }

    #[test]
    fn proc_fallback_marks_cloexec_and_keeps_listed_fd() {
        assert!(in_child(|| unsafe {
            let (a, b) = pipe_plain();
            let keep = [b];
            seal_fds_proc(&keep)
                && flag(a) & libc::FD_CLOEXEC != 0
                && flag(b) & libc::FD_CLOEXEC == 0
        }));
    }

    #[test]
    fn scan_fallback_marks_cloexec_and_keeps_listed_fd() {
        assert!(in_child(|| unsafe {
            let (a, b) = pipe_plain();
            let keep = [b];
            seal_fds_scan(&keep);
            flag(a) & libc::FD_CLOEXEC != 0 && flag(b) & libc::FD_CLOEXEC == 0
        }));
    }
}

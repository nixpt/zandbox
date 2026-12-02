use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Output, Stdio};

use crate::cgroup::CgroupGuard;
use crate::error::Error;
use crate::prepared::Report;
use crate::profile::Profile;

/// A [`std::process::Command`] that runs its program inside a [`Profile`].
///
/// `spawn` does, in order: [`Profile::prepare`] (parent, before fork), the
/// environment (`env_clear` + explicit vars, applied to the std `Command` so
/// std builds the child's `envp` with them), and a `pre_exec` hook that calls
/// [`crate::Prepared::apply_in_child`].
///
/// ```no_run
/// use zandbox::{Command, Profile, SeccompProfile};
///
/// let profile = Profile::new()
///     .user_ns(true).pid_ns(true).net_ns(true).mount_ns(true)
///     .drop_capabilities([])
///     .readonly_root(true).allow_write("/tmp/work")
///     .seccomp(SeccompProfile::Default)
///     .env_clear().env("PATH", "/usr/bin:/bin")
///     .strict(true);
/// let out = Command::new("/bin/sh", profile).args(["-c", "echo hi"]).output()?;
/// assert_eq!(out.stdout, b"hi\n");
/// # Ok::<(), zandbox::Error>(())
/// ```
#[derive(Debug)]
pub struct Command {
    inner: std::process::Command,
    profile: Profile,
}

impl Command {
    pub fn new(program: impl AsRef<OsStr>, profile: Profile) -> Self {
        Self {
            inner: std::process::Command::new(program),
            profile,
        }
    }

    pub fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
        self.inner.arg(arg);
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.inner.args(args);
        self
    }

    pub fn current_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.inner.current_dir(dir);
        self
    }

    pub fn stdin(mut self, cfg: impl Into<Stdio>) -> Self {
        self.inner.stdin(cfg);
        self
    }

    pub fn stdout(mut self, cfg: impl Into<Stdio>) -> Self {
        self.inner.stdout(cfg);
        self
    }

    pub fn stderr(mut self, cfg: impl Into<Stdio>) -> Self {
        self.inner.stderr(cfg);
        self
    }

    /// The underlying std `Command`, for options not mirrored here. Do not
    /// set the environment through it if the profile uses `env_clear` (the
    /// profile's environment is applied at spawn and wins).
    pub fn std_mut(&mut self) -> &mut std::process::Command {
        &mut self.inner
    }

    /// Prepare the profile and spawn.
    pub fn spawn(self) -> Result<Child, Error> {
        let Command { mut inner, profile } = self;
        let mut prepared = profile.prepare()?;
        if prepared.env_clear() {
            inner.env_clear();
        }
        for (k, v) in prepared.env_vars() {
            inner.env(k, v);
        }
        let mut report = prepared.report().clone();
        let cgroup_requested = prepared.cgroup_path().is_some();
        let cgroup = prepared.take_cgroup_guard();
        // What the child could not apply comes back over a close-on-exec
        // pipe: the child writes before `execve`, and `spawn` returns only
        // after it, so the bytes are there when we read.
        let (rd, wr) = status_pipe().map_err(Error::Spawn)?;
        let wr_fd = wr.as_raw_fd();
        // SAFETY: apply_in_child runs in the forked child, which execs next;
        // it and the write below are async-signal-safe (syscalls only).
        unsafe {
            inner.pre_exec(move || {
                let applied = prepared.apply_in_child().map_err(io::Error::from)?;
                let byte = [applied.cgroup_joined as u8 | (applied.fds_sealed as u8) << 1];
                libc::write(wr_fd, byte.as_ptr().cast(), 1);
                Ok(())
            });
        }
        let spawned = inner.spawn();
        // Dropping the std command closes the closure's copy of `wr` only if
        // we also drop ours: the read below ends when both are gone.
        drop(inner);
        drop(wr);
        let child = spawned.map_err(Error::Spawn)?;
        let mut byte = [0u8; 1];
        let n = read_retry(&rd, &mut byte);
        if n == 1 {
            if cgroup_requested && byte[0] & 1 == 0 {
                report.skip(
                    "cgroup",
                    "the child could not join its cgroup (write to cgroup.procs refused); it runs outside it",
                );
            }
            if byte[0] & 2 == 0 {
                report.skip(
                    "fds",
                    "inherited descriptors could not all be marked close-on-exec",
                );
            }
        }
        Ok(Child {
            inner: child,
            report,
            cgroup,
        })
    }

    /// Spawn, wait, collect stdout/stderr (piped unless configured).
    pub fn output(self) -> Result<Output, Error> {
        let this = self.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = this.spawn()?;
        child.wait_with_output().map_err(Error::Spawn)
    }

    /// Spawn and wait.
    pub fn status(self) -> Result<ExitStatus, Error> {
        let mut child = self.spawn()?;
        child.wait().map_err(Error::Spawn)
    }
}

/// A running sandboxed child.
///
/// With a PID namespace, [`Child::id`] and [`Child::wait`] refer to the
/// reaper process, which exits with the workload's status; killing it kills
/// the workload (`PR_SET_PDEATHSIG`). The cgroup (if any) is removed when the
/// `Child` is dropped, once empty.
#[derive(Debug)]
pub struct Child {
    inner: std::process::Child,
    report: Report,
    cgroup: Option<CgroupGuard>,
}

impl Child {
    pub fn id(&self) -> u32 {
        self.inner.id()
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.inner.wait()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.inner.try_wait()
    }

    pub fn kill(&mut self) -> io::Result<()> {
        self.inner.kill()
    }

    pub fn wait_with_output(self) -> io::Result<Output> {
        let Child { inner, cgroup, .. } = self;
        let out = inner.wait_with_output();
        drop(cgroup);
        out
    }

    /// What was prepared and what was skipped.
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// The child's cgroup directory, if one was created.
    pub fn cgroup_path(&self) -> Option<&Path> {
        self.cgroup.as_ref().map(|g| g.path.as_path())
    }

    /// Remove the cgroup now (fails with `EBUSY` while processes remain).
    pub fn remove_cgroup(&mut self) -> io::Result<Option<PathBuf>> {
        match self.cgroup.take() {
            None => Ok(None),
            Some(g) => {
                let path = g.path.clone();
                std::mem::forget(g);
                match std::fs::remove_dir(&path) {
                    Ok(()) => Ok(Some(path)),
                    Err(e) => {
                        self.cgroup = Some(CgroupGuard { path });
                        Err(e)
                    }
                }
            }
        }
    }

    /// The underlying std child (stdin/stdout/stderr handles live here).
    pub fn std_mut(&mut self) -> &mut std::process::Child {
        &mut self.inner
    }
}

/// A close-on-exec pipe whose both ends are above fd 2, so std's stdio
/// `dup2` into 0..=2 cannot clobber the write end.
fn status_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: pipe2 writes two ints.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = [0 as libc::c_int; 2];
    for (i, fd) in fds.into_iter().enumerate() {
        // SAFETY: fd is ours; F_DUPFD_CLOEXEC returns a new descriptor >= 3.
        let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        let err = io::Error::last_os_error();
        // SAFETY: closing our own descriptor.
        unsafe { libc::close(fd) };
        if n < 0 {
            for o in out.iter().take(i) {
                // SAFETY: closing a descriptor we just made.
                unsafe { libc::close(*o) };
            }
            return Err(err);
        }
        out[i] = n;
    }
    // SAFETY: both are fresh descriptors we own.
    unsafe { Ok((OwnedFd::from_raw_fd(out[0]), OwnedFd::from_raw_fd(out[1]))) }
}

fn read_retry(fd: &OwnedFd, buf: &mut [u8]) -> isize {
    loop {
        // SAFETY: buf is a valid writable buffer.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return n;
    }
}

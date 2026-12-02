//! Non-strict mode must SKIP (and report) a user namespace the host refuses,
//! not fail the spawn.
//!
//! The failure this pins: a container whose seccomp profile (Docker's default
//! included) refuses `unshare(CLONE_NEWUSER)` with `EPERM` while
//! `/proc/sys/user/max_user_namespaces` is non-zero. `prepare` only read the
//! sysctls, so it saw nothing wrong, and the child's `unshare` then failed the
//! whole spawn even with `strict(false)`.
//!
//! Reproduced hermetically: the test re-executes itself, the child installs a
//! seccomp filter that makes `unshare` return `EPERM` (what Docker's default
//! profile does), and then runs the profile. No docker needed. The same
//! binary also passes under `docker run` with the default profile; see the PR.

use std::process::Command as StdCommand;

use zandbox::{Command, Error, Profile};

const HELPER_ENV: &str = "ZANDBOX_TEST_USERNS_BLOCKED_HELPER";

/// Make `unshare(2)` fail with EPERM for this thread and its children.
fn block_unshare() {
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }
    const LD_NR: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS (seccomp_data.nr at 0)
    const JEQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    const RET: u16 = 0x06; // BPF_RET | BPF_K
    let prog = [
        SockFilter {
            code: LD_NR,
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilter {
            code: JEQ,
            jt: 0,
            jf: 1,
            k: libc::SYS_unshare as u32,
        },
        SockFilter {
            code: RET,
            jt: 0,
            jf: 0,
            k: 0x0005_0000 | libc::EPERM as u32,
        },
        SockFilter {
            code: RET,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000,
        }, // ALLOW
    ];
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        let r = libc::syscall(
            libc::SYS_seccomp,
            1, // SECCOMP_SET_MODE_FILTER
            0,
            &fprog as *const SockFprog,
        );
        assert_eq!(r, 0, "installing the test seccomp filter failed");
    }
}

/// Runs inside the re-executed child only; a no-op in a normal `cargo test`.
#[test]
fn helper_blocked_userns() {
    if std::env::var_os(HELPER_ENV).is_none() {
        return;
    }
    block_unshare();

    // Control: the block is in force, so the failure being tested is real.
    let refused = unsafe {
        let pid = libc::fork();
        if pid == 0 {
            let r = libc::unshare(libc::CLONE_NEWUSER);
            let e = *libc::__errno_location();
            libc::_exit(if r == -1 && e == libc::EPERM { 0 } else { 1 });
        }
        let mut st = 0;
        libc::waitpid(pid, &mut st, 0);
        libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0
    };
    assert!(
        refused,
        "control: unshare(CLONE_NEWUSER) should be EPERM under the test filter"
    );

    // Non-strict: runs, without the namespaces, and says so.
    let profile = Profile::new()
        .user_ns(true)
        .net_ns(true)
        .pid_ns(true)
        .strict(false);
    let mut child = Command::new("/bin/true", profile)
        .spawn()
        .expect("non-strict must skip a blocked user namespace, not fail the spawn");
    let skipped: Vec<_> = child.report().skipped.iter().map(|s| s.primitive).collect();
    assert!(
        skipped.contains(&"user_ns"),
        "skip must be reported, got {skipped:?}"
    );
    assert!(!child.report().complete());
    assert!(child.wait().unwrap().success());

    // Strict: refuses, naming the primitive.
    let err = Profile::new()
        .user_ns(true)
        .strict(true)
        .prepare()
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Unavailable {
                primitive: "user_ns",
                ..
            }
        ),
        "strict must refuse with Unavailable(user_ns), got {err}"
    );

    // A profile with no user namespace is untouched by the probe.
    let ok = Command::new("/bin/true", Profile::new().strict(false))
        .status()
        .unwrap();
    assert!(ok.success());
}

#[test]
fn non_strict_skips_user_namespace_the_host_refuses() {
    let exe = std::env::current_exe().unwrap();
    let out = StdCommand::new(exe)
        .env(HELPER_ENV, "1")
        .args([
            "--exact",
            "helper_blocked_userns",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "helper failed:\n{text}");
    assert!(text.contains("1 passed"), "helper did not run:\n{text}");
}

/// No simulation: on whatever host this runs, a non-strict profile that asks
/// for a user namespace spawns. Either the namespace was made, or the skip is
/// in the report. Under `docker run` with the default seccomp profile this is
/// the real-world failure (pre-fix: `Spawn(EPERM)`).
#[test]
fn non_strict_user_ns_always_spawns_and_reports_honestly() {
    let mut child = Command::new(
        "/bin/true",
        Profile::new().user_ns(true).net_ns(true).strict(false),
    )
    .spawn()
    .expect("non-strict user_ns(true) must never hard-fail on a host limit");
    let skipped_user_ns = child
        .report()
        .skipped
        .iter()
        .any(|s| s.primitive == "user_ns");
    assert_eq!(child.report().skipped.is_empty(), !skipped_user_ns);
    assert!(child.wait().unwrap().success());
    eprintln!("user_ns skipped on this host: {skipped_user_ns}");
}

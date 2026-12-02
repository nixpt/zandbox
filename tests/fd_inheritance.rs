//! Descriptors the host left open (no close-on-exec) must not reach the
//! sandboxed workload; `Profile::keep_fd` hands one over on purpose.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

use zandbox::{landlock, Command, Profile, SeccompProfile};

#[test]
fn inherited_fd_does_not_reach_workload() {
    if landlock::abi_version().is_err() {
        eprintln!("SKIP: no landlock");
        return;
    }
    let dir = std::env::temp_dir().join(format!("zandbox-t-fd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("outside-allowlist");
    std::fs::write(&target, "original\n").unwrap();
    let c = CString::new(target.as_os_str().as_bytes()).unwrap();
    // A descriptor as a C library would leave it: no O_CLOEXEC.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDWR | libc::O_APPEND) };
    assert!(fd >= 0);

    let profile = Profile::new()
        .user_ns(true)
        .mount_ns(true)
        .pid_ns(true)
        .net_ns(true)
        .drop_capabilities([])
        .readonly_root(true)
        .seccomp(SeccompProfile::Default)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .strict(true);
    // Sanity: a fresh open for writing is denied by landlock.
    let denied = Command::new("/bin/sh", profile.clone())
        .args(["-c", &format!("echo viaopen >> '{}'", target.display())])
        .status()
        .expect("spawn");
    let out = Command::new("/bin/sh", profile)
        .args(["-c", &format!("echo write-through-fd-{fd} >&{fd}")])
        .output()
        .expect("spawn");
    unsafe { libc::close(fd) };
    let after = std::fs::read_to_string(&target).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!(
        "open-for-write status {denied:?}; inherited-fd status {:?} stderr {:?}; file now {after:?}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!denied.success(), "landlock should deny a fresh write open");
    assert_eq!(
        after, "original\n",
        "workload wrote through an inherited descriptor"
    );
}

/// `keep_fd` is the opt-in: a listed descriptor survives, an unlisted one
/// opened the same way does not.
#[test]
fn keep_fd_is_inherited_and_others_are_not() {
    let dir = std::env::temp_dir().join(format!("zandbox-t-keep-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("kept");
    let b = dir.join("other");
    std::fs::write(&a, "").unwrap();
    std::fs::write(&b, "").unwrap();
    let open = |p: &std::path::Path| {
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        unsafe { libc::open(c.as_ptr(), libc::O_RDWR) }
    };
    let (ka, kb) = (open(&a), open(&b));
    assert!(ka >= 3 && kb >= 3);
    let profile = Profile::new().keep_fd(ka);
    let out = Command::new("/bin/sh", profile)
        .args([
            "-c",
            &format!("echo kept >&{ka}; echo other >&{kb} 2>/dev/null; true"),
        ])
        .output()
        .expect("spawn");
    unsafe {
        libc::close(ka);
        libc::close(kb);
    }
    let (ra, rb) = (
        std::fs::read_to_string(&a).unwrap(),
        std::fs::read_to_string(&b).unwrap(),
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success());
    assert_eq!(ra, "kept\n", "listed descriptor must be inherited");
    assert_eq!(rb, "", "unlisted descriptor must not be inherited");
}

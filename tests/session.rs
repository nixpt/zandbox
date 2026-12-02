//! The workload starts in its own session by default (no controlling
//! terminal shared with the caller); `new_session(false)` opts out.

use zandbox::{Command, Profile};

fn sid_of_workload(profile: Profile) -> (u32, u32) {
    let out = Command::new("/bin/sh", profile)
        .args([
            "-c",
            "ps -o sid= -p $$ 2>/dev/null || cut -d' ' -f6 /proc/$$/stat",
        ])
        .output()
        .expect("spawn");
    let sid: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
    // SAFETY: trivial getter.
    (sid, unsafe { libc::getsid(0) } as u32)
}

#[test]
fn default_starts_a_new_session() {
    let (sid, ours) = sid_of_workload(Profile::new());
    assert_ne!(sid, ours);
}

#[test]
fn new_session_false_keeps_callers_session() {
    let (sid, ours) = sid_of_workload(Profile::new().new_session(false));
    assert_eq!(sid, ours);
}

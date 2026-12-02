//! A non-strict cgroup join that the child could not make must show up in
//! the `Report` that `Command` hands back.
//!
//! Hermetic stand-in: a plain directory with `cgroup.procs`,
//! `cgroup.controllers` and `cgroup.subtree_control` passes the parent-side
//! checks; the per-child dir has no `cgroup.procs`, so the join fails.

use zandbox::{Command, Profile};

#[test]
fn nonstrict_cgroup_join_failure_is_reported() {
    let parent = std::env::temp_dir().join(format!("zandbox-t-cg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::write(parent.join("cgroup.procs"), "").unwrap();
    std::fs::write(parent.join("cgroup.controllers"), "pids memory\n").unwrap();
    std::fs::write(parent.join("cgroup.subtree_control"), "pids memory\n").unwrap();

    let profile = Profile::new()
        .cgroup_parent(&parent)
        .pids_max(1)
        .memory_max(1 << 20)
        .strict(false);
    let mut child = Command::new("/bin/true", profile).spawn().expect("spawn");
    let ok = child.wait().unwrap().success();
    let report = child.report().clone();
    let cg = child.cgroup_path().map(|p| p.to_path_buf());
    drop(child);
    let _ = std::fs::remove_dir_all(&parent);

    eprintln!(
        "ran ok={ok} report.complete()={} skipped={:?} cgroup={cg:?}",
        report.complete(),
        report.skipped
    );
    assert!(ok, "workload ran (outside any cgroup)");
    assert!(
        !report.complete(),
        "the join failed, so the Report must name a skip"
    );
}

/// Control: strict mode fails the spawn on the same setup (as documented).
#[test]
fn strict_cgroup_join_failure_fails_spawn() {
    let parent = std::env::temp_dir().join(format!("zandbox-t-cgs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::write(parent.join("cgroup.procs"), "").unwrap();
    std::fs::write(parent.join("cgroup.controllers"), "pids\n").unwrap();
    std::fs::write(parent.join("cgroup.subtree_control"), "pids\n").unwrap();
    let profile = Profile::new()
        .cgroup_parent(&parent)
        .pids_max(1)
        .strict(true);
    let r = Command::new("/bin/true", profile).spawn();
    let _ = std::fs::remove_dir_all(&parent);
    assert!(r.is_err(), "strict must fail the spawn");
}

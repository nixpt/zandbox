//! Landlock filesystem allowlist.
//!
//! Ported from exosphere `enforcement.rs` `apply_landlock` (@ `0c35ddec`),
//! restructured so the ruleset is **built in the parent**: the ruleset fd is
//! created, every path is opened and added there (allocation, `open`, `fstat`
//! — none of it async-signal-safe-sensitive), and the child only calls
//! `prctl(PR_SET_NO_NEW_PRIVS)` + `landlock_restrict_self(fd)`. The fd is
//! `O_CLOEXEC` (the kernel always sets it), so it is inherited across `fork`
//! and closed by `execve`.
//!
//! Changes while porting:
//! * the ABI is probed and access rights follow it: `REFER` (v2) and
//!   `TRUNCATE` (v3) are handled when available (exosphere handled v1 bits
//!   only, so `truncate(2)` stayed allowed under a "read-only" root; its
//!   unused `LL_TRUNCATE` constant was also `1 << 13`, which is `REFER`);
//! * an allowlisted path that cannot be opened is an error in strict mode and
//!   reported in non-strict mode (exosphere skipped it silently);
//! * landlock missing is an error in strict mode and reported otherwise
//!   (exosphere returned `Ok` silently on `ENOSYS`/`EOPNOTSUPP`);
//! * separate read and write allowlists.
//!
//! The ruleset itself is now built with the [`landlock`] crate instead of
//! hand-rolled `landlock_create_ruleset` / `landlock_add_rule` syscalls and
//! access-bit constants. Two pieces stay local, deliberately:
//!
//! * the ABI probe ([`abi_version`]): the crate keeps its own status probe
//!   private, and zandbox needs the kernel ABI number (for [`crate::Report`])
//!   plus the `ENOSYS` vs `EOPNOTSUPP` distinction *before* building, to
//!   decide strict-error vs non-strict-skip. It is one syscall with a NULL
//!   attribute; everything after it is the crate's.
//! * `landlock_restrict_self` in the child: the crate's
//!   `RulesetCreated::restrict_self` consumes the ruleset, but
//!   [`crate::Prepared::apply_in_child`] only borrows it and must stay
//!   async-signal-safe with an exact step/errno on failure. So the parent
//!   extracts the ruleset fd (`RulesetCreated: Into<Option<OwnedFd>>`) and
//!   the child keeps its two syscalls. A dummy ruleset (`None` fd) is an
//!   error, never a silent no-op: fail closed.
//!
//! Handled rights are capped at ABI v3 semantics — exactly what the
//! hand-rolled code handled. Newer rights the crate knows (`IoctlDev` v5,
//! `ResolveUnix` v9) and network rules (v4) are *not* handled, so upgrading
//! the crate cannot quietly widen or narrow the policy; handling them is a
//! separate, deliberate change.
//!
//! [`landlock`]: https://docs.rs/landlock

use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use ::landlock::{
    AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset as CrateRuleset,
    RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetError, ABI,
};

use crate::error::{errno, Error};
use crate::{Profile, Report};

// Unified syscall numbers (same on x86_64, aarch64, riscv64). Only the two
// syscalls zandbox still issues itself: the version probe (parent) and
// restrict-self (child). Ruleset creation and rule addition go through the
// `landlock` crate.
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

/// The crate ABI whose rights zandbox handles for a kernel reporting
/// `kernel_abi` (>= 1): the kernel's, capped at v3 (see module docs).
fn capped_abi(kernel_abi: u32) -> ABI {
    match kernel_abi {
        1 => ABI::V1,
        2 => ABI::V2,
        _ => ABI::V3,
    }
}

/// Landlock ABI version of the running kernel, or the errno
/// (`ENOSYS`: not built in; `EOPNOTSUPP`: disabled at boot).
pub fn abi_version() -> Result<u32, i32> {
    // SAFETY: the VERSION query takes a NULL attr and size 0.
    let r = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r as u32)
    }
}

/// A built ruleset waiting for `landlock_restrict_self` in the child.
#[derive(Debug)]
pub(crate) struct Ruleset {
    fd: OwnedFd,
    pub(crate) abi: u32,
}

/// Parent side: build the ruleset for `profile`. `Ok(None)` when landlock was
/// not requested, or (non-strict) is unavailable.
pub(crate) fn prepare(profile: &Profile, report: &mut Report) -> Result<Option<Ruleset>, Error> {
    if !profile.wants_landlock() {
        return Ok(None);
    }
    let abi = match abi_version() {
        Ok(v) if v >= 1 => v,
        Ok(v) => return skip(profile, report, format!("unexpected ABI version {v}")),
        Err(e) => {
            let why = match e {
                libc::ENOSYS => "kernel built without landlock (ENOSYS)".to_string(),
                libc::EOPNOTSUPP => "landlock disabled at boot (EOPNOTSUPP)".to_string(),
                e => format!("landlock_create_ruleset version probe failed: errno {e}"),
            };
            return skip(profile, report, why);
        }
    };

    // Rights are tailored to the probed ABI (capped at v3), so every right
    // requested below is one this kernel handles. `HardRequirement` then
    // turns any surprise incompatibility into an error instead of the
    // crate's default best-effort partial enforcement — the same split as
    // before, where create/add-rule failures were hard errors in both modes
    // and only "landlock missing" / "path cannot be opened" were skippable.
    // (It also means file rules must be pre-masked to file rights in `add`:
    // the crate's most-constrained-level-wins rule would otherwise reject
    // directory-only rights on a file instead of dropping them.)
    let capped = capped_abi(abi);
    let read = AccessFs::from_read(capped);
    let write = AccessFs::from_write(capped);
    let mut created = CrateRuleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(read | write)
        .and_then(CrateRuleset::create)
        .map_err(|e| ruleset_error("landlock_create_ruleset", e))?;

    if profile.readonly_root {
        created = add(
            created,
            Path::new("/"),
            read,
            capped,
            profile.strict,
            report,
        )?;
    }
    for p in &profile.read_paths {
        created = add(created, p, read, capped, profile.strict, report)?;
    }
    for p in &profile.write_paths {
        created = add(created, p, read | write, capped, profile.strict, report)?;
    }

    // Extract the fd for the child's restrict-self (see module docs). With
    // HardRequirement a dummy ruleset cannot be returned, but check anyway:
    // `None` here must never become "run unrestricted".
    let fd: Option<OwnedFd> = created.into();
    let fd = fd.ok_or_else(|| {
        Error::io(
            "landlock_create_ruleset",
            std::io::Error::other("landlock crate returned a dummy ruleset on a supporting kernel"),
        )
    })?;
    report.landlock_abi = Some(abi);
    Ok(Some(Ruleset { fd, abi }))
}

fn skip(profile: &Profile, report: &mut Report, why: String) -> Result<Option<Ruleset>, Error> {
    if profile.strict {
        Err(Error::unavailable("landlock", why))
    } else {
        report.skip("landlock", why);
        Ok(None)
    }
}

/// Add one allowlist rule. An unopenable path is strict-error / non-strict
/// skip, as before; every other failure is a hard error in both modes.
fn add(
    created: RulesetCreated,
    path: &Path,
    access: BitFlags<AccessFs>,
    capped: ABI,
    strict: bool,
    report: &mut Report,
) -> Result<RulesetCreated, Error> {
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(Error::InvalidProfile(format!(
            "landlock path {path:?} contains a NUL byte"
        )));
    }
    let opened = PathFd::new(path).map_err(|e| match e {
        ::landlock::PathFdError::OpenCall { source, .. } => source,
        other => std::io::Error::other(other.to_string()),
    });
    let fd = match opened {
        Ok(fd) => fd,
        Err(source) => {
            let why = format!(
                "allowlisted path {} cannot be opened: {source}",
                path.display()
            );
            if strict {
                return Err(Error::unavailable("landlock", why));
            }
            report.skip("landlock.path", why);
            return Ok(created);
        }
    };
    // Directory-only rights on a non-directory are `EINVAL` to the kernel
    // (and an error under HardRequirement), so mask them off for files —
    // what the hand-rolled code did with its file bits, except the type
    // check now fstats the opened fd instead of re-statting the path.
    let access = if is_dir(&fd) {
        access
    } else {
        access & AccessFs::from_file(capped)
    };
    let rule = PathBeneath::new(fd, access);
    created
        .add_rule(rule)
        .map_err(|e| ruleset_error(format!("landlock_add_rule {}", path.display()), e))
}

/// Whether the opened path is a directory. A failed `fstat` counts as
/// "not a directory" (the hand-rolled code's `metadata(..).unwrap_or(false)`),
/// so the rule is masked to file rights and the kernel has the last word.
fn is_dir(fd: &PathFd) -> bool {
    use std::os::fd::AsFd;
    // SAFETY: stat is a valid out-pointer; fd is ours.
    unsafe {
        let mut stat: libc::stat = std::mem::zeroed();
        libc::fstat(fd.as_fd().as_raw_fd(), &mut stat) == 0
            && stat.st_mode & libc::S_IFMT == libc::S_IFDIR
    }
}

/// Map a crate error onto zandbox's parent-side I/O error, preserving the
/// underlying errno when the failure came from a syscall.
fn ruleset_error(context: impl Into<String>, e: RulesetError) -> Error {
    use ::landlock::{AddRuleError, AddRulesError, CreateRulesetError};
    let source = match e {
        RulesetError::CreateRuleset(CreateRulesetError::CreateRulesetCall { source, .. }) => source,
        RulesetError::AddRules(AddRulesError::Fs(AddRuleError::AddRuleCall { source, .. })) => {
            source
        }
        other => std::io::Error::other(other.to_string()),
    };
    Error::io(context, source)
}

impl Ruleset {
    /// Child side. Async-signal-safe: two syscalls.
    pub(crate) fn restrict_self(&self) -> Result<(), Error> {
        // SAFETY: plain prctl/syscall with integer arguments.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(Error::Child {
                    step: "prctl(PR_SET_NO_NEW_PRIVS)",
                    errno: errno(),
                });
            }
            if libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, self.fd.as_raw_fd(), 0u32) != 0 {
                return Err(Error::Child {
                    step: "landlock_restrict_self",
                    errno: errno(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_follow_abi_capped_at_v3() {
        // v1: no REFER, no TRUNCATE.
        let w1 = AccessFs::from_write(capped_abi(1));
        assert!(!w1.contains(AccessFs::Refer));
        assert!(!w1.contains(AccessFs::Truncate));
        // v2: REFER only. v3+: TRUNCATE too.
        let w2 = AccessFs::from_write(capped_abi(2));
        assert!(w2.contains(AccessFs::Refer));
        assert!(!w2.contains(AccessFs::Truncate));
        for kernel in [3, 4, 5, 99] {
            let w = AccessFs::from_write(capped_abi(kernel));
            assert!(w.contains(AccessFs::Refer), "kernel abi {kernel}");
            assert!(w.contains(AccessFs::Truncate), "kernel abi {kernel}");
            // Capped at v3 semantics: newer rights stay unhandled.
            assert!(!w.contains(AccessFs::IoctlDev), "kernel abi {kernel}");
        }
        // Read is execute/read-file/read-dir at every ABI.
        for kernel in [1, 2, 3, 99] {
            let r = AccessFs::from_read(capped_abi(kernel));
            assert!(r.contains(AccessFs::Execute));
            assert!(r.contains(AccessFs::ReadFile));
            assert!(r.contains(AccessFs::ReadDir));
            assert!(!r.contains(AccessFs::WriteFile));
        }
    }
}

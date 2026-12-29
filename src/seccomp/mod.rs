//! Seccomp BPF syscall filtering.
//!
//! Ported from exosphere's `exo-seccomp-guard` crate (@ `0c35ddec`). The
//! `SeccompManager` / `CapsuleSyscallFilter` / `SyscallGovernor` types are
//! gone: a filter is described by [`Seccomp`], compiled to BPF by
//! [`Seccomp::compile`] **before fork**, and installed in the child by
//! [`crate::Prepared::apply_in_child`] with a single `seccomp(2)` call.
//!
//! Fixes relative to exosphere:
//!
//! * the program now checks `seccomp_data.arch` first and kills on a
//!   mismatch, and on x86_64 rejects x32-ABI syscall numbers (exosphere's
//!   filter had neither, so an `int 0x80` or x32 syscall bypassed it);
//! * `block` entries are honoured (exosphere stored `blocked_syscalls` and
//!   never read them);
//! * unknown syscall names are reported (exosphere dropped them silently);
//!   in strict mode they are an error;
//! * the deny action is configurable ([`SeccompAction`]); the default is
//!   exosphere's `SECCOMP_RET_KILL_PROCESS`.
//!
//! The BPF program itself is now compiled by the [`seccompiler`] crate
//! instead of the hand-rolled builder: its generated program starts with the
//! same architecture check (kill on mismatch), and an x32-ABI syscall number
//! matches no allowlist entry, so it lands on the deny action exactly as the
//! explicit x32 check did. What stays local, deliberately:
//!
//! * syscall *name* resolution ([`arch`]) and the built-in profiles
//!   ([`profiles`]): seccompiler takes numbers, and its name table is behind
//!   its `json` feature and not a public name-to-number API;
//! * installing the filter in the child: `seccompiler::apply_filter` merges
//!   the `prctl` and `seccomp` steps and builds an `io::Error` on failure,
//!   while [`crate::Prepared::apply_in_child`] must stay async-signal-safe
//!   with an exact step/errno. The child keeps its two syscalls on the
//!   precompiled program;
//! * [`builder`]: retained as public API for compatibility, no longer used
//!   internally. Deprecating/removing it is a breaking-change decision.
//!
//! [`seccompiler`]: https://docs.rs/seccompiler

pub mod arch;
pub mod builder;
pub mod profiles;

pub use arch::Architecture;
pub use builder::{BpfBuilder, BpfInstruction};

/// Built-in syscall allowlist to start from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum SeccompProfile {
    /// exec family, basic I/O, memory management, exit. Most dynamically
    /// linked programs will not even load under it (no `openat`); intended
    /// for code you control that has already done its setup.
    Strict,
    /// What ordinary programs, shells and interpreters need: files, signals,
    /// timers, process and thread creation. No sockets.
    #[default]
    Default,
    /// `Default` plus sockets.
    Application,
    /// `Application` plus system management (`mount`, `chroot`, `reboot`, …).
    Service,
    /// Exactly these syscalls (plus nothing else).
    Allow(Vec<String>),
}

impl SeccompProfile {
    /// The syscall names this profile allows.
    pub fn syscalls(&self) -> Vec<&str> {
        let parts: &[&[&str]] = match self {
            SeccompProfile::Strict => &[profiles::STRICT],
            SeccompProfile::Default => &[profiles::DEFAULT, profiles::ADDED],
            SeccompProfile::Application => &[profiles::DEFAULT, profiles::ADDED, profiles::NETWORK],
            SeccompProfile::Service => &[
                profiles::DEFAULT,
                profiles::ADDED,
                profiles::NETWORK,
                profiles::SYSTEM,
            ],
            SeccompProfile::Allow(names) => return names.iter().map(String::as_str).collect(),
        };
        let mut out: Vec<&str> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// What a filtered-out syscall does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum SeccompAction {
    /// `SECCOMP_RET_KILL_PROCESS`: the whole process dies with `SIGSYS`.
    #[default]
    KillProcess,
    /// `SECCOMP_RET_KILL_THREAD`: the calling thread dies.
    KillThread,
    /// `SECCOMP_RET_TRAP`: deliver `SIGSYS` (catchable).
    Trap,
    /// `SECCOMP_RET_ERRNO`: the syscall fails with this errno (e.g. `EPERM`).
    Errno(u16),
    /// `SECCOMP_RET_LOG`: allow, but log to the audit log.
    Log,
}

impl From<SeccompAction> for seccompiler::SeccompAction {
    fn from(action: SeccompAction) -> Self {
        match action {
            SeccompAction::KillProcess => seccompiler::SeccompAction::KillProcess,
            SeccompAction::KillThread => seccompiler::SeccompAction::KillThread,
            SeccompAction::Trap => seccompiler::SeccompAction::Trap,
            SeccompAction::Errno(e) => seccompiler::SeccompAction::Errno(u32::from(e)),
            SeccompAction::Log => seccompiler::SeccompAction::Log,
        }
    }
}

impl From<Architecture> for seccompiler::TargetArch {
    fn from(arch: Architecture) -> Self {
        match arch {
            Architecture::X86_64 => seccompiler::TargetArch::x86_64,
            Architecture::Aarch64 => seccompiler::TargetArch::aarch64,
            Architecture::Riscv64 => seccompiler::TargetArch::riscv64,
        }
    }
}

impl SeccompAction {
    /// The `SECCOMP_RET_*` value.
    pub fn ret_value(self) -> u32 {
        match self {
            SeccompAction::KillProcess => libc::SECCOMP_RET_KILL_PROCESS,
            SeccompAction::KillThread => libc::SECCOMP_RET_KILL_THREAD,
            SeccompAction::Trap => libc::SECCOMP_RET_TRAP,
            SeccompAction::Errno(e) => libc::SECCOMP_RET_ERRNO | u32::from(e),
            SeccompAction::Log => libc::SECCOMP_RET_LOG,
        }
    }
}

/// A seccomp filter description: a base profile, extra allowed syscalls,
/// syscalls removed from the allowlist, and the deny action.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default))]
pub struct Seccomp {
    pub profile: SeccompProfile,
    pub action: SeccompAction,
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

impl From<SeccompProfile> for Seccomp {
    fn from(profile: SeccompProfile) -> Self {
        Seccomp::new(profile)
    }
}

/// Result of [`Seccomp::compile`].
#[derive(Debug, Clone)]
pub struct CompiledFilter {
    /// The BPF program, ready for `SECCOMP_SET_MODE_FILTER`.
    pub program: Vec<libc::sock_filter>,
    /// Number of distinct syscalls allowed.
    pub allowed: usize,
    /// Names from `allow` / `block` / `Allow(..)` that do not resolve on this
    /// architecture.
    pub unknown: Vec<String>,
}

impl Seccomp {
    pub fn new(profile: SeccompProfile) -> Self {
        Self {
            profile,
            ..Self::default()
        }
    }

    /// Set the action for syscalls that are not allowed.
    pub fn action(mut self, action: SeccompAction) -> Self {
        self.action = action;
        self
    }

    /// Allow one more syscall.
    pub fn allow(mut self, name: impl Into<String>) -> Self {
        self.allow.push(name.into());
        self
    }

    /// Remove a syscall from the allowlist (wins over `allow`).
    pub fn block(mut self, name: impl Into<String>) -> Self {
        self.block.push(name.into());
        self
    }

    /// Build the BPF program for `arch`. Allocates; call before fork.
    ///
    /// Names in a built-in profile that do not exist on `arch` (for example
    /// `open` on aarch64) are skipped silently: the profiles are written for
    /// x86_64 and carry legacy names on purpose. Names the caller supplied are
    /// reported in [`CompiledFilter::unknown`].
    pub fn compile(&self, arch: Architecture) -> Result<CompiledFilter, String> {
        let mut unknown = Vec::new();
        let user_names = matches!(self.profile, SeccompProfile::Allow(_));
        let mut numbers: Vec<u32> = Vec::new();
        for name in self.profile.syscalls() {
            match arch.syscall_number(name) {
                Some(n) => numbers.push(n),
                None if user_names => unknown.push(name.to_string()),
                None => {}
            }
        }
        for name in &self.allow {
            match arch.syscall_number(name) {
                Some(n) => numbers.push(n),
                None => unknown.push(name.clone()),
            }
        }
        let mut blocked = Vec::new();
        for name in &self.block {
            match arch.syscall_number(name) {
                Some(n) => blocked.push(n),
                None => unknown.push(name.clone()),
            }
        }
        numbers.sort_unstable();
        numbers.dedup();
        numbers.retain(|n| !blocked.contains(n));
        if numbers.is_empty() {
            return Err("seccomp allowlist resolves to no syscalls".into());
        }
        // Compile with seccompiler: an empty rule vector per syscall means
        // "match unconditionally", match = Allow, mismatch = the deny
        // action. The crate prepends the architecture check (kill on
        // mismatch) and enforces the kernel's 4096-instruction limit; its
        // layout is five instructions per allowed syscall, so even the
        // largest profile is far under it. The empty-allowlist error above
        // is kept: seccompiler would happily compile "deny everything".
        let rules = numbers
            .iter()
            .map(|&n| (i64::from(n), Vec::new()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let filter = seccompiler::SeccompFilter::new(
            rules,
            self.action.into(),
            seccompiler::SeccompAction::Allow,
            arch.into(),
        )
        .map_err(|e| e.to_string())?;
        let program: Vec<libc::sock_filter> = seccompiler::BpfProgram::try_from(filter)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|i| libc::sock_filter {
                code: i.code,
                jt: i.jt,
                jf: i.jf,
                k: i.k,
            })
            .collect();
        Ok(CompiledFilter {
            program,
            allowed: numbers.len(),
            unknown,
        })
    }
}

/// Whether the running kernel supports seccomp.
///
/// `prctl(PR_GET_SECCOMP)` reads the caller's current mode without changing
/// it. (exosphere's original probe called `seccomp(op=0)`, which is
/// `SECCOMP_SET_MODE_STRICT` — it *enabled* strict mode; EXO-149. The
/// regression test is ported below.)
pub fn is_supported() -> bool {
    // SAFETY: PR_GET_SECCOMP takes no pointer arguments.
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) >= 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_filter_default() {
        let s = SeccompProfile::Default.syscalls();
        assert!(!s.is_empty());
        assert!(s.contains(&"read"));
        assert!(s.contains(&"write"));
        assert!(s.contains(&"exit"));
        // zandbox addition: process creation must be allowed.
        assert!(s.contains(&"clone3"));
    }

    #[test]
    fn test_create_filter_strict() {
        let s = SeccompProfile::Strict.syscalls();
        assert!(!s.is_empty());
        assert!(s.contains(&"read"));
        // Strict shouldn't have networking by default unless added
        assert!(!s.contains(&"socket"));
    }

    #[test]
    fn test_compile_invariants() {
        let arch = Architecture::current().expect("supported arch");
        let f = Seccomp::new(SeccompProfile::Strict)
            .allow("read")
            .compile(arch)
            .unwrap();
        assert!(!f.program.is_empty());
        assert!(f.unknown.is_empty());
        assert!(f.program.len() <= 4096);
        // Architecture check first: load arch, compare, kill on mismatch.
        assert_eq!(f.program[0].code, 0x20); // BPF_LD | BPF_W | BPF_ABS
        assert_eq!(f.program[0].k, 4); // seccomp_data.arch offset
        assert_eq!(f.program[1].k, arch.audit_arch());
        assert_eq!(f.program[2].k, libc::SECCOMP_RET_KILL_PROCESS);
        // Last instruction is the default (deny) action.
        assert_eq!(
            f.program.last().unwrap().k,
            SeccompAction::KillProcess.ret_value()
        );
    }

    #[test]
    fn test_compile_every_architecture_and_action() {
        for arch in [
            Architecture::X86_64,
            Architecture::Aarch64,
            Architecture::Riscv64,
        ] {
            for action in [
                SeccompAction::KillProcess,
                SeccompAction::KillThread,
                SeccompAction::Trap,
                SeccompAction::Errno(libc::EPERM as u16),
                SeccompAction::Log,
            ] {
                let f = Seccomp::new(SeccompProfile::Default)
                    .action(action)
                    .compile(arch)
                    .unwrap();
                assert!(f.allowed > 100, "{arch:?} {action:?}");
                assert!(f.unknown.is_empty(), "{arch:?} {action:?}");
                assert!(f.program.len() <= 4096, "{arch:?} {action:?}");
                assert_eq!(f.program.last().unwrap().k, action.ret_value());
            }
        }
    }

    #[test]
    fn test_block_and_unknown() {
        let arch = Architecture::current().unwrap();
        let base = Seccomp::new(SeccompProfile::Strict).compile(arch).unwrap();
        let f = Seccomp::new(SeccompProfile::Strict)
            .block("write")
            .allow("no_such_syscall")
            .compile(arch)
            .unwrap();
        assert_eq!(f.allowed, base.allowed - 1);
        assert_eq!(f.unknown, vec!["no_such_syscall".to_string()]);
    }

    /// Regression test for EXO-149: the support probe must NOT activate strict mode.
    ///
    /// Runs entirely in a forked child so a buggy probe cannot kill the test harness.
    /// A clean probe → child exits 0. A strict-mode-activating probe → child killed by SIGKILL.
    #[test]
    fn test_is_supported_does_not_restrict_caller() {
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork() failed");

            if pid == 0 {
                let _ = is_supported();
                // getpid() is not allowed in SECCOMP_MODE_STRICT — reaching this line
                // proves the probe did not activate strict mode.
                libc::getpid();
                libc::_exit(0);
            }

            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "is_supported() restricted the caller — child killed (raw status={status:#x})"
            );
            assert!(
                is_supported(),
                "expected seccomp to be supported on this Linux host"
            );
        }
    }
}

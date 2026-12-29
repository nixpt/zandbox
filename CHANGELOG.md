# Changelog

## Unreleased

### Changed
- The seccomp BPF program is compiled with the `seccompiler` crate (0.5.0,
  no `json` feature) instead of the hand-rolled BPF builder. No API or
  policy change: same profiles, allow/block resolution, unknown-name
  reporting and deny actions; wrong-architecture syscalls still kill the
  process and x32-ABI numbers still hit the deny action (they match no
  allowlist entry). The compiled program is larger (five instructions per
  allowed syscall instead of two, still far under the kernel's 4096 limit).
  The public `seccomp::builder` types remain for compatibility but are no
  longer used internally. New dependency: `seccompiler` (`libc` only).

## 0.2.0 — 2026-12-02

### Security
- Fixes [GHSA-3f3h-pqxc-9g5q](https://github.com/nixpt/zandbox/security/advisories/GHSA-3f3h-pqxc-9g5q) (medium): file descriptors the host opened
  without close-on-exec reached the sandboxed workload, past landlock; the safe
  `Prepared::apply_in_child` could fork and close descriptors owned by other
  threads; non-strict cgroup join failures were not reported. All versions
  before 0.2.0 are affected. See *Upgrading from 0.1* in the README.

### Changed (breaking)
- `Prepared::apply_in_child` is now `unsafe fn`, with a `# Safety` section: it
  is for a freshly forked, single-threaded child that goes on to `execve`.
  `Command` is unaffected. Callers that own the fork (`pre_exec`) already sit
  in an `unsafe` block; add `unsafe` around the call.
- The workload now starts in a new session (`setsid`) by default, so it shares
  no controlling terminal with the caller. Job control (Ctrl-C reaching the
  workload) needs `Profile::new_session(false)`.
- `Applied` gains `fds_sealed` and `new_session`.

### Added
- Descriptors above 2 are marked close-on-exec before the workload starts,
  whatever the host set. `Profile::keep_fd(fd)` lists one to hand over.
- `Command::spawn` reports what the child could not apply: a non-strict cgroup
  join that failed, or descriptors that could not all be sealed, now appear in
  `Child::report().skipped` (and `complete()` is false).

### Fixed
- The PID-namespace init checks that its parent-death signal was armed and
  that the reaper is still alive, instead of assuming both.
- Removed two redundant `unsafe impl`s (`Send`/`Sync` for `Prepared`).

## 0.1.1 — 2026-12-02

### Fixed
- Non-strict `Profile::prepare` / `Command::spawn` no longer hard-fail when the
  host refuses `unshare(CLONE_NEWUSER)`. `prepare` only read the sysctls, so a
  container whose seccomp profile (Docker's default) or LSM blocks user
  namespaces got `Spawn(EPERM)` from the child instead of a skipped primitive.
  It now probes by trying, in a throwaway forked child (cached per process):
  strict returns `Error::Unavailable("user_ns")`; non-strict drops the whole
  namespace set (the others need the user namespace when unprivileged), lists
  `user_ns` in `Report::skipped`, and runs. A profile that asks for a
  namespace *without* `user_ns` still fails at spawn: that is a profile
  mistake, not a host limit.

## 0.1.0 — 2026-10-31

First real version, ported from exosphere @ `0c35ddec`
(`crates/exo/daemon/src/enforcement.rs`, the `pre_exec` path of
`crates/exo/daemon/src/spawner.rs`, `crates/exo/seccomp-guard`).

### Added
- `Profile` builder: namespaces, `UserMap`, `drop_capabilities`, landlock
  (`readonly_root`, `allow_read`, `allow_write`), `seccomp`, cgroup v2
  (`cgroup_parent`, `memory_max`, `cpu_max`/`cpu_percent`, `pids_max`),
  `env_clear`/`env`, `strict`.
- `Profile::prepare` → `Prepared` (before fork) and
  `Prepared::apply_in_child` → `Applied` (after fork, syscalls only).
- `Command` / `Child`: env + prepare + `pre_exec` wiring; the child's cgroup
  is removed when the `Child` is dropped (once empty).
- `Report` of skipped primitives (non-strict); `Error::Unavailable` naming
  the primitive (strict).
- `seccomp` module: `SeccompProfile`, `SeccompAction`, `Seccomp`, BPF
  builder, x86_64/aarch64/riscv64 syscall tables; `landlock::abi_version`.
- Optional `serde` feature for `Profile` and its parts.

### Fixed relative to exosphere
- seccomp: the filter now checks `seccomp_data.arch` (kill on mismatch) and
  rejects x32-ABI syscalls on x86_64; previously a 32-bit or x32 syscall
  bypassed the allowlist.
- seccomp: `Default` lacked `clone`/`clone3`/`fork`/`vfork`, so threaded or
  forking workloads died with SIGSYS; also added `clock_nanosleep`,
  `fadvise64`, xattr calls and the unified-range (424+) syscalls, which the
  x86_64 table did not know at all.
- seccomp: `blocked_syscalls` was stored but never applied; unknown names were
  dropped silently. Bogus aarch64 numbers for `fork`/`vfork`/`dup2`/`pipe`/
  `select` removed.
- landlock: missing landlock and unopenable allowlist paths were skipped
  silently; now an error (strict) or reported (non-strict). Rights follow the
  kernel ABI (`REFER`, `TRUNCATE`); the old unused `LL_TRUNCATE` constant had
  `REFER`'s bit.
- cgroup: limit writes were `let _ =`; a missing parent or controller was a
  log line. Now an error (strict) or reported (non-strict). The parent is
  caller-supplied instead of guessed. The child joins before `unshare`.
- user namespace: no uid/gid map was written, so the workload ran as the
  overflow uid and could not create files.
- capabilities: `caps::drop` allocated after fork and every error was
  swallowed; now raw syscalls on a precomputed mask, `no_new_privs` set,
  kept caps raised to ambient so they survive `execve`.
- PID namespace: the reaper now waits and propagates the workload's exit
  status / signal (exosphere's intermediate exited at once and reported the
  grandchild's pid over a side pipe), and the workload gets
  `PR_SET_PDEATHSIG(SIGKILL)`.

### Not ported
- `profile_from_manifest`, `expand_denied_paths`, `CapsuleManifest`,
  `ScopedCapability` mapping — capsule-manifest policy stays in exosphere.
- `seat_daemon_in_cgroup` and the `user@<uid>.service/app.slice` guess.
- `SyscallGovernor` (applying a filter to another pid was a no-op stub).
- ZPU/GPU device mounts from the spawner's `pre_exec`.

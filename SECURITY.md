# Security policy

zandbox applies a process sandbox (namespaces, capability drop, landlock, seccomp, cgroup v2
limits). A bug that lets a workload reach something its `Profile` denies, or that makes a
requested primitive silently fail open, is a security bug.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | yes |
| < 0.2 | no: affected by [GHSA-3f3h-pqxc-9g5q](https://github.com/nixpt/zandbox/security/advisories/GHSA-3f3h-pqxc-9g5q); upgrade to 0.2 |

## Reporting a vulnerability

Please report privately through GitHub: on the repository's **Security** tab, choose
**Report a vulnerability**. Don't open a public issue, pull request or discussion for a
suspected vulnerability.

Include the zandbox version, the kernel version and LSMs (`uname -r`,
`cat /sys/kernel/security/lsm`), the `Profile` you used, and a reproducer if you have one.
We aim to acknowledge within a few days, fix in a private fork, release a patched version,
and then publish a GitHub security advisory (with a CVE where it applies).

## Advisories

- [GHSA-3f3h-pqxc-9g5q](https://github.com/nixpt/zandbox/security/advisories/GHSA-3f3h-pqxc-9g5q): inherited descriptors across the sandbox boundary and an
  unsound `apply_in_child`. Affects < 0.2.0, fixed in 0.2.0.

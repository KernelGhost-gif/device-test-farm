# Changelog

## 0.2.0 — 2026-12-19

- Add per-attempt random lease fencing tokens, stored as SHA-256 digests and required for heartbeat renewals, artifact uploads and result submission.
- Keep running device leases until cancellation is acknowledged or the lease expires.
- Preserve artifact subdirectories, reject traversal paths, and exclude symlinked files during collection.
- Terminate POSIX process groups on local, Git and ADB timeout/cancellation.
- Tighten generic local executable policy and ADB property/argument validation; default Android shell access to read-only commands, with `am` and `dumpsys` opt-in.
- Validate token lifetimes, claims, scopes and minimum controller secret lengths.
- Add regression tests for stale attempts, cancellation races, artifact fencing and command policy.
- Expand CI to compile the package, collect coverage and run a three-agent simulation.

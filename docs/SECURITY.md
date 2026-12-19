# Security model and operator checklist

Device Test Farm coordinates remote execution on computers and attached hardware. Treat every job specification, adapter, controller, agent, credential, artifact, device and network path as a security boundary.

## Authentication

- Use independent, high-entropy values for `DTF_ADMIN_TOKEN`, `DTF_ENROLLMENT_TOKEN` and `DTF_SIGNING_KEY`. The controller rejects administrator/enrollment secrets shorter than 24 bytes and signing keys shorter than 32 bytes.
- Enrollment exchanges the shared enrollment secret for an agent-specific HMAC-signed bearer token. Agent tokens expire after 15 minutes and carry explicit role and scope claims. Keep the signing key stable across controller restarts.
- Every job attempt has its own 256-bit random fencing token. The database stores only its SHA-256 digest. An attempt must present the token to renew its lease, upload artifacts or submit results. Requeued jobs receive a different token.
- Use HTTPS with mutual TLS for any non-loopback listener. The controller requires a server certificate, key and client CA; use a distinct client certificate per agent and set its common name to the registered agent ID. TLS authenticates transport peers; the scoped bearer token still authorizes API actions.
- Protect token files with mode 0600, restrict access to the controller database and artifact directory, and rotate enrollment secrets after onboarding.

## Execution boundaries

- There is no API that accepts an unrestricted remote shell command. Local processes are argument arrays executed with `shell=False`; each executable must be locally allowlisted by the agent.
- A local executable allowlist is not a sandbox. Allowing Python, a compiler, Git, a test runner or another interpreter trusts code run through that program.
- Generic local execution blocks common privileged, device-control and system-changing executables. ADB, serial and other hardware operations must go through their dedicated adapters and local device-specific policy. ADB shell defaults to `getprop` and read-only `pm` subcommands only; `am` and `dumpsys` require explicit `--allow-adb-command` opt-in because their command surfaces can change device state.
- Linux and Android reboot requests require the job's `destructive: true`, local `--allow-destructive`, an exact `--destructive-device DEVICE_ID` and `--destructive-action reboot`. Firmware flashing is not implemented.
- Git checkout requires an exact allowlisted HTTPS repository URL and a full 40- or 64-character commit ID. Git hooks, system/global config and LFS smudging are disabled for checkout.
- Adapter plugins load into the agent process. Only install reviewed, pinned plugins from trusted sources. Plugin entry points do not provide process isolation.

## Recommended production topology

1. Run the controller on a dedicated host or private network segment. Bind to loopback for local use; otherwise require TLS/mTLS and firewall access to known agent networks.
2. Run each agent under a dedicated unprivileged OS account with no access to controller secrets, SSH credentials, production data or unrelated workspaces. Never run an agent as root.
3. For untrusted or multi-tenant workloads, place agents inside disposable VMs or containers with read-only base filesystems, no host mounts, constrained network egress, cgroup CPU/memory/PID limits and seccomp/AppArmor/SELinux policy. Use a clean image between jobs.
4. Mount only the required USB/ADB/serial device into the agent environment. Keep physical device access out of general build workers.
5. Back up the SQLite database and artifact directory together. Test restore procedures and monitor disk capacity. Artifact retention is operator-managed in this release.

## Cancellation and device leases

Cancelling a queued job takes effect immediately. Cancelling a running job marks a request; the device remains leased while the agent receives the cancellation signal, stops its active work and submits a terminal cancellation result. If the agent becomes unreachable, the lease is retained until expiry. Adapter cancellation is cooperative; operating-system isolation and process-group termination remain necessary for hostile code.

A fencing token prevents an old attempt from updating a new attempt's record after a retry. It does not prevent a stale process from physically interacting with a device if the agent process is compromised or ignores cancellation. Keep agents supervised and isolate high-risk device operations.

## Artifacts and audit

Artifact uploads are limited in size, SHA-256 verified by the controller, restricted to safe relative paths, and stored under generated server-side filenames. The API does not provide arbitrary filesystem downloads. Audit records cover registration, queue/lease lifecycle, cancellation, results and artifact receipt. Restrict log/database access because device metadata may include serial numbers and hardware identifiers.

## Not provided

This release is not a full remote execution sandbox, PKI manager, multi-tenant identity provider, secrets broker, firmware flashing system, or hardware attestation service. Operators remain responsible for identity lifecycle, host hardening, network policy, OS containment and physical lab safety.


## Dashboard access

The optional dashboard HTML is served at `/dashboard` without an API credential so that a browser can load the client. Data requests still require the administrator bearer token. The page does not write the token to local storage or cookies; it remains in page memory until reload. The response uses `Cache-Control: no-store`, a same-origin-only connection policy, frame denial and MIME-sniffing protection. Do not enter an administrator token into a browser or proxy you do not control. For remote access, use HTTPS/mTLS and a trusted private network.

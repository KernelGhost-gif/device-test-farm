# Device Test Farm (DTF)

Device Test Farm is a self-hosted control plane and a set of independently enrolled agents for coordinating test jobs across Linux hosts, Android devices reachable through ADB, USB serial endpoints, QEMU-capable hosts, Raspberry Pi-class Linux boards, and simulated devices.

The repository is intentionally dependency-light. The controller and agent use Python's standard library; PyYAML is used for YAML job files and pyserial is optional for serial-console tests.

## Status

Version 0.2.0 provides a working controller-to-agent path, SQLite scheduling with exclusive device leases, short-lived agent credentials, structured allowlisted process execution, inventory discovery, artifact verification, JUnit/JSON/log output, cancellation checks, and a multi-agent simulation. Hardware-specific workflows remain adapter- and locally-policy-dependent. Firmware flashing is deliberately not exposed by the built-in adapters.

## Quick start

Python 3.10+ is required.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test,serial]'

# Use separate high-entropy values in real deployments.
export DTF_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export DTF_ENROLLMENT_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export DTF_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"

dtf server
```

In another terminal, start an agent. The first enrollment exchanges the enrollment secret for a 15-minute, scoped agent token, saved with owner-only permissions:

```bash
export DTF_ENROLLMENT_TOKEN='<same enrollment value>'
dtf agent --url http://127.0.0.1:8765 \
  --name lab-linux-01 --allow-command python3 --allow-command pytest \
  --allow-command uname --allow-command git \
  --allow-git-repository https://github.com/OWNER/REPOSITORY.git
```

The agent detects its Linux host and any connected ADB, QEMU and serial devices. Re-running it uses `~/.config/dtf/agent-token`; delete that file and re-enroll only when rotating the agent identity. Serial ports are reported as inventory but are not usable until explicitly allowed with `--allow-serial-port /dev/ttyUSB0`.

Submit and inspect jobs from an administrator terminal:

```bash
export DTF_ADMIN_TOKEN='<same admin value>'
dtf devices
dtf inventory
dtf submit examples/local-python-test.yaml
dtf jobs
dtf results <job-id>
dtf report
dtf audit
```

The `examples/local-python-test.yaml` job assumes the agent is allowed to run both `python3` and `pytest`. The example uses argument arrays and never invokes a command shell.

## Dashboard

Start the controller and open `http://127.0.0.1:8765/dashboard` in a browser. Enter the administrator token to view job states, registered agents and device inventory. The page is served by the controller, uses same-origin authenticated API requests, does not persist the token, and sends restrictive content-security and no-store headers. For a remote controller, use the TLS/mTLS deployment described below.

## Complete simulated demonstration

The demo starts one temporary controller and multiple independent simulated agents, enrolls them, submits Linux/Android/QEMU jobs, runs them through the same HTTP lease and result paths as real agents, uploads test artifacts and prints the summary. No hardware, external service, or persistent configuration is required:

```bash
dtf demo --agents 3
```

You can also run the tests with `pytest -q`.

## CLI reference

- `dtf server` — controller, SQLite database and artifact store.
- `dtf agent` — independently enrolled device agent.
- `dtf devices` — registered device inventory.
- `dtf inventory` — agent metadata plus devices.
- `dtf submit JOB.yaml` — validate and enqueue a job.
- `dtf jobs` — recent jobs and states.
- `dtf results JOB_ID` — structured result, step data and artifact metadata.
- `dtf report` — fleet/job status summary.
- `dtf audit` — recent controller audit events.
- `dtf cancel JOB_ID` — cancel a queued job immediately or request cancellation of a running job. A running device stays leased until its agent stops and acknowledges cancellation (or the lease expires).
- `dtf doctor` — local capability check; `dtf doctor --url URL` also checks controller health.

Administrator commands use `DTF_ADMIN_TOKEN` or `--token`. First-time agents use `DTF_ENROLLMENT_TOKEN` or `--enroll-token`; subsequent starts read the local token file. `DTF_SIGNING_KEY` should be stable across controller restarts so existing agent tokens remain verifiable.

## Job format

Job files are YAML (or JSON) mappings. A minimal job looks like:

```yaml
name: linux-smoke
selector:
  kind: linux
  arch: x86_64
  labels:
    rack: bench-a
steps:
  - name: architecture
    adapter: local
    argv: [uname, -m]
    timeout: 10
  - name: unit-tests
    adapter: local
    argv: [python3, -m, pytest, -q]
    timeout: 180
    allow_exit_codes: [0]
artifacts:
  - reports/*.xml
max_attempts: 2
priority: 5
```

Supported selector fields are `kind`, `labels`, `arch`, `os`, `device_ids`, and `capabilities`. Each step uses an `argv` array or a built-in structured adapter action. Use the `git` adapter to stage trusted source at an exact pinned commit before running build/test commands. `shell`, shell strings, absolute working directories and path traversal are rejected. Step timeouts and argument counts are bounded. Artifacts must be relative to the job workspace. Relative subdirectories are preserved and symlinked files are excluded.

Built-in step adapters:

- `local` / `linux`: argument-array process execution using an agent-local executable allowlist.
- `adb`: `getprop`, explicitly allowlisted remote `shell` executable names, opt-in APK `install`, and opt-in exact-device `reboot`. The default remote shell allowlist is limited to `getprop` and read-only `pm` subcommands; `am` and `dumpsys` require explicit `--allow-adb-command` opt-in.
- `serial`: `write_expect` console transactions on explicitly allowed local ports.
- `qemu`: argument-array launch through the local executable allowlist on a QEMU-capable host.
- `git`: checkout of an exact 40/64-character commit from an exact locally allowlisted credential-free HTTPS URL; checkout disables hooks, system/global Git config and LFS smudging.
- `sim`: `pass`, `fail`, bounded `sleep`, and `write_artifact` demonstration actions.

A job selector chooses a device, not an arbitrary host. The assigned device is held by an exclusive lease until completion, acknowledged cancellation, or lease expiry. Every lease has a random fencing token; stale attempts cannot renew, finish, or upload artifacts after a retry takes ownership. Jobs are considered by priority and FIFO creation time. On one agent, currently idle devices are selected by oldest last-assignment time to avoid repeatedly favoring the same device. Expired leases are retried up to `max_attempts` and then become `timed_out`.

## Deployment and networking

The controller defaults to `127.0.0.1:8765`. This is deliberate: plain HTTP is accepted only on a loopback bind. A non-loopback bind requires a server certificate, private key and trusted client CA; it enables TLS 1.2+ with client-certificate verification. Start it with:

```bash
dtf server --host 0.0.0.0 --port 8765 \
  --tls-cert /etc/dtf/server.crt --tls-key /etc/dtf/server.key --tls-ca /etc/dtf/agent-ca.crt
```

Agents need matching client cert/key/CA files. Set `--agent-id` to the client certificate's `commonName`; the controller checks it against the enrolled token identity. Administrator CLI commands also accept the three `--tls-*` flags. Place the controller behind a restrictive firewall, use separate certificates per agent, rotate the enrollment secret after onboarding, and protect token files and database/artifact directories with filesystem permissions.

The server exposes authenticated JSON APIs below `/v1/admin` and `/v1/agents`; `/healthz` is the only unauthenticated endpoint. Agent credentials are HMAC-signed, scoped to the agent role, and expire after 15 minutes. Each job lease carries an independent random fencing token; only its hash is stored by the controller and it is required for renewals, results and artifact uploads. Agents renew them over the authenticated connection. Enrollment secrets are never stored in the database. Administrator credentials are independent from agent credentials.

## Trust boundaries and security model

This is a remote execution platform. Treat job authors, controller operators, agents, networks and attached hardware as distinct trust domains.

- **No remote shell endpoint exists.** Job steps are JSON argument arrays or narrowly structured adapter actions. The process launcher always uses `shell=False`.
- **Agent-side executable policy is authoritative.** Local/QEMU commands must match `--allow-command` on that agent. ADB remote command names must match `--allow-adb-command`; state-changing package commands and privilege escalation are blocked. Serial endpoints must be named using `--allow-serial-port`.
- **Execution runs as the agent OS account.** The launcher sets a per-job workspace, minimal environment, timeout, CPU/address-space/file-size/open-file limits on POSIX, captures bounded output and kills the local process group on timeout/cancellation. These limits are not a full OS sandbox: a process still has the filesystem and network permissions of the agent account, and subprocess descendants may need stronger OS containment.
- **Run agents as dedicated unprivileged accounts** with no access to secrets, host credentials, production networks or unrelated workspaces. For mutually untrusted job authors, place agents inside disposable VMs/containers with read-only base filesystems, no host mounts, restricted network egress, seccomp/AppArmor/SELinux and cgroup limits. Do not run agents as root.
- **Destructive operations fail closed.** No firmware-flashing adapter or arbitrary fastboot/flash utility is included. Linux and Android reboot actions require `destructive: true` in the job plus all three local agent settings: `--allow-destructive`, an exact `--destructive-device DEVICE_ID`, and `--destructive-action reboot`. A future firmware adapter must implement the same local authorization check and require an exact device-specific flashing allowlist; it must not accept an unrestricted command string.
- **Artifacts are integrity checked.** Every upload includes SHA-256; the controller recomputes and verifies it before storing the artifact. Upload size is bounded, artifact paths are relative and traversal-safe, and storage filenames are generated independently of the uploaded path.
- **Audit events** record enrollment, job queue/lease/result/cancellation and artifact receipt. Keep the SQLite database and artifact directory on persistent storage and back them up together.

The default command allowlist is empty. Adding an interpreter (for example Python) effectively trusts the submitted Python code. Git checkout also requires the exact repository URL to be locally allowlisted with `--allow-git-repository` and `git` in `--allow-command`. For shared farms, accept job specs only from trusted CI identities and execute jobs in an OS-level disposable sandbox. Do not mistake an allowlist or subprocess resource limits for a container boundary.

## Hardware support notes

- **Linux / Raspberry Pi / compatible SBCs:** host architecture, OS release, kernel, memory, storage, interfaces, toolchains and device-tree model are reported. Raspberry Pi identification uses the device-tree model string; the same Linux adapter runs on the board.
- **Android:** connected and authorized `adb devices -l` entries are registered individually. Android model/product/transport metadata are captured. APK install is opt-in; package tests can use read-only allowlisted ADB operations.
- **USB serial:** optional `pip install .[serial]` (or `pip install pyserial`) enables port discovery. No serial port is usable until locally allowlisted.
- **QEMU:** a QEMU host device appears when a supported `qemu-system-*` binary is present. Launch commands still require explicit executable allowlisting and should use pre-staged, verified images.
- **Future adapters:** implement `discover()` and `execute(step, device, context)` in a module conforming to `dtf.adapters.base.Adapter`, register it in `DeviceAgent.adapters`, and keep hardware-specific destructive actions behind local device-scoped authorization.

## Recovery and operations

Agents heartbeat on a configurable interval. Controller leases are extended while an agent reports its active job. If an agent disappears, the lease expires and the scheduler requeues the job while attempts remain; otherwise the job becomes `timed_out`. A reconnecting agent resumes polling and advertises current inventory. If an agent is permanently lost, remove its token file and rotate/re-enroll it; stale inventory can be removed by reconnecting it with an empty device list or by removing its rows from the controller database during a maintenance window.

Use a persistent and backed-up `--data-dir`. Do not delete the database while jobs are running. Artifact retention/garbage collection is intentionally an operator-managed policy in this first release.

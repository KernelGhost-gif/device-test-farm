# Architecture and trust boundaries

```text
           Administrator / CI
                  |
       HTTPS + admin bearer token
                  v
        +-----------------------+
        |       Controller     |
        |  API / policy parser |
        |  SQLite job registry |
        |  fair lease scheduler|
        |  artifact verifier   |
        +-----------+-----------+
                    |
           mTLS + scoped agent token
          +---------+----------+
          |                    |
   +------v------+      +------v------+
   | Agent / lab |      | Agent / lab |
   | inventory   |      | inventory   |
   | local policy|      | local policy|
   | adapters    |      | adapters    |
   +--+--+--+----+      +--+--+--+----+
      |  |  |              |  |  |
    Linux ADB serial      QEMU SBC ...
```

## Control plane

The HTTP controller validates job specifications before queueing them. A pinned Git adapter can stage trusted test source using a locally allowlisted HTTPS URL and an immutable commit ID; Git hooks, global/system config and LFS smudging are disabled during checkout. SQLite WAL mode stores agents, devices, jobs, leases, artifacts and audit events. `BEGIN IMMEDIATE` serializes claims so that the same physical device cannot be leased twice. The scheduler filters online devices against selectors, honors priority/FIFO queue order, and uses last-assignment timestamps to distribute work across a given agent's free devices.

## Agent lifecycle

An agent registers using a one-time shared enrollment secret and a chosen unique agent ID. The control plane returns a signed 15-minute bearer token bound to the agent identity and role. The agent heartbeats, renews its token, asks for a lease, executes each step using the corresponding adapter, and uploads logs/results/artifacts. Artifact hashes are recomputed by the controller. Agents cannot query administrator APIs or submit work for a different agent's lease.

## Execution contract

A step contains an adapter name and either an argv array or a structured action. There is no shell string interpretation. Agent policy controls executable names, environment variables, serial ports, ADB capabilities and destructive actions. The process runner applies time and POSIX resource limits, but is not intended to replace VM/container/OS sandboxing for untrusted jobs.

## Failure behavior

Heartbeats extend active leases. A lost agent causes lease expiry; the controller requeues within attempt budget and records an audit event. Completed job results are immutable terminal states. Cancellation moves the controller record to `cancelled`; the next agent heartbeat signals cancellation and local process polling kills the direct child. Artifact integrity failures are rejected before persistence.


## Lease fencing and cancellation

The scheduler creates a fresh 256-bit random lease token for every attempt and stores only its SHA-256 digest. Agents must present the token when renewing a lease, uploading artifacts or publishing a result. A retry receives a new token; a late response from an old attempt cannot overwrite the current attempt's result.

Cancelling a queued job is immediate. Cancelling a running job sets a cancellation-request flag but does not free its hardware lease. The next authenticated heartbeat returns that job ID to its owning agent, which signals the adapter's cancellation event and acknowledges a terminal `cancelled` result. If the agent disappears or cannot acknowledge, the existing lease expires before the scheduler releases the device. This is a best-effort protocol for adapters; untrusted adapters must still run inside a disposable OS-level sandbox.

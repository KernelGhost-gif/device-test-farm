# Adapter development

An adapter implements the protocol in `dtf.adapters.base`:

```python
class ExampleAdapter:
    name = "example"

    def discover(self) -> list[dict]:
        return [{
            "device_id": "example:stable-id",
            "kind": "example",
            "labels": {"rack": "bench-1"},
            "capabilities": {"arch": "arm64", "os": "embedded", "features": ["console-test"]},
            "metadata": {"serial": "stable-id"},
        }]

    def execute(self, step, device, context) -> dict:
        # Validate the action and local permissions before touching hardware.
        # Return status, exit_code, output and duration_seconds.
        ...
```

Device IDs must remain stable between heartbeats. Inventory metadata should avoid secrets. The `ExecutionContext` exposes a job workspace, local allowlists, resource limits and a cancellation event. New adapters must validate every untrusted argument, reject unexpected fields/actions and never expose a raw shell or arbitrary device path.

For destructive actions, require `step.destructive is True`, `context.allow_destructive`, the exact `device["device_id"]` in `context.destructive_devices`, and the exact action string in `context.destructive_actions`. Do not implement flashing by forwarding an arbitrary argv list; use a narrowly typed operation with a locally provisioned device identity and signed/verified firmware image policy.


## Python plugin registration

Third-party adapter packages may expose a standard Python entry point:

```toml
[project.entry-points."dtf.adapters"]
my-board = "my_board_dtf:BoardAdapter"
```

The entry point may resolve to an adapter instance or a no-argument class. Built-in adapter names cannot be overridden.


## Adapter safety requirements

Adapters receive a per-job `ExecutionContext`, including the cancellation event, job workspace, resource limits and local allowlists. An adapter must check cancellation during long-running operations, return a `cancelled` outcome when appropriate, bound output, and never execute a shell command string. A plugin adapter is trusted code: entry-point plugins run in the agent process and are not sandboxed by the plugin API.

Use the generic local adapter only for allowlisted, non-privileged executables. Device-control tools such as ADB are reserved for their device-scoped adapter. Structured reboot operations require job-level `destructive: true` plus exact local device and action allowlists. No firmware flashing implementation is provided.

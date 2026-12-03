# Cordon GPUI Sandbox Workbench

Native desktop client for the Cordon control plane, built with `gpui-ce`.

## Features

- List, create, edit, delete and compile persisted sandbox definitions.
- Edit profile, workspace, command, memory, CPU and PID quota fields.
- Configure MicroVM backend, vCPU, memory and disk mode, then compile the plan.
- Start/stop administrative sandbox status.
- Inspect host Doctor output and sandbox or global audit events.
- Bearer token support through `CORDON_API_TOKEN`.

## Run

```bash
# Terminal 1: start the control plane
cordon serve --host 127.0.0.1 --port 8095

# Terminal 2: launch the workbench
CORDON_API_URL=http://127.0.0.1:8095 cargo run --offline
```

The client is a separate crate so the headless engine, TUI and Flutter companion remain independent. Sandbox state is persisted by the control plane, not by the client. MicroVM definitions can be created and compiled, but live MicroVM launch remains the documented compile-only preview.

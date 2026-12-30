# cordon

> Universal 5-gate host sandbox and L3-L7 network inspection engine.
> More information: <https://github.com/pycentric/cordon>.

- Verify host kernel LSM, KVM, VMM, and sandbox toolchain readiness:
`cordon doctor`

- Run a command inside a workload profile:
`cordon run --profile {{untrusted-code}} --workspace {{path/to/workspace}} -- {{command}}`

- Compile and inspect a launch plan without executing it:
`cordon run --config {{path/to/Cordonfile}} --dry-run`

- Launch an interactive sandboxed shell:
`cordon shell --profile {{ai-agent}} --workspace {{path/to/workspace}}`

- Start the HTTP control plane and dashboard:
`cordon serve --host {{127.0.0.1}} --port {{8095}}`

- List built-in workload profiles:
`cordon profiles`

- Scaffold a reproducible configuration:
`cordon config init --template {{opencode}} --output {{path/to/Cordonfile}}`

- Generate shell completions:
`cordon completions {{bash}} --output {{path/to/cordon.bash}}`

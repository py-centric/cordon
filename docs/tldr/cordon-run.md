# cordon run

> Execute a command or reproducible configuration inside the 5-gate sandbox.
> More information: <https://github.com/pycentric/cordon>.

- Run a command in a profile and workspace:
`cordon run --profile {{untrusted-code}} --workspace {{path/to/workspace}} -- {{command}}`

- Run a Cordonfile command:
`cordon run --config {{path/to/Cordonfile}}`

- Preview the Bubblewrap, network, AppArmor, and MicroVM plan:
`cordon run --config {{path/to/Cordonfile}} --dry-run`

- Inject an environment variable:
`cordon run --profile {{ai-agent}} --env {{KEY=VALUE}} -- {{command}}`

- Force a loopback-only air gap:
`cordon run --offline --profile {{airgapped}} -- {{command}}`

- Allow an outbound domain:
`cordon run --allow-domain {{api.example.com}} -- {{command}}`

- Boot a Firecracker MicroVM:
`cordon run --vm-backend firecracker --vm-kernel {{path/to/vmlinux}} --vm-rootfs {{path/to/root.ext4}} -- {{command}}`

- Restore a named Firecracker snapshot:
`cordon run --vm-backend firecracker --vm-snapshot {{snapshot-name}} -- {{command}}`

# cordon doctor

> Verify host kernel LSM, KVM, VMM, and sandbox toolchain readiness.
> More information: <https://github.com/pycentric/cordon>.

- Run all host checks:
`cordon doctor`

- Emit machine-readable JSON:
`cordon doctor --json`

- Check readiness before a MicroVM launch:
`cordon doctor && cordon run --vm-backend firecracker --vm-kernel {{path/to/vmlinux}} --vm-rootfs {{path/to/root.ext4}} -- {{command}}`

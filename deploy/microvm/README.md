# Gate 3.5 guest images

The host VMM packages (`qemu-system-x86_64`, `virtiofsd`, `firecracker`, and
`mke2fs`) are not sufficient on their own. Cordon also needs a guest kernel,
and sealed block modes need a rootfs image.

## QEMU `-M microvm`

QEMU uses virtio-mmio rather than PCI. A distro kernel that loads virtio, fuse,
ext4, or the console as modules cannot mount the Cordon virtio-fs root without
an initramfs. Build a kernel with the fragment in this directory:

```bash
mkdir -p /tmp/cordon-kernel && cd /tmp/cordon-kernel
# Start from your distribution kernel source tree.
make defconfig
scripts/kconfig/merge_config.sh .config /path/to/cordon/deploy/microvm/kernel.config
make -j"$(nproc)"
sudo install -d -o cordon -g cordon -m 0750 /var/lib/cordon/kernels
# QEMU -M microvm loads a compressed bzImage. Firecracker loads uncompressed vmlinux.
sudo install -m 0640 -o cordon -g cordon arch/x86/boot/bzImage /var/lib/cordon/kernels/bzImage-microvm
sudo install -m 0640 -o cordon -g cordon vmlinux /var/lib/cordon/kernels/vmlinux-microvm
```

Verify the required symbols before installing:

```bash
grep -E '^CONFIG_(PVH|VIRTIO_MMIO|VIRTIO_BLK|VIRTIO_CONSOLE|VIRTIO_FS|FUSE_FS|EXT4_FS|EROFS_FS|OVERLAY_FS|SERIAL_8250|DEVTMPFS|PROC_FS|SYSFS|TMPFS)=y$' .config
```

QEMU rejects an uncompressed kernel without a PVH ELF note with
`Error loading uncompressed kernel without PVH ELF Note`. `CONFIG_PVH=y` plus a
`bzImage` avoids that failure. Use `vmlinux-microvm` only with Firecracker.

`qemu-microvm` with `virtio-fs-live` uses the host workspace through virtiofsd,
so it does not need a rootfs image. `ephemeral-tmpfs` and `btrfs-cow-overlay`
need an ext4 rootfs image under `/var/lib/cordon/images`.

## Firecracker

Firecracker requires an uncompressed `vmlinux` and an ext4 rootfs for block
modes. Install them under the same allowlisted roots:

```text
/var/lib/cordon/kernels/vmlinux-microvm
/var/lib/cordon/images/rootfs.ext4
```

The sandbox supervisor runs under the workload AppArmor profile. That profile
allows execution under `/usr/**` and denies execution under `/tmp/**`, so install
the Firecracker binary in a system location rather than `~/.local/bin`:

```bash
task deploy:microvm
```

This creates the image and snapshot roots and copies `~/.local/bin/firecracker`
to `/usr/lib/cordon/firecracker` when needed. Image roots are `0755` so the user
launching the CLI can read them; snapshots stay `0750` and private to the service
account. Cordon resolves `firecracker` from `/usr/bin`, `/usr/local/bin`, and
`/usr/lib/cordon` before falling back to the masked user home.

## Verify

```bash
cordon doctor
cordon run --dry-run -p untrusted-code -w /tmp/sample \
  --vm-backend qemu-microvm \
  --vm-disk-mode virtio-fs-live \
  --vm-kernel /var/lib/cordon/kernels/vmlinux-microvm \
  -- /bin/true
```

`cordon doctor` reports `microvm_vmm_binaries` when the VMM packages are
present. It does not prove that the kernel has the required built-in drivers;
run the dry-run plan and a harmless guest boot before relying on QEMU.

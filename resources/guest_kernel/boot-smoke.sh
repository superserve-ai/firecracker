#!/usr/bin/env bash
# Boot the built guest kernel under the built Firecracker and run the
# snapshot free-page scan twice and the template-build scan once, so a kernel
# that compiles but breaks at boot or in our patch never reaches a release.
# Needs /dev/kvm and sudo.
#
# Usage: boot-smoke.sh <firecracker> <vmlinux>

set -euo pipefail

firecracker=$(realpath "${1:?firecracker binary required}")
kernel=$(realpath "${2:?vmlinux required}")
busybox=$(command -v busybox)
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT

mkdir -p "$work/root/bin" "$work/root/dev" "$work/root/proc" "$work/root/sys"
cp "$busybox" "$work/root/bin/busybox"
# The scan gives up after 300 ms with EAGAIN; retry rather than flake on a
# slow nested-virtualisation runner.
cat >"$work/root/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
scans=0
for request in 1 1 2; do
  for try in 1 2 3 4 5; do
    if echo "$request" > /sys/kernel/mm/report_free_pages; then scans=$((scans + 1)); break; fi
    /bin/busybox sleep 1
  done
done
# PSI must be on without psi=1 on the command line.
if [ "$scans" = 3 ] && [ -r /proc/pressure/memory ]; then echo GUEST_SMOKE_OK; else echo GUEST_SMOKE_FAIL; fi
/bin/busybox reboot -f
EOF
chmod +x "$work/root/init"
# Without /dev/console in the initramfs, init has no stdout to report on.
sudo mknod "$work/root/dev/console" c 5 1
(cd "$work/root" && sudo find . -print0 | sudo cpio --null -o --format=newc -R 0:0 --quiet) >"$work/initrd.cpio"

cat >"$work/config.json" <<EOF
{
  "boot-source": {
    "kernel_image_path": "$kernel",
    "initrd_path": "$work/initrd.cpio",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init page_reporting.snapshot_only=1"
  },
  "machine-config": {"vcpu_count": 2, "mem_size_mib": 512},
  "balloon": {"amount_mib": 0, "deflate_on_oom": false, "free_page_reporting": true},
  "drives": []
}
EOF

# The guest resets on reboot=k, which ends the Firecracker process.
timeout 120 "$firecracker" --no-api --config-file "$work/config.json" | tee "$work/console.log" || true
grep -q GUEST_SMOKE_OK "$work/console.log"

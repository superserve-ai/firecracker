#!/usr/bin/env bash
# Build the sandbox guest kernel from pinned source, configs, patches and
# toolchain, so rebuilding a commit yields the same bytes. Run as root inside
# the ubuntu:24.04 image CI pins (.github/workflows/ci.yml, job "kernel").
#
# Our kernel patches live in patches/ here and apply in name order on top of
# the pinned tag; add one as NNNN-<subject>.patch (git format-patch output).
#
# Usage: build.sh <output-dir>

set -euo pipefail

TAG=microvm-kernel-6.1.158-15.288.amzn2023
COMMIT=c2b7f640ec01cb093c6ba9e08b7ebcb400741bb4
# Toolchain versions come from this archive snapshot (gcc 13.3), not from
# whatever the archive serves on the day of the build.
APT_SNAPSHOT=20261201T000000Z

here=$(cd "$(dirname "$0")" && pwd)
configs=$here/../guest_configs
out=$(mkdir -p "${1:?output directory required}" && cd "$1" && pwd)
src=/usr/src/guest-kernel

# Every package comes from the snapshot, including the CA certificates the
# image lacks, so apt cannot verify TLS yet. Integrity does not rest on TLS:
# apt checks the signed release files, as with the image's default http mirror.
rm -f /etc/apt/sources.list.d/ubuntu.sources
cat >/etc/apt/sources.list.d/snapshot.sources <<EOF
Types: deb
URIs: https://snapshot.ubuntu.com/ubuntu/$APT_SNAPSHOT
Suites: noble noble-updates noble-security
Components: main
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
echo 'Acquire::https::snapshot.ubuntu.com::Verify-Peer "false";' >/etc/apt/apt.conf.d/99snapshot
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  bc bison ca-certificates flex gcc git libc6-dev libelf-dev libssl-dev make perl
gcc --version | head -1

# Fetch the one tagged commit, and refuse it if the tag was ever moved.
rm -rf "$src"
git init -q "$src"
git -C "$src" fetch -q --depth 1 https://github.com/amazonlinux/linux "refs/tags/$TAG"
fetched=$(git -C "$src" rev-parse 'FETCH_HEAD^{commit}')
if [ "$fetched" != "$COMMIT" ]; then
  echo "$TAG resolves to $fetched, not the pinned $COMMIT" >&2
  exit 1
fi
git -C "$src" checkout -q "$COMMIT"

# Only our own patches: the vmclock series in ../patches does not apply to this
# tag's driver, and the kernel in service was built without it.
for patch in "$here"/patches/*.patch; do
  echo "applying $(basename "$patch")"
  git -C "$src" apply "$patch"
done

cat "$configs/microvm-kernel-ci-x86_64-6.1.config" "$configs/ci.config" \
  "$configs/pcie.config" "$configs/virtio-pmem.config" \
  "$configs/virtio-mem.config" "$configs/vmclock.config" \
  "$here/superserve.config" >"$src/.config"
make -C "$src" -s olddefconfig

# olddefconfig drops an option whose dependencies are unmet without a word.
missing=0
while read -r option; do
  if ! grep -qxF "$option" "$src/.config"; then
    echo "olddefconfig dropped $option" >&2
    missing=1
  fi
done < <(grep '^CONFIG_' "$here/superserve.config")
[ "$missing" = 0 ]

# Fixed build metadata: otherwise the timestamp, user and host are compiled
# into the image and every rebuild produces different bytes.
export KBUILD_BUILD_TIMESTAMP="$(git -C "$src" log -1 --format=%cD)"
export KBUILD_BUILD_USER=builder KBUILD_BUILD_HOST=builder KBUILD_BUILD_VERSION=1
make -C "$src" -s -j "$(nproc)" vmlinux

cp "$src/vmlinux" "$out/vmlinux"
cp "$src/.config" "$out/vmlinux.config"
(cd "$out" && sha256sum vmlinux | tee vmlinux.sha256)
echo "built $(cat "$src/include/config/kernel.release")"

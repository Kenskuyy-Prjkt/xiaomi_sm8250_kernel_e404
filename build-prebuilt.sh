#!/usr/bin/env bash
# Build the E404 kernel for munch and refresh the prebuilts in this folder.
#
# Usage: ./build-prebuilt.sh <kernel source> [clang bin directory]
set -euo pipefail

DEST="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "${1:?usage: $0 <kernel source> [clang bin directory]}" && pwd)"
[ -n "${2:-}" ] && export PATH="$(cd "$2" && pwd):$PATH"
OUT="${OUT:-$SRC/out}"
BOOT="$OUT/arch/arm64/boot"

mk() {
    make -C "$SRC" O="$OUT" ARCH=arm64 LLVM=1 LLVM_IAS=1 \
        CROSS_COMPILE=aarch64-linux-gnu- \
        CROSS_COMPILE_COMPAT=arm-linux-gnueabi- \
        -j"$(nproc)" "$@"
}

[ -f "$SRC/KernelSU/kernel/Kconfig" ] ||
    git -C "$SRC" submodule update --init --depth 1 KernelSU

# Never pick up stale dtb/dtbo files from an older build
rm -rf "$BOOT"
mk vendor/munch_defconfig
mk

mapfile -t DTBS < <(find "$BOOT/dts" -name '*.dtb' | sort)
[ "${#DTBS[@]}" -gt 0 ] || { echo "no dtb was built" >&2; exit 1; }

mkdir -p "$DEST/dtb"
rm -f "$DEST"/dtb/*.dtb
cp "${DTBS[@]}" "$DEST/dtb/"
cp "$BOOT/Image" "$BOOT/dtbo.img" "$DEST/"
{
    echo "branch:   $(git -C "$SRC" rev-parse --abbrev-ref HEAD)"
    echo "commit:   $(git -C "$SRC" rev-parse HEAD)"
    echo "release:  $(cat "$OUT/include/config/kernel.release")"
    echo "compiler: $(clang --version | head -n 1)"
} > "$DEST/VERSION"
cat "$DEST/VERSION"

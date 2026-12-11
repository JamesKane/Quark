#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Builds smp_probe.c as the root task of a bare-metal kernel (m0 profile) and boots it in QEMU.
# usage: tests/smp/run.sh <arm64|amd64|rv64> [cpus] [boots]
set -eu
arch=${1:?usage: run.sh <arm64|amd64|rv64> [cpus] [boots]}
cpus=${2:-4}
boots=${3:-1}
root=$(cd "$(dirname "$0")/../.." && pwd)
out=$root/build/smp-$arch

case $arch in
  arm64) cflags="--target=aarch64-unknown-none-elf -mgeneral-regs-only"; page=0x10000
         qemu="qemu-system-aarch64 -machine virt -cpu cortex-a76" ;;
  amd64) cflags="--target=x86_64-unknown-none-elf -mno-sse -mno-red-zone -mcmodel=large"; page=0x1000
         qemu="qemu-system-x86_64 -machine q35 -cpu max" ;;
  rv64)  cflags="--target=riscv64-unknown-none-elf -march=rv64imac -mabi=lp64 -mcmodel=medany -mno-relax"
         page=0x1000
         qemu="qemu-system-riscv64 -machine virt -cpu rv64,sstc=on -bios none" ;;
  *) echo "unknown arch: $arch" >&2; exit 2 ;;
esac

mkdir -p "$out"
cd "$root"
cmake --preset "$arch" -B "$out" -DQUARK_CAPACITY_PROFILE=m0 >/dev/null
llvm=$(sed -n 's/^QUARK_LLVM_DIR:[A-Z]*=//p' "$out/CMakeCache.txt")
lld=$(sed -n 's/^QUARK_LLD:[A-Z]*=//p' "$out/CMakeCache.txt")
# shellcheck disable=SC2086
"$llvm/clang" $cflags -ffreestanding -fno-pic -fno-stack-protector -O1 -Wall -Werror \
  -Iinclude -c tests/smp/smp_probe.c -o "$out/smp_probe.o"
# The user range starts at 4 GiB.
"$lld" --image-base=0x100200000 -z max-page-size=$page "$out/smp_probe.o" -o "$out/smp_probe.elf"
cmake --preset "$arch" -B "$out" -DQUARK_INIT_ELF="$out/smp_probe.elf" >/dev/null
cmake --build "$out" >/dev/null

fails=0
i=0
while [ $i -lt "$boots" ]; do
  i=$((i + 1))
  # perl: macOS has no timeout(1).
  log=$(perl -e 'alarm 60; exec @ARGV' $qemu -smp "$cpus" -m 128M -nographic -no-reboot \
          -kernel "$out/kernel.elf" </dev/null 2>&1) || true
  if ! printf '%s\n' "$log" | grep -aq "QBENCH EXIT 0000000000000000 INVARIANTS OK"; then
    fails=$((fails + 1))
    printf '%s\n' "$log" | grep -aE "SMP|QBENCH|FAIL|UNEXPECTED" || echo "boot $i: no result"
  fi
done
echo "$arch smp=$cpus: $fails/$boots failed"
[ $fails -eq 0 ]

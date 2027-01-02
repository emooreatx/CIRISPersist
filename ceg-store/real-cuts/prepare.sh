#!/usr/bin/env bash
# What a run needs on an Ubuntu machine with sudo: the tools, the file systems, the block log, the program.
set -euo pipefail
cd "$(dirname "$0")"
sudo apt-get update -qq
sudo apt-get install -y -qq f2fs-tools xfsprogs btrfs-progs dmsetup zstd "linux-headers-$(uname -r)" > /dev/null
# nobody else opens the devices that come and go here
sudo systemctl stop systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket systemd-udevd-varlink.socket 2>/dev/null || true
for m in loop dm-mod ext4 xfs btrfs f2fs; do sudo modprobe "$m"; done
# Up to Linux 7.0 the target writes a later flush down before the writes that an earlier one had taken, if the two overlap. Then
# something that was safe looks as if it were not. This is the kernel's own file with that mended.
commit=fdb5a411458580d7ff35043e74e65f586c7ecbc6
mkdir -p module
curl -fsSL --retry 5 "https://raw.githubusercontent.com/torvalds/linux/$commit/drivers/md/dm-log-writes.c" -o module/dm-log-writes.c
# And when the device goes, what no flush has covered yet (f2fs's last discards, at the unmount) is put before all that the target has not
# written down by then, and not behind it. Then blocks that were in use look discarded. Mended here: at the tail.
sed -i 's/list_splice_init(&lc->unflushed_blocks, &lc->logging_blocks)/list_splice_tail_init(\&lc->unflushed_blocks, \&lc->logging_blocks)/' module/dm-log-writes.c
[ "$(grep -c 'list_splice_tail_init(&lc->unflushed_blocks, &lc->logging_blocks)' module/dm-log-writes.c)" = 1 ]
echo 'obj-m := dm-log-writes.o' > module/Makefile
make -s -C "/lib/modules/$(uname -r)/build" M="$PWD/module" modules
sudo rmmod dm-log-writes 2>/dev/null || true
sudo insmod module/dm-log-writes.ko
grep -q log_earlier_flushes /proc/kallsyms && echo "the block log: mended"
# what is written and not synced goes to the disk soon, and not after 30 s: so a part of it is there at a cut
echo 5 | sudo tee /proc/sys/vm/dirty_writeback_centisecs /proc/sys/vm/dirty_expire_centisecs > /dev/null
gcc -O2 -shared -fPIC -o nosync.so nosync.c -ldl
cargo build --release
cp "${CARGO_TARGET_DIR:-target}/release/real-cuts" ./real-cuts
uname -r
mkfs.ext4 -V 2>&1 | head -1; mkfs.xfs -V; mkfs.btrfs -V | head -1; mkfs.f2fs -V 2>&1 | head -1

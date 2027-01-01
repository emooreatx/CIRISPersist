#!/usr/bin/env bash
# mended-f2fs.sh <folder>: this kernel's f2fs built twice, as it is in the stable tree and with one line changed: what upstream did
# in 4c9dc6e8b04f ("f2fs: wait for node writeback on the first fsync after a checkpoint"). <folder>/plain.ko and <folder>/mended.ko.
set -euo pipefail
mkdir -p "$1"; cd "$1"
# The stable release must fit this machine's headers. The newest one that builds is taken.
for tag in ${F2FS_TAGS:-v7.0.14 v7.0.12 v7.0.10 v7.0.8 v7.0.6 v7.0.4 v7.0}; do
    rm -rf src
    git clone -q --depth 1 --filter=blob:none --sparse -b "$tag" https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git src 2>/dev/null || { echo "$tag: not there"; continue; }
    git -C src sparse-checkout set fs/f2fs include/trace/events >/dev/null
    ok=1
    for what in plain mended; do
        rm -rf "$what"; cp -r src/fs/f2fs "$what"
        # its own trace events, for those of the headers can be a little older
        mkdir -p "$what/include/trace/events"; cp src/include/trace/events/f2fs.h "$what/include/trace/events/"
        [ $what = plain ] || sed -i 's/fn->seq_id = sbi->fsync_seg_id++;/fn->seq_id = ++sbi->fsync_seg_id;/' "$what/node.c"
        config="CONFIG_F2FS_FS=m $(grep -E '^CONFIG_F2FS[A-Z0-9_]*=y' "/boot/config-$(uname -r)" | tr '\n' ' ')"
        # shellcheck disable=SC2086
        make -s -j4 -C "/lib/modules/$(uname -r)/build" M="$PWD/$what" $config LINUXINCLUDE="-I$PWD/$what/include \$(LINUXINCLUDE)" modules > "$what.log" 2>&1 || make -s -j4 -C "/lib/modules/$(uname -r)/build" M="$PWD/$what" $config modules >> "$what.log" 2>&1 || { ok=; echo "$tag: $(grep -m2 'error' "$what.log")"; break; }
        cp "$what/f2fs.ko" "$what.ko"
    done
    if [ $ok ]; then echo "f2fs of $tag built, as it is and mended"; diff plain/node.c mended/node.c || true; exit 0; fi
done
exit 1

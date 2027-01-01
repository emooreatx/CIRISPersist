#!/usr/bin/env bash
# mended-f2fs.sh <folder>: this machine's own f2fs (Ubuntu's source of the kernel that runs) built twice: as it is, and with the one
# line changed that upstream changed in 4c9dc6e8b04f ("f2fs: wait for node writeback on the first fsync after a checkpoint").
# Makes <folder>/plain.ko and <folder>/mended.ko.
set -euo pipefail
mkdir -p "$1"; cd "$1"
release=$(uname -r)
# the signed package has another source's name; the headers have the kernel's own
source=$(dpkg-query -W -f '${source:Package} ${source:Version}' "linux-headers-$release")
read -r name version <<< "$source"
echo "the source: $name $version"
sudo sed -i '/^Types: deb$/s/$/ deb-src/' /etc/apt/sources.list.d/*.sources
sudo apt-get update -qq
apt-get source -qq --only-source "$name=$version" > source.log 2>&1 || { tail -5 source.log; exit 1; }
src=$(find . -maxdepth 1 -type d -name 'linux*' | head -1)
config=$(grep -E '^CONFIG_F2FS[A-Z0-9_]*=' "/boot/config-$release" | tr '\n' ' ')
for what in plain mended; do
    rm -rf "$what"; cp -r "$src/fs/f2fs" "$what"
    [ $what = plain ] || sed -i 's/fn->seq_id = sbi->fsync_seg_id++;/fn->seq_id = ++sbi->fsync_seg_id;/' "$what/node.c"
    # shellcheck disable=SC2086
    make -s -j4 -C "/lib/modules/$release/build" M="$PWD/$what" $config modules > "$what.log" 2>&1 || { grep -m5 error "$what.log"; exit 1; }
    cp "$what/f2fs.ko" "$what.ko"
done
! diff plain/node.c mended/node.c
echo "f2fs is built, as it is and mended"

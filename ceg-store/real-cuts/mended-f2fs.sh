#!/usr/bin/env bash
# mended-f2fs.sh <folder>: this machine's own f2fs (Ubuntu's source of the kernel that runs) built three times:
#   <folder>/plain.ko    as it is
#   <folder>/mended.ko   with three of upstream's fixes:
#       4c9dc6e8b04f  f2fs: wait for node writeback on the first fsync after a checkpoint
#       3ef37c421f2a  f2fs: fix to persist i_size extended inside last block for fsync
#       238e14eb7226  f2fs: fix data loss caused by incorrect use of nat_entry flag (if it is not there already)
#   <folder>/strict.ko   with a fourth too, which is for fsync_mode=strict alone, written anew for this kernel:
#       a9a497935abc  f2fs: fix to use atomic write for strict fsync on the inode update path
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
get() { curl -fsSL --retry 5 "https://github.com/torvalds/linux/commit/$1.patch" -o "$2"; }
get 3ef37c421f2aa1cd08edc52eebb48ca80aabf9f1 i_size.patch
get 238e14eb7226f883b72caccd2d37bf5707df066b nat.patch
for what in plain mended strict; do
    rm -rf "$what"; cp -r "$src/fs/f2fs" "$what"
    if [ $what != plain ]; then
        sed -i 's/fn->seq_id = sbi->fsync_seg_id++;/fn->seq_id = ++sbi->fsync_seg_id;/' "$what/node.c"
        patch -s -p3 -d "$what" < i_size.patch
        sed -n '/^bool f2fs_need_inode_block_update/,/^}/p' "$what/node.c" | grep -q 'node_write' || patch -s -p3 -d "$what" < nat.patch
    fi
    [ $what != strict ] || python3 - "$what/file.c" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
before = "\t/* if the inode is dirty, let's recover all the time */\n"
assert text.count(before) == 1
open(path, "w").write(text.replace(before, '''\tif (!atomic && F2FS_OPTION(sbi).fsync_mode == FSYNC_MODE_STRICT &&
\t    (is_inode_flag_set(inode, FI_APPEND_WRITE) || f2fs_exist_written_data(sbi, ino, APPEND_INO)))
\t\tatomic = true;

''' + before))
PY
    # shellcheck disable=SC2086
    make -s -j4 -C "/lib/modules/$release/build" M="$PWD/$what" $config modules > "$what.log" 2>&1 || { grep -m5 error "$what.log"; exit 1; }
    cp "$what/f2fs.ko" "$what.ko"
done
! diff plain/node.c mended/node.c
! diff plain/f2fs.h mended/f2fs.h
! diff mended/file.c strict/file.c
echo "f2fs is built, as it is and mended"

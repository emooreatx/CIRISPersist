#!/bin/bash
# What a commit costs on ext4 and f2fs, with the store as it is, without the way round f2fs, and with SQLite. As root. Writes to a file
# in the folder it is given, which should lie on a real disk. Three rounds, one after the other, since a shared machine is not even.
set -eu
at=${1:-/var/tmp}/real-cuts-price; commits=${2:-1500}
mkdir -p "$at/mounted"
for round in 1 2 3; do
  for volume in ext4 f2fs; do
    for how in 'store none' 'store folders' 'sqlite-full none'; do
      read -r work left_out <<< "$how"
      rm -f "$at/disk"; truncate -s 2G "$at/disk"
      loop=$(losetup -f --show --direct-io=on "$at/disk")
      if [ $volume = f2fs ]; then mkfs.f2fs -q -f "$loop" > /dev/null; else mkfs.ext4 -q -F -E lazy_itable_init=0,lazy_journal_init=0 "$loop"; fi
      mount "$loop" "$at/mounted"
      echo "$volume, syncs of folders: $([ "$left_out" = none ] && echo made || echo left out)"
      env $([ "$left_out" = none ] || echo LD_PRELOAD=./nosync.so NOSYNC=folders) ${REAL_CUTS:-./real-cuts} price "$work" "$at/mounted/s" "${loop#/dev/}" "$commits"
      umount "$at/mounted"; losetup -d "$loop"
    done
  done
done
rm -rf "$at"

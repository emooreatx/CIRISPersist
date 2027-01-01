#!/usr/bin/env bash
# all.sh <group>: what RESULT.md was made from. The groups: ext4, others, f2fs. Each takes about an hour and a half.
# It ends with 0 if the program itself worked: what was found is in the words, not in the exit code.
set -uo pipefail
cd "$(dirname "$0")"
run() { sudo ./real-cuts run seeds=1..9999 cuts=400 "keep=$PWD/kept" "$@" 2>&1 | grep -v '^  panic\|^slice index\|^called' | tail -30; }
say() { echo; echo "######## $*"; }
each() { # a volume, and how many minutes for the store
    run volume="$1" minutes="$2"
    run volume="$1" work=files minutes=5
}
wrong() { # a volume, with the deliberate mistakes
    run volume="$1" minutes=2 mistake=all
    run volume="$1" minutes=5 mistake=folders
    run volume="$1" minutes=2 mistake=files
    run volume="$1" minutes=2 mistake=all work=files
    run volume="$1" minutes=3 mistake=folders work=files
}
sqlite() { for w in sqlite-normal sqlite-full; do run volume="$1" minutes=2 work=$w; done; }
uname -r
case $1 in
    ext4) each ext4 22; each ext4-writeback 18; wrong ext4; wrong ext4-writeback; sqlite ext4;;
    others) each xfs 20; each btrfs 20; wrong xfs; wrong btrfs; sqlite xfs; sqlite btrfs;;
    f2fs)
        say "f2fs as this machine has it"
        each f2fs 8; each f2fs-strict 3; each f2fs-nobarrier 2; sqlite f2fs; sqlite f2fs-nobarrier
        say "the same, and each sync of a file is followed by one of another file"
        run volume=f2fs mistake=twice minutes=6
        run volume=f2fs mistake=twice work=files minutes=3
        ./mended-f2fs.sh module/f2fs || exit 1
        for what in plain mended; do
            say "f2fs built from Ubuntu's source: $what"
            sudo rmmod f2fs; sudo insmod "module/f2fs/$what.ko" || exit 1
            [ $what = plain ] && { run volume=f2fs work=files minutes=2; continue; }
            each f2fs 12; wrong f2fs; sqlite f2fs
            say "mended, with no file inside its inode, and no second cut"
            run volume=f2fs-noinline second=0 minutes=8
            run volume=f2fs-noinline second=0 work=files minutes=4
        done
        say "f2fs mended twice, fsync_mode=strict"
        sudo rmmod f2fs; sudo insmod module/f2fs/strict.ko || exit 1
        run volume=f2fs-strict work=files minutes=2;;
esac

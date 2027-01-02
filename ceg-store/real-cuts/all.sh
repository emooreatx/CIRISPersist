#!/usr/bin/env bash
# all.sh <group>: what RESULT.md was made from. The groups: ext4, others, f2fs, f2fs-mended. Each takes an hour to an hour and a half.
# What was found is in the words, not in the exit code: that is 1 if a run gave no result.
set -uo pipefail
cd "$(dirname "$0")"
failed=0
run() {
    [[ "$*" =~ ${ONLY:-} ]] || return # ONLY: a pattern for the runs that are wanted
    sudo ./real-cuts run seeds=1..9999 cuts=400 "keep=$PWD/kept" "$@" > one.txt 2>&1
    if [ $? -gt 1 ]; then failed=1; echo "NO RESULT: $*"; tail -20 one.txt; sudo rm -rf /dev/shm/real-cuts-*; sudo losetup -D; return; fi
    grep -A60 '^== ' one.txt | cut -c1-700
    echo "   other words: $(grep -B99999 '^== ' one.txt | grep -cE 'panic') panics caught"
}
say() { echo; echo "######## $*"; }
each() { run volume="$1" minutes="$2"; run volume="$1" work=files minutes="$3"; }
wrong() { # a volume, with the deliberate mistakes
    run volume="$1" minutes=2 mistake=all second=0
    run volume="$1" minutes=5 mistake=folders second=0
    run volume="$1" minutes=2 mistake=files second=0
    run volume="$1" minutes=2 mistake=all work=files second=0
    run volume="$1" minutes=3 mistake=folders work=files second=0
}
sqlite() { for w in sqlite-normal sqlite-full; do run volume="$1" minutes=2 work=$w; done; }
with() { # the f2fs of this name
    [ -e module/f2fs/strict.ko ] || ./mended-f2fs.sh module/f2fs || exit 1
    sudo rmmod f2fs; sudo insmod "module/f2fs/$1.ko" || exit 1
}
uname -r
case $1 in
    ext4) each ext4 18 5; each ext4-writeback 14 5; wrong ext4; wrong ext4-writeback; sqlite ext4;;
    others) each xfs 18 5; each btrfs 18 5; wrong xfs; wrong btrfs; sqlite xfs; sqlite btrfs;;
    f2fs)
        say "f2fs as this machine has it"
        each f2fs 12 5; each f2fs-strict 4 3; each f2fs-nobarrier 3 2; sqlite f2fs; sqlite f2fs-nobarrier
        wrong f2fs
        say "one file that grows by 200 bytes, each time synced; then the same with 5 ms between the steps"
        for pause in 0 5; do run volume=f2fs-noinline work=append steps=6000 second=0 beside=0 minutes=4 pause=$pause; done
        say "each sync of a file is followed by one of another file"
        run volume=f2fs mistake=twice minutes=6; run volume=f2fs mistake=twice work=files minutes=3;;
    f2fs-mended)
        with plain
        say "f2fs built from Ubuntu's source, as it is"
        run volume=f2fs work=files minutes=3
        with mended
        say "with three of upstream's fixes"
        each f2fs 12 5; sqlite f2fs; wrong f2fs
        say "with these, and no file kept inside its inode"
        run volume=f2fs-noinline second=0 minutes=15; run volume=f2fs-noinline second=0 work=files minutes=5
        run volume=f2fs-noinline minutes=5
        with strict
        say "with a fourth fix, and fsync_mode=strict"
        run volume=f2fs-strict work=files minutes=3;;
    stable)
        for round in 1 2 3; do for on in 0 1; do
            say "round $round, pages on their way to the disk can be changed: $((1 - on))"
            run volume=ext4 minutes=1 mistake=all second=0 stable=$on; run volume=ext4 minutes=1 work=sqlite-normal second=0 stable=$on
        done; done;;
    *) echo "no such group"; exit 2;;
esac
exit $failed

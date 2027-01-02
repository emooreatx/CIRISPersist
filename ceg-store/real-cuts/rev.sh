#!/usr/bin/env bash
# rev.sh <group>: the questions of a review
set -uo pipefail
cd "$(dirname "$0")"
failed=0
run() {
    sudo ./real-cuts run seeds=1..9999 cuts=400 "$@" > one.txt 2>&1
    if [ $? -gt 1 ]; then failed=1; echo "NO RESULT: $*"; tail -20 one.txt; sudo rm -rf /dev/shm/real-cuts-*; sudo losetup -D; return; fi
    echo "#### $*"; grep -m1 ipu_policy one.txt; grep -A60 '^== ' one.txt | cut -c1-500
}
# the same, and what opens the store after a cut syncs in that way too
ways() {
    way=$1; shift
    sudo env LD_PRELOAD="$PWD/nosync.so" NOSYNC="$way" ./real-cuts run seeds=1..9999 cuts=400 mistake="$way" "$@" > one.txt 2>&1
    if [ $? -gt 1 ]; then failed=1; echo "NO RESULT: $way $*"; tail -20 one.txt; sudo rm -rf /dev/shm/real-cuts-*; sudo losetup -D; return; fi
    echo "#### everywhere $way $*"; grep -m1 ipu_policy one.txt; grep -A60 '^== ' one.txt | cut -c1-600
}
case $1 in
  phone-files) run volume=f2fs-phone work=files-big minutes=8; run volume=f2fs work=files-big minutes=4; run volume=f2fs-phone work=files minutes=6;;
  phone-store) run volume=f2fs-phone minutes=14; run volume=f2fs-phone work=sqlite-full minutes=6;;
  round2-files) run volume=f2fs-phone work=files-big mistake=round2 minutes=9; run volume=f2fs-phone work=files mistake=round2 minutes=6; run volume=f2fs work=files mistake=round2 minutes=4;;
  round2-store) run volume=f2fs-phone mistake=round2 minutes=14; run volume=f2fs-noipu mistake=round2 minutes=6;;
  datasync) run volume=f2fs-phone work=files-big mistake=datasync minutes=8; run volume=f2fs-phone mistake=datasync minutes=8;;
  lfs) run volume=f2fs-noipu work=files minutes=6; run volume=f2fs-noipu minutes=8; run volume=f2fs-noipu work=files mistake=round2 minutes=6;;
  race) for m in slow slowround2; do for v in f2fs-nobarrier f2fs; do run volume=$v work=files mistake=$m beside=1 busy=1 minutes=5; done; done;;
  trace)
    T=/sys/kernel/tracing; sudo sh -c "echo 200000 > $T/buffer_size_kb; for e in f2fs_do_write_data_page f2fs_sync_file_exit f2fs_write_checkpoint; do echo 1 > $T/events/f2fs/\$e/enable; done"
    for w in append-big files-big store; do sudo sh -c "echo > $T/trace"
      sudo ./real-cuts run seeds=1..3 cuts=4 second=0 beside=0 minutes=2 volume=f2fs-phone work=$w > one.txt 2>&1; echo "#### trace $w"; grep ipu_policy one.txt
      sudo cat $T/trace > trace.txt
      echo "data pages:"; grep f2fs_do_write_data_page trace.txt | grep -oE 'type = [A-Z_]+|(IN|OUT)[A-Z-]*|(IPU|OPU)[A-Z]*' | sort | uniq -c
      echo "syncs:"; grep f2fs_sync_file_exit trace.txt | grep -oE 'cp_reason:? ?= ?[a-z ]+|checkpoint is [a-z ]+|cp[a-z_]*: ?[^,]+' | sort | uniq -c
      grep -v '^#' trace.txt | sed -n 200,260p; done;;
  big) run volume=f2fs-phone work=append-big beside=0 minutes=6; run volume=f2fs-phone work=append-big beside=0 mistake=round2 minutes=6; run volume=f2fs-phone work=append-big beside=0 mistake=datasync minutes=5; run volume=f2fs work=append-big beside=0 minutes=3;;
  lfs-big) run volume=f2fs-noipu work=append-big beside=0 minutes=6; run volume=f2fs-noipu work=append-big beside=0 mistake=round2 minutes=6;;
  inside) for m in cpinside cpinside-round2; do for v in f2fs-nobarrier f2fs; do run volume=$v work=files mistake=$m beside=0 minutes=5; done; done
    run volume=f2fs-nobarrier mistake=cpinside beside=0 minutes=6;;
  mended-*)
    ./mended-f2fs.sh module/f2fs > mend.txt 2>&1 || { tail -20 mend.txt; exit 1; }
    sudo rmmod f2fs; sudo insmod module/f2fs/mended.ko || exit 1
    case $1 in
      mended-files) run volume=f2fs-phone work=append-big beside=0 minutes=5; run volume=f2fs-phone work=append-big beside=0 mistake=datasync minutes=5; run volume=f2fs-phone work=append-big beside=0 mistake=round2 minutes=5; run volume=f2fs work=append-big beside=0 minutes=4; run volume=f2fs-phone work=files-big minutes=5;;
      mended-store) run volume=f2fs-phone minutes=10; run volume=f2fs-phone mistake=datasync minutes=8; run volume=f2fs-phone mistake=round2 minutes=8; run volume=f2fs-phone work=sqlite-full minutes=5;;
      mended-lfs) run volume=f2fs-noipu minutes=8; run volume=f2fs-noipu mistake=datasync minutes=6; run volume=f2fs-noipu mistake=round2 minutes=8;;
    esac;;
  nob-phone) v=volume=f2fs-phone-nobarrier; run $v minutes=10; run $v work=append-big beside=0 minutes=5; run $v work=sqlite-full minutes=6;;
  nob-fix) v=volume=f2fs-phone-nobarrier; ways datasync $v minutes=9; ways round2 $v minutes=12; ways round2 $v work=append-big beside=0 minutes=5;;
  kinds-*|cold-*) b="beside=1 busy=2"
    ./real-cuts plan 46 ${STEPS:-120} 92 101
    case $1 in *-mended-*|*-mended) ./mended-f2fs.sh module/f2fs > mend.txt 2>&1 || { tail -20 mend.txt; exit 1; }
      sudo rmmod f2fs; sudo insmod module/f2fs/mended.ko || exit 1;; esac
    case $1 in *-nobarrier) v=volume=f2fs-phone-nobarrier;; *) v=volume=f2fs-phone;; esac
    case $1 in
      kinds-*) ways none $v $b minutes=14; ways datasync-again $v $b minutes=18; ways round2 $v $b minutes=18
        ways round2-cold $v $b minutes=22; run $v work=sqlite-full $b minutes=8;;
      cold-*) for m in cold round2-cold; do for v in f2fs-phone f2fs-phone-nobarrier; do ways $m volume=$v work=append-big $b second=0 minutes=7; done; done
        T=/sys/kernel/tracing; sudo sh -c "echo 200000 > $T/buffer_size_kb; echo > $T/trace; echo 1 > $T/events/f2fs/f2fs_do_write_data_page/enable"
        for m in none cold; do sudo sh -c "echo > $T/trace"; ways $m volume=f2fs-phone work=append-big $b second=0 minutes=1 > /dev/null; echo "#### data pages, $m"
          sudo cat $T/trace | grep f2fs_do_write_data_page | grep -oE '(IN|OUT)[A-Z-]*PLACE|[IO]PU' | sort | uniq -c; done;;
    esac;;
  blocks-*) b="beside=1 busy=2"
    case $1 in *-mended) ./mended-f2fs.sh module/f2fs > mend.txt 2>&1 || { tail -20 mend.txt; exit 1; }
      sudo rmmod f2fs; sudo insmod module/f2fs/mended.ko || exit 1;; esac
    for work in append-blocks append-big; do for v in f2fs-phone f2fs-phone-nobarrier; do for m in none round2; do
      ways $m volume=$v work=$work $b second=0 minutes=7; done; done; done;;
  again-*) b="beside=1 busy=2"; d=datasync-again
    case $1 in *-mended) ./mended-f2fs.sh module/f2fs > mend.txt 2>&1 || { tail -20 mend.txt; exit 1; }
      sudo rmmod f2fs; sudo insmod module/f2fs/mended.ko || exit 1;; esac
    case $1 in
      again-phone) ways $d volume=f2fs-phone $b minutes=28;;
      again-nobarrier) ways $d volume=f2fs-phone-nobarrier $b minutes=28;;
      again-mended) ways $d volume=f2fs-phone $b minutes=25;;
      again-files) for m in round2 $d none; do ways $m volume=f2fs-phone work=append-big $b minutes=7; done; ways round2 volume=f2fs-phone work=append-big $b minutes=2 explain=1; head -c 9000 one.txt;;
      again-round2) ways round2 volume=f2fs-phone second=0 $b minutes=30;;
      *) echo "no such group"; exit 1;;
    esac;;
  storm-*) b="beside=1 busy=2"
    case $1 in *-mended) ./mended-f2fs.sh module/f2fs > mend.txt 2>&1 || { tail -20 mend.txt; exit 1; }
      sudo rmmod f2fs; sudo insmod module/f2fs/mended.ko || exit 1;; esac
    n=volume=f2fs-phone-nobarrier; i=volume=f2fs-nobarrier
    case $1 in
      storm-asis) run $i second=0 $b minutes=14; run $n second=0 $b minutes=8; run volume=f2fs-phone $b minutes=10; run volume=f2fs-phone work=sqlite-full $b minutes=5;;
      storm-remark) ways remark $i second=0 $b minutes=20; ways remark $n second=0 $b minutes=12;;
      storm-round2) ways round2 $i second=0 $b minutes=20; ways round2 $n $b minutes=12;;
      storm-round2-phone) ways round2 volume=f2fs-phone $b minutes=18; ways round2 volume=f2fs $b minutes=12;;
      storm-round2-mended) ways round2 volume=f2fs-phone $b minutes=16; ways round2 volume=f2fs-noipu $b minutes=12;;
      *) echo "no such group"; exit 1;;
    esac;;
  fix-*)
    ./mended-f2fs.sh module/f2fs > mend.txt 2>&1 || { tail -20 mend.txt; exit 1; }
    sudo rmmod f2fs; sudo insmod module/f2fs/mended.ko || exit 1
    case $1 in
      fix-round2) ways round2 volume=f2fs-phone minutes=16; ways round2 volume=f2fs-phone work=append-big beside=0 minutes=5;;
      fix-round2-lfs) ways round2 volume=f2fs-noipu minutes=14; ways round2 volume=f2fs minutes=8;;
      fix-datasync) ways datasync volume=f2fs-phone minutes=14;;
      *) echo "no such group"; exit 1;;
    esac;;
  price) sudo ./price.sh /var/tmp 1500;;
esac
exit $failed

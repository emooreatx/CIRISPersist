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
case $1 in
  phone-files) run volume=f2fs-phone work=files-big minutes=8; run volume=f2fs work=files-big minutes=4; run volume=f2fs-phone work=files minutes=6;;
  phone-store) run volume=f2fs-phone minutes=14; run volume=f2fs-phone work=sqlite-full minutes=6;;
  round2-files) run volume=f2fs-phone work=files-big mistake=round2 minutes=9; run volume=f2fs-phone work=files mistake=round2 minutes=6; run volume=f2fs work=files mistake=round2 minutes=4;;
  round2-store) run volume=f2fs-phone mistake=round2 minutes=14; run volume=f2fs-noipu mistake=round2 minutes=6;;
  datasync) run volume=f2fs-phone work=files-big mistake=datasync minutes=8; run volume=f2fs-phone mistake=datasync minutes=8;;
  lfs) run volume=f2fs-noipu work=files minutes=6; run volume=f2fs-noipu minutes=8; run volume=f2fs-noipu work=files mistake=round2 minutes=6;;
  race) for m in slow slowround2; do for v in f2fs-nobarrier f2fs; do run volume=$v work=files mistake=$m beside=1 busy=1 minutes=5; done; done;;
  price) sudo ./price.sh /var/tmp 1500;;
esac
exit $failed

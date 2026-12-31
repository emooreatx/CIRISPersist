# the mistakes of the log's list that no test saw, or not under every seed, on the commit that has their tests
set -o pipefail
cd ceg-store
FOUR=(--only "the short note is written from its beginning" --only "one that is too large takes the reserve" --only "a tidying has to fill the reserve first" --only "step 5 of the open does not ask for room")
case $1 in
a)
  SHIFT=0 python3 tests/log_breakages.py --group open "${FOUR[@]}"
;;
b)
  SHIFT=1 python3 tests/log_breakages.py --group open "${FOUR[@]}"
;;
esac

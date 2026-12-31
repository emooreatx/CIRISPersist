# the mistakes of the log's list that no test saw, or not under every seed, on the commit that has their tests
set -o pipefail
cd ceg-store
FIVE=(--only "an index does not fit where a part of a header is missing")
case $1 in
a)
  SHIFT=0 python3 tests/log_breakages.py --group open "${FIVE[@]}"
;;
b)
  SHIFT=1 python3 tests/log_breakages.py --group open "${FIVE[@]}"
;;
esac

# single jobs of the store crate, for what was corrected since its long runs began
set -o pipefail
cd ceg-store
case $1 in
a)
  df -h / | tail -1
  DIR="$RUNNER_TEMP/rows" cargo test --release --test proof_million -- --ignored --nocapture --test-threads 1
;;
b)
  SHIFT=0 python3 tests/log_breakages.py --group words --only "the readers are not woken"
;;
c)
  SHIFT=1 python3 tests/log_breakages.py --group words --only "the readers are not woken"
;;
esac

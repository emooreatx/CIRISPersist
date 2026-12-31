# step 1: the world without a full disk, the tests that were corrected, and what the pull request's workflow asks beside the tests
cd ceg-store
case $1 in
a)
  set -e
  python3 tests/proof_tools/off.py full
  tests=$(ls tests/proof_*.rs | grep -v 'million\|mistakes\|size\|lag' | sed 's/.*\//--test /; s/\.rs//' | tr '\n' ' ')
  cargo test --release --no-run $tests
  for t in $(echo "$tests" | sed 's/--test //g'); do
    timeout -k 10 1800 cargo test --release --no-fail-fast --test "$t" -- --include-ignored --skip volume --skip the_other_process --test-threads 2 >> "$RUNNER_TEMP/said.txt" 2>&1 && continue
    if [ $? -ge 124 ]; then echo "test $t waits for ever ... FAILED" >> "$RUNNER_TEMP/said.txt"; fi
  done
  grep -E '^test .*FAILED$' "$RUNNER_TEMP/said.txt" | sort -u
  echo "$(grep -c '^test .*ok$' "$RUNNER_TEMP/said.txt") pass, $(grep -c '^test .*FAILED$' "$RUNNER_TEMP/said.txt") fail, $(grep -c '^error\[' "$RUNNER_TEMP/said.txt") errors"
  ! grep -q '^error\[' "$RUNNER_TEMP/said.txt" && grep -qE '^test .*FAILED$' "$RUNNER_TEMP/said.txt"
;;
b)
  bad=0
  for s in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    echo "== SHIFT=$s"; SHIFT=$s cargo test --release --no-fail-fast --test proof_full --test proof_moved --test log_reserve_short --test proof_beside 2>&1 | grep -E "^test result|FAILED|panicked" || true
    [ "${PIPESTATUS[0]}" = 0 ] || bad=1
  done
  for s in 1 2; do echo "== FULL, SHIFT=$s"; FULL=1 SHIFT=$s cargo test --release --no-fail-fast --test proof_moved -- --nocapture 2>&1 | grep -E "^test result|FAILED|panicked|wrong$|RED" ; FULL=1 SHIFT=$s cargo test --release --no-fail-fast --test proof_full what_a_refused_open_found -- --nocapture 2>&1 | grep -E "^test result|FAILED|panicked|OTHER|KNOWN|AN OPEN"; done
  exit $bad
;;
c)
  set -e
  cargo fmt --check
  cargo clippy --locked --all-targets -- -D warnings
  cargo clippy --locked --all-targets --features mistakes -- -D warnings
  cargo clippy --locked --lib --no-default-features -- -D warnings
  cargo test --locked --features mistakes --lib --test store_mistakes --test proof_mistakes
;;
esac

F="sqlite host test-anchor cirisgraph ceg ceg-under-test"
case $1 in
a)
  T=$(ls tests/ceg_*.rs | xargs -n1 basename | sed 's/\.rs$//;s/^/--test /' | tr '\n' ' ')
  cargo nextest run --no-fail-fast --lib $T --features "$F" -E 'test(store::ceg::) or binary(/^ceg_/) or test(maintenance::)'
;;
b)
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg)" --all-targets -- -D warnings
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg-shipped)" --lib --tests -- -D warnings
;;
c)
  F="$(python3 scripts/ci_feature_matrix.py set ceg-shipped)"; bad=0
  export CARGO_PROFILE_DEV_OPT_LEVEL=2 RUST_MIN_STACK=134217728
  cargo test --features "$F" --test beside --no-run
  export BESIDE_B='ceg://{}/store'
  cargo test --features "$F" --test beside || bad=1
  # the worlds that were red: a place given twice, and a key that ended and is named
  for of in 6049:900 3002:6500 9002:6500 2002:6500; do
    BESIDE_SEED=${of%:*} BESIDE_STEPS=${of#*:} BESIDE_JOBS=4 cargo test --features "$F" --test beside the_long_run -- --ignored --nocapture > run.txt 2>&1 || bad=1
    grep -aE "steps/s|differ|panicked|test result|A answers|B answers" run.txt | cut -c1-300 | tail -8
  done
  # one world of an agent that parts by chance, SQLite beside SQLite
  for i in 1 2 3 4 5 6 7 8; do
    BESIDE_WHY=1 BESIDE_A='sqlite:///{}/a.db' BESIDE_B='sqlite:///{}/a.db' BESIDE_AGENT_SEED=2009 BESIDE_AGENT_STEPS=86 BESIDE_AGENT_PLANT="" CIRIS_TESTING_MODE=true \
      cargo test --features "$F" --test beside a_world_of_an_agent -- --ignored --exact --nocapture > run.txt 2>&1; echo "=== $i: $?"; grep -aE "WHY|APART" run.txt | tail -60
  done
  exit $bad
;;
esac

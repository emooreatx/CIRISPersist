F="sqlite host test-anchor cirisgraph ceg ceg-under-test"
case $1 in
a)
  T=$(ls tests/ceg_*.rs | xargs -n1 basename | sed 's/\.rs$//;s/^/--test /' | tr '\n' ' ')
  RUST_MIN_STACK=67108864 cargo nextest run --no-fail-fast --lib $T --test agent_key_ends --test agent_records --test takedown_rooms --features "$F"
;;
b)
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg)" --all-targets -- -D warnings
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg-shipped)" --lib --tests -- -D warnings
  # the library with SQLite alone, and the rule for ended keys on a real Postgres
  sudo systemctl start postgresql.service && sleep 3
  sudo -u postgres psql -c "ALTER USER postgres PASSWORD 'x'" && sudo -u postgres createdb t
  CIRIS_PERSIST_TEST_PG_URL=postgres://postgres:x@localhost:5432/t RUST_MIN_STACK=67108864 cargo nextest run --lib --features "sqlite host postgres test-anchor" -E 'test(maintenance::) or test(sqlite_conn_model) or test(parity)' --no-fail-fast
;;
c)
  F="$(python3 scripts/ci_feature_matrix.py set ceg-shipped)"; bad=0
  export CARGO_PROFILE_DEV_OPT_LEVEL=2 RUST_MIN_STACK=134217728
  cargo test --features "$F" --test beside --no-run || exit 1
  export BESIDE_B='ceg://{}/store'
  cargo test --features "$F" --test beside > run.txt 2>&1 || bad=1
  grep -aE "^test |test result|panicked" run.txt | cut -c1-200
  # the worlds that were red: a place given twice, a key that ended and is named, an agent whose key was ended twice
  for of in 6049:900 3002:6500 9002:6500 2002:6500 7002:6500 8002:6500 1002:6500; do
    BESIDE_SEED=${of%:*} BESIDE_STEPS=${of#*:} BESIDE_JOBS=4 cargo test --features "$F" --test beside the_long_run -- --ignored --nocapture > run.txt 2>&1 || bad=1
    echo "== $of"; grep -aE "steps/s|differ|panicked|test result|A answers|B answers" run.txt | cut -c1-300 | tail -6
  done
  for i in 1 2 3 4 5 6 7 8; do
    BESIDE_SEED=2009 BESIDE_WORLDS=1 BESIDE_WORLD=100 cargo test --features "$F" --test beside an_agent_keeps_the_same_on_both > run.txt 2>&1 || bad=1
    grep -aE "APART|test result" run.txt | cut -c1-300
  done
  exit $bad
;;
esac

case $1 in
a)
  F="$(python3 scripts/ci_feature_matrix.py set ceg-shipped)"
  export CARGO_PROFILE_DEV_OPT_LEVEL=2 RUST_MIN_STACK=134217728
  cargo test --features "$F" --test beside --no-run
  for i in 1 2 3 4 5 6 7 8; do
    BESIDE_WHY=1 BESIDE_A='sqlite:///{}/a.db' BESIDE_B='sqlite:///{}/a.db' BESIDE_AGENT_SEED=2009 BESIDE_AGENT_STEPS=86 BESIDE_AGENT_PLANT="" CIRIS_TESTING_MODE=true \
      cargo test --features "$F" --test beside a_world_of_an_agent -- --ignored --exact --nocapture > run.txt 2>&1; echo "=== $i: $?"; grep -aE "WHY END|WHY claim|APART" run.txt | cut -c1-900 | tail -40
  done
;;
esac

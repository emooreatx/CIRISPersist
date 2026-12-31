F="sqlite host test-anchor cirisgraph ceg ceg-under-test"
case $1 in
a)
  T=$(ls tests/ceg_*.rs | xargs -n1 basename | sed 's/\.rs$//;s/^/--test /' | tr '\n' ' ')
  cargo nextest run --no-fail-fast --lib $T --features "$F" -E 'test(store::ceg::) or binary(/^ceg_/)'
;;
b)
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg)" --all-targets -- -D warnings
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg-shipped)" --lib --tests -- -D warnings
;;
esac

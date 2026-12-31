F="sqlite host test-anchor cirisgraph ceg ceg-under-test"
case $1 in
a)
  cargo test --features "$F" --test move_look --test move_over --no-fail-fast -- --show-output
;;
b)
  cargo test --features "$F" --lib --no-fail-fast -- store::moving store::ceg
;;
c)
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg)" --all-targets -- -D warnings
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg-shipped)" --lib --tests -- -D warnings
  cargo test --features "$(python3 scripts/ci_feature_matrix.py set ceg-shipped)" --test beside a_moved_store -- --nocapture
;;
esac

case $1 in
a)
  RUST_MIN_STACK=67108864 cargo nextest run --no-fail-fast --lib --features "sqlite host test-anchor cirisgraph ceg ceg-under-test" -E 'test(store::ceg::upkeep) or test(store::ceg::keys) or test(maintenance::)'
;;
b)
  python3 design/ceg-store/step2/plants.py "$(python3 scripts/ci_feature_matrix.py set ceg)"
;;
esac

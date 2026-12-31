case $1 in
b)
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg)" --all-targets -- -D warnings
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set ceg-shipped)" --lib --tests -- -D warnings
  # the rule for ended keys on a real Postgres
  sudo systemctl start postgresql.service && sleep 3
  sudo -u postgres psql -c "ALTER USER postgres PASSWORD 'x'" && sudo -u postgres createdb t
  CIRIS_PERSIST_TEST_PG_URL=postgres://postgres:x@localhost:5432/t RUST_MIN_STACK=67108864 cargo nextest run --lib --features "sqlite host postgres test-anchor" -E 'test(maintenance::postgres)' --no-capture
;;
esac

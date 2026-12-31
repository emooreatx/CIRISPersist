# the one mistake whose test was changed since, under four seeds, and that test itself on this machine
cd ceg-store; bad=0
case $1 in
a) for s in 0 1 2 3; do echo "== $s"; SHIFT=$s python3 tests/proof_breakages.py "$RUNNER_TEMP/w$s" "what is copied" | cut -c1-300; [ "${PIPESTATUS[0]}" = 0 ] || bad=1; done ;;
b) for s in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do echo "== $s"; SHIFT=$s cargo test --test proof_beside 2>&1 | grep -E "^test result|too few|panicked"; [ "${PIPESTATUS[0]}" = 0 ] || bad=1; done ;;
esac
exit $bad

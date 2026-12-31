# the mistakes that a test finds which was corrected since the list was run
cd ceg-store
case $1 in
a) SHIFT=0 python3 tests/proof_breakages.py "$RUNNER_TEMP/w" "E6 " "E7 " "what is copied" | cut -c1-300; [ "${PIPESTATUS[0]}" = 0 ] ;;
b) SHIFT=1 python3 tests/proof_breakages.py "$RUNNER_TEMP/w" "E6 " "E7 " "what is copied" | cut -c1-300; [ "${PIPESTATUS[0]}" = 0 ] ;;
esac

# the mistakes that a test finds which was corrected since the lists were run, under both seeds
cd ceg-store; bad=0
case $1 in
a) for s in 0 1; do echo "== $s"; SHIFT=$s python3 tests/proof_breakages.py "$RUNNER_TEMP/w$s" "E6 " "E7 " "what is copied" | cut -c1-300; [ "${PIPESTATUS[0]}" = 0 ] || bad=1; done ;;
b) for s in 0 1; do echo "== $s"; SHIFT=$s python3 tests/store_breakages.py "$RUNNER_TEMP/w$s" "a damage loses its neighbours" "a name that the log says itself" "an open that fails takes the note" "it is taken away inside the open" "it is told twice in one open" "nor what is in the part" "nor why the index broke" "the bytes cut are not in it" "the note is never taken away" "the note is written from its beginning each time" | cut -c1-300; [ "${PIPESTATUS[0]}" = 0 ] || bad=1; done ;;
c) for s in 0 1; do echo "== $s"; SHIFT=$s python3 tests/log_breakages.py --only "names are not written where the file says already that an index is made" --only "the store does not write down a cut before it is made" --only "what the index has seen may be cut off" --only "an index does not fit where a part of a header is missing" | cut -c1-400; [ "${PIPESTATUS[0]}" = 0 ] || bad=1; done ;;
esac
exit $bad

F="sqlite host test-anchor cirisgraph scrub"
case $1 in
a)
  cargo nextest run --no-fail-fast --features "$F" --test object_to_removal --test world_in_room_node_binding --test room_growth --test counted_voice_entries --test produce_drafts --test in_room_owner --test blob_gate_private_room --test ask_audience --test ask_room_rows --test ask_seats --test removal_closes_the_room --test who_holds_up_a_node
;;
b)
  # the new scenes on the code of 63.10.0: they have to be red
  git apply -R .github/src.patch
  cargo nextest run --no-fail-fast --features "$F" --test object_to_removal --test world_in_room_node_binding -E 'test(a_node_stands_in_an_open_room) or test(a_node_bound_by_the_founder)' && exit 1
  exit 0
;;
c)
  cargo clippy --features "$(python3 scripts/ci_feature_matrix.py set lint)" --all-targets -- -D warnings
;;
esac

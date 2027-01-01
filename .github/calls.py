"""Every Python call that reaches the store, once or more, with the same input on either store. One line for each answer."""
import base64, json, pathlib, re, tempfile
import ciris_persist as cp

d = pathlib.Path(tempfile.mkdtemp(dir="."))
(d/"s").write_bytes(b"\x11"*32); (d/"p").write_bytes(b"\x22"*32)
cp.reset_engine()
e = cp.Engine(f"sqlite:///{d/'c.db'}", "calls", local_key_id="calls", local_key_path=str(d/"s"), local_pqc_key_id="calls-pqc", local_pqc_key_path=str(d/"p"))
me = e.local_derived_key_id()
T = "2027-01-01T00:00:%02d.123456Z"
called = set()
def do(name, *a, show=True, **k):
    called.add(name)
    label = f"{name}({', '.join(str(x)[:28] for x in a)})"
    try:
        r = getattr(e, name)(*a, **k)
        s = r if isinstance(r, str) else json.dumps(r, default=str, sort_keys=True)
        try: s = json.dumps(json.loads(s), sort_keys=True)
        except Exception: pass
        if not show: s = f"<{type(r).__name__}>"
        s = s.replace(me, "ME")
    except BaseException as x:
        r, s = None, f"!! {type(x).__name__}: {x}"
    print("CALL", label, "=>", re.sub(r"\s+", " ", s)[:420], flush=True)
    return r
J = json.dumps

def task(i, **k): return J({**dict(task_id=f"t{i}", channel_id="c", agent_occurrence_id="default", description="d", status="pending", priority=i, created_at=T % i, updated_at=T % i), **k})
for i in (1, 2, 3): do("task_upsert", task(i))
do("task_upsert", task(1, status="active")); do("task_get", "t1"); do("task_get", "none"); do("task_list", "{}", None, 2); do("task_list", J({"status": "pending"}), None, 10)
do("task_update_status", "t2", "completed", J({"ok": 1})); do("task_update_status", "none", "completed", None); do("task_get", "t2", show=False)
do("task_try_claim_shared", task(9, agent_occurrence_id="__shared__")); do("task_try_claim_shared", task(9, agent_occurrence_id="__shared__"))
do("list_tasks", "{}", None, 10, None)

def th(i, **k): return J({**dict(thought_id=f"h{i}", source_task_id="t1", thought_type="standard", status="pending", created_at=T % i, updated_at=T % i, content="c", agent_occurrence_id="default"), **k})
do("thought_upsert", th(1)); do("thought_upsert", th(2, parent_thought_id="h1")); do("thought_upsert", th(3, source_task_id="none")); do("thought_upsert", th(4, parent_thought_id="none"))
do("thought_get", "h2"); do("thought_get", "none"); do("thought_list", "{}", None, 1); do("thought_update_status", "h1", "completed", J({"a": 1})); do("thought_update_status", "none", "completed", None)
do("thought_get_descendants", "h1"); do("task_delete", "t1"); do("thought_delete", "h2"); do("thought_delete", "none"); do("task_delete", "t3"); do("task_delete", "none")

def co(i, **k): return J({**dict(correlation_id=f"c{i}", service_type="s", handler_name="h", action_type="a", created_at=T % i, updated_at=T % i, timestamp=T % i, agent_occurrence_id="default", tags={"k": "v"}), **k})
do("correlation_record", co(1)); do("correlation_record", co(1, handler_name="other")); do("correlation_record", co(2, correlation_type="metric", metric_name="m", metric_value=1.5)); do("correlation_get", "c1"); do("correlation_get", "none")
do("correlation_update_status", "c1", "completed", J({"r": 1})); do("correlation_query", "{}", None, 1); do("correlation_query", J({"metric_name": "m"}), None, 9); do("correlation_delete", "c1"); do("correlation_delete", "c1"); do("correlation_delete_many", ["c2", "none"])

def ti(i, **k): return J({**dict(ticket_id=f"k{i}", sop="DSAR", ticket_type="dsar", email="a@example.org", submitted_at=T % i, last_updated=T % i, created_at=T % i), **k})
do("ticket_upsert", ti(1)); do("ticket_upsert", ti(2, status="assigned")); do("ticket_get", "k1"); do("ticket_get", "none"); do("ticket_list", "{}", None, 1); do("ticket_update_status", "k1", "completed", T % 5, "n"); do("ticket_update_status", "none", "completed", None, None)
do("thought_upsert", th(5, source_task_id="t2")); de = dict(message_id="m1", task_id="t2", thought_id="h5", package={"a": 1}, created_at=T % 1)
do("deferral_record", J(de)); do("deferral_record", J(de)); do("deferral_record", J({**de, "message_id": "m2", "task_id": "none"})); do("deferral_get", "m1"); do("deferral_get", "none")
do("ceremony_record", J(dict(ceremony_id="z1", timestamp=T % 1, creator_agent_id="a", creator_human_id="h", wise_authority_id="w", new_agent_id="n", new_agent_name="N", new_agent_purpose="p", creation_justification="j", ethical_considerations="e", ceremony_status="completed")))

wa = dict(wa_id="wa-1", name="N", role="observer", pubkey="pk", jwt_kid="kid1", scopes=["read"], created=T % 1, oauth_provider="g", oauth_external_id="x1")
do("wa_cert_upsert", J(wa)); do("wa_cert_upsert", J({**wa, "wa_id": "wa-2"})); do("wa_cert_get", "wa-1"); do("wa_cert_get", "none"); do("wa_cert_get_by_kid", "kid1"); do("wa_cert_get_by_oauth", "g", "x1"); do("wa_cert_list_by_role", "observer", 5); do("wa_cert_set_active", "wa-1", False); do("wa_cert_set_active", "none", False); do("wa_cert_update_last_login", "wa-1", T % 9)
rv = dict(token_hash="ab"*32, revoked_at=T % 1, revoked_by="me", reason="r")
do("service_token_revocation_record", J(rv)); do("service_token_revocation_record", J({**rv, "reason": "other"})); do("service_token_revocation_list"); do("service_token_revocation_check", "ab"*32); do("service_token_revocation_check", "cd"*32)
inc = dict(incident_id="00000000-0000-4000-8000-000000000001", tenant_id="ten", severity="error", category="c", title="t", correlation_keys=["k"], state="open", first_seen_at=T % 1, last_seen_at=T % 1, occurrences=1)
do("incident_record", J(inc)); do("incident_list", J({"tenant_id": "ten", "has_correlation_keys": []}), None, 5)

def no(i, **k): return J({**dict(node_id=f"n{i}", scope="LOCAL", node_type="user", attributes={"n": i}, version=1, updated_by="u", updated_at=T % i, created_at=T % i), **k})
ed = J(dict(edge_id="e1", source_node_id="n1", target_node_id="n2", scope="LOCAL", relationship="KNOWS", weight=0.5, attributes={}, created_at=T % 1))
do("cirisgraph_upsert_node", no(1), 0, False); do("cirisgraph_upsert_node", no(1), 0, False); do("cirisgraph_upsert_node", no(1, version=2), 1, False); do("cirisgraph_upsert_node", no(2), 0, True); do("cirisgraph_upsert_edge", ed, False)
do("cirisgraph_get_node", "n1", "LOCAL"); do("cirisgraph_get_node", "none", "LOCAL"); do("cirisgraph_get_edges_for_node", "n1", "LOCAL", "both", None); do("cirisgraph_query_nodes", J({"scope": "LOCAL"}), None, 1); do("cirisgraph_count_nodes", J({"scope": "LOCAL"})); do("cirisgraph_count_edges", "LOCAL"); do("cirisgraph_count_nodes_by_type", "LOCAL"); do("cirisgraph_delete_node", "n2", "LOCAL", True); do("cirisgraph_delete_node", "none", "LOCAL", True); do("cirisgraph_get_edges_for_node", "n1", "LOCAL", "outgoing", None)

W = dict(tenant_id="ten", period_start="2027-01-01T00:00:00Z", period_end="2027-01-02T00:00:00Z", locked_by="w")
for n in ("telemetry_consolidate_period", "tsdb_consolidate_tasks", "tsdb_consolidate_conversations", "tsdb_consolidate_traces", "tsdb_consolidate_audit"): do(n, J(W))
do("tsdb_query_summary_nodes", "task_summary", "basic", "ten", "2027-01-01T00:00:00Z", "2027-01-02T00:00:00Z"); do("tsdb_prune_summaries", "basic", "ten", "2027-01-02T00:00:00Z")

do("secrets_encrypt", "plain"); do("secrets_rotate_master_key", None, "me", show=False); do("secrets_get_service_stats"); do("secrets_get_filter_config"); do("secrets_test_encryption")
c = do("secrets_encrypt", "plain", show=False)
if c: do("secrets_decrypt", c)
ref = do("secrets_store_detected_secret", J(dict(secret_uuid="00000000-0000-4000-8000-00000000000a", value="v", description="d", sensitivity="high", detected_pattern="p", auto_decapsulate_for_actions=["tool"])), "me")
do("secrets_recall_secret", "00000000-0000-4000-8000-00000000000a", "p", "me", True); do("secrets_recall_secret", "00000000-0000-4000-8000-00000000000b", "p", "me", True)
do("secrets_list_stored", 5, "{}", show=True); do("secrets_process_incoming_text", "nothing here", "m", "me")
do("secrets_decapsulate", "tool", J({"x": "{SECRET:00000000-0000-4000-8000-00000000000a:d}"}), J(dict(action_type="tool", accessor="me", purpose="p")))
do("secrets_update_filter_config", J(dict(config_id="c1", new_config={"a": 1})), "me", show=False); do("secrets_rotate_master_key", None, "me", show=False); do("secrets_reencrypt_all", J({"Software": {"handle": "h"}}), "me"); do("secrets_migrate_to_hardware_key", "me")
do("secrets_forget_secret", "00000000-0000-4000-8000-00000000000a", "me"); do("secrets_forget_secret", "00000000-0000-4000-8000-00000000000a", "me")

do("register_self_federation_key", "node", show=False)
pos = do("audit_next_chain_position", "ten")
for i in (1, 2):
    p = do("audit_next_chain_position", "ten") if i > 1 else pos
    p = json.loads(p) if p else {}
    ent = dict(entry_id=f"00000000-0000-4000-8000-00000000010{i}", sequence_number=p.get("next_sequence_number", i), tenant_id="ten", actor_id="", action_type="system_event", subject_kind="s", subject_id="1", payload={"i": i}, prev_hash=base64.b64encode(bytes.fromhex(p.get("prev_hash", "00"*32))).decode(), entry_hash="", recorded_at=T % i, signature="")
    sealed = do("audit_seal_entry", J(ent), show=False)
    if sealed: do("audit_record_entry", sealed); do("audit_record_entry", sealed)
do("audit_list_entries", J({"tenant_id": "ten"}), None, 1, show=True); do("audit_list_entries", J({"tenant_id": "ten"}), None, 9); do("audit_verify_all_chains"); do("audit_verify_chain", "ten", 1, None); do("audit_verify_chain", "none", 1, None); do("maintenance_prune_audit_chain", "ten", "2026-01-01T00:00:00Z")

do("receive_and_persist", b"{}", False); do("fetch_trace_events_page", 0, 5); do("delete_traces_for_agent_id_hash", "h"*64)
for n in ("list_trace_summaries", "list_attestations", "list_revocations"): do(n, "{}", None, 5, None, show=n != "list_attestations")
do("get_trace_summary", "x"); do("get_trace_detail", "x"); do("count_traces", "{}")
do("register_public_key", "rk", "ERERERERERERERERERERERERERERERERERERERERERE="); do("lookup_public_key", "rk"); do("lookup_public_key", me); do("lookup_public_key", "none")
do("list_attestations_for", me, None, 5); do("list_attestations_by", me, 5, None, None); do("list_consent_peers", me); do("revocations_for", me); do("list_signed_location_proofs_since", None, None, 5); do("rebuild_signed_wire_index"); do("remove_peer_record", "none", False, "r", None)
for n in ("is_canonical", "owner_of_json"): do(n, me); do(n, "none")
do("has_accord_conferred_role", me, "x"); do("accord_roster_json"); do("list_canonical_servers"); do("canonical_bootstrap_hints"); do("list_canonical_withdrawals"); do("trust_root_statements_response_json", show=False)
do("register_self_federation_key", "node", show=False); do("lookup_public_key", me, show=False); do("owner_of_json", me); do("publish_self_occurrence", me, "server", None); do("local_identity_aggregate", None, None, show=False); do("list_held_fountain_content", me); do("evict_fountain_content_hard_delete", "00"*32, "x")
do("run_legacy_graph_migration", "{}"); do("maintain", False, show=False); do("store_space", show=False); do("cache_stats", show=False)

src = pathlib.Path("src/ffi/pyo3.rs").read_text().split("\n"); now = None; reach = set()
for l in src:
    m = re.match(r"    (?:pub )?fn (\w+)", l)
    if m: now = m.group(1)
    if "BackendDispatch::Ceg(" in l and now: reach.add(now)
print("NEVER CALLED", sorted(n for n in reach - called if hasattr(e, n)))
print("CALLED", len(called))
e.close(force=True)

//! The traces that a person keeps on their own node alone: the events of a trace and the calls of its LLM, as the agent
//! emitted them (`Engine::keep_trace_local`).
//!
//! The tables are SQLite's `trace_events` and `trace_llm_calls`, with the same columns and values. **These rows hold words
//! that somebody said to their assistant.** So:
//! - A value that is deleted is in no file of the store ([`CegStore::change`] promises it). The keys of the lists hold hashes
//!   and numbers and no text.
//! - Only the functions of this file read these spaces, and none of them gives a row to another node or counts it as a
//!   shared trace. The test `no_other_file_names_the_spaces` keeps it so.
//! - **Only a row that no signature vouches for is kept** (`signature_verified` false, as `keep_trace_local` writes it).
//!   The batch door also calls [`CegBackend::insert_trace_events_batch`], with a verified, scrubbed row whose statement and
//!   bytes it has kept already, and a row of that kind is not kept here: as before, 0 rows are said to be written.
//!   That is a difference from SQLite, which keeps both.
//!
//! **What is not kept**: the thought signatures that SQLite keeps beside the events (`trace_thought_signatures`) have no
//! space here, so `signature_ml_dsa_65` and `pubkey_ml_dsa_65` are read back as none.
use std::collections::{BTreeSet, HashSet};

use ceg_store::Error as StoreError;
use chrono::{DateTime, Utc};

use super::{micros, named, Batch, Kept, KeyedBy, Row, Table};
use crate::federation::types::monotonic_admission_instant;
use crate::schema::{LlmCallStatus, ReasoningEventType, TraceLevel};
use crate::store::ceg::blobs::facts::number;
use crate::store::ceg::lost::Absence;
use crate::store::ceg::{spaces, CegBackend, CegStore, Failed};
use crate::store::types::{ErasureSummary, TraceEventRow, TraceLlmCallRow};
use crate::store::{Error, InsertReport, VerificationSource};

type Res<T> = Result<T, Failed<Error>>;

/// SQLite's `trace_events`. Its lists: the agent's events by number, the events that are one and the same (the unique
/// index of SQLite), the events of a trace, the events by their time, the events by the time they were admitted (the
/// latest first), and the events by the key that signed them.
pub(crate) const EVENTS: Table = Table {
    name: "trace_events",
    rows: spaces::TRACE_EVENTS,
    lists: spaces::TRACE_EVENTS_LISTED,
    keyed_by: KeyedBy::Number("event_id"),
    places: event_places,
};

/// SQLite's `trace_llm_calls`. Its lists: the calls of a trace and the calls of a model.
pub(crate) const LLM_CALLS: Table = Table {
    name: "trace_llm_calls",
    rows: spaces::TRACE_LLM_CALLS,
    lists: spaces::TRACE_LLM_CALLS_LISTED,
    keyed_by: KeyedBy::Number("call_id"),
    places: call_places,
};

const BY_AGENT: u8 = 1;
const SAME: u8 = 2;
const BY_TRACE: u8 = 3;
const BY_TIME: u8 = 4;
const BY_SIGNER: u8 = 5;
const BY_ADMITTED: u8 = 6;
const BY_MODEL: u8 = 2;
/// The highest number that was given, in a list of its own: SQLite's `AUTOINCREMENT` never gives a number twice.
const COUNTER: u8 = 0xF0;

fn ord(n: i64) -> [u8; 8] {
    (n as u64 ^ (1 << 63)).to_be_bytes()
}

fn text_of<'a>(row: &'a Row, column: &str) -> &'a str {
    row.text_opt(column).ok().flatten().unwrap_or("")
}

/// The scopes that SQLite's trigger on `trace_events` lets through.
const COHORT_SCOPES: [&str; 7] = [
    "self",
    "family",
    "community",
    "affiliations",
    "species",
    "biosphere",
    "federation",
];

fn hashed(kind: u8, text: &str) -> Vec<u8> {
    [&[kind][..], &named(&[text.as_bytes()])].concat()
}

/// What SQLite's unique index is made of: who, which trace and thought, which event, which attempt and when.
fn same_of(row: &Row) -> Vec<u8> {
    let attempt = row
        .int_opt("attempt_index")
        .ok()
        .flatten()
        .unwrap_or(0)
        .to_string();
    let parts = [
        text_of(row, "agent_id_hash"),
        text_of(row, "trace_id"),
        text_of(row, "thought_id"),
        text_of(row, "event_type"),
        &attempt,
        text_of(row, "ts"),
    ];
    let parts: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
    [&[SAME][..], &named(&parts)].concat()
}

fn event_places(row: &Row) -> Vec<Vec<u8>> {
    let mut places = vec![
        same_of(row),
        hashed(BY_TRACE, text_of(row, "trace_id")),
        [
            &[BY_TIME][..],
            &ord(micros(row.text_opt("ts").ok().flatten())),
        ]
        .concat(),
    ];
    if row.text_opt("agent_id_hash").ok().flatten().is_some() {
        places.push(hashed(BY_AGENT, text_of(row, "agent_id_hash")));
    }
    if row.text_opt("signing_key_id").ok().flatten().is_some() {
        places.push(hashed(BY_SIGNER, text_of(row, "signing_key_id")));
    }
    if let Some(at) = row.text_opt("admitted_at").ok().flatten() {
        places.push([&[BY_ADMITTED][..], &ord(!micros(Some(at)))].concat());
    }
    places
}

fn call_places(row: &Row) -> Vec<Vec<u8>> {
    let mut places = vec![hashed(BY_TRACE, text_of(row, "trace_id"))];
    if row.text_opt("model").ok().flatten().is_some() {
        places.push(hashed(BY_MODEL, text_of(row, "model")));
    }
    places
}

fn level_text(t: TraceLevel) -> &'static str {
    match t {
        TraceLevel::Generic => "generic",
        TraceLevel::Detailed => "detailed",
        TraceLevel::FullTraces => "full_traces",
    }
}

fn status_text(s: LlmCallStatus) -> &'static str {
    match s {
        LlmCallStatus::Ok => "ok",
        LlmCallStatus::Timeout => "timeout",
        LlmCallStatus::RateLimited => "rate_limited",
        LlmCallStatus::ModelNotAvailable => "model_not_available",
        LlmCallStatus::InstructorRetry => "instructor_retry",
        LlmCallStatus::OtherError => "other_error",
    }
}

/// An event as SQLite's `INSERT` writes it, with the number and the instant of its admission.
fn event_row(r: &TraceEventRow, event_id: i64, admitted_at: &str) -> Result<Row, Error> {
    let anchor = |name: &str| {
        (r.event_type == ReasoningEventType::ActionResult)
            .then(|| r.payload.get(name))
            .flatten()
    };
    let payload = serde_json::to_string(&serde_json::Value::Object(r.payload.clone()))
        .map_err(|e| Error::Backend(format!("insert trace_events: {e}")))?;
    let mut row = Row::default();
    row.set("event_id", event_id)
        .set("trace_id", r.trace_id.as_str())
        .set("thought_id", r.thought_id.as_str())
        .set("task_id", r.task_id.as_deref())
        .set("step_point", r.step_point.as_deref())
        .set("event_type", r.event_type.as_str())
        .set("attempt_index", i64::from(r.attempt_index))
        .set("ts", r.ts.to_rfc3339())
        .set("agent_name", r.agent_name.as_deref())
        .set("agent_id_hash", r.agent_id_hash.as_str())
        .set("cognitive_state", r.cognitive_state.as_deref())
        .set("trace_level", level_text(r.trace_level))
        .set("payload", payload)
        .set("cost_llm_calls", r.cost_llm_calls)
        .set("cost_tokens", r.cost_tokens)
        .set("cost_usd", r.cost_usd)
        .set("signature", r.signature.as_str())
        .set("signing_key_id", r.signing_key_id.as_str())
        .set("signature_verified", r.signature_verified)
        .set("schema_version", r.schema_version.as_str())
        .set("pii_scrubbed", r.pii_scrubbed)
        .set(
            "audit_sequence_number",
            anchor("audit_sequence_number").and_then(|v| v.as_i64()),
        )
        .set(
            "audit_entry_hash",
            anchor("audit_entry_hash").and_then(|v| v.as_str()),
        )
        .set(
            "audit_signature",
            anchor("audit_signature").and_then(|v| v.as_str()),
        )
        .set("original_content_hash", r.original_content_hash.as_deref())
        .set("scrub_key_id", r.scrub_key_id.as_deref())
        .set("scrub_timestamp", r.scrub_timestamp.map(|t| t.to_rfc3339()))
        .set("agent_role", r.agent_role.as_deref())
        .set("agent_template", r.agent_template.as_deref())
        .set("deployment_domain", r.deployment_domain.as_deref())
        .set("deployment_type", r.deployment_type.as_deref())
        .set("deployment_region", r.deployment_region.as_deref())
        .set("deployment_trust_mode", r.deployment_trust_mode.as_deref())
        .set("verification_source", r.verification_source.as_wire_str())
        .set("cohort_scope", r.cohort_scope.as_str())
        .set("cohort_target_id", r.cohort_target_id.as_deref())
        .set("pqc_key_id", r.pqc_key_id.as_deref())
        .set(
            "shard_key",
            i64::from(crate::store::decompose::trace_dedup_shard_key(r)),
        )
        .set("scrub_ner_ran", r.scrub_ner_ran)
        .set(
            "scrub_applied_trace_level",
            r.scrub_applied_trace_level.as_deref(),
        )
        .set("scrub_model_digest", r.scrub_model_digest.as_deref())
        .set("admitted_at", admitted_at);
    Ok(row)
}

fn call_row(r: &TraceLlmCallRow, call_id: i64) -> Row {
    let mut row = Row::default();
    row.set("call_id", call_id)
        .set("trace_id", r.trace_id.as_str())
        .set("thought_id", r.thought_id.as_str())
        .set("task_id", r.task_id.as_deref())
        .set("parent_event_id", r.parent_event_id)
        .set("parent_event_type", r.parent_event_type.as_str())
        .set("parent_attempt_index", i64::from(r.parent_attempt_index))
        .set("attempt_index", i64::from(r.attempt_index))
        .set("ts", r.ts.to_rfc3339())
        .set("duration_ms", r.duration_ms)
        .set("handler_name", r.handler_name.as_str())
        .set("service_name", r.service_name.as_str())
        .set("model", r.model.as_deref())
        .set("base_url", r.base_url.as_deref())
        .set("response_model", r.response_model.as_deref())
        .set("prompt_tokens", r.prompt_tokens)
        .set("completion_tokens", r.completion_tokens)
        .set("prompt_bytes", r.prompt_bytes)
        .set("completion_bytes", r.completion_bytes)
        .set("cost_usd", r.cost_usd)
        .set("status", status_text(r.status))
        .set("error_class", r.error_class.as_deref())
        .set("attempt_count", r.attempt_count)
        .set("retry_count", r.retry_count)
        .set("prompt_hash", r.prompt_hash.as_deref())
        .set("prompt", r.prompt.as_deref())
        .set("response_text", r.response_text.as_deref());
    row
}

/// A time as SQLite's reader takes it: one that cannot be read is now.
fn time_of(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(|_| crate::host::clock::now())
}

fn backend(what: &str, e: impl std::fmt::Display) -> Error {
    Error::Backend(format!("{what}: {e}"))
}

/// An event as SQLite's reader makes it out of its row.
fn event_of(row: &Row) -> Result<(i64, TraceEventRow), Error> {
    let unread = |e: super::Unread| backend("row map", e.0);
    let event_type = text_of(row, "event_type");
    let event_type = ReasoningEventType::from_wire_str(event_type)
        .ok_or_else(|| backend("row map", format!("unknown event_type: {event_type}")))?;
    let trace_level = match text_of(row, "trace_level") {
        "generic" => TraceLevel::Generic,
        "detailed" => TraceLevel::Detailed,
        "full_traces" => TraceLevel::FullTraces,
        other => return Err(backend("row map", format!("unknown trace_level: {other}"))),
    };
    let attempt = row.int("attempt_index").map_err(unread)?;
    let attempt_index = u32::try_from(attempt)
        .map_err(|_| backend("row map", format!("attempt_index out of range: {attempt}")))?;
    let payload = match serde_json::from_str(row.text("payload").map_err(unread)?) {
        Ok(serde_json::Value::Object(map)) => map,
        Ok(_) => serde_json::Map::new(),
        Err(e) => return Err(backend("row map", e)),
    };
    let source = text_of(row, "verification_source");
    let verification_source = VerificationSource::from_wire_str(source)
        .ok_or_else(|| backend("row map", format!("unknown verification_source: {source}")))?;
    let opt = |c: &str| {
        row.text_opt(c)
            .map(|t| t.map(str::to_owned))
            .map_err(unread)
    };
    let int = |c: &str| row.int_opt(c).map_err(unread);
    let small = |c: &str| int(c).map(|n| n.map(|n| n as i32));
    let flag = |c: &str| int(c).map(|n| n.map(|n| n != 0));
    Ok((
        row.int("event_id").map_err(unread)?,
        TraceEventRow {
            trace_id: text_of(row, "trace_id").to_owned(),
            thought_id: text_of(row, "thought_id").to_owned(),
            task_id: opt("task_id")?,
            step_point: opt("step_point")?,
            event_type,
            attempt_index,
            ts: time_of(text_of(row, "ts")),
            agent_name: opt("agent_name")?,
            agent_id_hash: text_of(row, "agent_id_hash").to_owned(),
            cognitive_state: opt("cognitive_state")?,
            trace_level,
            payload,
            cost_llm_calls: small("cost_llm_calls")?,
            cost_tokens: small("cost_tokens")?,
            cost_usd: row.real_opt("cost_usd").map_err(unread)?,
            signature: text_of(row, "signature").to_owned(),
            signing_key_id: text_of(row, "signing_key_id").to_owned(),
            signature_verified: int("signature_verified")?.unwrap_or(0) != 0,
            verification_source,
            schema_version: text_of(row, "schema_version").to_owned(),
            pii_scrubbed: int("pii_scrubbed")?.unwrap_or(0) != 0,
            original_content_hash: opt("original_content_hash")?,
            scrub_key_id: opt("scrub_key_id")?,
            scrub_timestamp: opt("scrub_timestamp")?.as_deref().map(time_of),
            admitted_at: opt("admitted_at")?.as_deref().map(time_of),
            scrub_ner_ran: flag("scrub_ner_ran")?,
            scrub_applied_trace_level: opt("scrub_applied_trace_level")?,
            scrub_model_digest: opt("scrub_model_digest")?,
            agent_role: opt("agent_role")?,
            agent_template: opt("agent_template")?,
            deployment_domain: opt("deployment_domain")?,
            deployment_type: opt("deployment_type")?,
            deployment_region: opt("deployment_region")?,
            deployment_trust_mode: opt("deployment_trust_mode")?,
            cohort_scope: text_of(row, "cohort_scope").to_owned(),
            cohort_target_id: opt("cohort_target_id")?,
            signature_ml_dsa_65: None,
            pubkey_ml_dsa_65: None,
            pqc_key_id: opt("pqc_key_id")?,
        },
    ))
}

/// The key of the fact that says how far the numbers have gone. It is one byte, shorter than a record's key, so that `put_right`
/// leaves it: it is a fact of the table as a whole. The number is its value.
fn counter_key() -> Vec<u8> {
    vec![COUNTER]
}

fn highest_given(table: &Table, store: &CegStore) -> Kept<Option<i64>> {
    let Some(v) = store.fact(table.lists, &counter_key())? else {
        return Ok(None);
    };
    let bytes: [u8; 8] = v
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::Invalid("how far the numbers have gone"))?;
    Ok(Some(i64::from_be_bytes(bytes)))
}

/// How far the numbers have gone, where that can be read. Where the fact cannot, the highest number that is there is what is left, and
/// it is said: the numbers of what was erased may be given again.
fn highest_given_or_there(table: &Table, store: &CegStore, absence: &Absence) -> Kept<Option<i64>> {
    match highest_given(table, store) {
        Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => {
            absence.may_lack("trace_numbers");
            absence.mended("trace_numbers_from_the_records");
            Ok(None)
        }
        other => other,
    }
}

/// The number of the next record: after the highest that was given, and after the highest that is there.
fn next_id(table: &Table, store: &CegStore, absence: &Absence) -> Kept<i64> {
    let held = highest_given_or_there(table, store, absence)?;
    let there = table.next_number(store)?;
    if held.is_none() && there == 1 {
        absence.may_lack("trace_numbers");
    }
    Ok(held.map_or(1, |h| h + 1).max(there))
}

/// Say that the numbers up to `highest` are given, in the batch. A fact that cannot be read is written again.
fn keep_count(
    table: &Table,
    store: &CegStore,
    batch: &mut Batch,
    highest: i64,
    absence: &Absence,
) -> Kept<()> {
    // never lower than it was
    let highest = highest.max(highest_given_or_there(table, store, absence)?.unwrap_or(0));
    batch.put(table.lists, counter_key(), number(highest).to_vec());
    Ok(())
}

/// Is there an event that is this one? A damaged one is there too.
fn is_there(store: &CegStore, same: &[u8], absence: &Absence) -> Kept<bool> {
    let there = EVENTS.count_in(store, same)? > 0;
    if !there {
        absence.may_lack("trace_same");
    }
    Ok(there)
}

fn write_events(store: &CegStore, rows: &[TraceEventRow], absence: &Absence) -> Res<usize> {
    // one instant for the whole batch, after the latest that there is
    let last = EVENTS
        .first_in(store, &[BY_ADMITTED])?
        .and_then(|r| r.text_opt("admitted_at").ok().flatten().map(time_of));
    let admitted = monotonic_admission_instant(crate::host::clock::now(), last)
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let first = next_id(&EVENTS, store, absence)?;
    let (mut id, mut seen) = (first, HashSet::new());
    let (mut batch, mut written) = (Batch::default(), 0);
    for r in rows {
        // SQLite takes a number for each row it tries, and keeps it taken where the row is a double
        let row = event_row(r, id, &admitted)?;
        id += 1;
        let same = same_of(&row);
        if seen.contains(&same) || is_there(store, &same, absence)? {
            continue;
        }
        seen.insert(same);
        EVENTS.put(store, &mut batch, &row)?;
        written += 1;
    }
    if id > first {
        keep_count(&EVENTS, store, &mut batch, id - 1, absence)?;
        batch.write(store)?;
    }
    Ok(written)
}

/// The keys of the records that a list has places for. No record is read, so a record that is damaged is named too: an
/// erasure has to reach it.
fn keys_in(table: &Table, store: &CegStore, list: &[u8]) -> Kept<Vec<Vec<u8>>> {
    let mut keys = vec![];
    super::walk(store, table.lists, list, list, &mut |place| {
        keys.push(place[place.len().saturating_sub(8)..].to_vec());
        Ok(true)
    })?;
    Ok(keys)
}

/// The ids of the traces of these events. A record that cannot be read names none: with `strict` that is the error, where the
/// answer is "these are all" (a purge that misses a trace leaves it), and without it the record is passed over, where the
/// record itself is taken away by its key.
fn trace_ids(store: &CegStore, keys: &[Vec<u8>], strict: bool) -> Kept<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    for key in keys {
        match EVENTS.get(store, key) {
            Ok(Some(row)) => {
                ids.insert(text_of(&row, "trace_id").to_owned());
            }
            Ok(None) => {}
            Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) if !strict => {}
            Err(e) => return Err(e),
        }
    }
    Ok(ids)
}

/// The lists of the traces (by the hash of the id) that have an event among these that cannot be read: found by the event's place in
/// the list of its trace, which ends in the record's key.
fn lists_of_unread(store: &CegStore, keys: &[Vec<u8>]) -> Kept<BTreeSet<Vec<u8>>> {
    let mut unread = BTreeSet::new();
    for key in keys {
        match EVENTS.get(store, key) {
            Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => {
                unread.insert(key.clone());
            }
            other => drop(other?),
        }
    }
    let mut lists = BTreeSet::new();
    if unread.is_empty() {
        return Ok(lists);
    }
    let kind = [BY_TRACE];
    super::walk(store, EVENTS.lists, &kind, &kind, &mut |place| {
        let at = place.len().saturating_sub(8);
        if unread.contains(&place[at..]) {
            lists.insert(place[..at].to_vec());
        }
        Ok(true)
    })?;
    Ok(lists)
}

/// **At the open after a loss:** the calls whose trace has no event are taken away, for no erasure would find them: they are kept only
/// beside an event. How many.
pub(crate) fn calls_without_events(store: &CegStore) -> Kept<u64> {
    let mut lists = BTreeSet::new();
    let kind = [BY_TRACE];
    super::walk(store, LLM_CALLS.lists, &kind, &kind, &mut |place| {
        lists.insert(place[..place.len().saturating_sub(8)].to_vec());
        Ok(true)
    })?;
    let (mut batch, mut taking) = (Batch::default(), Taking::default());
    for list in lists {
        if EVENTS.count_in(store, &list)? == 0 {
            taking.calls.extend(keys_in(&LLM_CALLS, store, &list)?);
        }
    }
    let (_, calls) = taking.take(store, &mut batch)?;
    if calls > 0 {
        batch.write(store)?;
    }
    Ok(calls)
}

/// What an erasure takes, each record once.
#[derive(Default)]
struct Taking {
    events: BTreeSet<Vec<u8>>,
    calls: BTreeSet<Vec<u8>>,
}

impl Taking {
    /// Every row of this trace.
    fn trace(&mut self, store: &CegStore, trace_id: &str) -> Kept<()> {
        let list = hashed(BY_TRACE, trace_id);
        self.calls.extend(keys_in(&LLM_CALLS, store, &list)?);
        self.events.extend(keys_in(&EVENTS, store, &list)?);
        Ok(())
    }

    /// The whole trace of each of these events that cannot be read: its place in the list of its trace names the trace (by its hash)
    /// and ends in the record's key, so the trace, with its calls, is found by that place.
    fn traces_of_unread(&mut self, store: &CegStore, keys: &[Vec<u8>]) -> Kept<()> {
        for list in lists_of_unread(store, keys)? {
            self.calls.extend(keys_in(&LLM_CALLS, store, &list)?);
            self.events.extend(keys_in(&EVENTS, store, &list)?);
        }
        Ok(())
    }

    /// Take them away, in the batch: how many events and how many calls.
    fn take(self, store: &CegStore, batch: &mut Batch) -> Kept<(u64, u64)> {
        let (mut events, mut calls) = (0, 0);
        for key in &self.calls {
            calls += u64::from(LLM_CALLS.delete(store, batch, key)?);
        }
        for key in &self.events {
            events += u64::from(EVENTS.delete(store, batch, key)?);
        }
        Ok((events, calls))
    }
}

impl CegBackend {
    // Backend

    pub(crate) async fn insert_trace_events_batch(
        &self,
        rows: &[TraceEventRow],
    ) -> Result<InsertReport, Error> {
        // SQLite's trigger: a scope that is none of these aborts the whole batch, before any row of it is written
        if rows
            .iter()
            .any(|r| !COHORT_SCOPES.contains(&r.cohort_scope.as_str()))
        {
            return Err(Error::Backend(
                "trace_events.cohort_scope must be one of self/family/community/affiliations/species/biosphere/federation"
                    .into(),
            ));
        }
        // only what no signature vouches for is kept here (the words above)
        let local: Vec<TraceEventRow> = rows
            .iter()
            .filter(|r| !r.signature_verified)
            .cloned()
            .collect();
        if local.is_empty() {
            return Ok(InsertReport::default());
        }
        let (total, absence) = (local.len(), self.absence());
        let inserted = self
            .statements::<_, Error, _>("insert_trace_events_batch", move |s| {
                let (store, _alone) = (s.store, s.lock());
                write_events(store, &local, &absence)
            })
            .await?;
        Ok(InsertReport {
            inserted,
            conflicted: total.saturating_sub(inserted),
        })
    }

    pub(crate) async fn insert_trace_llm_calls_batch(
        &self,
        rows: &[TraceLlmCallRow],
    ) -> Result<usize, Error> {
        if rows.is_empty() {
            return Ok(0);
        }
        let (rows, absence) = (rows.to_vec(), self.absence());
        self.statements::<_, Error, _>("insert_trace_llm_calls_batch", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let (mut id, mut batch) = (next_id(&LLM_CALLS, store, &absence)?, Batch::default());
            let (mut kept, mut traces) = (0, std::collections::BTreeMap::new());
            for r in &rows {
                // the calls of a trace are kept only where its events are: no erasure would find them else
                let has_events = match traces.get(&r.trace_id) {
                    Some(has) => *has,
                    None => {
                        let has = EVENTS.count_in(store, &hashed(BY_TRACE, &r.trace_id))? > 0;
                        traces.insert(r.trace_id.clone(), has);
                        has
                    }
                };
                if !has_events {
                    continue;
                }
                LLM_CALLS.put(store, &mut batch, &call_row(r, id))?;
                id += 1;
                kept += 1;
            }
            if kept > 0 {
                keep_count(&LLM_CALLS, store, &mut batch, id - 1, &absence)?;
            }
            batch.write(store)?;
            Ok(kept)
        })
        .await
    }

    pub(crate) async fn fetch_trace_events_page(
        &self,
        after_event_id: i64,
        limit: i64,
        agent_id_hash: Option<&str>,
    ) -> Result<Vec<(i64, TraceEventRow)>, Error> {
        let (agent, absence) = (agent_id_hash.map(str::to_owned), self.absence());
        self.listing::<_, Error, _>("fetch_trace_events_page", move |store| {
            absence.may_lack("fetch_trace_events_page");
            // SQLite: a limit below 0 is no limit
            let most = if limit < 0 {
                usize::MAX
            } else {
                limit as usize
            };
            let from = number(after_event_id.saturating_add(1).max(0));
            let (mut page, mut failed) = (vec![], None);
            let mut each = |row: Row| {
                if page.len() >= most {
                    return Ok(false);
                }
                match event_of(&row) {
                    Ok(event) => page.push(event),
                    Err(e) => {
                        failed = Some(e);
                        return Ok(false);
                    }
                }
                Ok(true)
            };
            if after_event_id == i64::MAX || most == 0 {
                return Ok(vec![]);
            }
            match &agent {
                Some(agent) => {
                    let list = hashed(BY_AGENT, agent);
                    EVENTS.serving("fetch_trace_events_page").each_in(
                        store,
                        &list,
                        &[&list[..], &from].concat(),
                        &mut each,
                    )?;
                }
                None => EVENTS
                    .serving("fetch_trace_events_page")
                    .each(store, &from, &mut each)?,
            }
            match failed {
                Some(e) => Err(e.into()),
                None => Ok(page),
            }
        })
        .await
    }

    /// Every trace of the agent is erased in one commit: its events and its calls.
    pub(crate) async fn delete_traces_for_agent_id_hash(
        &self,
        agent_id_hash: &str,
    ) -> Result<ErasureSummary, Error> {
        let (agent, absence) = (agent_id_hash.to_owned(), self.absence());
        let (events, calls) = self
            .statements::<_, Error, _>("delete_traces_for_agent_id_hash", move |s| {
                let (store, _alone) = (s.store, s.lock());
                absence.may_lack("delete_traces_for_agent_id_hash");
                // the agent's own events go by their places, a damaged one too, and then the whole of each trace
                let (mut batch, mut taking) = (Batch::default(), Taking::default());
                let own = keys_in(&EVENTS, store, &hashed(BY_AGENT, &agent))?;
                for id in trace_ids(store, &own, false)? {
                    taking.trace(store, &id)?;
                }
                taking.traces_of_unread(store, &own)?;
                taking.events.extend(own);
                let counts = taking.take(store, &mut batch)?;
                batch.write(store)?;
                Ok(counts)
            })
            .await?;
        Ok(ErasureSummary {
            trace_events: events,
            trace_llm_calls: calls,
            detection_events_tombstoned: 0,
            erased_at: crate::host::clock::now(),
        })
    }

    /// The events older than `ts`, the oldest first, at most `max_rows`. The calls of a trace go with its last event: SQLite leaves them,
    /// and here they are found by their events only, so none is left to lie where no erasure reaches it.
    pub(crate) async fn delete_traces_older_than(
        &self,
        ts: DateTime<Utc>,
        max_rows: usize,
    ) -> Result<usize, crate::retention::RetentionError> {
        if max_rows == 0 {
            return Ok(0);
        }
        i64::try_from(max_rows).map_err(|_| {
            crate::retention::RetentionError::InvalidArgument(format!(
                "max_rows {max_rows} > i64::MAX"
            ))
        })?;
        let (cutoff, absence) = (
            ts.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            self.absence(),
        );
        self.statements::<_, crate::retention::RetentionError, _>(
            "delete_traces_older_than",
            move |s| {
                let (store, _alone) = (s.store, s.lock());
                absence.may_lack("delete_traces_older_than");
                // the order of the list is that of the times; the text is what SQLite compares
                let (mut keys, list, mut traces) = (vec![], [BY_TIME], BTreeSet::new());
                let mut unread = vec![];
                let (instant, last) = (
                    micros(Some(&cutoff)),
                    micros(Some(&cutoff)).saturating_add(1_000_000),
                );
                super::walk(store, EVENTS.lists, &list, &list, &mut |place| {
                    // the place has the time of the event: a record that cannot be read goes by that
                    let at = place
                        .get(1..9)
                        .and_then(|n| <[u8; 8]>::try_from(n).ok())
                        .map_or(0, |n| (u64::from_be_bytes(n) ^ (1 << 63)) as i64);
                    if at > last || keys.len() >= max_rows {
                        return Ok(false);
                    }
                    let key = place[place.len().saturating_sub(8)..].to_vec();
                    match EVENTS.get(store, &key) {
                        Ok(Some(row)) if text_of(&row, "ts") < cutoff.as_str() => {
                            traces.insert(text_of(&row, "trace_id").to_owned());
                            keys.push(key);
                        }
                        Ok(_) => {}
                        Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => {
                            if at < instant {
                                unread.push(key.clone());
                                keys.push(key);
                            }
                        }
                        Err(e) => return Err(e),
                    }
                    Ok(true)
                })?;
                let mut batch = Batch::default();
                for key in &keys {
                    EVENTS.delete(store, &mut batch, key)?;
                }
                // the calls of a trace that has no event left go with it, in the same commit
                let mut taking = Taking::default();
                // also of the trace of an event that cannot be read: its place names the trace
                let mut lists: BTreeSet<Vec<u8>> =
                    traces.iter().map(|id| hashed(BY_TRACE, id)).collect();
                lists.extend(lists_of_unread(store, &unread)?);
                for list in &lists {
                    let left = keys_in(&EVENTS, store, list)?
                        .into_iter()
                        .any(|k| !keys.contains(&k));
                    if !left {
                        taking.calls.extend(keys_in(&LLM_CALLS, store, list)?);
                    }
                }
                taking.take(store, &mut batch)?;
                batch.write(store)?;
                Ok(keys.len())
            },
        )
        .await
    }

    // FederationDirectory

    /// The ids of the traces that called this model, in the order of the text.
    /// **No id is named here.** Everything this store keeps of a trace is kept on this device alone, and such a trace is never
    /// named in a tombstone or any row that others get, not by its id either. A purge by model takes it away with
    /// [`Self::delete_local_traces_for_llm_model`].
    pub(crate) async fn purge_trace_ids_for_llm_model(
        &self,
        model: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let _ = model;
        Ok(vec![])
    }

    /// As [`Self::purge_trace_ids_for_llm_model`]; by signer: [`Self::delete_local_traces_signed_by`].
    pub(crate) async fn purge_trace_ids_signed_by(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let _ = key_id;
        Ok(vec![])
    }

    /// Delete the traces of this device whose calls name this model, with their calls, without a word to anyone: how many events
    /// and how many calls. A call that cannot be read is the error: its trace would stay.
    pub async fn delete_local_traces_for_llm_model(
        &self,
        model: &str,
    ) -> Result<(u64, u64), crate::federation::Error> {
        let (list, absence) = (hashed(BY_MODEL, model), self.absence());
        self.statements::<_, crate::federation::Error, _>(
            "delete_local_traces_for_llm_model",
            move |s| {
                let (store, _alone) = (s.store, s.lock());
                absence.may_lack("delete_local_traces_for_llm_model");
                let mut ids = BTreeSet::new();
                for key in keys_in(&LLM_CALLS, store, &list)? {
                    if let Some(row) = LLM_CALLS.get(store, &key)? {
                        ids.insert(text_of(&row, "trace_id").to_owned());
                    }
                }
                let (mut batch, mut taking) = (Batch::default(), Taking::default());
                for id in &ids {
                    taking.trace(store, id)?;
                }
                let counts = taking.take(store, &mut batch)?;
                batch.write(store)?;
                Ok(counts)
            },
        )
        .await
    }

    /// Delete the traces of this device that have an event signed by this key, with their calls, without a word to anyone. An
    /// event that cannot be read is taken by its place.
    pub async fn delete_local_traces_signed_by(
        &self,
        key_id: &str,
    ) -> Result<(u64, u64), crate::federation::Error> {
        let (list, absence) = (hashed(BY_SIGNER, key_id), self.absence());
        self.statements::<_, crate::federation::Error, _>(
            "delete_local_traces_signed_by",
            move |s| {
                let (store, _alone) = (s.store, s.lock());
                absence.may_lack("delete_local_traces_signed_by");
                let own = keys_in(&EVENTS, store, &list)?;
                let (mut batch, mut taking) = (Batch::default(), Taking::default());
                for id in trace_ids(store, &own, false)? {
                    taking.trace(store, &id)?;
                }
                taking.traces_of_unread(store, &own)?;
                taking.events.extend(own);
                let counts = taking.take(store, &mut batch)?;
                batch.write(store)?;
                Ok(counts)
            },
        )
        .await
    }

    /// The local rows of a trace that a purge has a tombstone for: its events and calls, as SQLite's door does for the rows it
    /// holds. What this store keeps of a trace is unsigned, so no person's signature can be on it (SQLite's rule for a trace that a
    /// person signed after the tombstone). No tombstone: nothing is deleted.
    pub(crate) async fn purge_delete_tombstoned_trace(
        &self,
        trace_id: &str,
    ) -> Result<(u64, u64), crate::federation::Error> {
        if self.purge_tombstoned("trace", trace_id).await?.is_none() {
            return Ok((0, 0));
        }
        let (id, absence) = (trace_id.to_owned(), self.absence());
        self.statements::<_, crate::federation::Error, _>(
            "purge_delete_tombstoned_trace",
            move |s| {
                let (store, _alone) = (s.store, s.lock());
                absence.may_lack("purge_delete_tombstoned_trace");
                let (mut batch, mut taking) = (Batch::default(), Taking::default());
                taking.trace(store, &id)?;
                let counts = taking.take(store, &mut batch)?;
                batch.write(store)?;
                Ok(counts)
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use chrono::{Duration, TimeZone};

    use super::*;
    use crate::store::sqlite::SqliteBackend;
    use crate::store::Backend as _;

    /// Only this file names the spaces of the traces, so no other function can read them.
    #[test]
    fn no_other_file_names_the_spaces() {
        let mut folders = vec![std::path::PathBuf::from("src")];
        let mut named_in = vec![];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let (events, calls) = ("TRACE_EVENTS", "TRACE_LLM_CALLS");
                    if text.contains(events) || text.contains(calls) {
                        named_in.push(path.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
        named_in.sort();
        assert_eq!(
            named_in,
            ["src/store/ceg/spaces.rs", "src/store/ceg/tables/traces.rs"]
        );
    }

    fn base() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0).unwrap()
    }

    fn event(agent: &str, trace: &str, words: &str, seconds: i64) -> TraceEventRow {
        let mut payload = serde_json::Map::new();
        payload.insert("said".into(), words.into());
        TraceEventRow {
            trace_id: trace.into(),
            thought_id: "h".into(),
            task_id: None,
            step_point: None,
            event_type: ReasoningEventType::ThoughtStart,
            attempt_index: 0,
            ts: base() + Duration::seconds(seconds) + Duration::milliseconds(7),
            agent_name: None,
            agent_id_hash: agent.into(),
            cognitive_state: None,
            trace_level: TraceLevel::FullTraces,
            payload,
            cost_llm_calls: None,
            cost_tokens: None,
            cost_usd: None,
            signature: "sig".into(),
            signing_key_id: "key".into(),
            signature_verified: false,
            verification_source: VerificationSource::Persist,
            schema_version: "2.7.9".into(),
            pii_scrubbed: false,
            agent_role: None,
            agent_template: None,
            deployment_domain: None,
            deployment_type: None,
            deployment_region: None,
            deployment_trust_mode: None,
            original_content_hash: None,
            scrub_key_id: None,
            scrub_timestamp: None,
            admitted_at: None,
            scrub_ner_ran: None,
            scrub_applied_trace_level: None,
            scrub_model_digest: None,
            cohort_scope: "federation".into(),
            cohort_target_id: None,
            signature_ml_dsa_65: None,
            pubkey_ml_dsa_65: None,
            pqc_key_id: None,
        }
    }

    fn call(trace: &str, prompt: &str, response: &str) -> TraceLlmCallRow {
        TraceLlmCallRow {
            trace_id: trace.into(),
            thought_id: "h".into(),
            task_id: None,
            parent_event_id: None,
            parent_event_type: ReasoningEventType::LlmCall,
            parent_attempt_index: 0,
            attempt_index: 0,
            ts: base(),
            duration_ms: 1.0,
            handler_name: "h".into(),
            service_name: "s".into(),
            model: Some("m".into()),
            base_url: None,
            response_model: None,
            prompt_tokens: None,
            completion_tokens: None,
            prompt_bytes: None,
            completion_bytes: None,
            cost_usd: None,
            status: LlmCallStatus::Ok,
            error_class: None,
            attempt_count: None,
            retry_count: None,
            prompt_hash: None,
            prompt: Some(prompt.into()),
            response_text: Some(response.into()),
        }
    }

    /// Does a file under `folder` hold these bytes?
    fn holds(folder: &Path, word: &str) -> bool {
        let mut folders = vec![folder.to_path_buf()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if let Ok(bytes) = std::fs::read(&path) {
                    if bytes.windows(word.len()).any(|w| w == word.as_bytes()) {
                        return true;
                    }
                }
            }
        }
        false
    }

    const WORDS: [&str; 3] = [
        "zebrafish-quartz-8842",
        "marmalade-xylophone-1177",
        "pelican-thimble-5590",
    ];

    async fn with_words(folder: &Path) -> CegBackend {
        let backend = CegBackend::open(folder).await.unwrap();
        backend
            .insert_trace_events_batch(&[
                event("a1", "t1", WORDS[0], 1),
                event("a2", "t2", "other", 2),
            ])
            .await
            .unwrap();
        backend
            .insert_trace_llm_calls_batch(&[call("t1", WORDS[1], WORDS[2]), call("t2", "p", "r")])
            .await
            .unwrap();
        for word in WORDS {
            assert!(
                holds(folder, word),
                "the words are kept before they are deleted: {word}"
            );
        }
        backend
    }

    /// Eight writers of one event, and eight of an event each, many times: no event is kept twice, and none that was said to be kept
    /// is missing. It is what the writers' lock is for: take it out and this is red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn many_writers_keep_each_event_once() {
        let b = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
        for (same, agent, expected) in [(true, "s", 60), (false, "o", 480)] {
            let gate = std::sync::Arc::new(tokio::sync::Barrier::new(8));
            let tasks: Vec<_> = (0..8)
                .map(|n| {
                    let (b, gate) = (b.clone(), gate.clone());
                    tokio::spawn(async move {
                        let mut kept = 0;
                        for round in 0..60 {
                            let trace = if same {
                                format!("s{round}")
                            } else {
                                format!("o{round}-{n}")
                            };
                            let row = event(agent, &trace, "w", round);
                            gate.wait().await;
                            kept += b.insert_trace_events_batch(&[row]).await.unwrap().inserted;
                        }
                        kept
                    })
                })
                .collect();
            let mut kept = 0;
            for t in tasks {
                kept += t.await.unwrap();
            }
            let held = b
                .fetch_trace_events_page(0, -1, Some(agent))
                .await
                .unwrap()
                .len();
            assert_eq!((kept, held), (expected, expected), "{agent}");
        }
    }

    #[cfg(feature = "ceg-under-test")]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_calls_of_a_trace_are_kept_only_with_its_events() {
        let b = CegBackend::open_in_memory().await.unwrap();
        b.insert_trace_events_batch(&[event("a1", "t1", "one", 1)])
            .await
            .unwrap();
        let kept = b
            .insert_trace_llm_calls_batch(&[call("t1", "p", "r"), call("t2", "p", "r")])
            .await
            .unwrap();
        // the trace that has no event here has no call
        assert_eq!(kept, 1);
        let said = b.delete_traces_for_agent_id_hash("a1").await.unwrap();
        assert_eq!((said.trace_events, said.trace_llm_calls), (1, 1));
        assert_eq!(keys_left(&b, "TRACE_LLM_CALLS").await, 0);
    }

    #[cfg(feature = "ceg-under-test")]
    async fn keys_left(b: &CegBackend, space: &str) -> usize {
        b.for_tests().fact_keys(space).await.unwrap().len()
    }

    #[cfg(feature = "ceg-under-test")]
    /// A retention that takes the last event of a trace takes its calls in the same commit; one that leaves an event leaves them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_retention_takes_the_calls_with_the_last_event() {
        let b = CegBackend::open_in_memory().await.unwrap();
        b.insert_trace_events_batch(&[
            event("a1", "old", "x", 1),
            event("a1", "half", "y", 2),
            event("a1", "half", "z", 4000),
        ])
        .await
        .unwrap();
        b.insert_trace_llm_calls_batch(&[call("old", "p", "r"), call("half", "p", "r")])
            .await
            .unwrap();
        let gone = b
            .delete_traces_older_than(base() + Duration::seconds(100), 10)
            .await
            .unwrap();
        assert_eq!(gone, 2);
        // "old" has no event left, and "half" has one
        assert_eq!(keys_left(&b, "TRACE_LLM_CALLS").await, 1);
        assert_eq!(keys_left(&b, "TRACE_EVENTS").await, 1);
    }

    #[cfg(feature = "ceg-under-test")]
    /// What this store keeps of a trace is in no row that others get: no other space holds its id, or the hash of it, and no purge
    /// names it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_local_trace_is_in_no_row_that_others_get() {
        let folder = tempfile::tempdir().unwrap();
        let b = CegBackend::open(folder.path()).await.unwrap();
        b.insert_trace_events_batch(&[event("a1", "tr-secret-id", "x", 1)])
            .await
            .unwrap();
        b.insert_trace_llm_calls_batch(&[call("tr-secret-id", "p", "r")])
            .await
            .unwrap();
        assert!(b.purge_trace_ids_signed_by("key").await.unwrap().is_empty());
        assert!(b
            .purge_trace_ids_for_llm_model("m")
            .await
            .unwrap()
            .is_empty());
        // no tombstone, nothing is deleted
        assert_eq!(
            b.purge_delete_tombstoned_trace("tr-secret-id")
                .await
                .unwrap(),
            (0, 0)
        );
        let (id, hash) = (
            b"tr-secret-id".to_vec(),
            named(&[&b"tr-secret-id"[..]]).to_vec(),
        );
        let own = [
            spaces::TRACE_EVENTS,
            spaces::TRACE_EVENTS_LISTED,
            spaces::TRACE_LLM_CALLS,
            spaces::TRACE_LLM_CALLS_LISTED,
        ];
        let t = b.for_tests();
        // something that others get, so that there is something to look at
        t.put_fact("DEVICE", b"setting", b"a value").await.unwrap();
        let mut looked = 0;
        for (name, space) in spaces::ALL {
            if own.contains(space) {
                continue;
            }
            for key in t.fact_keys(name).await.unwrap() {
                let value = t.fact(name, &key).await.unwrap().unwrap_or_default();
                for part in [&key, &value] {
                    let has = |needle: &[u8]| part.windows(needle.len()).any(|w| w == needle);
                    assert!(!has(&id) && !has(&hash), "in a row of {name}");
                }
                looked += 1;
            }
        }
        assert!(looked > 0, "something was looked at");
    }

    #[cfg(feature = "ceg-under-test")]
    /// The fact that says how far the numbers went is not a stale place: a loss and an open do not take it, and no number is given
    /// twice.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_numbers_survive_a_loss() {
        let folder = tempfile::tempdir().unwrap();
        let b = CegBackend::open(folder.path()).await.unwrap();
        b.insert_trace_events_batch(&[event("a1", "t1", "x", 1), event("a1", "t2", "y", 2)])
            .await
            .unwrap();
        b.delete_traces_for_agent_id_hash("a1").await.unwrap();
        drop(b);
        crate::store::ceg::for_tests::say_facts_were_lost(folder.path()).unwrap();
        let b = CegBackend::open(folder.path()).await.unwrap();
        b.insert_trace_events_batch(&[event("a1", "t3", "z", 3)])
            .await
            .unwrap();
        let page = b.fetch_trace_events_page(0, 10, None).await.unwrap();
        assert_eq!(page.iter().map(|(n, _)| *n).collect::<Vec<_>>(), [3]);
    }

    /// What was said to an assistant and then deleted is in no file of the store, at once and after it is opened again.
    #[tokio::test(flavor = "multi_thread")]
    async fn words_that_an_erasure_deleted_are_in_no_file() {
        let folder = tempfile::tempdir().unwrap();
        let backend = with_words(folder.path()).await;
        let said = backend.delete_traces_for_agent_id_hash("a1").await.unwrap();
        assert_eq!((said.trace_events, said.trace_llm_calls), (1, 1));
        for word in WORDS {
            assert!(!holds(folder.path(), word), "still in a file: {word}");
        }
        drop(backend);
        let again = CegBackend::open(folder.path()).await.unwrap();
        for word in WORDS {
            assert!(
                !holds(folder.path(), word),
                "in a file after an open: {word}"
            );
        }
        assert_eq!(
            again
                .fetch_trace_events_page(0, 10, None)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    /// The same for what a retention that frees the disk by age deleted.
    #[tokio::test(flavor = "multi_thread")]
    async fn words_that_a_retention_deleted_are_in_no_file() {
        let folder = tempfile::tempdir().unwrap();
        let backend = with_words(folder.path()).await;
        let cutoff = base() + Duration::seconds(2);
        assert_eq!(
            backend.delete_traces_older_than(cutoff, 10).await.unwrap(),
            1
        );
        assert!(
            !holds(folder.path(), WORDS[0]),
            "the event's words are gone"
        );
        assert!(holds(folder.path(), "other"), "a later event is kept");
    }

    /// `delete_traces_older_than` as SQLite does it: by the text of the time, the oldest first, at most so many. Only the events are
    /// compared: the calls of a trace go with its last event here, and stay on SQLite.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_retention_deletes_as_sqlite_does() {
        let rows: Vec<_> = [3, 1, 2, 1, 5, 4]
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let mut row = event("a1", &format!("t{i}"), "w", *s);
                row.thought_id = format!("h{i}");
                row
            })
            .collect();
        for (cutoff, max) in [(0, 5), (1, 5), (2, 1), (3, 100), (9, 2), (9, 0), (9, 100)] {
            let sqlite = SqliteBackend::open_in_memory().await.unwrap();
            sqlite.run_migrations().await.unwrap();
            let ceg = CegBackend::open_in_memory().await.unwrap();
            sqlite.insert_trace_events_batch(&rows).await.unwrap();
            ceg.insert_trace_events_batch(&rows).await.unwrap();
            let calls = [call("t0", "p", "r")];
            sqlite.insert_trace_llm_calls_batch(&calls).await.unwrap();
            ceg.insert_trace_llm_calls_batch(&calls).await.unwrap();
            // a cutoff on the second of an event, and one on its very instant
            for at in [
                base() + Duration::seconds(cutoff),
                base() + Duration::seconds(cutoff) + Duration::milliseconds(7),
            ] {
                let a = crate::retention::sqlite::delete_traces_older_than_sqlite(&sqlite, at, max)
                    .await
                    .unwrap();
                let b = ceg.delete_traces_older_than(at, max).await.unwrap();
                assert_eq!(a, b, "cutoff {at} max {max}");
                let left = |page: Vec<(i64, TraceEventRow)>| {
                    page.into_iter()
                        .map(|(id, r)| (id, r.trace_id))
                        .collect::<Vec<_>>()
                };
                let a = left(sqlite.fetch_trace_events_page(0, -1, None).await.unwrap());
                let b = left(ceg.fetch_trace_events_page(0, -1, None).await.unwrap());
                assert_eq!(a, b, "cutoff {at} max {max}");
            }
        }
    }

    #[cfg(feature = "ceg-under-test")]
    /// The only event of a trace cannot be read, or is lost: each way of erasing takes the prompt and the answer with it, and no file of
    /// the store has them after. A trace beside it is left.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_trace_whose_only_event_is_hurt_is_erased_with_its_calls_each_way() {
        for hurt in ["damaged", "lost"] {
            for way in ["agent", "age", "signer", "model"] {
                let folder = tempfile::tempdir().unwrap();
                let b = with_words(folder.path()).await;
                let signer = event("a1", "t1", "x", 1).signing_key_id;
                b.statements::<_, Error, _>("hurt", move |s| {
                    let (store, _alone) = (s.store, s.lock());
                    let mut batch = Batch::default();
                    let key = keys_in(&EVENTS, store, &hashed(BY_TRACE, "t1"))?.remove(0);
                    if hurt == "lost" {
                        EVENTS.delete(store, &mut batch, &key)?;
                    } else {
                        batch.put(EVENTS.rows, key, b"no record".to_vec());
                    }
                    batch.write(store)?;
                    Ok(())
                })
                .await
                .unwrap();
                let b = if hurt == "lost" {
                    drop(b);
                    crate::store::ceg::for_tests::say_facts_were_lost(folder.path()).unwrap();
                    let b = CegBackend::open(folder.path()).await.unwrap();
                    // the open takes the call that has no event, and says how many
                    let mended = b.news().mended;
                    let said = mended
                        .iter()
                        .find(|m| m.what == "trace_calls_without_events")
                        .map(|m| m.times);
                    assert_eq!(said, Some(1), "{hurt} {way}");
                    b
                } else {
                    b
                };
                match way {
                    "agent" => drop(b.delete_traces_for_agent_id_hash("a1").await.unwrap()),
                    "age" => drop(
                        b.delete_traces_older_than(base() + Duration::days(1), 100)
                            .await
                            .unwrap(),
                    ),
                    "signer" => drop(b.delete_local_traces_signed_by(&signer).await.unwrap()),
                    _ => drop(b.delete_local_traces_for_llm_model("m").await.unwrap()),
                };
                let t2_calls = keys_left(&b, "TRACE_LLM_CALLS").await;
                // the other trace keeps its call, unless the way takes both (the age, the signer and the model reach every trace here)
                let both = matches!(way, "age" | "signer" | "model");
                assert_eq!(t2_calls, usize::from(!both), "{hurt} {way}");
                for word in &WORDS[1..] {
                    assert!(
                        !holds(folder.path(), word),
                        "{hurt} {way}: in a file: {word}"
                    );
                }
                drop(b);
                let again = CegBackend::open(folder.path()).await.unwrap();
                for word in &WORDS[1..] {
                    assert!(
                        !holds(folder.path(), word),
                        "{hurt} {way}: after an open: {word}"
                    );
                }
                drop(again);
            }
        }
    }

    /// One event, or one call, more.
    async fn put_one(b: &CegBackend, is_call: bool, n: i64) -> usize {
        if is_call {
            b.insert_trace_llm_calls_batch(&[call("t1", "p", "r")])
                .await
                .unwrap()
        } else {
            b.insert_trace_events_batch(&[event("a1", &format!("n{n}"), "x", n)])
                .await
                .unwrap()
                .inserted
        }
    }

    #[cfg(feature = "ceg-under-test")]
    /// The fact that says how far the numbers went cannot be read: the highest number that is there is taken, and it is said. No insert
    /// fails, before or after an open.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_damaged_count_of_the_numbers_is_taken_from_the_records() {
        for (space, is_call) in [
            ("TRACE_EVENTS_LISTED", false),
            ("TRACE_LLM_CALLS_LISTED", true),
        ] {
            let folder = tempfile::tempdir().unwrap();
            let b = with_words(folder.path()).await;
            b.for_tests()
                .put_fact(space, &counter_key(), b"bad")
                .await
                .unwrap();
            assert_eq!(put_one(&b, is_call, 9).await, 1, "{space}");
            let said = b.news().mended;
            assert!(
                said.iter()
                    .any(|m| m.what == "trace_numbers_from_the_records"),
                "{space}"
            );
            // the fact is written anew, and beside it the numbers go on
            assert_eq!(put_one(&b, is_call, 10).await, 1, "{space}");
            drop(b);
            let b = CegBackend::open(folder.path()).await.unwrap();
            assert_eq!(put_one(&b, is_call, 11).await, 1, "{space} after an open");
        }
    }

    #[cfg(feature = "ceg-under-test")]
    /// A trace that a purge has a tombstone for loses its local rows, with the calls and what was said in them. One that no tombstone
    /// names keeps them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_tombstoned_trace_loses_its_local_rows() {
        use crate::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
        use crate::federation::FederationDirectory as _;
        let folder = tempfile::tempdir().unwrap();
        let b = with_words(folder.path()).await;
        let execution = PurgeExecution {
            notice_id: "a".repeat(64),
            selection_digest: "d".repeat(64),
            claimant_key_id: "c".into(),
            legal_basis: "steward_purge".into(),
            record_count: 1,
            notice_jcs: "{}".into(),
            cosignatures_json: "[]".into(),
            executed_by: "node".into(),
            origin: "local".into(),
            executed_at: base(),
            admitted_at: base(),
            finalized_at: None,
        };
        let tombstone = PurgeTombstone {
            notice_id: "a".repeat(64),
            ordinal: 0,
            plane: PurgePlane::Trace,
            record_ref: "t1".into(),
            derived_from: None,
        };
        b.purge_put_execution(&execution, &[tombstone])
            .await
            .expect("a tombstone");
        // no tombstone names t2
        assert_eq!(b.purge_delete_tombstoned_trace("t2").await.unwrap(), (0, 0));
        assert_eq!(keys_left(&b, "TRACE_LLM_CALLS").await, 2);
        assert_eq!(b.purge_delete_tombstoned_trace("t1").await.unwrap(), (1, 1));
        assert_eq!(keys_left(&b, "TRACE_LLM_CALLS").await, 1);
        for word in &WORDS {
            assert!(!holds(folder.path(), word), "in a file: {word}");
        }
        assert!(holds(folder.path(), "other"), "the other trace is kept");
    }
}

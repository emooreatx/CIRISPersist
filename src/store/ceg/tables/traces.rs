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

/// The key that says how far the numbers have gone. It ends in a byte that no number ends in, so that the deleting of a
/// record that cannot be read never takes it for the record's own place.
fn counter_key(highest: i64) -> Vec<u8> {
    [&[COUNTER][..], &number(highest), &[0xFF]].concat()
}

fn highest_given(table: &Table, store: &CegStore) -> Kept<Option<(Vec<u8>, i64)>> {
    let held = store.facts(table.lists, &[COUNTER], 1)?.pop();
    Ok(held.filter(|k| k.len() == 10 && k[0] == COUNTER).map(|k| {
        (
            k.clone(),
            i64::from_be_bytes(k[1..9].try_into().unwrap_or([0; 8])),
        )
    }))
}

/// The number of the next record: after the highest that was given, and after the highest that is there.
fn next_id(table: &Table, store: &CegStore, absence: &Absence) -> Kept<i64> {
    let held = highest_given(table, store)?;
    let there = table.next_number(store)?;
    if held.is_none() && there == 1 {
        absence.may_lack("trace_numbers");
    }
    Ok(held.map_or(1, |(_, h)| h + 1).max(there))
}

/// Say that the numbers up to `highest` are given, in the batch.
fn keep_count(table: &Table, store: &CegStore, batch: &mut Batch, highest: i64) -> Kept<()> {
    if let Some((old, _)) = highest_given(table, store)? {
        batch.delete(table.lists, old);
    }
    batch.put(table.lists, counter_key(highest), vec![]);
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
        keep_count(&EVENTS, store, &mut batch, id - 1)?;
        batch.write(store)?;
    }
    Ok(written)
}

/// The keys of the records of a list.
fn keys_in(table: &Table, column: &str, store: &CegStore, list: &[u8]) -> Kept<Vec<Vec<u8>>> {
    let mut keys = vec![];
    table.each_in(store, list, list, &mut |row| {
        if let Ok(Some(n)) = row.int_opt(column) {
            keys.push(number(n).to_vec());
        }
        Ok(true)
    })?;
    Ok(keys)
}

/// The rows of one trace are taken away, in the batch: how many events and how many calls.
fn erase_trace(store: &CegStore, batch: &mut Batch, trace_id: &str) -> Kept<(u64, u64)> {
    let list = hashed(BY_TRACE, trace_id);
    let (mut events, mut calls) = (0, 0);
    for key in keys_in(&LLM_CALLS, "call_id", store, &list)? {
        calls += u64::from(LLM_CALLS.delete(store, batch, &key)?);
    }
    for key in keys_in(&EVENTS, "event_id", store, &list)? {
        events += u64::from(EVENTS.delete(store, batch, &key)?);
    }
    Ok((events, calls))
}

/// The ids of the traces that have an event in this list.
fn traces_in(store: &CegStore, list: &[u8]) -> Kept<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    EVENTS.each_in(store, list, list, &mut |row| {
        ids.insert(text_of(&row, "trace_id").to_owned());
        Ok(true)
    })?;
    Ok(ids)
}

impl CegBackend {
    // Backend

    pub(crate) async fn insert_trace_events_batch(
        &self,
        rows: &[TraceEventRow],
    ) -> Result<InsertReport, Error> {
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
            for r in &rows {
                LLM_CALLS.put(store, &mut batch, &call_row(r, id))?;
                id += 1;
            }
            keep_count(&LLM_CALLS, store, &mut batch, id - 1)?;
            batch.write(store)?;
            Ok(rows.len())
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
        self.store::<_, Error, _>("fetch_trace_events_page", move |store| {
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
                    EVENTS.each_in(store, &list, &[&list[..], &from].concat(), &mut each)?;
                }
                None => EVENTS.each(store, &from, &mut each)?,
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
                let (mut batch, mut counts) = (Batch::default(), (0, 0));
                for id in traces_in(store, &hashed(BY_AGENT, &agent))? {
                    let (e, c) = erase_trace(store, &mut batch, &id)?;
                    counts = (counts.0 + e, counts.1 + c);
                }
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

    /// The events older than `ts`, the oldest first, at most `max_rows`. The calls stay, as on SQLite.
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
                let (mut keys, list) = (vec![], [BY_TIME]);
                let last = micros(Some(&cutoff)).saturating_add(1_000_000);
                EVENTS.each_in(store, &list, &list, &mut |row| {
                    let at = micros(row.text_opt("ts").ok().flatten());
                    if at > last || keys.len() >= max_rows {
                        return Ok(false);
                    }
                    if text_of(&row, "ts") < cutoff.as_str() {
                        if let Ok(Some(n)) = row.int_opt("event_id") {
                            keys.push(number(n).to_vec());
                        }
                    }
                    Ok(true)
                })?;
                let mut batch = Batch::default();
                for key in &keys {
                    EVENTS.delete(store, &mut batch, key)?;
                }
                batch.write(store)?;
                Ok(keys.len())
            },
        )
        .await
    }

    // FederationDirectory

    /// The ids of the traces that called this model, in the order of the text.
    pub(crate) async fn purge_trace_ids_for_llm_model(
        &self,
        model: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let (list, absence) = (hashed(BY_MODEL, model), self.absence());
        self.store::<_, crate::federation::Error, _>(
            "purge_trace_ids_for_llm_model",
            move |store| {
                absence.may_lack("purge_trace_ids_for_llm_model");
                let mut ids = BTreeSet::new();
                LLM_CALLS.each_in(store, &list, &list, &mut |row| {
                    ids.insert(text_of(&row, "trace_id").to_owned());
                    Ok(true)
                })?;
                Ok(ids.into_iter().collect())
            },
        )
        .await
    }

    /// The ids of the traces that this key signed, in the order of the text.
    pub(crate) async fn purge_trace_ids_signed_by(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let (list, absence) = (hashed(BY_SIGNER, key_id), self.absence());
        self.store::<_, crate::federation::Error, _>("purge_trace_ids_signed_by", move |store| {
            absence.may_lack("purge_trace_ids_signed_by");
            Ok(traces_in(store, &list)?.into_iter().collect())
        })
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

    /// `delete_traces_older_than` as SQLite does it: by the text of the time, the oldest first, at most so many, and the calls stay.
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

    /// The batch door gives a verified trace: its events are not kept here, and its calls are. Then the agent's traces are erased.
    #[tokio::test(flavor = "multi_thread")]
    async fn rev_7_calls_of_a_trace_whose_events_are_not_kept() {
        let folder = tempfile::tempdir().unwrap();
        let b = CegBackend::open(folder.path()).await.unwrap();
        let mut verified = event("a1", "t1", "e", 1);
        verified.signature_verified = true;
        let said = b.insert_trace_events_batch(&[verified]).await.unwrap();
        let calls = b
            .insert_trace_llm_calls_batch(&[call("t1", WORDS[1], WORDS[2])])
            .await
            .unwrap();
        println!("SEEN 7 events kept {}, calls kept {calls}", said.inserted);
        let erased = b.delete_traces_for_agent_id_hash("a1").await.unwrap();
        println!(
            "SEEN 7 erased: {} events, {} calls; the prompt is in a file: {}, the answer: {}",
            erased.trace_events,
            erased.trace_llm_calls,
            holds(folder.path(), WORDS[1]),
            holds(folder.path(), WORDS[2])
        );
        // the same after a retention took the events of a local trace
        let folder = tempfile::tempdir().unwrap();
        let b = with_words(folder.path()).await;
        b.delete_traces_older_than(base() + Duration::days(1), 100)
            .await
            .unwrap();
        let erased = b.delete_traces_for_agent_id_hash("a1").await.unwrap();
        println!(
            "SEEN 7 after a retention, erased {} events, {} calls; the prompt is in a file: {}",
            erased.trace_events,
            erased.trace_llm_calls,
            holds(folder.path(), WORDS[1])
        );
    }

    /// A scope that SQLite's trigger refuses.
    #[tokio::test]
    async fn rev_8_a_scope_that_there_is_not() {
        let mut row = event("a1", "t1", "e", 1);
        row.cohort_scope = "nonsense".into();
        let old = SqliteBackend::open_in_memory().await.unwrap();
        old.run_migrations().await.unwrap();
        println!(
            "SEEN 8 sqlite {:?}",
            old.insert_trace_events_batch(&[row.clone()]).await
        );
        let b = CegBackend::open_in_memory().await.unwrap();
        println!("SEEN 8 ceg {:?}", b.insert_trace_events_batch(&[row]).await);
    }

    /// Eight writers of one event, and eight of an event each, many times.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn rev_11_many_writers_of_events() {
        let b = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
        for (what, same) in [("the same", true), ("its own", false)] {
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
                            let row = event(if same { "s" } else { "o" }, &trace, "w", round);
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
                .fetch_trace_events_page(0, -1, Some(if same { "s" } else { "o" }))
                .await
                .unwrap()
                .len();
            println!(
                "SEEN 11 {what}: said {kept}, held {held}, should be {}",
                if same { 60 } else { 480 }
            );
        }
    }
}

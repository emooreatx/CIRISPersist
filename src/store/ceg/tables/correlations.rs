//! What an agent's services did, one record for each call ([`CorrelationService`]).
//!
//! A record has the columns of `cirislens_service_correlations`, with the texts that SQLite's code writes. Its places in
//! lists all end with its update time, the newest first, so that a page of the newest is the first of a list. Which list
//! a query reads depends on what it asks for; the filters are all tested again on the record, as SQLite tests them: on
//! the texts.

use std::collections::HashSet;

use chrono::{DateTime, Utc};

use super::{named, time_text, Batch, Cell, KeyedBy, Row, Table, Unread};
use crate::correlations::types::{
    Correlation, CorrelationCursor, CorrelationFilter, CorrelationListPage, CorrelationStatus,
    CorrelationType, RetentionPolicy,
};
use crate::correlations::CorrelationService;
use crate::correlations::Error;
use crate::store::ceg::{spaces, CegBackend};

/// The lists. The first byte of a place says which it is; the hashes after it are of what the list is about.
const ALL_BY_TIME: u8 = 1;
const OF_OCCURRENCE_SERVICE: u8 = 2;
const OF_SERVICE: u8 = 3;
const OF_OCCURRENCE: u8 = 4;
const OF_KIND: u8 = 5;
const OF_TRACE: u8 = 6;
const OF_METRIC: u8 = 7;
const OF_RETENTION: u8 = 8;

pub(crate) const CORRELATIONS: Table = Table {
    name: "cirislens_service_correlations",
    rows: spaces::CORRELATIONS,
    lists: spaces::CORRELATIONS_LISTED,
    keyed_by: KeyedBy::Texts(&["correlation_id"]),
    places,
};

/// A time in a place, so that the later one comes first. Every time has its place, also one before 1970.
fn newest_first(at: i64) -> [u8; 8] {
    (!((at as u64) ^ (1 << 63))).to_be_bytes()
}

fn hashed(texts: &[&str]) -> Vec<u8> {
    let parts: Vec<&[u8]> = texts.iter().map(|t| t.as_bytes()).collect();
    named(&parts).to_vec()
}

fn list(tag: u8, texts: &[&str]) -> Vec<u8> {
    let mut list = vec![tag];
    list.extend(hashed(texts));
    list
}

/// A time as `parse_datetime` of SQLite's code reads it.
fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let normalized = if s.contains('T') {
        s.to_owned()
    } else {
        format!("{}+00:00", s.replacen(' ', "T", 1))
    };
    DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

fn when(row: &Row) -> i64 {
    let text = row.text_opt("updated_at").ok().flatten();
    text.and_then(parse_time)
        .map_or(0, |t| t.timestamp_micros())
}

fn text_of<'a>(row: &'a Row, column: &str) -> &'a str {
    row.text_opt(column).ok().flatten().unwrap_or("")
}

/// What SQL orders by: the update time as text, then the id.
fn order_key(row: &Row) -> (&str, &str) {
    (text_of(row, "updated_at"), text_of(row, "correlation_id"))
}

fn places(row: &Row) -> Vec<Vec<u8>> {
    let at = newest_first(when(row));
    let mut lists = vec![
        vec![ALL_BY_TIME],
        list(
            OF_OCCURRENCE_SERVICE,
            &[
                text_of(row, "agent_occurrence_id"),
                text_of(row, "service_type"),
            ],
        ),
        list(OF_SERVICE, &[text_of(row, "service_type")]),
        list(OF_OCCURRENCE, &[text_of(row, "agent_occurrence_id")]),
        list(OF_KIND, &[text_of(row, "correlation_type")]),
        list(OF_RETENTION, &[text_of(row, "retention_policy")]),
    ];
    if let Some(trace) = row.text_opt("trace_id").ok().flatten() {
        lists.push(list(OF_TRACE, &[trace]));
    }
    if let Some(metric) = row.text_opt("metric_name").ok().flatten() {
        lists.push(list(OF_METRIC, &[metric]));
    }
    for place in &mut lists {
        place.extend_from_slice(&at);
    }
    lists
}

fn json_text(value: Option<&serde_json::Value>) -> Option<String> {
    value.map(|v| serde_json::to_string(v).unwrap_or_default())
}

fn row_of(c: &Correlation) -> Row {
    let mut row = Row::default();
    row.set("correlation_id", c.correlation_id.as_str())
        .set("service_type", c.service_type.as_str())
        .set("handler_name", c.handler_name.as_str())
        .set("action_type", c.action_type.as_str())
        .set("request_data", json_text(c.request_data.as_ref()))
        .set("response_data", json_text(c.response_data.as_ref()))
        .set("status", c.status.as_sql_str())
        .set("created_at", time_text(c.created_at))
        .set("updated_at", time_text(c.updated_at))
        .set("correlation_type", c.correlation_type.as_sql_str())
        .set("timestamp", c.timestamp.map(time_text))
        .set("metric_name", c.metric_name.as_deref())
        // SQLite keeps minus zero as plain zero
        .set(
            "metric_value",
            c.metric_value.map(|v| if v == 0.0 { 0.0 } else { v }),
        )
        .set("log_level", c.log_level.as_deref())
        .set("trace_id", c.trace_id.as_deref())
        .set("span_id", c.span_id.as_deref())
        .set("parent_span_id", c.parent_span_id.as_deref())
        .set("tags", json_text(c.tags.as_ref()))
        .set("retention_policy", c.retention_policy.as_sql_str())
        .set("agent_occurrence_id", c.agent_occurrence_id.as_str());
    row
}

fn time_of(row: &Row, column: &str) -> Result<DateTime<Utc>, Unread> {
    let text = row.text(column)?;
    parse_time(text).ok_or_else(|| Unread(format!("the column {column} is no time")))
}

fn correlation_of(row: &Row) -> Result<Correlation, Unread> {
    let status = CorrelationStatus::parse_str(row.text("status")?)
        .ok_or_else(|| Unread("the column status is no status".into()))?;
    let correlation_type = CorrelationType::parse_str(row.text("correlation_type")?)
        .ok_or_else(|| Unread("the column correlation_type is no type".into()))?;
    let retention_policy = RetentionPolicy::parse_str(row.text("retention_policy")?)
        .ok_or_else(|| Unread("the column retention_policy is no policy".into()))?;
    let own = |column: &str| row.text_opt(column).map(|t| t.map(str::to_owned));
    Ok(Correlation {
        correlation_id: row.text("correlation_id")?.to_owned(),
        service_type: row.text("service_type")?.to_owned(),
        handler_name: row.text("handler_name")?.to_owned(),
        action_type: row.text("action_type")?.to_owned(),
        request_data: row.json_opt("request_data")?,
        response_data: row.json_opt("response_data")?,
        status,
        created_at: time_of(row, "created_at")?,
        updated_at: time_of(row, "updated_at")?,
        correlation_type,
        timestamp: match row.text_opt("timestamp")? {
            None => None,
            Some(_) => Some(time_of(row, "timestamp")?),
        },
        metric_name: own("metric_name")?,
        metric_value: row.real_opt("metric_value")?,
        log_level: own("log_level")?,
        trace_id: own("trace_id")?,
        span_id: own("span_id")?,
        parent_span_id: own("parent_span_id")?,
        tags: row.json_opt("tags")?,
        retention_policy,
        agent_occurrence_id: row.text("agent_occurrence_id")?.to_owned(),
    })
}

fn validate(c: &Correlation) -> Result<(), Error> {
    for (name, value) in [
        ("correlation_id", &c.correlation_id),
        ("service_type", &c.service_type),
        ("handler_name", &c.handler_name),
        ("action_type", &c.action_type),
        ("agent_occurrence_id", &c.agent_occurrence_id),
    ] {
        if value.is_empty() {
            return Err(Error::InvalidArgument(format!("{name} required")));
        }
    }
    Ok(())
}

/// Every filter, tested on the record as SQLite tests it: on the texts.
struct Wanted {
    texts: Vec<(&'static str, String)>,
    at_least: Vec<(&'static str, String)>,
    at_most: Vec<(&'static str, String)>,
}

impl Wanted {
    fn of(filter: &CorrelationFilter) -> Self {
        let mut texts = vec![];
        let mut put = |column, value: Option<String>| {
            if let Some(v) = value {
                texts.push((column, v));
            }
        };
        put("service_type", filter.service_type.clone());
        put(
            "correlation_type",
            filter.correlation_type.map(|c| c.as_sql_str().to_owned()),
        );
        put("trace_id", filter.trace_id.clone());
        put("metric_name", filter.metric_name.clone());
        put("agent_occurrence_id", filter.agent_occurrence_id.clone());
        put(
            "retention_policy",
            filter.retention_policy.map(|r| r.as_sql_str().to_owned()),
        );
        let (mut at_least, mut at_most) = (vec![], vec![]);
        if let Some(t) = filter.timestamp_after {
            at_least.push(("timestamp", time_text(t)));
        }
        if let Some(t) = filter.updated_after {
            at_least.push(("updated_at", time_text(t)));
        }
        if let Some(t) = filter.timestamp_before {
            at_most.push(("timestamp", time_text(t)));
        }
        if let Some(t) = filter.updated_before {
            at_most.push(("updated_at", time_text(t)));
        }
        Self {
            texts,
            at_least,
            at_most,
        }
    }

    fn fits(&self, row: &Row) -> bool {
        // a column that is NULL fits no comparison
        let of = |column: &str| match row.cell(column) {
            Some(Cell::Text(s)) => Some(s.as_str()),
            _ => None,
        };
        self.texts.iter().all(|(c, v)| of(c) == Some(v.as_str()))
            && self
                .at_least
                .iter()
                .all(|(c, v)| of(c).is_some_and(|s| s >= v.as_str()))
            && self
                .at_most
                .iter()
                .all(|(c, v)| of(c).is_some_and(|s| s < v.as_str() || (!crate::store::ceg::tables::rt(12) && s == v.as_str())))
    }
}

/// The list that holds the fewest of what is asked for.
fn list_for(filter: &CorrelationFilter) -> Vec<u8> {
    let (occurrence, service) = (&filter.agent_occurrence_id, &filter.service_type);
    if let Some(trace) = &filter.trace_id {
        list(OF_TRACE, &[trace])
    } else if let Some(metric) = &filter.metric_name {
        list(OF_METRIC, &[metric])
    } else if let (Some(o), Some(s)) = (occurrence, service) {
        list(OF_OCCURRENCE_SERVICE, &[o, s])
    } else if let Some(s) = service {
        list(OF_SERVICE, &[s])
    } else if let Some(o) = occurrence {
        list(OF_OCCURRENCE, &[o])
    } else if let Some(kind) = filter.correlation_type {
        list(OF_KIND, &[kind.as_sql_str()])
    } else if let Some(policy) = filter.retention_policy {
        list(OF_RETENTION, &[policy.as_sql_str()])
    } else {
        vec![ALL_BY_TIME]
    }
}

impl CorrelationService for CegBackend {
    async fn record_correlation(&self, correlation: Correlation) -> Result<(), Error> {
        validate(&correlation)?;
        let row = row_of(&correlation);
        self.statements("record_correlation", move |s| {
            let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(1)).then(|| s.lock()));
            // the first writer wins
            if !crate::store::ceg::tables::rt(4) && CORRELATIONS.has(store, &CORRELATIONS.key_of(&row)?)? {
                return Ok(());
            }
            let mut batch = Batch::default();
            CORRELATIONS.put(store, &mut batch, &row)?;
            batch.write(store)?;
            Ok(())
        })
        .await
    }

    async fn get_correlation(&self, correlation_id: &str) -> Result<Option<Correlation>, Error> {
        if correlation_id.is_empty() {
            return Err(Error::InvalidArgument("correlation_id required".into()));
        }
        let id = correlation_id.to_owned();
        let absence = self.absence();
        self.store("get_correlation", move |store| {
            absence.may_lack("get_correlation");
            let row = CORRELATIONS.get(store, &CORRELATIONS.at(&[&id]))?;
            Ok(row.map(|r| correlation_of(&r)).transpose()?)
        })
        .await
    }

    async fn update_correlation_status(
        &self,
        correlation_id: &str,
        new_status: CorrelationStatus,
        response_data: Option<serde_json::Value>,
    ) -> Result<bool, Error> {
        if correlation_id.is_empty() {
            return Err(Error::InvalidArgument("correlation_id required".into()));
        }
        let response = json_text(response_data.as_ref());
        let now = time_text(crate::host::clock::now());
        let id = correlation_id.to_owned();
        self.statements("update_correlation_status", move |s| {
            let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(2)).then(|| s.lock()));
            let Some(mut row) = CORRELATIONS.get(store, &CORRELATIONS.at(&[&id]))? else {
                return Ok(false);
            };
            row.set("status", new_status.as_sql_str());
            if !crate::store::ceg::tables::rt(10) { row.set("updated_at", now); }
            if response.is_some() || crate::store::ceg::tables::rt(11) {
                row.set("response_data", response);
            }
            let mut batch = Batch::default();
            CORRELATIONS.put(store, &mut batch, &row)?;
            batch.write(store)?;
            Ok(true)
        })
        .await
    }

    async fn delete_correlations(&self, correlation_ids: &[String]) -> Result<u64, Error> {
        if correlation_ids.iter().any(String::is_empty) {
            return Err(Error::InvalidArgument("correlation_id required".into()));
        }
        // an id that is named twice is one row
        let ids: HashSet<String> = correlation_ids.iter().cloned().collect();
        if ids.is_empty() {
            return Ok(0);
        }
        self.statements("delete_correlations", move |s| {
            let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(3)).then(|| s.lock()));
            let mut batch = Batch::default();
            let mut n = 0_u64;
            for id in &ids {
                if CORRELATIONS.delete(store, &mut batch, &CORRELATIONS.at(&[id]))? || crate::store::ceg::tables::rt(14) {
                    n += 1;
                }
            }
            batch.write(store)?;
            Ok(n)
        })
        .await
    }

    async fn query_correlations(
        &self,
        filter: CorrelationFilter,
        cursor: Option<CorrelationCursor>,
        limit: i64,
    ) -> Result<CorrelationListPage, Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        if let Some(cur) = &cursor {
            if cur.version != "v1" {
                return Err(Error::InvalidArgument(format!(
                    "CorrelationCursor version {} unsupported",
                    cur.version
                )));
            }
        }
        let wanted = Wanted::of(&filter);
        let list = list_for(&filter);
        // the newest that can be in the page: the cursor's time, or the latest that is asked for
        let newest = [cursor.as_ref().map(|c| c.last_ts), filter.updated_before]
            .into_iter()
            .flatten()
            .map(|t| t.timestamp_micros())
            .min();
        let oldest = filter.updated_after.map(|t| t.timestamp_micros());
        let after_cursor = cursor.map(|c| (time_text(c.last_ts), c.last_id));
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let absence = self.absence();
        self.listing("query_correlations", move |store| {
            absence.may_lack("query_correlations");
            let mut from = list.clone();
            if let Some(at) = newest {
                from.extend_from_slice(&newest_first(at));
            }
            let mut items: Vec<Correlation> = vec![];
            let mut failure: Option<Unread> = None;
            // a list to look at: a record that cannot be read is left out, and counted
            CORRELATIONS.serving("query_correlations").each_group_in(
                store,
                &list,
                &from,
                &mut |mut group| {
                    // a group is one moment; SQL breaks the tie by the texts
                    group.sort_by(|a, b| if crate::store::ceg::tables::rt(5) { order_key(a).cmp(&order_key(b)) } else { order_key(b).cmp(&order_key(a)) });
                    if let (Some(oldest), Some(first)) = (oldest, group.first()) {
                        if when(first) < oldest + i64::from(crate::store::ceg::tables::rt(13)) {
                            return Ok(false);
                        }
                    }
                    for row in group {
                        if !crate::store::ceg::tables::rt(15) && !wanted.fits(&row) {
                            continue;
                        }
                        if let Some((ts, id)) = &after_cursor {
                            let here =
                                (text_of(&row, "updated_at"), text_of(&row, "correlation_id"));
                            if here > (ts.as_str(), id.as_str()) || (!crate::store::ceg::tables::rt(6) && here == (ts.as_str(), id.as_str())) {
                                continue;
                            }
                        }
                        match correlation_of(&row) {
                            Ok(c) => items.push(c),
                            Err(_) if crate::store::ceg::tables::rt(16) => {}
                            Err(e) => {
                                failure = Some(e);
                                return Ok(false);
                            }
                        }
                        if items.len() == limit {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                },
            )?;
            if let Some(e) = failure {
                return Err(e.into());
            }
            let next_cursor = if items.len() == limit {
                items.last().map(|last| {
                    CorrelationCursor::from_trailing(last.updated_at, last.correlation_id.clone())
                })
            } else {
                None
            };
            Ok(CorrelationListPage { items, next_cursor })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlations::types::{CorrelationStatus, CorrelationType, RetentionPolicy};
    use chrono::TimeZone;

    fn make(id: &str, trace: Option<&str>, at: i64) -> Correlation {
        let time = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap()
            + chrono::Duration::microseconds(at);
        Correlation {
            correlation_id: id.into(),
            service_type: "llm".into(),
            handler_name: "h".into(),
            action_type: "speak".into(),
            request_data: None,
            response_data: None,
            status: CorrelationStatus::Pending,
            created_at: time,
            updated_at: time,
            correlation_type: CorrelationType::ServiceInteraction,
            timestamp: None,
            metric_name: None,
            metric_value: None,
            log_level: None,
            trace_id: trace.map(str::to_owned),
            span_id: None,
            parent_span_id: None,
            tags: None,
            retention_policy: RetentionPolicy::Raw,
            agent_occurrence_id: "occ".into(),
        }
    }

    /// Bytes that are whole and are no record.
    async fn damage(b: &CegBackend, id: &str) {
        let key = CORRELATIONS.at(&[id]);
        let done = b.statements::<_, Error, _>("a test", move |s| {
            let _alone = s.lock();
            let mut batch = Batch::default();
            batch.put(CORRELATIONS.rows, key, b"no record".to_vec());
            batch.write(s.store)?;
            Ok(())
        });
        done.await.unwrap();
    }

    async fn lists(b: &CegBackend, id: &str) -> usize {
        let key = CORRELATIONS.at(&[id]);
        let counted = b.store::<_, Error, _>("a test", move |store| {
            let all = crate::store::ceg::blobs::facts::under(store, CORRELATIONS.lists, &[])?;
            Ok(all.iter().filter(|p| p.ends_with(&key)).count())
        });
        counted.await.unwrap()
    }

    /// The chat is a list to look at: a record that cannot be read is left out and counted. A delete and a write over it work, and
    /// no place of the old record is left.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_record_that_cannot_be_read_is_left_out_and_can_be_deleted() {
        let b = CegBackend::open_in_memory().await.unwrap();
        for (id, at) in [("a", 1), ("b", 2), ("c", 3)] {
            b.record_correlation(make(id, Some("t"), at)).await.unwrap();
        }
        assert_eq!(lists(&b, "b").await, 7);
        damage(&b, "b").await;
        let by_trace = CorrelationFilter {
            trace_id: Some("t".into()),
            ..CorrelationFilter::default()
        };
        for f in [CorrelationFilter::default(), by_trace] {
            let page = b.query_correlations(f, None, 10).await.unwrap();
            let ids: Vec<_> = page
                .items
                .iter()
                .map(|c| c.correlation_id.as_str())
                .collect();
            assert_eq!(ids, ["c", "a"]);
        }
        assert!(b.get_correlation("b").await.is_err());
        // it is still there for the first writer
        b.record_correlation(make("b", None, 9)).await.unwrap();
        assert!(b.get_correlation("b").await.is_err());
        assert_eq!(b.delete_correlations(&["b".into()]).await.unwrap(), 1);
        assert_eq!(lists(&b, "b").await, 0);
        b.record_correlation(make("b", None, 9)).await.unwrap();
        assert_eq!(lists(&b, "b").await, 6);
        assert_eq!(
            b.get_correlation("b").await.unwrap().unwrap().trace_id,
            None
        );
    }

    /// While somebody holds the writers' lock, a write waits for it. The lock is held for a moment by another call.
    async fn waits_for_the_lock<F>(
        b: &std::sync::Arc<CegBackend>,
        name: &'static str,
        bad: &mut Vec<&'static str>,
        call: F,
    ) where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let (held, is_held) = tokio::sync::oneshot::channel();
        let holder = b.clone();
        let hold = tokio::spawn(async move {
            let done = holder.statements::<_, Error, _>("a test", move |s| {
                let _alone = s.lock();
                held.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(600));
                Ok(())
            });
            done.await.unwrap();
        });
        is_held.await.unwrap();
        let mut call = tokio::spawn(call);
        let early = tokio::time::timeout(std::time::Duration::from_millis(200), &mut call).await;
        if early.is_ok() {
            bad.push(name);
        } else {
            call.await.unwrap();
        }
        hold.await.unwrap();
    }

    /// Each write of the service is under the lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_write_waits_for_the_lock() {
        let mut bad = vec![];
        let b = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
        b.record_correlation(make("a", None, 1)).await.unwrap();
        let c = b.clone();
        waits_for_the_lock(&b, "record_correlation", &mut bad, async move {
            c.record_correlation(make("z", None, 1)).await.unwrap()
        })
        .await;
        let c = b.clone();
        waits_for_the_lock(&b, "update_correlation_status", &mut bad, async move {
            c.update_correlation_status("a", CorrelationStatus::Active, None)
                .await
                .unwrap();
        })
        .await;
        let c = b.clone();
        waits_for_the_lock(&b, "delete_correlations", &mut bad, async move {
            c.delete_correlations(&["a".into()]).await.unwrap();
        })
        .await;
        assert!(
            bad.is_empty(),
            "these writes did not wait for the lock: {bad:?}"
        );
    }
}

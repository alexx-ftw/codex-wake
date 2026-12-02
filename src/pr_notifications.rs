//! Durable, repeatable notifications for automatic PR and review listeners.
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::Value;
use std::collections::HashSet;
use uuid::Uuid;

const MAX_EVENT_KEY: usize = 512;
const MAX_SOURCE_BYTES: usize = 1024 * 1024;
pub(crate) const JOURNAL_GC_BATCH_SIZE: usize = 256;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Notification {
    pub id: String,
    pub kind: String,
    pub repo: String,
    pub pr: String,
    pub thread: String,
    pub event: String,
    pub event_key: String,
    pub source: Value,
    pub state: String,
}

struct PrLifecycleState {
    epoch: i64,
    state: String,
    closed_at_sec: i64,
    webhook_reopen_source_id: Option<String>,
    poll_reopen_source_id: Option<String>,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct PendingReopen {
    source_kind: String,
    source_id: String,
    event_at_sec: i64,
    event_at: String,
}

pub(crate) fn initialize(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS automatic_pr_notification_listeners (
            kind TEXT NOT NULL CHECK(kind IN ('pull_request','review')),
            repo TEXT NOT NULL,
            pr TEXT NOT NULL,
            thread TEXT NOT NULL,
            registered_at_sec INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)),
            PRIMARY KEY(kind,repo,pr,thread));
        CREATE TABLE IF NOT EXISTS automatic_pr_notifications (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL CHECK(kind IN ('pull_request','review')),
            repo TEXT NOT NULL,
            pr TEXT NOT NULL,
            thread TEXT NOT NULL,
            event TEXT NOT NULL,
            event_key TEXT NOT NULL,
            source TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'pending'
                CHECK(state IN ('pending','sending','queued','needs_attention')),
            available_at_ms INTEGER NOT NULL DEFAULT 0,
            event_at_sec INTEGER,
            event_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(kind,repo,pr,thread,event_key));
        CREATE TABLE IF NOT EXISTS automatic_pr_event_journal (
            kind TEXT NOT NULL CHECK(kind IN ('pull_request','review')),
            repo TEXT NOT NULL,
            pr TEXT NOT NULL,
            event TEXT NOT NULL,
            event_key TEXT NOT NULL,
            event_at_sec INTEGER NOT NULL,
            event_at TEXT NOT NULL,
            source TEXT NOT NULL,
            PRIMARY KEY(kind,repo,pr,event_key));
        CREATE TABLE IF NOT EXISTS automatic_pr_event_journal_gc_state (
            id INTEGER PRIMARY KEY CHECK(id=1),
            last_rowid INTEGER NOT NULL,
            cycle_max_rowid INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS automatic_pr_lifecycle (
            repo TEXT NOT NULL,
            pr TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('closed','reopened')),
            closed_at_sec INTEGER NOT NULL,
            reopened_at_sec INTEGER,
            webhook_reopen_source_id TEXT,
            poll_reopen_source_id TEXT,
            PRIMARY KEY(repo,pr));
        CREATE TABLE IF NOT EXISTS automatic_pr_closed_cycles (
            repo TEXT NOT NULL,
            pr TEXT NOT NULL,
            closed_at_sec INTEGER NOT NULL,
            PRIMARY KEY(repo,pr,closed_at_sec));
        CREATE TABLE IF NOT EXISTS automatic_pr_pending_reopens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo TEXT NOT NULL,
            pr TEXT NOT NULL,
            source_kind TEXT NOT NULL CHECK(source_kind IN ('webhook','poll')),
            source_id TEXT NOT NULL,
            event_at_sec INTEGER NOT NULL,
            event_at TEXT NOT NULL,
            source TEXT NOT NULL,
            timeline_scanned INTEGER NOT NULL DEFAULT 0 CHECK(timeline_scanned IN (0,1)),
            UNIQUE(repo,pr,source_kind,source_id));",
    )?;
    for (table, column, migration) in [
        (
            "automatic_pr_notifications",
            "available_at_ms",
            "ALTER TABLE automatic_pr_notifications ADD COLUMN available_at_ms INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "automatic_pr_notifications",
            "event_at_sec",
            "ALTER TABLE automatic_pr_notifications ADD COLUMN event_at_sec INTEGER",
        ),
        (
            "automatic_pr_notifications",
            "event_at",
            "ALTER TABLE automatic_pr_notifications ADD COLUMN event_at TEXT",
        ),
        (
            "automatic_pr_pending_reopens",
            "timeline_scanned",
            "ALTER TABLE automatic_pr_pending_reopens ADD COLUMN timeline_scanned INTEGER NOT NULL DEFAULT 0 CHECK(timeline_scanned IN (0,1))",
        ),
    ] {
        let has_column = || -> Result<bool> {
            let mut statement = db.prepare(&format!("PRAGMA table_info({table})"))?;
            let names = statement
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(names.iter().any(|name| name == column))
        };
        if !has_column()?
            && let Err(error) = db.execute_batch(migration)
            && !has_column()?
        {
            return Err(error.into());
        }
    }
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS automatic_pr_notifications_event_time
         ON automatic_pr_notifications(kind,repo,pr,event,event_at_sec)",
    )?;
    Ok(())
}

/// Delete only journal copies durably represented by every eligible listener.
/// Each call advances one transaction; the saved cursor resumes the next batch.
pub(crate) fn retain_event_journal(db: &Connection, now_ms: i64) -> Result<usize> {
    initialize(db)?;
    crate::pr_observation::initialize(db)?;
    let mut deleted = 0;
    {
        let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
        let active_pre: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pr_hook_pre_observations
             WHERE state IN ('pending','ambiguous') AND expires_at_ms>?1)",
            [now_ms],
            |row| row.get(0),
        )?;
        if active_pre {
            tx.commit()?;
            return Ok(deleted);
        }
        let (cursor, mut cycle_max): (i64, i64) = tx
            .query_row(
                "SELECT last_rowid,cycle_max_rowid FROM automatic_pr_event_journal_gc_state WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, 0));
        if cycle_max == 0 {
            cycle_max = tx.query_row(
                "SELECT COALESCE(MAX(rowid),0) FROM automatic_pr_event_journal",
                [],
                |row| row.get(0),
            )?;
        }
        let rows = {
            let mut statement = tx.prepare(
                "SELECT kind,repo,pr,event,event_key,event_at_sec,event_at,source,rowid
                 FROM automatic_pr_event_journal
                 WHERE rowid>?1 AND rowid<=?2 ORDER BY rowid LIMIT ?3",
            )?;
            statement
                .query_map(
                    params![cursor, cycle_max, JOURNAL_GC_BATCH_SIZE as i64],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, i64>(5)?,
                            row.get::<_, String>(6)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, i64>(8)?,
                        ))
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let scanned_through = rows.last().map(|row| row.8).unwrap_or(0);
        for (kind, repo, pr, event, key, second, at, source, _rowid) in rows.iter().cloned() {
            if (kind == "pull_request"
                && !matches!(
                    event.as_str(),
                    "closed" | "merged" | "reopened" | "synchronize" | "base_changed"
                ))
                || (kind == "review"
                    && !matches!(
                        event.as_str(),
                        "submitted" | "approved" | "changes_requested"
                    ))
                || event.starts_with("pending_")
                || timestamp_second(&tx, &at).ok() != Some(second)
            {
                continue;
            }
            let has_listener: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM automatic_pr_notification_listeners
                 WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND registered_at_sec<=?4)",
                params![kind, repo, pr, second],
                |row| row.get(0),
            )?;
            if !has_listener {
                continue;
            }
            let fully_durable: bool = tx.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM automatic_pr_notification_listeners l
                 WHERE l.kind=?1 AND l.repo=?2 COLLATE NOCASE AND l.pr=?3 AND l.registered_at_sec<=?4
                   AND NOT EXISTS(SELECT 1 FROM automatic_pr_notifications n
                     WHERE n.kind=l.kind AND n.repo=l.repo COLLATE NOCASE AND n.pr=l.pr
                       AND n.thread=l.thread AND n.event_key=?5 AND n.event=?6 AND n.source=?7
                       AND n.event_at_sec=?4 AND n.event_at=?8))",
                params![kind, repo, pr, second, key, event, source, at],
                |row| row.get(0),
            )?;
            if fully_durable {
                deleted += tx.execute(
                    "DELETE FROM automatic_pr_event_journal
                     WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND event_key=?4
                       AND event=?5 AND event_at_sec=?6 AND event_at=?7 AND source=?8",
                    params![kind, repo, pr, key, event, second, at, source],
                )?;
            }
        }
        let more_in_cycle: bool = if rows.len() == JOURNAL_GC_BATCH_SIZE {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM automatic_pr_event_journal
                 WHERE rowid>?1 AND rowid<=?2)",
                params![scanned_through, cycle_max],
                |row| row.get(0),
            )?
        } else {
            false
        };
        let finished_cycle = !more_in_cycle;
        tx.execute(
            "INSERT INTO automatic_pr_event_journal_gc_state(id,last_rowid,cycle_max_rowid)
             VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET
             last_rowid=excluded.last_rowid,cycle_max_rowid=excluded.cycle_max_rowid",
            params![
                if finished_cycle {
                    cursor.max(cycle_max)
                } else {
                    scanned_through
                },
                if finished_cycle { 0 } else { cycle_max }
            ],
        )?;
        tx.commit()?;
        Ok(deleted)
    }
}

pub(crate) fn event_journal_gc_has_more(db: &Connection, now_ms: i64) -> Result<bool> {
    crate::pr_observation::initialize(db)?;
    let active_pre: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pr_hook_pre_observations
         WHERE state IN ('pending','ambiguous') AND expires_at_ms>?1)",
        [now_ms],
        |row| row.get(0),
    )?;
    if active_pre {
        return Ok(false);
    }
    let (cursor, mut cycle_max): (i64, i64) = db
        .query_row(
            "SELECT last_rowid,cycle_max_rowid FROM automatic_pr_event_journal_gc_state WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .unwrap_or((0, 0));
    if cycle_max == 0 {
        cycle_max = db.query_row(
            "SELECT COALESCE(MAX(rowid),0) FROM automatic_pr_event_journal",
            [],
            |row| row.get(0),
        )?;
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM automatic_pr_event_journal
         WHERE rowid>?1 AND rowid<=?2)",
        params![cursor, cycle_max],
        |row| row.get(0),
    )?)
}

pub(crate) fn note_event_journal_insert(db: &Connection, rowid: i64) -> Result<()> {
    db.execute(
        "UPDATE automatic_pr_event_journal_gc_state SET last_rowid=0
         WHERE id=1 AND last_rowid>=?1",
        [rowid],
    )?;
    Ok(())
}

fn note_event_journal_notification_insert(
    db: &Connection,
    (kind, repo, pr): (&str, &str, &str),
    event: &str,
    event_key: &str,
    source: &str,
    event_at_sec: i64,
    event_at: &str,
) -> Result<()> {
    let rowid: Option<i64> = db
        .query_row(
            "SELECT rowid FROM automatic_pr_event_journal
             WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND event=?4
               AND event_key=?5 AND source=?6 AND event_at_sec=?7 AND event_at=?8",
            params![
                kind,
                repo,
                pr,
                event,
                event_key,
                source,
                event_at_sec,
                event_at
            ],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(rowid) = rowid {
        note_event_journal_insert(db, rowid)?;
    }
    Ok(())
}

/// Idempotently enable repeat notifications for one PR or review stream and destination.
#[cfg(test)]
pub(crate) fn register(
    db: &Connection,
    kind: &str,
    repo: &str,
    pr: &str,
    thread: &str,
) -> Result<bool> {
    register_in(db, kind, repo, pr, thread)
}

/// Register inside the caller's transaction; create an immediate transaction only when
/// the connection is otherwise in autocommit mode.
pub(crate) fn register_in(
    db: &Connection,
    kind: &str,
    repo: &str,
    pr: &str,
    thread: &str,
) -> Result<bool> {
    register_in_with_boundary(db, kind, repo, pr, thread, None)
}

/// Register with the per-listener event-time boundary captured when PR creation was observed.
pub(crate) fn register_in_since(
    db: &Connection,
    kind: &str,
    repo: &str,
    pr: &str,
    thread: &str,
    registered_at_sec: i64,
) -> Result<bool> {
    register_in_with_boundary(db, kind, repo, pr, thread, Some(registered_at_sec))
}

fn register_in_with_boundary(
    db: &Connection,
    kind: &str,
    repo: &str,
    pr: &str,
    thread: &str,
    registered_at_sec: Option<i64>,
) -> Result<bool> {
    let validation_event = match kind {
        "pull_request" => "closed",
        "review" => "submitted",
        _ => anyhow::bail!("Unsupported automatic PR notification kind"),
    };
    let (thread, pr) =
        crate::subscriptions::validate_source(kind, repo, pr, validation_event, thread)?;
    initialize(db)?;
    let repo = repo.to_ascii_lowercase();
    if db.is_autocommit() {
        let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
        let inserted = insert_listener(&tx, kind, &repo, &pr, &thread, registered_at_sec)?;
        tx.commit()?;
        Ok(inserted)
    } else {
        insert_listener(db, kind, &repo, &pr, &thread, registered_at_sec)
    }
}

fn insert_listener(
    db: &Connection,
    kind: &str,
    repo: &str,
    pr: &str,
    thread: &str,
    registered_at_sec: Option<i64>,
) -> Result<bool> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM automatic_pr_notification_listeners
         WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND thread=?4)",
        params![kind, repo, pr, thread],
        |row| row.get(0),
    )?;
    let inserted = if exists {
        0
    } else {
        match registered_at_sec {
            Some(registered_at_sec) => db.execute(
                "INSERT OR IGNORE INTO automatic_pr_notification_listeners
                 (kind,repo,pr,thread,registered_at_sec) VALUES(?1,?2,?3,?4,?5)",
                params![kind, repo, pr, thread, registered_at_sec],
            )?,
            None => db.execute(
                "INSERT OR IGNORE INTO automatic_pr_notification_listeners(kind,repo,pr,thread)
                 VALUES(?1,?2,?3,?4)",
                params![kind, repo, pr, thread],
            )?,
        }
    };
    if inserted == 0
        && let Some(registered_at_sec) = registered_at_sec
    {
        db.execute(
            "UPDATE automatic_pr_notification_listeners
             SET registered_at_sec=MIN(registered_at_sec,?5)
             WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND thread=?4",
            params![kind, repo, pr, thread, registered_at_sec],
        )?;
    }
    if registered_at_sec.is_some() {
        let effective_boundary: i64 = db.query_row(
            "SELECT registered_at_sec FROM automatic_pr_notification_listeners
             WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND thread=?4",
            params![kind, repo, pr, thread],
            |row| row.get(0),
        )?;
        backfill_historical_pr_changes_in(db, kind, repo, pr, thread, effective_boundary)?;
        replay_listener_events_in(db, kind, repo, pr, thread)?;
        db.execute(
            "UPDATE automatic_pr_event_journal_gc_state SET last_rowid=0 WHERE id=1",
            [],
        )?;
    }
    Ok(inserted != 0)
}

// Called in the listener registration transaction. Only the pre-journal polling
// identity can establish both the event time and the historical source identity.
fn backfill_historical_pr_changes_in(
    db: &Connection,
    kind: &str,
    repo: &str,
    pr: &str,
    thread: &str,
    registered_at_sec: i64,
) -> Result<()> {
    if !matches!(kind, "pull_request" | "review") {
        return Ok(());
    }
    let rows: Vec<(String, String, String, String)> = {
        let mut statement = db.prepare(
            "SELECT repo,event,event_key,source FROM automatic_pr_notifications
             WHERE kind=?3 AND repo=?1 COLLATE NOCASE AND pr=?2
               AND (event_at_sec IS NULL OR event_at IS NULL)
               AND ((kind='pull_request' AND event IN ('synchronize','base_changed'))
                 OR (kind='review' AND event IN ('submitted','approved','changes_requested')))
             ORDER BY created_at,rowid",
        )?;
        statement
            .query_map(params![repo, pr, kind], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?
    };
    for (old_repo, event, key, source) in rows {
        let already_journaled: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM automatic_pr_event_journal
             WHERE kind=?6 AND repo=?1 COLLATE NOCASE AND pr=?2
               AND event=?3 AND event_key=?4 AND source=?5)",
            params![repo, pr, event, key, source, kind],
            |row| row.get(0),
        )?;
        if already_journaled {
            continue;
        }
        let uncertain = || -> Result<()> {
            db.execute(
                "INSERT OR IGNORE INTO automatic_pr_notifications
                 (id,kind,repo,pr,thread,event,event_key,source,state)
                 SELECT ?1,?8,?2,?3,?4,?5,?6,?7,'needs_attention'
                 WHERE NOT EXISTS(SELECT 1 FROM automatic_pr_notifications
                   WHERE kind=?8 AND repo=?2 COLLATE NOCASE AND pr=?3
                     AND thread=?4 AND event_key=?6)",
                params![
                    Uuid::new_v4().to_string(),
                    repo,
                    pr,
                    thread,
                    event,
                    key,
                    source,
                    kind
                ],
            )?;
            Ok(())
        };
        let Ok(payload) = serde_json::from_str::<Value>(&source) else {
            uncertain()?;
            continue;
        };
        let (time_path, target_path, time_json_path, target_json_path) = if kind == "review" {
            (
                "/review/submitted_at",
                "/review/id",
                "$.review.submitted_at",
                "$.review.id",
            )
        } else if event == "synchronize" {
            (
                "/pull_request/updated_at",
                "/pull_request/head/sha",
                "$.pull_request.updated_at",
                "$.pull_request.head.sha",
            )
        } else {
            (
                "/pull_request/updated_at",
                "/pull_request/base/ref",
                "$.pull_request.updated_at",
                "$.pull_request.base.ref",
            )
        };
        let Some(at) = payload.pointer(time_path).and_then(Value::as_str) else {
            uncertain()?;
            continue;
        };
        let Ok(second) = timestamp_second(db, at) else {
            uncertain()?;
            continue;
        };
        let target = if kind == "review" {
            payload
                .pointer(target_path)
                .and_then(Value::as_u64)
                .filter(|id| *id > 0)
                .map(|id| id.to_string())
        } else {
            payload
                .pointer(target_path)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        let Some(target) = target else {
            uncertain()?;
            continue;
        };
        let state = if kind == "review" {
            let Some(state) = payload.pointer("/review/state").and_then(Value::as_str) else {
                uncertain()?;
                continue;
            };
            let state = state.to_ascii_lowercase();
            let expected_event = match state.as_str() {
                "approved" | "changes_requested" => state.as_str(),
                "commented" => "submitted",
                _ => {
                    uncertain()?;
                    continue;
                }
            };
            if event != expected_event {
                uncertain()?;
                continue;
            }
            state
        } else {
            String::new()
        };
        let identity = if kind == "review" {
            [target.as_str(), at]
        } else {
            [at, target.as_str()]
        };
        if payload
            .pointer("/repository/full_name")
            .and_then(Value::as_str)
            != Some(old_repo.as_str())
            || payload
                .pointer("/pull_request/number")
                .and_then(Value::as_i64)
                .map(|n| n.to_string())
                .as_deref()
                != Some(pr)
            || key != super::stable_source_key(kind, &old_repo, pr, &event, &state, &identity)
        {
            uncertain()?;
            continue;
        }
        if second < registered_at_sec {
            continue;
        }
        let conflicting: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM automatic_pr_notifications
              WHERE kind=?9 AND repo=?1 COLLATE NOCASE AND pr=?2 AND event_key=?3
                AND (event!=?4 OR source!=?5))
              OR EXISTS(SELECT 1 FROM automatic_pr_notifications
              WHERE kind=?9 AND repo=?1 COLLATE NOCASE AND pr=?2 AND event=?4
                AND event_key!=?3 AND CASE WHEN json_valid(source) THEN
                    CAST(strftime('%s',json_extract(source,?10)) AS INTEGER)=?6
                    AND CAST(json_extract(source,?8) AS TEXT)=?7 ELSE 0 END)
              OR EXISTS(SELECT 1 FROM automatic_pr_event_journal
              WHERE kind=?9 AND repo=?1 COLLATE NOCASE AND pr=?2 AND event=?4
                AND ((event_at_sec=?6 AND event_key!=?3 AND CASE WHEN json_valid(source)
                    THEN CAST(json_extract(source,?8) AS TEXT)=?7 ELSE 1 END)
                    OR (event_key=?3 AND source!=?5)))",
            params![
                repo,
                pr,
                key,
                event,
                source,
                second,
                target,
                target_json_path,
                kind,
                time_json_path
            ],
            |row| row.get(0),
        )?;
        if conflicting {
            uncertain()?;
            continue;
        }
        let inserted = db.execute(
            "INSERT OR IGNORE INTO automatic_pr_event_journal
             (kind,repo,pr,event,event_key,event_at_sec,event_at,source)
             SELECT ?8,?1,?2,?3,?4,?5,?6,?7
             WHERE NOT EXISTS(SELECT 1 FROM automatic_pr_event_journal
               WHERE kind=?8 AND repo=?1 COLLATE NOCASE AND pr=?2 AND event_key=?4)",
            params![old_repo, pr, event, key, second, at, source, kind],
        )?;
        if inserted != 0 {
            note_event_journal_insert(db, db.last_insert_rowid())?;
        }
        db.execute(
            "UPDATE automatic_pr_notifications SET event_at_sec=?5,event_at=?6
             WHERE kind=?8 AND repo=?1 COLLATE NOCASE AND pr=?2 AND event=?3
               AND event_key=?4 AND source=?7 AND event_at_sec IS NULL",
            params![old_repo, pr, event, key, second, at, source, kind],
        )?;
    }
    Ok(())
}

/// Replay journaled events into a newly registered destination, preserving provider identity.
pub(crate) fn replay_listener_events_in(
    db: &Connection,
    kind: &str,
    repo: &str,
    pr: &str,
    thread: &str,
) -> Result<usize> {
    let registered_at_sec: i64 = db.query_row(
        "SELECT registered_at_sec FROM automatic_pr_notification_listeners
         WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND thread=?4",
        params![kind, repo, pr, thread],
        |row| row.get(0),
    )?;
    let replayable_events: &[&str] = if kind == "pull_request" {
        &[
            "closed",
            "merged",
            "reopened",
            "synchronize",
            "base_changed",
        ]
    } else {
        &["submitted", "approved", "changes_requested"]
    };
    let placeholders = replayable_events
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT event,event_key,source,event_at_sec,event_at FROM automatic_pr_event_journal
         WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND event_at_sec>=?4
           AND event IN ({placeholders})
         UNION
         SELECT event,event_key,source,event_at_sec,event_at FROM automatic_pr_notifications
         WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND event_at_sec>=?4
           AND event IN ({placeholders}) AND event_at_sec IS NOT NULL AND event_at IS NOT NULL
         ORDER BY 4,2"
    );
    let rows: Vec<(String, String, String, i64, String)> = {
        let mut statement = db.prepare(&sql)?;
        let mut values = vec![
            rusqlite::types::Value::Text(kind.to_owned()),
            rusqlite::types::Value::Text(repo.to_owned()),
            rusqlite::types::Value::Text(pr.to_owned()),
            rusqlite::types::Value::Integer(registered_at_sec),
        ];
        values.extend(
            replayable_events
                .iter()
                .map(|event| rusqlite::types::Value::Text((*event).to_owned())),
        );
        values.extend(
            replayable_events
                .iter()
                .map(|event| rusqlite::types::Value::Text((*event).to_owned())),
        );
        statement
            .query_map(rusqlite::params_from_iter(values), |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut inserted = 0;
    for (event, event_key, source, event_at_sec, event_at) in rows {
        let already_delivered: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM automatic_pr_notifications
             WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND thread=?4 AND event_key=?5)",
            params![kind, repo, pr, thread, event_key],
            |row| row.get(0),
        )?;
        if already_delivered {
            continue;
        }
        let newly_inserted = db.execute(
            "INSERT OR IGNORE INTO automatic_pr_notifications
             (id,kind,repo,pr,thread,event,event_key,source,event_at_sec,event_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                Uuid::new_v4().to_string(),
                kind,
                repo,
                pr,
                thread,
                event,
                event_key,
                source,
                event_at_sec,
                event_at
            ],
        )?;
        if newly_inserted != 0 {
            inserted += newly_inserted;
            note_event_journal_notification_insert(
                db,
                (kind, repo, pr),
                &event,
                &event_key,
                &source,
                event_at_sec,
                &event_at,
            )?;
        }
    }
    Ok(inserted)
}

/// Record one provider event for every registered destination. `event_key` must be the
/// stable identity of this provider event; replaying it returns no new notifications.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_event(
    db: &Connection,
    kind: &str,
    repo: &str,
    pr: &str,
    event: &str,
    event_at: &str,
    event_key: &str,
    source: &Value,
) -> Result<Vec<Notification>> {
    initialize(db)?;
    if db.is_autocommit() {
        let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
        let notifications =
            record_event_in(&tx, kind, repo, pr, event, event_at, event_key, source)?;
        tx.commit()?;
        Ok(notifications)
    } else {
        record_event_in(db, kind, repo, pr, event, event_at, event_key, source)
    }
}

/// Record a provider event in a caller-owned transaction.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_event_in(
    db: &Connection,
    kind: &str,
    repo: &str,
    pr: &str,
    event: &str,
    event_at: &str,
    event_key: &str,
    source: &Value,
) -> Result<Vec<Notification>> {
    initialize(db)?;
    let repo = repo.to_ascii_lowercase();
    // `reopened` is an internal durable notification, not a subscription rule event.
    let validation_event = if kind == "pull_request" && event == "reopened" {
        "closed"
    } else {
        event
    };
    let (_, pr) = crate::subscriptions::validate_source(
        kind,
        &repo,
        pr,
        validation_event,
        "11111111-1111-4111-8111-111111111111",
    )?;
    ensure!(
        !event_key.is_empty()
            && event_key.len() <= MAX_EVENT_KEY
            && event_key.bytes().all(|byte| byte.is_ascii_graphic()),
        "Invalid provider event identity"
    );
    ensure!(
        !event_at.is_empty() && event_at.len() <= 64,
        "Invalid event timestamp"
    );
    ensure!(
        serde_json::to_vec(source)?.len() <= MAX_SOURCE_BYTES,
        "Provider event exceeds 1 MiB"
    );
    let event_at_sec: Option<i64> = db.query_row(
        "SELECT CAST(strftime('%s',?1) AS INTEGER)",
        [event_at],
        |row| row.get(0),
    )?;
    let event_at_sec = event_at_sec.context("Invalid event timestamp")?;
    let source = serde_json::to_string(source)?;
    let mut delivery_at_sec = event_at_sec;
    let mut delivery_at = event_at.to_owned();
    let mut delivery_source = source.clone();
    let journalable = (kind == "pull_request"
        && matches!(
            event,
            "closed" | "merged" | "reopened" | "synchronize" | "base_changed"
        ))
        || (kind == "review" && matches!(event, "submitted" | "approved" | "changes_requested"));
    if journalable {
        let journal_row: Option<(String, i64, String, String)> = db
            .query_row(
                "SELECT event,event_at_sec,event_at,source FROM automatic_pr_event_journal
                 WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND event_key=?4 LIMIT 1",
                params![kind, repo, pr, event_key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let journal_event =
            if let Some((existing, original_at_sec, original_at, original_source)) = journal_row {
                delivery_at_sec = original_at_sec;
                delivery_at = original_at;
                delivery_source = original_source;
                existing
            } else {
                let durable: Option<(String, i64, String, String)> = db
                    .query_row(
                        "SELECT event,event_at_sec,event_at,source FROM automatic_pr_notifications
                         WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND event_key=?4
                           AND event_at_sec IS NOT NULL AND event_at IS NOT NULL LIMIT 1",
                        params![kind, repo, pr, event_key],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()?;
                if let Some((existing, original_at_sec, original_at, original_source)) = durable {
                    delivery_at_sec = original_at_sec;
                    delivery_at = original_at;
                    delivery_source = original_source;
                    existing
                } else {
                    let inserted = db.execute(
                        "INSERT OR IGNORE INTO automatic_pr_event_journal
                         (kind,repo,pr,event,event_key,event_at_sec,event_at,source)
                         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                        params![
                            kind,
                            repo,
                            pr,
                            event,
                            event_key,
                            event_at_sec,
                            event_at,
                            source
                        ],
                    )?;
                    if inserted != 0 {
                        note_event_journal_insert(db, db.last_insert_rowid())?;
                    }
                    event.to_owned()
                }
            };
        ensure!(
            journal_event == event,
            "Provider event identity was reused for another event type"
        );
    }
    let listeners = {
        let mut statement = db.prepare(
            "SELECT thread FROM automatic_pr_notification_listeners
             WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND registered_at_sec<=?4 ORDER BY thread",
        )?;
        statement
            .query_map(params![kind, repo, pr, delivery_at_sec], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut notifications = Vec::new();
    for thread in listeners {
        let existing: Option<String> = db
            .query_row(
                "SELECT event FROM automatic_pr_notifications
                 WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND thread=?4 AND event_key=?5
                 LIMIT 1",
                params![kind, repo, pr, thread, event_key],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(existing_event) = existing {
            ensure!(
                existing_event == event,
                "Provider event identity changed event type"
            );
            continue;
        }
        let id = Uuid::new_v4().to_string();
        let inserted = db.execute(
            "INSERT OR IGNORE INTO automatic_pr_notifications
             (id,kind,repo,pr,thread,event,event_key,source,event_at_sec,event_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                id,
                kind,
                repo,
                pr,
                thread,
                event,
                event_key,
                delivery_source,
                delivery_at_sec,
                delivery_at
            ],
        )?;
        if inserted != 0 {
            note_event_journal_notification_insert(
                db,
                (kind, &repo, &pr),
                event,
                event_key,
                &delivery_source,
                delivery_at_sec,
                &delivery_at,
            )?;
            notifications.push(Notification {
                id,
                kind: kind.to_owned(),
                repo: repo.to_owned(),
                pr: pr.clone(),
                thread,
                event: event.to_owned(),
                event_key: event_key.to_owned(),
                source: serde_json::from_str(&delivery_source)?,
                state: "pending".into(),
            });
        } else {
            let existing_event: String = db.query_row(
                "SELECT event FROM automatic_pr_notifications
                 WHERE kind=?1 AND repo=?2 AND pr=?3 AND thread=?4 AND event_key=?5",
                params![kind, repo, pr, thread, event_key],
                |row| row.get(0),
            )?;
            ensure!(
                existing_event == event,
                "Provider event identity changed event type"
            );
        }
    }
    Ok(notifications)
}

// A snapshot and a webhook have no shared transition ID. Keep a possible
// cross-source duplicate in the journal, outside replay and the delivery queue.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_change_in(
    db: &Connection,
    repo: &str,
    pr: &str,
    event: &str,
    event_at: &str,
    event_key: &str,
    source: &Value,
    webhook: bool,
    force_pending: bool,
    candidate_floor: Option<i64>,
) -> Result<usize> {
    initialize(db)?;
    let repo = repo.to_ascii_lowercase();
    let (_, pr) = crate::subscriptions::validate_source(
        "pull_request",
        &repo,
        pr,
        event,
        "11111111-1111-4111-8111-111111111111",
    )?;
    ensure!(
        !event_key.is_empty()
            && event_key.len() <= MAX_EVENT_KEY
            && event_key.bytes().all(|byte| byte.is_ascii_graphic()),
        "Invalid provider event identity"
    );
    ensure!(
        !event_at.is_empty() && event_at.len() <= 64,
        "Invalid event timestamp"
    );
    ensure!(
        serde_json::to_vec(source)?.len() <= MAX_SOURCE_BYTES,
        "Provider event exceeds 1 MiB"
    );
    let pending_event = format!("pending_{event}");
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM automatic_pr_event_journal
         WHERE kind='pull_request' AND repo=?1 COLLATE NOCASE AND pr=?2 AND event_key=?3)
         OR EXISTS(SELECT 1 FROM automatic_pr_notifications
         WHERE kind='pull_request' AND repo=?1 COLLATE NOCASE AND pr=?2 AND event_key=?3)",
        params![repo, pr, event_key],
        |row| row.get(0),
    )?;
    if exists {
        return Ok(0);
    }
    let path = if event == "synchronize" {
        "$.pull_request.head.sha"
    } else {
        "$.pull_request.base.ref"
    };
    let target = if event == "synchronize" {
        source.pointer("/pull_request/head/sha")
    } else {
        source.pointer("/pull_request/base/ref")
    }
    .and_then(Value::as_str)
    .context("Change is missing its target")?;
    let current_second = timestamp_second(db, event_at)?;
    let ambiguous: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM automatic_pr_event_journal
         WHERE kind='pull_request' AND repo=?1 COLLATE NOCASE AND pr=?2
           AND event IN (?3,?4) AND json_extract(source,?5)=?6
           AND COALESCE(json_extract(source,'$._wake_change_origin'),'poll') != ?7
           AND (?8 IS NULL OR event_at_sec>=?8)
           AND (?7!='poll' OR event_at_sec<=?9)
           AND (?7!='webhook' OR json_extract(source,'$._wake_change_lower_sec') IS NULL
                OR json_extract(source,'$._wake_change_lower_sec')<=?9))
         OR EXISTS(SELECT 1 FROM automatic_pr_notifications
          WHERE kind='pull_request' AND repo=?1 COLLATE NOCASE AND pr=?2
           AND event IN (?3,?4) AND json_extract(source,?5)=?6
           AND COALESCE(json_extract(source,'$._wake_change_origin'),'poll') != ?7
           AND (?8 IS NULL OR event_at_sec>=?8)
           AND (?7!='poll' OR event_at_sec<=?9)
           AND (?7!='webhook' OR json_extract(source,'$._wake_change_lower_sec') IS NULL
                OR json_extract(source,'$._wake_change_lower_sec')<=?9))",
        params![
            repo,
            pr,
            event,
            pending_event,
            path,
            target,
            if webhook { "webhook" } else { "poll" },
            candidate_floor,
            current_second
        ],
        |row| row.get(0),
    )?;
    if force_pending || ambiguous {
        let inserted = db.execute(
            "INSERT INTO automatic_pr_event_journal
             (kind,repo,pr,event,event_key,event_at_sec,event_at,source)
             VALUES('pull_request',?1,?2,?3,?4,?5,?6,?7)",
            params![
                repo,
                pr,
                pending_event,
                event_key,
                current_second,
                event_at,
                serde_json::to_string(source)?
            ],
        )?;
        if inserted != 0 {
            note_event_journal_insert(db, db.last_insert_rowid())?;
        }
        return Ok(0);
    }
    Ok(record_event_in(
        db,
        "pull_request",
        &repo,
        &pr,
        event,
        event_at,
        event_key,
        source,
    )?
    .len())
}

pub(crate) fn record_closed_event(
    db: &Connection,
    repo: &str,
    pr: &str,
    event: &str,
    event_at: &str,
    event_key: &str,
    source: &Value,
) -> Result<Vec<Notification>> {
    initialize(db)?;
    if db.is_autocommit() {
        let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
        let notifications =
            record_closed_event_in(&tx, repo, pr, event, event_at, event_key, source)?;
        tx.commit()?;
        Ok(notifications)
    } else {
        record_closed_event_in(db, repo, pr, event, event_at, event_key, source)
    }
}

pub(crate) fn record_closed_event_in(
    db: &Connection,
    repo: &str,
    pr: &str,
    event: &str,
    event_at: &str,
    event_key: &str,
    source: &Value,
) -> Result<Vec<Notification>> {
    initialize(db)?;
    let repo = repo.to_ascii_lowercase();
    let event_at_sec = timestamp_second(db, event_at)?;
    let mut notifications = ensure_closed_cycle_in(db, &repo, pr, event_at_sec)?;
    notifications.extend(record_event_in(
        db,
        "pull_request",
        &repo,
        pr,
        event,
        event_at,
        event_key,
        source,
    )?);
    Ok(notifications)
}

pub(crate) fn ensure_closed_cycle(
    db: &Connection,
    repo: &str,
    pr: &str,
    closed_at: &str,
) -> Result<Vec<Notification>> {
    initialize(db)?;
    let closed_at_sec = timestamp_second(db, closed_at)?;
    if db.is_autocommit() {
        let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
        let notifications = ensure_closed_cycle_in(&tx, repo, pr, closed_at_sec)?;
        tx.commit()?;
        Ok(notifications)
    } else {
        ensure_closed_cycle_in(db, repo, pr, closed_at_sec)
    }
}

pub(crate) fn ensure_closed_cycle_in(
    db: &Connection,
    repo: &str,
    pr: &str,
    closed_at_sec: i64,
) -> Result<Vec<Notification>> {
    let repo = repo.to_ascii_lowercase();
    let inserted = db.execute(
        "INSERT OR IGNORE INTO automatic_pr_closed_cycles(repo,pr,closed_at_sec)
         SELECT ?1,?2,?3 WHERE NOT EXISTS(
             SELECT 1 FROM automatic_pr_closed_cycles
             WHERE repo=?1 COLLATE NOCASE AND pr=?2 AND closed_at_sec=?3)",
        params![repo, pr, closed_at_sec],
    )?;
    if inserted != 0 {
        // A newly observed close can disambiguate retained reopen evidence.
        db.execute(
            "UPDATE automatic_pr_pending_reopens SET timeline_scanned=0
             WHERE repo=?1 COLLATE NOCASE AND pr=?2",
            params![repo, pr],
        )?;
    }
    let current: Option<(i64, String, i64, Option<i64>)> = db
        .query_row(
            "SELECT epoch,state,closed_at_sec,reopened_at_sec
             FROM automatic_pr_lifecycle WHERE repo=?1 AND pr=?2",
            params![repo, pr],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    if let Some((_, _, known_closed_at, _)) = current.as_ref()
        && closed_at_sec < *known_closed_at
    {
        return reconcile_pending_reopens_in(db, &repo, pr);
    }
    let (epoch, begin_cycle) = match current.as_ref() {
        None => (1, true),
        Some((epoch, state, closed_at, _)) if state == "closed" => {
            if closed_at_sec == *closed_at {
                (*epoch, false)
            } else if closed_at_sec > *closed_at {
                (epoch.saturating_add(1), true)
            } else {
                (*epoch, false)
            }
        }
        Some((epoch, _, _, Some(reopened_at))) if closed_at_sec > *reopened_at => {
            (epoch.saturating_add(1), true)
        }
        Some((epoch, _, _, _)) => (*epoch, false),
    };
    if begin_cycle {
        let changed = db.execute(
            "UPDATE automatic_pr_lifecycle SET epoch=?3,state='closed',closed_at_sec=?4,
                 reopened_at_sec=NULL,webhook_reopen_source_id=NULL,poll_reopen_source_id=NULL
             WHERE repo=?1 AND pr=?2",
            params![repo, pr, epoch, closed_at_sec],
        )?;
        if changed == 0 {
            db.execute(
                "INSERT INTO automatic_pr_lifecycle
                 (repo,pr,epoch,state,closed_at_sec,reopened_at_sec,
                  webhook_reopen_source_id,poll_reopen_source_id)
                 VALUES(?1,?2,?3,'closed',?4,NULL,NULL,NULL)",
                params![repo, pr, epoch, closed_at_sec],
            )?;
        }
    }
    reconcile_pending_reopens_in(db, &repo, pr)
}

fn reconcile_pending_reopens_in(
    db: &Connection,
    repo: &str,
    pr: &str,
) -> Result<Vec<Notification>> {
    let closed_at: Vec<i64> = {
        let mut statement = db.prepare(
            "SELECT closed_at_sec FROM automatic_pr_closed_cycles
             WHERE repo=?1 COLLATE NOCASE AND pr=?2 ORDER BY closed_at_sec",
        )?;
        statement
            .query_map(params![repo, pr], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut notifications = Vec::new();
    for pair in closed_at.windows(2) {
        notifications.extend(resolve_pending_reopen_interval_in(
            db,
            repo,
            pr,
            pair[0],
            Some(pair[1]),
        )?);
    }
    Ok(notifications)
}

pub(crate) fn record_reopened_event_in(
    db: &Connection,
    repo: &str,
    pr: &str,
    source_kind: &str,
    event_at: &str,
    source_id: &str,
) -> Result<Vec<Notification>> {
    ensure!(
        matches!(source_kind, "webhook" | "poll"),
        "Invalid PR reopen source"
    );
    ensure!(
        !source_id.trim().is_empty(),
        "Missing PR reopen event identity"
    );
    initialize(db)?;
    let repo = repo.to_ascii_lowercase();
    let event_at_sec = timestamp_second(db, event_at)?;
    let current: Option<PrLifecycleState> = db
        .query_row(
            "SELECT epoch,state,closed_at_sec,webhook_reopen_source_id,poll_reopen_source_id
             FROM automatic_pr_lifecycle WHERE repo=?1 AND pr=?2",
            params![repo, pr],
            |row| {
                Ok(PrLifecycleState {
                    epoch: row.get(0)?,
                    state: row.get(1)?,
                    closed_at_sec: row.get(2)?,
                    webhook_reopen_source_id: row.get(3)?,
                    poll_reopen_source_id: row.get(4)?,
                })
            },
        )
        .optional()?;

    let Some(current) = current else {
        store_pending_reopen_in(
            db,
            &repo,
            pr,
            source_kind,
            source_id,
            event_at_sec,
            event_at,
        )?;
        return reconcile_pending_reopens_in(db, &repo, pr);
    };
    let same_cycle = if source_kind == "webhook" && current.state == "reopened" {
        current.webhook_reopen_source_id.as_deref() == Some(source_id)
    } else if source_kind == "webhook" {
        // `pull_request.updated_at` is not the lifecycle event timestamp. Keep new
        // webhook evidence pending until the REST timeline identifies its cycle.
        false
    } else if current.state == "closed" {
        event_at_sec > current.closed_at_sec
    } else {
        let seen_id = if source_kind == "webhook" {
            current.webhook_reopen_source_id.as_deref()
        } else {
            current.poll_reopen_source_id.as_deref()
        };
        seen_id == Some(source_id)
    };
    if !same_cycle {
        store_pending_reopen_in(
            db,
            &repo,
            pr,
            source_kind,
            source_id,
            event_at_sec,
            event_at,
        )?;
        return reconcile_pending_reopens_in(db, &repo, pr);
    }

    let event_key = format!("reopened:{}", current.closed_at_sec);
    let notifications = record_event_in(
        db,
        "pull_request",
        &repo,
        pr,
        "reopened",
        event_at,
        &event_key,
        &minimal_reopen_source(&repo, pr, event_at),
    )?;
    if current.state == "closed" {
        db.execute(
            "UPDATE automatic_pr_lifecycle SET state='reopened',reopened_at_sec=?3,
                 webhook_reopen_source_id=?4,poll_reopen_source_id=?5
             WHERE repo=?1 AND pr=?2 AND epoch=?6 AND state='closed'",
            params![
                repo,
                pr,
                event_at_sec,
                (source_kind == "webhook").then_some(source_id),
                (source_kind == "poll").then_some(source_id),
                current.epoch
            ],
        )?;
    }
    Ok(notifications)
}

#[cfg(test)]
pub(crate) fn record_reopened_event(
    db: &Connection,
    repo: &str,
    pr: &str,
    source_kind: &str,
    event_at: &str,
) -> Result<usize> {
    let source_id = format!("unidentified:{}", Uuid::new_v4());
    record_reopened_event_with_id(db, repo, pr, source_kind, event_at, &source_id)
}

pub(crate) fn record_reopened_event_with_id(
    db: &Connection,
    repo: &str,
    pr: &str,
    source_kind: &str,
    event_at: &str,
    source_id: &str,
) -> Result<usize> {
    initialize(db)?;
    if db.is_autocommit() {
        let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
        let notifications =
            record_reopened_event_in(&tx, repo, pr, source_kind, event_at, source_id)?.len();
        tx.commit()?;
        Ok(notifications)
    } else {
        Ok(record_reopened_event_in(db, repo, pr, source_kind, event_at, source_id)?.len())
    }
}

fn store_pending_reopen_in(
    db: &Connection,
    repo: &str,
    pr: &str,
    source_kind: &str,
    source_id: &str,
    event_at_sec: i64,
    event_at: &str,
) -> Result<()> {
    let inserted = db.execute(
        "INSERT OR IGNORE INTO automatic_pr_pending_reopens
         (repo,pr,source_kind,source_id,event_at_sec,event_at,source)
         SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE NOT EXISTS(
             SELECT 1 FROM automatic_pr_pending_reopens
             WHERE repo=?1 COLLATE NOCASE AND pr=?2 AND source_kind=?3 AND source_id=?4)",
        params![
            repo,
            pr,
            source_kind,
            source_id,
            event_at_sec,
            event_at,
            serde_json::to_string(&minimal_reopen_source(repo, pr, event_at))?
        ],
    )?;
    if inserted != 0 && source_kind == "webhook" {
        let has_poll_state: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='github_poll_state')",
            [], |row| row.get(0),
        )?;
        if has_poll_state {
            // Fresh evidence should not inherit a long ambiguity backoff. An
            // HTTP failure or rate limit retains its existing retry deadline.
            let route = format!("/repos/{repo}/issues/{pr}/timeline");
            db.execute(
                "UPDATE github_poll_state SET next_poll_ms=0,backoff_ms=?2
                 WHERE endpoint=?1 COLLATE NOCASE AND page=0 AND error_category IS NULL
                   AND NOT EXISTS(SELECT 1 FROM github_poll_state AS failed
                       WHERE failed.endpoint=?1 COLLATE NOCASE AND failed.page=0
                         AND failed.error_category IS NOT NULL)",
                params![route, super::INTERVAL_MS],
            )?;
        }
    }
    Ok(())
}

fn minimal_reopen_source(repo: &str, pr: &str, event_at: &str) -> Value {
    serde_json::json!({
        "action":"reopened",
        "number":pr.parse::<i64>().ok(),
        "repository":{"full_name":repo},
        "pull_request":{"number":pr.parse::<i64>().ok(),"updated_at":event_at}
    })
}

fn resolve_pending_reopen_interval_in(
    db: &Connection,
    repo: &str,
    pr: &str,
    after_sec: i64,
    closed_at_sec: Option<i64>,
) -> Result<Vec<Notification>> {
    // A single timeline event identifies this interval. A webhook timestamp
    // alone cannot prove that it describes this same transition.
    let mut candidates: Vec<PendingReopen> = {
        let mut statement = db.prepare(
            "SELECT source_kind,source_id,event_at_sec,event_at
             FROM automatic_pr_pending_reopens
             WHERE repo=?1 COLLATE NOCASE AND pr=?2 AND event_at_sec>?3
               AND (?4 IS NULL OR event_at_sec<?4)
             ORDER BY event_at_sec,source_kind",
        )?;
        statement
            .query_map(params![repo, pr, after_sec, closed_at_sec], |row| {
                Ok(PendingReopen {
                    source_kind: row.get(0)?,
                    source_id: row.get(1)?,
                    event_at_sec: row.get(2)?,
                    event_at: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    candidates.sort();
    candidates.dedup();
    let polls: Vec<_> = candidates
        .iter()
        .filter(|candidate| candidate.source_kind == "poll")
        .collect();
    let [candidate] = polls.as_slice() else {
        return Ok(Vec::new());
    };
    let source = minimal_reopen_source(repo, pr, &candidate.event_at);
    let event_key = format!("reopened:{after_sec}");
    let notifications = record_event_in(
        db,
        "pull_request",
        repo,
        pr,
        "reopened",
        &candidate.event_at,
        &event_key,
        &source,
    )?;
    db.execute(
        "UPDATE automatic_pr_lifecycle SET state='reopened',reopened_at_sec=?3,
             webhook_reopen_source_id=NULL,poll_reopen_source_id=?4
         WHERE repo=?1 AND pr=?2 AND closed_at_sec=?5 AND state='closed'",
        params![
            repo,
            pr,
            candidate.event_at_sec,
            candidate.source_id,
            after_sec
        ],
    )?;
    db.execute(
        "DELETE FROM automatic_pr_pending_reopens
         WHERE repo=?1 COLLATE NOCASE AND pr=?2 AND source_kind=?3 AND source_id=?4",
        params![repo, pr, candidate.source_kind, candidate.source_id],
    )?;
    Ok(notifications)
}

pub(crate) fn mark_pending_reopens_timeline_scanned_in(
    db: &Connection,
    repo: &str,
    pr: &str,
    through_id: i64,
) -> Result<()> {
    db.execute(
        "UPDATE automatic_pr_pending_reopens SET timeline_scanned=1
         WHERE repo=?1 COLLATE NOCASE AND pr=?2 AND id<=?3",
        params![repo, pr, through_id],
    )?;
    Ok(())
}

pub(crate) fn reopen_timeline_floor(
    db: &Connection,
    repo: &str,
    pr: &str,
) -> Result<(Option<i64>, bool)> {
    initialize(db)?;
    let repo = repo.to_ascii_lowercase();
    let closed_floor: Option<i64> = db.query_row(
        "SELECT MIN(cycle.closed_at_sec) FROM automatic_pr_closed_cycles AS cycle
         JOIN automatic_pr_lifecycle AS lifecycle
           ON cycle.repo=lifecycle.repo COLLATE NOCASE AND cycle.pr=lifecycle.pr
         WHERE cycle.repo=?1 COLLATE NOCASE AND cycle.pr=?2
           AND cycle.repo=lifecycle.repo COLLATE NOCASE AND cycle.pr=lifecycle.pr
           AND lifecycle.repo=?1 AND lifecycle.state='closed'",
        params![repo, pr],
        |row| row.get(0),
    )?;
    let pending_floor: Option<i64> = db.query_row(
        "SELECT MIN(event_at_sec) FROM automatic_pr_pending_reopens
         WHERE repo=?1 COLLATE NOCASE AND pr=?2",
        params![repo, pr],
        |row| row.get(0),
    )?;
    let registration_floor: Option<i64> = db.query_row(
        "SELECT MIN(registered_at_sec) FROM automatic_pr_notification_listeners
         WHERE repo=?1 COLLATE NOCASE AND pr=?2",
        params![repo, pr],
        |row| row.get(0),
    )?;
    let needs_timeline: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM automatic_pr_pending_reopens
         WHERE repo=?1 COLLATE NOCASE AND pr=?2 AND (timeline_scanned=0 OR source_kind='webhook'))",
        params![repo, pr],
        |row| row.get(0),
    )?;
    Ok((
        [closed_floor, pending_floor, registration_floor]
            .into_iter()
            .flatten()
            .min(),
        needs_timeline,
    ))
}

pub(crate) fn timestamp_second(db: &Connection, timestamp: &str) -> Result<i64> {
    db.query_row(
        "SELECT CAST(strftime('%s',?1) AS INTEGER)",
        [timestamp],
        |row| row.get(0),
    )
    .context("Invalid PR lifecycle timestamp")
}

/// Store a PR/review event received through the HMAC-verified GitHub webhook route.
/// The caller must verify the signature over the raw request body before calling this.
/// Polling and webhook ingestion use the same event key, so provider retries and either
/// arrival order create at most one automatic notification per destination.
pub(crate) fn accept_authenticated_webhook(
    db: &Connection,
    event: &str,
    payload: &Value,
) -> Result<usize> {
    accept_authenticated_webhook_inner(db, event, None, payload)
}

/// Accept a webhook only after the caller verifies HMAC over the raw request body.
/// `delivery_id` is GitHub's X-GitHub-Delivery value, used to deduplicate pending replays.
pub(crate) fn accept_authenticated_webhook_with_delivery_id(
    db: &Connection,
    event: &str,
    delivery_id: &str,
    payload: &Value,
) -> Result<usize> {
    ensure!(!delivery_id.trim().is_empty(), "Empty webhook delivery ID");
    accept_authenticated_webhook_inner(db, event, Some(delivery_id), payload)
}

fn accept_authenticated_webhook_inner(
    db: &Connection,
    event: &str,
    delivery_id: Option<&str>,
    payload: &Value,
) -> Result<usize> {
    let repo = payload["repository"]["full_name"]
        .as_str()
        .filter(|value| !value.is_empty())
        .context("Webhook is missing repository.full_name")?;
    let pr_value = payload["pull_request"]["number"]
        .as_i64()
        .or_else(|| payload["number"].as_i64())
        .filter(|number| *number > 0)
        .context("Webhook is missing a valid pull request number")?;
    let pr = pr_value.to_string();

    match event {
        "pull_request" => {
            let action = payload["action"].as_str().unwrap_or_default();
            let change = match action {
                "synchronize" => Some("synchronize"),
                "edited"
                    if payload
                        .pointer("/changes/base/ref/from")
                        .and_then(Value::as_str)
                        .is_some() =>
                {
                    Some("base_changed")
                }
                _ => None,
            };
            if let Some(change) = change {
                ensure!(
                    serde_json::to_vec(payload)?.len() <= MAX_SOURCE_BYTES,
                    "Provider event exceeds 1 MiB"
                );
                let event_at = payload["pull_request"]["updated_at"]
                    .as_str()
                    .context("Changed pull request webhook is missing updated_at")?;
                let identity = delivery_id
                    .map(str::to_owned)
                    .unwrap_or_else(|| Uuid::new_v4().to_string());
                let key = super::stable_source_key(
                    "pull_request",
                    &repo.to_ascii_lowercase(),
                    &pr,
                    change,
                    "",
                    &["webhook", &identity],
                );
                let mut source = payload.clone();
                source["_wake_change_origin"] = Value::String("webhook".into());
                if change == "base_changed" {
                    source["changes"]["base"]["ref"] =
                        payload["changes"]["base"]["ref"]["from"].clone();
                }
                initialize(db)?;
                let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
                let count = record_change_in(
                    &tx,
                    repo,
                    &pr,
                    change,
                    event_at,
                    &key,
                    &source,
                    true,
                    delivery_id.is_none(),
                    Some(timestamp_second(&tx, event_at)?),
                )?;
                tx.commit()?;
                return Ok(count);
            }
            if action == "reopened" {
                let event_at = payload["pull_request"]["updated_at"]
                    .as_str()
                    .context("Reopened pull request webhook is missing updated_at")?;
                if let Some(delivery_id) = delivery_id {
                    let source_id = format!("webhook:{delivery_id}");
                    return record_reopened_event_with_id(
                        db, repo, &pr, "webhook", event_at, &source_id,
                    );
                }
                let source = serde_json::to_string(payload)?;
                let source_id = super::stable_source_key(
                    "pull_request",
                    &repo.to_ascii_lowercase(),
                    &pr,
                    "webhook_reopened",
                    "",
                    &[&source],
                );
                return record_reopened_event_with_id(
                    db, repo, &pr, "webhook", event_at, &source_id,
                );
            }
            if action != "closed" {
                return Ok(0);
            }
            let pull = &payload["pull_request"];
            let merged = pull["merged"].as_bool().unwrap_or(false);
            let event_name = if merged { "merged" } else { "closed" };
            let event_at = if merged {
                pull["merged_at"].as_str()
            } else {
                pull["closed_at"].as_str()
            }
            .context("Closed pull request webhook is missing its event timestamp")?;
            let key = super::stable_source_key(
                "pull_request",
                &repo.to_ascii_lowercase(),
                &pr,
                event_name,
                "",
                &[event_at],
            );
            Ok(record_closed_event(db, repo, &pr, event_name, event_at, &key, payload)?.len())
        }
        "pull_request_review" => {
            if payload["action"].as_str() != Some("submitted") {
                return Ok(0);
            }
            let review = &payload["review"];
            let review_id = review["id"]
                .as_u64()
                .filter(|id| *id > 0)
                .context("Submitted review webhook is missing its review ID")?
                .to_string();
            let submitted_at = review["submitted_at"]
                .as_str()
                .filter(|value| !value.is_empty())
                .context("Submitted review webhook is missing its timestamp")?;
            let state = match review["state"].as_str().unwrap_or_default() {
                "APPROVED" | "approved" => "approved",
                "CHANGES_REQUESTED" | "changes_requested" => "changes_requested",
                "COMMENTED" | "commented" => "commented",
                _ => return Ok(0),
            };
            let notification_event = match state {
                "approved" | "changes_requested" => state,
                _ => "submitted",
            };
            let identity = [review_id.as_str(), submitted_at];
            let key = super::stable_source_key(
                "review",
                &repo.to_ascii_lowercase(),
                &pr,
                notification_event,
                state,
                &identity,
            );
            let mut normalized = payload.clone();
            normalized["review"]["state"] = Value::String(state.to_owned());
            Ok(record_event(
                db,
                "review",
                repo,
                &pr,
                notification_event,
                submitted_at,
                &key,
                &normalized,
            )?
            .len())
        }
        _ => Ok(0),
    }
}

/// List durable notifications not yet accepted by the downstream queue.
#[cfg(test)]
pub(crate) fn pending(db: &Connection) -> Result<Vec<Notification>> {
    initialize(db)?;
    let mut statement = db.prepare(
        "SELECT id,kind,repo,pr,thread,event,event_key,source,state
         FROM automatic_pr_notifications WHERE state='pending' ORDER BY created_at,rowid",
    )?;
    statement
        .query_map([], |row| {
            let source: String = row.get(7)?;
            Ok(Notification {
                id: row.get(0)?,
                kind: row.get(1)?,
                repo: row.get(2)?,
                pr: row.get(3)?,
                thread: row.get(4)?,
                event: row.get(5)?,
                event_key: row.get(6)?,
                state: row.get(8)?,
                source: serde_json::from_str(&source).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        7,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("Could not read pending automatic PR notifications")
}

/// Claim before calling the downstream queue. Claims are never retried automatically.
#[cfg(test)]
pub(crate) fn claim(db: &Connection, id: &str) -> Result<bool> {
    initialize(db)?;
    let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
    let claimed = tx.execute(
        "UPDATE automatic_pr_notifications SET state='sending'
         WHERE id=?1 AND state='pending'",
        [id],
    )? != 0;
    tx.commit()?;
    Ok(claimed)
}

/// Mark queued only after downstream queue acceptance is confirmed.
pub(crate) fn mark_queued(db: &Connection, id: &str) -> Result<bool> {
    initialize(db)?;
    Ok(db.execute(
        "UPDATE automatic_pr_notifications SET state='queued'
         WHERE id=?1 AND state='sending'",
        [id],
    )? != 0)
}

/// Keep an ambiguous or interrupted send out of the automatic retry queue.
pub(crate) fn mark_uncertain(db: &Connection, id: &str) -> Result<bool> {
    initialize(db)?;
    Ok(db.execute(
        "UPDATE automatic_pr_notifications SET state='needs_attention'
         WHERE id=?1 AND state='sending'",
        [id],
    )? != 0)
}

/// Return to pending only when the caller proves the downstream send was never attempted.
fn release_before_send_at(db: &Connection, id: &str, available_at_ms: i64) -> Result<bool> {
    initialize(db)?;
    Ok(db.execute(
        "UPDATE automatic_pr_notifications SET state='pending',available_at_ms=?2
         WHERE id=?1 AND state='sending'",
        params![id, available_at_ms],
    )? != 0)
}

/// Surface interrupted and uncertain sends for explicit reconciliation, never retry them.
pub(crate) fn attention_details(db: &Connection) -> Result<(i64, Vec<Value>)> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='automatic_pr_notifications')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok((0, Vec::new()));
    }
    let mut statement = db.prepare(
        "SELECT id,kind,repo,pr,thread,event,event_key,state,count(*) OVER ()
         FROM automatic_pr_notifications
         WHERE state IN ('sending','needs_attention') ORDER BY created_at,id LIMIT 50",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(8)?,
            serde_json::json!({
                "queue_identity": row.get::<_, String>(0)?,
                "kind": row.get::<_, String>(1)?,
                "repo": row.get::<_, String>(2)?,
                "pr": row.get::<_, String>(3)?,
                "thread": row.get::<_, String>(4)?,
                "event": row.get::<_, String>(5)?,
                "event_key": row.get::<_, String>(6)?,
                "state": row.get::<_, String>(7)?,
            }),
        ))
    })?;
    let rows = rows
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("Could not read uncertain automatic PR notifications")?;
    let count = rows.first().map_or(0, |row| row.0);
    Ok((count, rows.into_iter().map(|row| row.1).collect()))
}

/// Read one live page without loading event payloads or modifying deliveries.
pub(crate) fn attention_page(db: &Connection, cursor: Option<&str>) -> Result<Value> {
    let after: Option<(String, String)> = cursor
        .map(|cursor| -> Result<(String, String)> {
            ensure!(cursor.len() <= 256, "Invalid attention cursor");
            let (created, id): (String, String) =
                serde_json::from_str(cursor).context("Invalid attention cursor")?;
            ensure!(
                !created.is_empty() && created.len() <= 64 && !id.is_empty() && id.len() <= 128,
                "Invalid attention cursor"
            );
            Ok((created, id))
        })
        .transpose()?;
    let exists: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='automatic_pr_notifications')", [], |row| row.get(0))?;
    if !exists {
        return Ok(serde_json::json!({"items":[],"has_more":false,"next_cursor":null}));
    }
    let mut statement = db.prepare(
        "SELECT id,kind,repo,pr,thread,event,event_key,state,created_at
         FROM automatic_pr_notifications WHERE state IN ('sending','needs_attention')
         AND (?1 IS NULL OR (created_at,id)>(?1,?2)) ORDER BY created_at,id LIMIT 51",
    )?;
    let mut rows = statement.query_map(params![after.as_ref().map(|v| &v.0), after.as_ref().map(|v| &v.1)], |row| {
        let id: String = row.get(0)?;
        let created: String = row.get(8)?;
        let item = serde_json::json!({"queue_identity":id.clone(),"kind":row.get::<_,String>(1)?,
            "repo":row.get::<_,String>(2)?,"pr":row.get::<_,String>(3)?,
            "thread":row.get::<_,String>(4)?,"event":row.get::<_,String>(5)?,
            "event_key":row.get::<_,String>(6)?,"state":row.get::<_,String>(7)?});
        Ok((created,id,item))
    })?.collect::<rusqlite::Result<Vec<_>>>()?;
    let has_more = rows.len() > 50;
    if has_more {
        rows.pop();
    }
    let next_cursor = if has_more {
        rows.last()
            .map(|row| serde_json::to_string(&(&row.0, &row.1)))
            .transpose()?
    } else {
        None
    };
    Ok(
        serde_json::json!({"items":rows.into_iter().map(|row| row.2).collect::<Vec<_>>(),
        "has_more":has_more,"next_cursor":next_cursor}),
    )
}

#[cfg(test)]
pub(crate) fn needs_attention(db: &Connection) -> Result<Vec<Notification>> {
    initialize(db)?;
    let mut statement = db.prepare(
        "SELECT id,kind,repo,pr,thread,event,event_key,source,state
         FROM automatic_pr_notifications
         WHERE state IN ('sending','needs_attention') ORDER BY created_at,id",
    )?;
    statement
        .query_map([], |row| {
            let source: String = row.get(7)?;
            Ok(Notification {
                id: row.get(0)?,
                kind: row.get(1)?,
                repo: row.get(2)?,
                pr: row.get(3)?,
                thread: row.get(4)?,
                event: row.get(5)?,
                event_key: row.get(6)?,
                source: serde_json::from_str(&source).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        7,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
                state: row.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("Could not read automatic PR notifications needing attention")
}

/// Queue bounded batches of notifications. Ambiguous outcomes are retained for review.
pub(crate) fn dispatch(
    db: &mut Connection,
    codex: &std::path::Path,
    timeout: std::time::Duration,
) -> Result<usize> {
    dispatch_with(db, |thread, message, id, resume| {
        crate::execution::queue_with_identity(codex, thread, message, id, resume, timeout)
    })
}

fn dispatch_with(
    db: &mut Connection,
    queue: impl FnMut(&str, &str, &str, bool) -> Result<(String, Option<String>)>,
) -> Result<usize> {
    dispatch_with_clock(db, queue, super::now_ms)
}

fn dispatch_with_clock(
    db: &mut Connection,
    mut queue: impl FnMut(&str, &str, &str, bool) -> Result<(String, Option<String>)>,
    mut now: impl FnMut() -> i64,
) -> Result<usize> {
    const BATCH: usize = 16;
    const BEFORE_SEND_RETRY_MS: i64 = 5_000;
    let mut attempted = 0;
    let mut attempted_ids = HashSet::new();
    for _ in 0..BATCH {
        let claim_time = now();
        let Some(notification) = claim_next(db, claim_time, &attempted_ids)? else {
            break;
        };
        attempted_ids.insert(notification.id.clone());
        let lock = codex_wake::pr_ci_runtime::try_native_wake_lock(db, &notification.id);
        let Ok(Some(_lock)) = lock else {
            release_before_send_at(
                db,
                &notification.id,
                claim_time.saturating_add(BEFORE_SEND_RETRY_MS),
            )?;
            attempted += 1;
            continue;
        };
        let intent = match codex_wake::pr_ci_runtime::begin_native_wake_intent(
            db,
            &notification.thread,
            &notification.id,
            codex_wake::pr_ci_runtime::NativeWakeOrigin::Pr {
                id: notification.id.clone(),
            },
            claim_time.saturating_add(codex_wake::pr_ci_runtime::NATIVE_WAKE_INTENT_LEASE_MS),
        ) {
            Ok(token) => token,
            Err(error) => {
                if codex_wake::pr_ci_runtime::native_wake_intent_exists(&error) {
                    mark_uncertain(db, &notification.id)?;
                } else {
                    release_before_send_at(
                        db,
                        &notification.id,
                        now().saturating_add(BEFORE_SEND_RETRY_MS),
                    )?;
                }
                attempted += 1;
                continue;
            }
        };
        let message = format!(
            "Automatic GitHub PR notification: {}#{} {}. Review: https://github.com/{}/pull/{}",
            notification.repo,
            notification.pr,
            notification.event,
            notification.repo,
            notification.pr,
        );
        match queue(&notification.thread, &message, &notification.id, true) {
            Ok((state, reason)) if state == "queued" => {
                let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
                if let Some(reason @ "native_queue_resume_warning") = reason.as_deref() {
                    codex_wake::pr_ci_runtime::record_native_wake_recovery(
                        &tx,
                        &notification.thread,
                        reason,
                        &notification.id,
                    )?;
                }
                ensure!(
                    mark_queued(&tx, &notification.id)?,
                    "Lost notification claim after queue acceptance"
                );
                codex_wake::pr_ci_runtime::finish_native_wake_intent(
                    &tx,
                    &notification.thread,
                    &intent,
                )?;
                tx.commit()?;
            }
            Err(error) if crate::execution::before_send_retry_reason(&error).is_some() => {
                let retry_after = now().saturating_add(BEFORE_SEND_RETRY_MS);
                let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
                ensure!(
                    release_before_send_at(&tx, &notification.id, retry_after)?,
                    "Lost notification claim before send"
                );
                codex_wake::pr_ci_runtime::finish_native_wake_intent(
                    &tx,
                    &notification.thread,
                    &intent,
                )?;
                tx.commit()?;
            }
            _ => {
                ensure!(
                    mark_uncertain(db, &notification.id)?,
                    "Lost notification claim with uncertain send outcome"
                );
            }
        }
        attempted += 1;
    }
    Ok(attempted)
}

// A journal identity is usable only when every case variant agrees on both
// the event and its parsed provider timestamp. Missing or conflicting evidence
// is deliberately left ambiguous.
fn journal_event_time(
    db: &Connection,
    notification: &Notification,
    key: &str,
    source: &Value,
) -> Result<Option<(i64, String)>> {
    let mut statement = db.prepare(
        "SELECT event,event_at_sec,event_at,source FROM automatic_pr_event_journal
         WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND event_key=?4
         UNION ALL
         SELECT event,event_at_sec,event_at,source FROM automatic_pr_notifications
         WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND event_key=?4
           AND event_at_sec IS NOT NULL AND event_at IS NOT NULL",
    )?;
    let mut rows = statement.query(params![
        notification.kind,
        notification.repo,
        notification.pr,
        key
    ])?;
    let mut found: Option<(i64, String)> = None;
    while let Some(row) = rows.next()? {
        let event: String = row.get(0)?;
        let second: i64 = row.get(1)?;
        let at: String = row.get(2)?;
        let saved_source: String = row.get(3)?;
        if event != notification.event
            || timestamp_second(db, &at).ok() != Some(second)
            || serde_json::from_str::<Value>(&saved_source).ok().as_ref() != Some(source)
            || found
                .as_ref()
                .is_some_and(|(previous, _)| *previous != second)
        {
            return Ok(None);
        }
        found = Some((second, at));
    }
    Ok(found)
}

fn distinct_journal_events(
    db: &Connection,
    notification: &Notification,
    other_key: &str,
    other_source: &str,
) -> Result<bool> {
    if notification.kind != "pull_request"
        || !matches!(notification.event.as_str(), "closed" | "merged")
    {
        return Ok(false);
    }
    let Ok(other_source) = serde_json::from_str::<Value>(other_source) else {
        return Ok(false);
    };
    let current = journal_event_time(
        db,
        notification,
        &notification.event_key,
        &notification.source,
    )?;
    let other = journal_event_time(db, notification, other_key, &other_source)?;
    Ok(matches!((current,other),(Some((a,_)),Some((b,_))) if a != b))
}

fn possible_incomplete_key_conflict(db: &Connection, notification: &Notification) -> Result<bool> {
    let mut statement = db.prepare(
        "SELECT event_key,source FROM automatic_pr_notifications WHERE kind=?1
         AND repo=?2 COLLATE NOCASE AND pr=?3 AND thread=?4 AND event=?5
         AND id!=?6 AND event_key!=?7
         AND (event_key LIKE 'github-poll-v1:%' OR ?7 LIKE 'github-poll-v1:%')
         AND (state!='pending' OR rowid <
             (SELECT rowid FROM automatic_pr_notifications WHERE id=?6))",
    )?;
    let keys: Vec<(String, String)> = statement
        .query_map(
            params![
                notification.kind,
                notification.repo,
                notification.pr,
                notification.thread,
                notification.event,
                notification.id,
                notification.event_key
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    for (key, source) in keys {
        if !distinct_journal_events(db, notification, &key, &source)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn possible_historical_duplicate(db: &Connection, notification: &Notification) -> Result<bool> {
    if notification.kind == "review" {
        let review = &notification.source["review"];
        let Some(id) = review["id"].as_u64().filter(|id| *id > 0) else {
            return possible_incomplete_key_conflict(db, notification);
        };
        let Some(at) = review["submitted_at"].as_str() else {
            return possible_incomplete_key_conflict(db, notification);
        };
        let state = review["state"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(
            state.as_str(),
            "approved" | "changes_requested" | "commented"
        ) {
            return possible_incomplete_key_conflict(db, notification);
        }
        let id = id.to_string();
        let candidate_key = super::stable_source_key(
            "review",
            &notification.repo,
            &notification.pr,
            &notification.event,
            &state,
            &[&id, at],
        );
        let mut statement = db.prepare(
            "SELECT repo,event_key,source FROM automatic_pr_notifications
            WHERE kind='review' AND repo=?1 COLLATE NOCASE AND pr=?2 AND thread=?3
              AND event=?4 AND id!=?5 AND (state!='pending' OR rowid <
                 (SELECT rowid FROM automatic_pr_notifications WHERE id=?5))",
        )?;
        let rows = statement.query_map(
            params![
                notification.repo,
                notification.pr,
                notification.thread,
                notification.event,
                notification.id
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )?;
        for row in rows {
            let (repo, key, source) = row?;
            let old_value = serde_json::from_str::<Value>(&source).ok();
            let incomplete = old_value.as_ref().is_none_or(|value| {
                value["review"]["id"].as_u64().is_none_or(|id| id == 0)
                    || value["review"]["submitted_at"].as_str().is_none()
                    || value["review"]["state"].as_str().is_none_or(|state| {
                        !["approved", "changes_requested", "commented"]
                            .iter()
                            .any(|valid| state.eq_ignore_ascii_case(valid))
                    })
            });
            if key != notification.event_key
                && incomplete
                && (key.starts_with("github-poll-v1:")
                    || notification.event_key.starts_with("github-poll-v1:"))
            {
                return Ok(true);
            }
            let matches_source = old_value.as_ref().is_some_and(|value| {
                value["review"]["id"].as_u64() == Some(id.parse::<u64>().unwrap_or(0))
                    && value["review"]["submitted_at"].as_str() == Some(at)
                    && value["review"]["state"]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(&state))
            });
            if key != notification.event_key
                && (key
                    == super::stable_source_key(
                        "review",
                        &repo,
                        &notification.pr,
                        &notification.event,
                        &state,
                        &[&id, at],
                    )
                    || (matches_source && notification.event_key == candidate_key))
            {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if notification.kind != "pull_request" {
        return Ok(false);
    }
    if notification.event == "reopened" {
        return Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM automatic_pr_notifications AS old
             LEFT JOIN automatic_pr_lifecycle AS lifecycle
               ON old.repo=lifecycle.repo COLLATE NOCASE AND old.pr=lifecycle.pr
             WHERE old.repo=?1 COLLATE NOCASE AND old.pr=?2
               AND old.kind='pull_request' AND old.thread=?4 AND old.event='reopened'
               AND old.event_key!=?3
               AND ((old.event_key='reopened:' || CAST(substr(old.event_key,10) AS INTEGER)
                    AND CAST(substr(old.event_key,10) AS INTEGER)>0
                    AND (lifecycle.epoch IS NULL OR CAST(substr(old.event_key,10) AS INTEGER)<=lifecycle.epoch))
                 OR (?3='reopened:' || CAST(substr(?3,10) AS INTEGER)
                    AND CAST(substr(?3,10) AS INTEGER)>0
                    AND (lifecycle.epoch IS NULL OR CAST(substr(?3,10) AS INTEGER)<=lifecycle.epoch)))
               AND old.id!=?5 AND (old.state!='pending' OR old.rowid <
                    (SELECT rowid FROM automatic_pr_notifications WHERE id=?5)))",
            params![
                notification.repo,
                notification.pr,
                notification.event_key,
                notification.thread,
                notification.id
            ],
            |row| row.get(0),
        )?);
    }
    let journal_time = if matches!(notification.event.as_str(), "closed" | "merged") {
        journal_event_time(
            db,
            notification,
            &notification.event_key,
            &notification.source,
        )?
    } else {
        None
    };
    let (at, target) = match notification.event.as_str() {
        "closed" => (notification.source.pointer("/pull_request/closed_at"), None),
        "merged" => (notification.source.pointer("/pull_request/merged_at"), None),
        "synchronize" => (
            notification.source.pointer("/pull_request/updated_at"),
            notification.source.pointer("/pull_request/head/sha"),
        ),
        "base_changed" => (
            notification.source.pointer("/pull_request/updated_at"),
            notification.source.pointer("/pull_request/base/ref"),
        ),
        _ => return Ok(false),
    };
    let at = at
        .and_then(Value::as_str)
        .or_else(|| journal_time.as_ref().map(|(_, at)| at.as_str()));
    let target = target.and_then(Value::as_str);
    if at.is_none()
        || (matches!(notification.event.as_str(), "synchronize" | "base_changed")
            && target.is_none())
    {
        return possible_incomplete_key_conflict(db, notification);
    }
    let at = at.expect("event timestamp was checked above");
    let identity: Vec<&str> = std::iter::once(at).chain(target).collect();
    let candidate_legacy = super::stable_source_key(
        &notification.kind,
        &notification.repo,
        &notification.pr,
        &notification.event,
        "",
        &identity,
    );
    let rows: Vec<(String, String, String, String)> = {
        let mut statement = db.prepare(
            "SELECT repo,event_key,source,state FROM automatic_pr_notifications
             WHERE kind=?1 AND repo=?2 COLLATE NOCASE AND pr=?3 AND thread=?4
               AND event=?5 AND id!=?6 AND (state!='pending' OR rowid <
                 (SELECT rowid FROM automatic_pr_notifications WHERE id=?6))",
        )?;
        statement
            .query_map(
                params![
                    notification.kind,
                    notification.repo,
                    notification.pr,
                    notification.thread,
                    notification.event,
                    notification.id
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?
            .collect::<rusqlite::Result<_>>()?
    };
    for (old_repo, old_key, old_source, _state) in rows {
        if distinct_journal_events(db, notification, &old_key, &old_source)? {
            continue;
        }
        let expected = super::stable_source_key(
            &notification.kind,
            &old_repo,
            &notification.pr,
            &notification.event,
            "",
            &identity,
        );
        let old_value = serde_json::from_str::<Value>(&old_source).ok();
        let incomplete = old_value.as_ref().is_none_or(|value| {
            let old_at = match notification.event.as_str() {
                "closed" => value.pointer("/pull_request/closed_at"),
                "merged" => value.pointer("/pull_request/merged_at"),
                _ => value.pointer("/pull_request/updated_at"),
            }
            .and_then(Value::as_str);
            let old_target = match notification.event.as_str() {
                "synchronize" => value
                    .pointer("/pull_request/head/sha")
                    .and_then(Value::as_str),
                "base_changed" => value
                    .pointer("/pull_request/base/ref")
                    .and_then(Value::as_str),
                _ => Some("not-needed"),
            };
            old_at.is_none() || old_target.is_none()
        });
        if old_key != notification.event_key
            && incomplete
            && (old_key.starts_with("github-poll-v1:")
                || notification.event_key.starts_with("github-poll-v1:"))
        {
            return Ok(true);
        }
        let same_source = old_value.as_ref().is_some_and(|value| {
            let old_at = match notification.event.as_str() {
                "closed" => value.pointer("/pull_request/closed_at"),
                "merged" => value.pointer("/pull_request/merged_at"),
                _ => value.pointer("/pull_request/updated_at"),
            }
            .and_then(Value::as_str);
            let old_target = match notification.event.as_str() {
                "synchronize" => value.pointer("/pull_request/head/sha"),
                "base_changed" => value.pointer("/pull_request/base/ref"),
                _ => None,
            }
            .and_then(Value::as_str);
            old_at == Some(at) && old_target == target
        });
        if old_key != notification.event_key
            && (old_key == expected || (same_source && notification.event_key == candidate_legacy))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn claim_next(
    db: &Connection,
    now_ms: i64,
    excluded_ids: &HashSet<String>,
) -> Result<Option<Notification>> {
    initialize(db)?;
    let exclusion = if excluded_ids.is_empty() {
        String::new()
    } else {
        format!(
            " AND id NOT IN ({})",
            (2..=excluded_ids.len() + 1)
                .map(|index| format!("?{index}"))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    let sql = format!(
            "SELECT id,kind,repo,pr,thread,event,event_key,source FROM automatic_pr_notifications
             WHERE state='pending' AND available_at_ms<=?1{exclusion}
             ORDER BY MAX(available_at_ms,COALESCE(CAST(ROUND((julianday(created_at)-2440587.5)*86400000) AS INTEGER),0)),rowid LIMIT 1"
        );
    let mut values = Vec::with_capacity(excluded_ids.len() + 1);
    values.push(rusqlite::types::Value::Integer(now_ms));
    values.extend(
        excluded_ids
            .iter()
            .cloned()
            .map(rusqlite::types::Value::Text),
    );
    loop {
        let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
        for _ in 0..16 {
            let row = tx
                .query_row(&sql, rusqlite::params_from_iter(values.iter()), |row| {
                    let source: String = row.get(7)?;
                    Ok(Notification {
                        id: row.get(0)?,
                        kind: row.get(1)?,
                        repo: row.get(2)?,
                        pr: row.get(3)?,
                        thread: row.get(4)?,
                        event: row.get(5)?,
                        event_key: row.get(6)?,
                        source: serde_json::from_str(&source).map_err(|error| {
                            rusqlite::Error::FromSqlConversionFailure(
                                7,
                                rusqlite::types::Type::Text,
                                Box::new(error),
                            )
                        })?,
                        state: "sending".into(),
                    })
                })
                .optional()?;
            let Some(notification) = row else {
                tx.commit()?;
                return Ok(None);
            };
            if possible_historical_duplicate(&tx, &notification)? {
                let changed = tx.execute(
                    "UPDATE automatic_pr_notifications SET state='needs_attention'
             WHERE id=?1 AND state='pending'",
                    [&notification.id],
                )?;
                ensure!(changed == 1, "Could not retain ambiguous PR notification");
                continue;
            }
            let changed = tx.execute(
                "UPDATE automatic_pr_notifications SET state='sending'
         WHERE id=?1 AND state='pending'",
                [&notification.id],
            )?;
            ensure!(changed == 1, "Could not claim pending PR notification");
            tx.commit()?;
            return Ok(Some(notification));
        }
        // Bound each writer transaction while continuing to the next eligible row.
        tx.commit()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal_row(db: &Connection, event: &str, key: &str, at: &str, source: &str) {
        initialize(db).unwrap();
        let second = timestamp_second(db, at).unwrap();
        db.execute(
            "INSERT INTO automatic_pr_event_journal
             (kind,repo,pr,event,event_key,event_at_sec,event_at,source)
             VALUES('pull_request','owner/repo','7',?1,?2,?3,?4,?5)",
            params![event, key, second, at, source],
        )
        .unwrap();
    }

    fn listener(db: &Connection, thread: &str, registered_at_sec: i64) {
        db.execute(
            "INSERT INTO automatic_pr_notification_listeners
             (kind,repo,pr,thread,registered_at_sec)
             VALUES('pull_request','owner/repo','7',?1,?2)",
            params![thread, registered_at_sec],
        )
        .unwrap();
    }

    #[test]
    fn polling_webhook_equivalence_survives_journal_collection() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let event_at = "2025-01-02T00:00:00Z";
        let second = timestamp_second(&db, event_at).unwrap();
        listener(&db, "11111111-1111-4111-8111-111111111111", second - 10);
        let poll_source = json!({
            "action":"synchronize",
            "number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":event_at,"head":{"sha":"abc"}},
            "_wake_change_origin":"poll",
            "_wake_change_lower_sec":second - 10
        });
        assert_eq!(
            record_change_in(
                &db,
                "owner/repo",
                "7",
                "synchronize",
                event_at,
                "poll-key",
                &poll_source,
                false,
                false,
                Some(second - 10),
            )
            .unwrap(),
            1
        );
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 1);
        assert_eq!(
            db.query_row("SELECT count(*) FROM automatic_pr_event_journal", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );

        let webhook_source = json!({
            "action":"synchronize",
            "number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":event_at,"head":{"sha":"abc"}},
            "_wake_change_origin":"webhook"
        });
        assert_eq!(
            record_change_in(
                &db,
                "owner/repo",
                "7",
                "synchronize",
                event_at,
                "webhook-key",
                &webhook_source,
                true,
                false,
                Some(second),
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM automatic_pr_notifications", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM automatic_pr_event_journal WHERE event='pending_synchronize'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn retention_prunes_only_fully_durable_events_and_keeps_delivery_state() {
        let db = Connection::open_in_memory().unwrap();
        let at = "2025-01-01T00:00:00Z";
        let second = timestamp_second(&db, at).unwrap();
        let source =
            r#"{"pull_request":{"updated_at":"2025-01-01T00:00:00Z","head":{"sha":"abc"}}}"#;
        journal_row(&db, "synchronize", "event-1", at, source);
        for (thread, state) in [
            ("thread-pending", "pending"),
            ("thread-sending", "sending"),
            ("thread-queued", "queued"),
            ("thread-uncertain", "needs_attention"),
        ] {
            listener(&db, thread, second);
            db.execute(
                "INSERT INTO automatic_pr_notifications
                 (id,kind,repo,pr,thread,event,event_key,source,state,event_at_sec,event_at)
                 VALUES(?1,'pull_request','owner/repo','7',?2,'synchronize',
                        'event-1',?3,?4,?5,?6)",
                params![thread, thread, source, state, second, at],
            )
            .unwrap();
        }
        listener(&db, "registered-after-event", second + 1);
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 1);
        assert_eq!(
            db.query_row("SELECT count(*) FROM automatic_pr_event_journal", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        let states: Vec<String> = db
            .prepare("SELECT state FROM automatic_pr_notifications ORDER BY state")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            states,
            vec!["needs_attention", "pending", "queued", "sending"]
        );
        assert_eq!(db.query_row("SELECT count(*) FROM automatic_pr_notifications WHERE source=?1 AND event_at_sec=?2 AND event_at=?3",params![source,second,at],|r|r.get::<_,i64>(0)).unwrap(),4);
    }

    #[test]
    fn retention_keeps_incomplete_boundary_pending_and_candidate_evidence() {
        let db = Connection::open_in_memory().unwrap();
        let at = "2025-01-01T00:00:00Z";
        let second = timestamp_second(&db, at).unwrap();
        let source =
            r#"{"pull_request":{"updated_at":"2025-01-01T00:00:00Z","head":{"sha":"abc"}}}"#;
        journal_row(&db, "synchronize", "event-missing", at, source);
        listener(&db, "thread-a", second);
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 0);
        db.execute(
            "INSERT INTO automatic_pr_event_journal
            (kind,repo,pr,event,event_key,event_at_sec,event_at,source)
            VALUES('pull_request','owner/repo','7','pending_synchronize','pending-1',?1,?2,?3)",
            params![second, at, source],
        )
        .unwrap();
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 0);
        assert_eq!(
            db.query_row("SELECT count(*) FROM automatic_pr_event_journal", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        crate::pr_observation::initialize(&db).unwrap();
        db.execute(
            "INSERT INTO pr_hook_candidates
            (tool_name,number,url,invocation_key,state,created_at_ms,updated_at_ms)
            VALUES('tool',7,'https://github.com/owner/repo/pull/7','candidate','verified',0,0)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,state,event_at_sec,event_at)
            VALUES('notification','pull_request','owner/repo','7','thread-a','synchronize',
                   'event-missing',?1,'pending',?2,?3)",
            params![source, second, at],
        )
        .unwrap();
        note_event_journal_notification_insert(
            &db,
            ("pull_request", "owner/repo", "7"),
            "synchronize",
            "event-missing",
            source,
            second,
            at,
        )
        .unwrap();
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 1);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM pr_hook_candidates WHERE consumed_at_ms IS NULL",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        db.execute("UPDATE pr_hook_candidates SET consumed_at_ms=1", [])
            .unwrap();
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 0);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM automatic_pr_event_journal WHERE event='pending_synchronize'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn unregistered_event_remains_replayable_after_arbitrary_delay() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let at = "2025-01-02T00:00:00Z";
        let second = timestamp_second(&db, at).unwrap();
        let boundary = timestamp_second(&db, "2025-01-01T00:00:00Z").unwrap();
        let source = r#"{"pull_request":{"updated_at":"2025-01-02T00:00:00Z"}}"#;
        journal_row(&db, "closed", "late-event", at, source);

        assert_eq!(retain_event_journal(&db, i64::MAX).unwrap(), 0);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM automatic_pr_event_journal WHERE event_key='late-event'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1,
            "without a listener, the journal is the only replay source",
        );

        let thread = "11111111-1111-4111-8111-111111111111";
        register_in_since(&db, "pull_request", "owner/repo", "7", thread, boundary).unwrap();
        let replayed: (String, i64, String) = db
            .query_row(
                "SELECT event,event_at_sec,source FROM automatic_pr_notifications
                 WHERE thread=?1 AND event_key='late-event'",
                [thread],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(replayed, ("closed".into(), second, source.into()));
    }

    #[test]
    fn retention_fails_closed_for_active_pre_observations() {
        let db = Connection::open_in_memory().unwrap();
        let at = "2025-01-01T00:00:00Z";
        let second = timestamp_second(&db, at).unwrap();
        let source =
            r#"{"pull_request":{"updated_at":"2025-01-01T00:00:00Z","head":{"sha":"abc"}}}"#;
        journal_row(&db, "synchronize", "event-1", at, source);
        listener(&db, "thread-a", second);
        db.execute(
            "INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,event_at_sec,event_at)
            VALUES('notification','pull_request','owner/repo','7','thread-a','synchronize',
                   'event-1',?1,?2,?3)",
            params![source, second, at],
        )
        .unwrap();
        crate::pr_observation::initialize(&db).unwrap();
        db.execute(
            "INSERT INTO pr_hook_pre_observations
            (observed_at_ms,expires_at_ms,state) VALUES(0,100,'pending')",
            [],
        )
        .unwrap();
        assert_eq!(retain_event_journal(&db, 99).unwrap(), 0);
        assert_eq!(retain_event_journal(&db, 100).unwrap(), 1);
    }

    #[test]
    fn journal_collection_processes_all_batches_and_preserves_unconfirmed_rows() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let at = "2025-01-01T00:00:00Z";
        let second = timestamp_second(&db, at).unwrap();
        let source = r#"{"pull_request":{"updated_at":"2025-01-01T00:00:00Z"}}"#;
        listener(&db, "thread-a", second);
        let total = JOURNAL_GC_BATCH_SIZE * 2 + 44;
        for index in 0..total {
            let key = format!("event-{index:04}");
            db.execute(
                "INSERT INTO automatic_pr_event_journal
                 (kind,repo,pr,event,event_key,event_at_sec,event_at,source)
                 VALUES('pull_request','owner/repo','7','closed',?1,?2,?3,?4)",
                params![key, second, at, source],
            )
            .unwrap();
            if index != 0 {
                db.execute(
                    "INSERT INTO automatic_pr_notifications
                     (id,kind,repo,pr,thread,event,event_key,source,event_at_sec,event_at)
                     VALUES(?1,'pull_request','owner/repo','7','thread-a','closed',?2,?3,?4,?5)",
                    params![format!("notification-{index}"), key, source, second, at],
                )
                .unwrap();
            }
        }
        let first_batch = retain_event_journal(&db, 0).unwrap();
        assert!(first_batch <= JOURNAL_GC_BATCH_SIZE);
        assert!(first_batch < total - 1, "collection is bounded per call");
        let mut deleted = first_batch;
        let mut batches = 1;
        while event_journal_gc_has_more(&db, 0).unwrap() {
            deleted += retain_event_journal(&db, 0).unwrap();
            batches += 1;
        }
        assert_eq!(deleted, total - 1);
        assert_eq!(batches, 3);
        assert_eq!(
            db.query_row("SELECT count(*) FROM automatic_pr_event_journal", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        let cursor_before_idle: (i64, i64) = db
            .query_row(
                "SELECT last_rowid,cycle_max_rowid FROM automatic_pr_event_journal_gc_state WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(!event_journal_gc_has_more(&db, 0).unwrap());
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 0);
        let cursor_after_idle: (i64, i64) = db
            .query_row(
                "SELECT last_rowid,cycle_max_rowid FROM automatic_pr_event_journal_gc_state WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(cursor_after_idle, cursor_before_idle);

        assert_eq!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "closed",
                at,
                "event-0000",
                &serde_json::json!({"pull_request":{"updated_at":at}}),
            )
            .unwrap()
            .len(),
            1
        );
        assert!(event_journal_gc_has_more(&db, 0).unwrap());
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 1);
        assert!(!event_journal_gc_has_more(&db, 0).unwrap());
        assert_eq!(
            db.query_row("SELECT count(*) FROM automatic_pr_event_journal", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn legacy_delivery_without_event_time_is_not_backfilled_or_collected() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let at = "2025-01-01T00:00:00Z";
        let second = timestamp_second(&db, at).unwrap();
        let source = r#"{"pull_request":{"updated_at":"2025-01-01T00:00:00Z"}}"#;
        journal_row(&db, "synchronize", "legacy-event", at, source);
        listener(&db, "thread-a", second);
        db.execute(
            "INSERT INTO automatic_pr_notifications
             (id,kind,repo,pr,thread,event,event_key,source)
             VALUES('legacy','pull_request','owner/repo','7','thread-a','synchronize','legacy-event',?1)",
            [source],
        ).unwrap();
        initialize(&db).unwrap();
        initialize(&db).unwrap();
        let saved_time: Option<i64> = db
            .query_row(
                "SELECT event_at_sec FROM automatic_pr_notifications WHERE id='legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(saved_time, None);
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 0);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM automatic_pr_event_journal WHERE event_key='legacy-event'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn late_candidate_replays_event_after_journal_collection() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let event_at = "2025-01-02T00:00:00Z";
        let event_second = timestamp_second(&db, event_at).unwrap();
        let creation_second = timestamp_second(&db, "2025-01-01T00:00:00Z").unwrap();
        let source = json!({
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":event_at,"closed_at":event_at}
        });
        let event_key = super::super::stable_source_key(
            "pull_request",
            "owner/repo",
            "7",
            "closed",
            "",
            &[event_at],
        );
        listener(&db, "old-listener", creation_second);
        assert_eq!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "closed",
                event_at,
                &event_key,
                &source
            )
            .unwrap()
            .len(),
            1
        );
        let before_gc: (Option<i64>,Option<String>) = db.query_row(
            "SELECT event_at_sec,event_at FROM automatic_pr_notifications WHERE thread='old-listener' AND event_key=?1",
            [&event_key],
            |r| Ok((r.get(0)?,r.get(1)?)),
        ).unwrap();
        assert_eq!(before_gc, (Some(event_second), Some(event_at.to_owned())));
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 1);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM automatic_pr_event_journal WHERE event_key=?1",
                [&event_key],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );

        crate::pr_observation::initialize(&db).unwrap();
        db.execute(
            "INSERT INTO pr_hook_candidates
             (tool_name,number,url,invocation_key,state,created_at_ms,updated_at_ms)
             VALUES('tool',7,'https://github.com/owner/repo/pull/7','late-candidate','verified',10,10)",
            [],
        ).unwrap();
        register_in_since(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "22222222-2222-4222-8222-222222222222",
            creation_second,
        )
        .unwrap();
        let replayed: (String, i64, String, String) = db
            .query_row(
                "SELECT event,event_at_sec,event_at,source FROM automatic_pr_notifications
             WHERE thread='22222222-2222-4222-8222-222222222222' AND event_key=?1",
                [&event_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(replayed.0, "closed");
        assert_eq!(replayed.1, event_second);
        assert_eq!(replayed.2, event_at);
        assert_eq!(serde_json::from_str::<Value>(&replayed.3).unwrap(), source);
    }

    #[test]
    fn late_candidate_replays_timestamped_webhook_with_original_key() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let at = "2025-01-02T00:00:00Z";
        let boundary = timestamp_second(&db, "2025-01-01T00:00:00Z").unwrap();
        listener(&db, "existing-listener", boundary);
        let source = json!({
            "action":"synchronize",
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":at,"head":{"sha":"new-head"}}
        });
        assert_eq!(
            accept_authenticated_webhook_with_delivery_id(
                &db,
                "pull_request",
                "delivery-7",
                &source
            )
            .unwrap(),
            1
        );
        let (key, saved_source): (String, String) = db
            .query_row(
                "SELECT event_key,source FROM automatic_pr_notifications
                 WHERE thread='existing-listener' AND event='synchronize'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(retain_event_journal(&db, 0).unwrap(), 1);

        register_in_since(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "33333333-3333-4333-8333-333333333333",
            boundary,
        )
        .unwrap();
        let replayed: (String, String, String) = db
            .query_row(
                "SELECT state,event_key,source FROM automatic_pr_notifications
                 WHERE thread='33333333-3333-4333-8333-333333333333' AND event='synchronize'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(replayed, ("pending".into(), key, saved_source));
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM automatic_pr_notifications
                 WHERE thread='33333333-3333-4333-8333-333333333333' AND state='needs_attention'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn timeline_close_reopen_close_dispatches_both_distinct_closes_once() {
        let mut db = Connection::open_in_memory().unwrap();
        super::super::initialize(&db).unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register_in_since(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            thread,
            timestamp_second(&db, "2099-01-01T00:00:00Z").unwrap(),
        )
        .unwrap();
        let event = |id: i64, kind: &'static str, at: &str| super::super::TimelineLifecycleEvent {
            event: kind,
            event_at: at.into(),
            event_id: id.to_string(),
            source: json!({"id":id,"event":kind,"created_at":at}),
        };
        let c2 = "2099-01-01T00:00:30Z";
        let batch = super::super::TimelineLifecycleBatch {
            events: vec![
                event(1, "closed", "2099-01-01T00:00:10Z"),
                event(2, "reopened", "2099-01-01T00:00:20Z"),
                event(3, "closed", c2),
            ],
            pages: Vec::new(),
            snapshot: json!({"number":7,"state":"closed","merged":false,"closed_at":c2}),
            canonical_generation: None,
            canonical_current: true,
            updated_at: c2.into(),
            route: "timeline/test-distinct".into(),
            calls: 1,
            pending_reopen_watermark: 0,
        };
        super::super::apply_timeline_lifecycle_events(&db, "owner/repo", "7", &batch, 1).unwrap();
        super::super::apply_timeline_lifecycle_events(&db, "owner/repo", "7", &batch, 2).unwrap();
        let mut sent = Vec::new();
        let attempted = dispatch_with_clock(
            &mut db,
            |_, message, id, _| {
                sent.push((message.to_owned(), id.to_owned()));
                Ok(("queued".into(), None))
            },
            || i64::MAX - 1_000_000,
        )
        .unwrap();
        assert_eq!(attempted, 3);
        assert_eq!(
            sent.iter()
                .filter(|(message, _)| message.contains(" closed."))
                .count(),
            2
        );
        assert_eq!(
            sent.iter()
                .filter(|(message, _)| message.contains(" reopened."))
                .count(),
            1
        );
        assert!(needs_attention(&db).unwrap().is_empty());
        assert_eq!(
            dispatch_with_clock(
                &mut db,
                |_, _, _, _| panic!("unexpected replay"),
                || i64::MAX - 1_000_000
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn distinct_closes_with_mixed_sources_are_claimed_in_both_orders() {
        for timeline_first in [true, false] {
            let db = Connection::open_in_memory().unwrap();
            let first_at = "2099-01-01T00:00:10Z";
            let second_at = "2099-01-01T00:00:30Z";
            register_in_since(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "11111111-1111-4111-8111-111111111111",
                timestamp_second(&db, first_at).unwrap(),
            )
            .unwrap();
            for (index, at) in [first_at, second_at].iter().enumerate() {
                let source = if (index == 0) == timeline_first {
                    json!({"id": index + 1, "event":"closed", "created_at":at})
                } else {
                    json!({"action":"closed", "pull_request":{"number":7,"closed_at":at}})
                };
                record_event(
                    &db,
                    "pull_request",
                    "owner/repo",
                    "7",
                    "closed",
                    at,
                    &format!("github-poll-v1:{index}"),
                    &source,
                )
                .unwrap();
            }
            let first = claim_next(&db, i64::MAX, &HashSet::new()).unwrap().unwrap();
            assert!(mark_queued(&db, &first.id).unwrap());
            let second = claim_next(&db, i64::MAX, &HashSet::new()).unwrap().unwrap();
            assert_ne!(first.id, second.id);
            assert!(mark_queued(&db, &second.id).unwrap());
            assert!(needs_attention(&db).unwrap().is_empty());
            assert!(
                claim_next(&db, i64::MAX, &HashSet::new())
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn equal_second_journal_closes_remain_uncertain() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        let at = "2099-01-01T00:00:20Z";
        register_in_since(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            thread,
            timestamp_second(&db, at).unwrap(),
        )
        .unwrap();
        let first = json!({"id":1,"event":"closed","created_at":at});
        let second = json!({"id":2,"event":"closed","created_at":at});
        record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "closed",
            at,
            "github-poll-v1:first",
            &first,
        )
        .unwrap();
        record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "closed",
            at,
            "github-poll-v1:second",
            &second,
        )
        .unwrap();
        let first = claim_next(&db, i64::MAX, &HashSet::new()).unwrap().unwrap();
        assert!(mark_queued(&db, &first.id).unwrap());
        assert!(
            claim_next(&db, i64::MAX, &HashSet::new())
                .unwrap()
                .is_none()
        );
        assert_eq!(needs_attention(&db).unwrap().len(), 1);
    }

    // Schema from 17f68ae^, before the event journal existed.
    fn pre_journal_notifications(db: &Connection) {
        db.execute_batch(
            "CREATE TABLE automatic_pr_notifications (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL CHECK(kind IN ('pull_request','review')),
                repo TEXT NOT NULL, pr TEXT NOT NULL, thread TEXT NOT NULL,
                event TEXT NOT NULL, event_key TEXT NOT NULL, source TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'pending'
                    CHECK(state IN ('pending','sending','queued','needs_attention')),
                available_at_ms INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(kind,repo,pr,thread,event_key));",
        )
        .unwrap();
    }

    #[test]
    fn historical_backfill_uses_existing_earlier_listener_boundary() {
        let db = Connection::open_in_memory().unwrap();
        pre_journal_notifications(&db);
        let thread = "22222222-2222-4222-8222-222222222222";
        let event_at = "2099-01-01T00:00:20Z";
        let second = timestamp_second(&db, event_at).unwrap();
        register_in_since(&db, "pull_request", "owner/repo", "7", thread, second - 10).unwrap();
        let source = json!({"action":"synchronize","number":7,
            "repository":{"full_name":"Owner/Repo"},"pull_request":{"number":7,
            "updated_at":event_at,"head":{"sha":"b".repeat(40)}}});
        db.execute(
            "INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,state)
            VALUES('old','pull_request','Owner/Repo','7',?1,'synchronize',?2,?3,'queued')",
            params![
                "11111111-1111-4111-8111-111111111111",
                "github-poll-v1:3e2ec3ae29e97517cef87acca2b48ff2b3e0f6505755d5020148d957d83846ef",
                source.to_string()
            ],
        )
        .unwrap();
        for _ in 0..2 {
            register_in_since(&db, "pull_request", "owner/repo", "7", thread, second + 10).unwrap();
        }
        let (boundary,count): (i64,i64) = db.query_row(
            "SELECT registered_at_sec,(SELECT count(*) FROM automatic_pr_notifications WHERE thread=?1 AND state='pending')
             FROM automatic_pr_notification_listeners WHERE thread=?1",[thread],
            |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
        assert_eq!((boundary, count), (second - 10, 1));
    }

    #[test]
    fn historical_review_replays_once_without_a_rest_response() {
        let db = Connection::open_in_memory().unwrap();
        pre_journal_notifications(&db);
        let at = "2099-01-01T00:00:20Z";
        let source = json!({"action":"submitted","pull_request":{"number":7},
            "repository":{"full_name":"Owner/Repo"},
            "review":{"id":42,"state":"approved","submitted_at":at}});
        let key = "github-poll-v1:65ee56249b630070b5ce0c9c0a502b075cc031616843edf717c0655e5f7adafe";
        db.execute(
            "INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,state)
            VALUES('old','review','Owner/Repo','7',?1,'approved',?2,?3,'queued')",
            params![
                "11111111-1111-4111-8111-111111111111",
                key,
                source.to_string()
            ],
        )
        .unwrap();
        let thread = "22222222-2222-4222-8222-222222222222";
        for _ in 0..2 {
            register_in_since(
                &db,
                "review",
                "owner/repo",
                "7",
                thread,
                timestamp_second(&db, at).unwrap() - 1,
            )
            .unwrap();
        }
        let (old,journal,new): (String,i64,i64) = db.query_row(
            "SELECT (SELECT state FROM automatic_pr_notifications WHERE id='old'),
                    (SELECT count(*) FROM automatic_pr_event_journal WHERE kind='review' AND event_key=?1),
                    (SELECT count(*) FROM automatic_pr_notifications WHERE thread=?2 AND state='pending' AND event_key=?1)",
            params![key,thread],|row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).unwrap();
        assert_eq!((old, journal, new), ("queued".to_owned(), 1, 1));
    }

    #[test]
    fn invalid_historical_review_is_retained_as_attention() {
        let db = Connection::open_in_memory().unwrap();
        pre_journal_notifications(&db);
        let source = json!({"action":"submitted","pull_request":{"number":7},
            "repository":{"full_name":"Owner/Repo"},
            "review":{"id":0,"state":"approved","submitted_at":"2099-01-01T00:00:20Z"}});
        db.execute(
            "INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,state)
            VALUES('old','review','Owner/Repo','7',?1,'approved','unknown-key',?2,'queued')",
            params!["11111111-1111-4111-8111-111111111111", source.to_string()],
        )
        .unwrap();
        let thread = "22222222-2222-4222-8222-222222222222";
        register_in_since(&db, "review", "owner/repo", "7", thread, 0).unwrap();
        let (state,journal): (String,i64) = db.query_row(
            "SELECT state,(SELECT count(*) FROM automatic_pr_event_journal) FROM automatic_pr_notifications WHERE thread=?1",
            [thread],|row| Ok((row.get(0)?,row.get(1)?))).unwrap();
        assert_eq!((state, journal), ("needs_attention".to_owned(), 0));
    }

    #[test]
    fn historical_unverifiable_sources_remain_visible_without_replay() {
        let at = "2099-01-01T00:00:20Z";
        let sources = [
            json!({"action":"synchronize","pull_request":{"number":7}}),
            json!({"action":"synchronize","number":7,"repository":{"full_name":"other/repo"},
                "pull_request":{"number":7,"updated_at":at,"head":{"sha":"b".repeat(40)}}}),
        ];
        for source in sources {
            let db = Connection::open_in_memory().unwrap();
            pre_journal_notifications(&db);
            let source = source.to_string();
            db.execute("INSERT INTO automatic_pr_notifications
                (id,kind,repo,pr,thread,event,event_key,source,state)
                VALUES('old','pull_request','Owner/Repo','7',?1,'synchronize','unknown-key',?2,'needs_attention')",
                params!["11111111-1111-4111-8111-111111111111",source]).unwrap();
            let thread = "22222222-2222-4222-8222-222222222222";
            register_in_since(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                thread,
                timestamp_second(&db, at).unwrap() + 10,
            )
            .unwrap();
            let old: (String, String) = db
                .query_row(
                    "SELECT state,source FROM automatic_pr_notifications WHERE id='old'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(old, ("needs_attention".to_owned(), source));
            let (journal, late): (i64, String) = db
                .query_row(
                    "SELECT (SELECT count(*) FROM automatic_pr_event_journal),state
                 FROM automatic_pr_notifications WHERE thread=?1",
                    [thread],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!((journal, late), (0, "needs_attention".to_owned()));
            assert!(
                claim_next(&db, i64::MAX, &HashSet::new())
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn backfill_preserves_distinct_historical_heads_in_the_same_second() {
        let db = Connection::open_in_memory().unwrap();
        pre_journal_notifications(&db);
        let at = "2099-01-01T00:00:20Z";
        for (id, head, key) in [
            (
                "old-b",
                "b",
                "github-poll-v1:3e2ec3ae29e97517cef87acca2b48ff2b3e0f6505755d5020148d957d83846ef",
            ),
            (
                "old-c",
                "c",
                "github-poll-v1:13bf4761de8d6e5711c952dba8a346066a1648555e7ca36305132c6a7bd22186",
            ),
        ] {
            let source = json!({"action":"synchronize","number":7,
                "repository":{"full_name":"Owner/Repo"},
                "pull_request":{"number":7,"updated_at":at,"head":{"sha":head.repeat(40)}}});
            db.execute(
                "INSERT INTO automatic_pr_notifications
                (id,kind,repo,pr,thread,event,event_key,source,state)
                VALUES(?1,'pull_request','Owner/Repo','7',?2,'synchronize',?3,?4,'queued')",
                params![
                    id,
                    "11111111-1111-4111-8111-111111111111",
                    key,
                    source.to_string()
                ],
            )
            .unwrap();
        }
        register_in_since(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "22222222-2222-4222-8222-222222222222",
            timestamp_second(&db, at).unwrap(),
        )
        .unwrap();
        let (journal, pending): (i64, i64) = db
            .query_row(
                "SELECT (SELECT count(*) FROM automatic_pr_event_journal),
                    (SELECT count(*) FROM automatic_pr_notifications WHERE state='pending')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((journal, pending), (2, 2));
    }

    #[test]
    fn ambiguous_historical_case_aliases_are_visible_to_late_listener() {
        let db = Connection::open_in_memory().unwrap();
        pre_journal_notifications(&db);
        let at = "2099-01-01T00:00:20Z";
        for (id, repo, key) in [
            (
                "upper",
                "Owner/Repo",
                "github-poll-v1:3e2ec3ae29e97517cef87acca2b48ff2b3e0f6505755d5020148d957d83846ef",
            ),
            (
                "lower",
                "owner/repo",
                "github-poll-v1:197290511767b98f87a5f44345105335bb6c71b2e1f44a02711a2ae673460093",
            ),
        ] {
            let source = json!({"action":"synchronize","number":7,
                "repository":{"full_name":repo},"pull_request":{"number":7,
                    "updated_at":at,"head":{"sha":"b".repeat(40)}}});
            db.execute(
                "INSERT INTO automatic_pr_notifications
                (id,kind,repo,pr,thread,event,event_key,source,state)
                VALUES(?1,'pull_request',?2,'7',?3,'synchronize',?4,?5,'queued')",
                params![
                    id,
                    repo,
                    "11111111-1111-4111-8111-111111111111",
                    key,
                    source.to_string()
                ],
            )
            .unwrap();
        }
        let thread = "22222222-2222-4222-8222-222222222222";
        for _ in 0..2 {
            register_in_since(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                thread,
                timestamp_second(&db, at).unwrap(),
            )
            .unwrap();
        }
        let (journal,attention,pending): (i64,i64,i64) = db.query_row(
            "SELECT (SELECT count(*) FROM automatic_pr_event_journal),
             (SELECT count(*) FROM automatic_pr_notifications WHERE thread=?1 AND state='needs_attention'),
             (SELECT count(*) FROM automatic_pr_notifications WHERE thread=?1 AND state='pending')",
             [thread],|row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).unwrap();
        assert_eq!((journal, attention, pending), (0, 2, 0));
    }

    #[test]
    fn existing_journal_event_still_replays_normally_to_another_listener() {
        let db = Connection::open_in_memory().unwrap();
        let at = "2099-01-01T00:00:20Z";
        let boundary = timestamp_second(&db, at).unwrap();
        let first = "11111111-1111-4111-8111-111111111111";
        let second = "22222222-2222-4222-8222-222222222222";
        register_in_since(&db, "pull_request", "owner/repo", "7", first, boundary).unwrap();
        let source = json!({"action":"synchronize","number":7,
            "repository":{"full_name":"owner/repo"},"pull_request":{"number":7,
            "updated_at":at,"head":{"sha":"b".repeat(40)}}});
        record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "synchronize",
            at,
            "current-event",
            &source,
        )
        .unwrap();
        register_in_since(&db, "pull_request", "owner/repo", "7", second, boundary).unwrap();
        let state: String = db
            .query_row(
                "SELECT state FROM automatic_pr_notifications WHERE thread=?1",
                [second],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "pending");
    }

    #[test]
    fn historical_backfill_failure_rolls_back_listener_registration() {
        let db = Connection::open_in_memory().unwrap();
        pre_journal_notifications(&db);
        initialize(&db).unwrap();
        let at = "2099-01-01T00:00:20Z";
        let source = json!({"action":"synchronize","number":7,
            "repository":{"full_name":"Owner/Repo"},
            "pull_request":{"number":7,"updated_at":at,"head":{"sha":"b".repeat(40)}}});
        db.execute(
            "INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,state)
            VALUES('old','pull_request','Owner/Repo','7',?1,'synchronize',?2,?3,'queued')",
            params![
                "11111111-1111-4111-8111-111111111111",
                "github-poll-v1:3e2ec3ae29e97517cef87acca2b48ff2b3e0f6505755d5020148d957d83846ef",
                source.to_string()
            ],
        )
        .unwrap();
        db.execute_batch(
            "CREATE TRIGGER reject_backfill BEFORE INSERT ON automatic_pr_event_journal
            BEGIN SELECT RAISE(ABORT,'fixture failure'); END;",
        )
        .unwrap();
        assert!(
            register_in_since(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "22222222-2222-4222-8222-222222222222",
                timestamp_second(&db, at).unwrap()
            )
            .is_err()
        );
        let (listeners, journal, state): (i64, i64, String) = db
            .query_row(
                "SELECT (SELECT count(*) FROM automatic_pr_notification_listeners),
                    (SELECT count(*) FROM automatic_pr_event_journal),
                    (SELECT state FROM automatic_pr_notifications WHERE id='old')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!((listeners, journal, state), (0, 0, "queued".to_owned()));
    }

    #[test]
    fn historical_mixed_case_close_never_claims_a_duplicate() {
        for prior_state in ["queued", "needs_attention", "sending"] {
            let db = Connection::open_in_memory().unwrap();
            pre_journal_notifications(&db);
            let thread = "11111111-1111-4111-8111-111111111111";
            let at = "2099-01-01T00:00:20Z";
            let old_key =
                "github-poll-v1:de6660a7969bc4790af100ce4495f301983b265d12862fb122515ef711434ee0";
            let new_key = super::super::stable_source_key(
                "pull_request",
                "owner/repo",
                "7",
                "closed",
                "",
                &[at],
            );
            assert_ne!(old_key, new_key);
            let source = json!({"action":"closed","number":7,"repository":{"full_name":"Owner/Repo"},
                "pull_request":{"number":7,"closed_at":at,"merged":false}});
            db.execute(
                "INSERT INTO automatic_pr_notifications
                 (id,kind,repo,pr,thread,event,event_key,source,state)
                 VALUES('old','pull_request','Owner/Repo','7',?1,'closed',?2,?3,?4)",
                params![thread, old_key, source.to_string(), prior_state],
            )
            .unwrap();
            register_in_since(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                thread,
                timestamp_second(&db, at).unwrap(),
            )
            .unwrap();
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "closed",
                at,
                &new_key,
                &source,
            )
            .unwrap();
            let expected_old_state = if prior_state == "sending" {
                // The original is accepted after the duplicate is recorded, before its claim.
                assert!(mark_queued(&db, "old").unwrap());
                "queued"
            } else {
                prior_state
            };
            assert!(
                claim_next(&db, i64::MAX, &HashSet::new())
                    .unwrap()
                    .is_none(),
                "a possible duplicate must not be claimed"
            );
            let old_state: String = db
                .query_row(
                    "SELECT state FROM automatic_pr_notifications WHERE id='old'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(old_state, expected_old_state);
            let new_state: String = db
                .query_row(
                    "SELECT state FROM automatic_pr_notifications WHERE event_key=?1 AND id!='old'",
                    [&new_key],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(new_state, "needs_attention");
        }
    }

    #[test]
    fn legacy_inserted_after_queued_canonical_close_is_not_claimed() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let at = "2099-01-01T00:00:20Z";
        let source = json!({"action":"closed","number":7,
            "repository":{"full_name":"Owner/Repo"},
            "pull_request":{"number":7,"closed_at":at,"merged":false}})
        .to_string();
        let thread = "11111111-1111-4111-8111-111111111111";
        for (id, repo, state) in [
            ("canonical", "owner/repo", "queued"),
            ("legacy", "Owner/Repo", "pending"),
        ] {
            let key =
                super::super::stable_source_key("pull_request", repo, "7", "closed", "", &[at]);
            db.execute(
                "INSERT INTO automatic_pr_notifications
                (id,kind,repo,pr,thread,event,event_key,source,state)
                VALUES(?1,'pull_request',?2,'7',?3,'closed',?4,?5,?6)",
                params![id, repo, thread, key, source, state],
            )
            .unwrap();
        }
        assert!(
            claim_next(&db, i64::MAX, &HashSet::new())
                .unwrap()
                .is_none()
        );
        let states: Vec<String> = db
            .prepare("SELECT state FROM automatic_pr_notifications ORDER BY rowid")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(states, ["queued", "needs_attention"]);
    }

    #[test]
    fn incomplete_poll_and_other_identity_stays_uncertain_in_both_orders() {
        for state in ["queued", "sending"] {
            let legacy =
                "github-poll-v1:de6660a7969bc4790af100ce4495f301983b265d12862fb122515ef711434ee0";
            for (first_key, second_key) in [(legacy, "webhook-key"), ("webhook-key", legacy)] {
                let db = Connection::open_in_memory().unwrap();
                initialize(&db).unwrap();
                let thread = "11111111-1111-4111-8111-111111111111";
                for (id, key, row_state) in [
                    ("original", first_key, state),
                    ("new", second_key, "pending"),
                ] {
                    db.execute(
                        "INSERT INTO automatic_pr_notifications
                        (id,kind,repo,pr,thread,event,event_key,source,state)
                        VALUES(?1,'pull_request','owner/repo','7',?2,'closed',?3,'{}',?4)",
                        params![id, thread, key, row_state],
                    )
                    .unwrap();
                }
                assert!(
                    claim_next(&db, i64::MAX, &HashSet::new())
                        .unwrap()
                        .is_none()
                );
                let states: Vec<String> = db
                    .prepare("SELECT state FROM automatic_pr_notifications ORDER BY rowid")
                    .unwrap()
                    .query_map([], |row| row.get(0))
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap();
                assert_eq!(states, [state, "needs_attention"]);
            }
        }
    }

    #[test]
    fn incomplete_source_on_either_side_keeps_possible_duplicate_uncertain() {
        let cases = [
            (
                "pull_request",
                "closed",
                json!({"pull_request":{"closed_at":"2099-01-01T00:00:20Z"}}),
            ),
            (
                "review",
                "approved",
                json!({"review":{"id":42,"state":"approved","submitted_at":"2099-01-01T00:00:20Z"}}),
            ),
        ];
        for (kind, event, complete) in cases {
            for old_incomplete in [true, false] {
                for old_state in ["queued", "sending"] {
                    let db = Connection::open_in_memory().unwrap();
                    initialize(&db).unwrap();
                    let thread = "11111111-1111-4111-8111-111111111111";
                    for (id, repo, key, source, state) in [
                        (
                            "old",
                            "Owner/Repo",
                            "github-poll-v1:old",
                            if old_incomplete {
                                json!({})
                            } else {
                                complete.clone()
                            },
                            old_state,
                        ),
                        (
                            "new",
                            "owner/repo",
                            "github-poll-v1:new",
                            if old_incomplete {
                                complete.clone()
                            } else {
                                json!({})
                            },
                            "pending",
                        ),
                    ] {
                        db.execute(
                            "INSERT INTO automatic_pr_notifications
                            (id,kind,repo,pr,thread,event,event_key,source,state)
                            VALUES(?1,?2,?3,'7',?4,?5,?6,?7,?8)",
                            params![
                                id,
                                kind,
                                repo,
                                thread,
                                event,
                                key,
                                source.to_string(),
                                state
                            ],
                        )
                        .unwrap();
                    }
                    assert!(
                        claim_next(&db, i64::MAX, &HashSet::new())
                            .unwrap()
                            .is_none()
                    );
                    let (old, new): (String, String) = db
                        .query_row(
                            "SELECT (SELECT state FROM automatic_pr_notifications WHERE id='old'),
                                (SELECT state FROM automatic_pr_notifications WHERE id='new')",
                            [],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .unwrap();
                    assert_eq!(
                        (old, new),
                        (old_state.to_owned(), "needs_attention".to_owned())
                    );
                }
            }
        }
    }

    #[test]
    fn invalid_historical_review_identity_stays_uncertain() {
        let at = "2099-01-01T00:00:20Z";
        for (old_id, old_state) in [(0, "approved"), (42, "unknown")] {
            let db = Connection::open_in_memory().unwrap();
            initialize(&db).unwrap();
            let thread = "11111111-1111-4111-8111-111111111111";
            for (id, review_id, review_state, state) in [
                ("old", old_id, old_state, "queued"),
                ("new", 42, "approved", "pending"),
            ] {
                let source =
                    json!({"review":{"id":review_id,"state":review_state,"submitted_at":at}});
                db.execute(
                    "INSERT INTO automatic_pr_notifications
                    (id,kind,repo,pr,thread,event,event_key,source,state)
                    VALUES(?1,'review','owner/repo','7',?2,'approved',?3,?4,?5)",
                    params![
                        id,
                        thread,
                        format!("github-poll-v1:{id}"),
                        source.to_string(),
                        state
                    ],
                )
                .unwrap();
            }
            assert!(
                claim_next(&db, i64::MAX, &HashSet::new())
                    .unwrap()
                    .is_none()
            );
            let state: String = db
                .query_row(
                    "SELECT state FROM automatic_pr_notifications WHERE id='new'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(state, "needs_attention");
        }
    }

    #[test]
    fn proven_distinct_historical_events_are_still_claimable() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        for (id, repo, at, state) in [
            ("old", "Owner/Repo", "2099-01-01T00:00:20Z", "queued"),
            ("new", "owner/repo", "2099-01-01T00:00:21Z", "pending"),
        ] {
            let key =
                super::super::stable_source_key("pull_request", repo, "7", "closed", "", &[at]);
            let source = json!({"pull_request":{"closed_at":at}});
            db.execute(
                "INSERT INTO automatic_pr_notifications
                (id,kind,repo,pr,thread,event,event_key,source,state)
                VALUES(?1,'pull_request',?2,'7',?3,'closed',?4,?5,?6)",
                params![id, repo, thread, key, source.to_string(), state],
            )
            .unwrap();
        }
        assert_eq!(
            claim_next(&db, i64::MAX, &HashSet::new())
                .unwrap()
                .unwrap()
                .id,
            "new"
        );

        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let at = "2099-01-01T00:00:20Z";
        for (id, repo, review_id, state) in [
            ("old", "Owner/Repo", 42, "queued"),
            ("new", "owner/repo", 43, "pending"),
        ] {
            let key = super::super::stable_source_key(
                "review",
                repo,
                "7",
                "approved",
                "approved",
                &[&review_id.to_string(), at],
            );
            let source = json!({"review":{"id":review_id,"state":"approved","submitted_at":at}});
            db.execute(
                "INSERT INTO automatic_pr_notifications
                (id,kind,repo,pr,thread,event,event_key,source,state)
                VALUES(?1,'review',?2,'7',?3,'approved',?4,?5,?6)",
                params![id, repo, thread, key, source.to_string(), state],
            )
            .unwrap();
        }
        assert_eq!(
            claim_next(&db, i64::MAX, &HashSet::new())
                .unwrap()
                .unwrap()
                .id,
            "new"
        );
    }

    #[test]
    fn ambiguous_backlog_does_not_hide_unrelated_notification() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let at = "2099-01-01T00:00:20Z";
        let thread = "11111111-1111-4111-8111-111111111111";
        for n in 1..=17 {
            let pr = n.to_string();
            let source = json!({"action":"closed","number":n,
                "repository":{"full_name":"Owner/Repo"},
                "pull_request":{"number":n,"closed_at":at,"merged":false}})
            .to_string();
            for (prefix, repo, state) in [
                ("old", "Owner/Repo", "queued"),
                ("new", "owner/repo", "pending"),
            ] {
                let key =
                    super::super::stable_source_key("pull_request", repo, &pr, "closed", "", &[at]);
                db.execute(
                    "INSERT INTO automatic_pr_notifications
                    (id,kind,repo,pr,thread,event,event_key,source,state)
                    VALUES(?1,'pull_request',?2,?3,?4,'closed',?5,?6,?7)",
                    params![
                        format!("{prefix}-{n}"),
                        repo,
                        pr,
                        thread,
                        key,
                        source,
                        state
                    ],
                )
                .unwrap();
            }
        }
        db.execute("INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,state)
            VALUES('unrelated','pull_request','owner/other','99',?1,'closed','unrelated','{}','pending')", [thread]).unwrap();
        let claimed = claim_next(&db, i64::MAX, &HashSet::new()).unwrap().unwrap();
        assert_eq!(claimed.id, "unrelated");
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_notifications WHERE state='needs_attention'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 17);
    }

    #[test]
    fn historical_epoch_reopen_never_claims_a_duplicate() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        let at = "2099-01-01T00:00:20Z";
        let closed = timestamp_second(&db, "2099-01-01T00:00:10Z").unwrap();
        register_in_since(&db, "pull_request", "owner/repo", "7", thread, closed).unwrap();
        // e01c08d wrote epoch keys; the 17f68ae migration skipped reopened lifecycles.
        db.execute(
            "INSERT INTO automatic_pr_lifecycle
            (repo,pr,epoch,state,closed_at_sec,reopened_at_sec,poll_reopen_source_id)
            VALUES('owner/repo','7',1,'reopened',?1,?2,'timeline:4')",
            params![closed, timestamp_second(&db, at).unwrap()],
        )
        .unwrap();
        let source = json!({"action":"reopened","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":at}});
        db.execute(
            "INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,state)
            VALUES('old','pull_request','owner/repo','7',?1,'reopened','reopened:1',?2,'queued')",
            params![thread, source.to_string()],
        )
        .unwrap();
        record_reopened_event_with_id(&db, "owner/repo", "7", "poll", at, "timeline:4").unwrap();
        assert!(
            claim_next(&db, i64::MAX, &HashSet::new())
                .unwrap()
                .is_none(),
            "a possible duplicate must not be claimed"
        );
        let old_state: String = db
            .query_row(
                "SELECT state FROM automatic_pr_notifications WHERE id='old'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(old_state, "queued");
        let new_state: String = db
            .query_row(
                "SELECT state FROM automatic_pr_notifications WHERE event_key=?1 AND id!='old'",
                [format!("reopened:{closed}")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(new_state, "needs_attention");
    }

    #[test]
    fn earlier_payload_time_alone_does_not_prove_a_distinct_reopen() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        let close = timestamp_second(&db, "2099-01-01T00:00:10Z").unwrap();
        db.execute(
            "INSERT INTO automatic_pr_lifecycle
            (repo,pr,epoch,state,closed_at_sec,reopened_at_sec)
            VALUES('owner/repo','7',2,'reopened',?1,?2)",
            params![close, close + 10],
        )
        .unwrap();
        db.execute(
            "INSERT INTO automatic_pr_closed_cycles(repo,pr,closed_at_sec)
            VALUES('owner/repo','7',?1)",
            [close],
        )
        .unwrap();
        let old_source = json!({"pull_request":{"updated_at":"2099-01-01T00:00:05Z"}}).to_string();
        db.execute(
            "INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,state)
            VALUES('old','pull_request','owner/repo','7',?1,'reopened','reopened:1',?2,'queued')",
            params![thread, old_source],
        )
        .unwrap();
        let new_key = format!("reopened:{close}");
        db.execute(
            "INSERT INTO automatic_pr_notifications
            (id,kind,repo,pr,thread,event,event_key,source,state)
            VALUES('later','pull_request','owner/repo','7',?1,'reopened',?2,'{}','pending')",
            params![thread, new_key],
        )
        .unwrap();
        assert!(
            claim_next(&db, i64::MAX, &HashSet::new())
                .unwrap()
                .is_none()
        );
        let new_state: String = db
            .query_row(
                "SELECT state FROM automatic_pr_notifications WHERE id='later'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(new_state, "needs_attention");
        let old_state: String = db
            .query_row(
                "SELECT state FROM automatic_pr_notifications WHERE id='old'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(old_state, "queued");
    }

    #[test]
    fn legacy_notification_columns_are_added_without_losing_rows() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        db.execute_batch(
            "INSERT INTO automatic_pr_notifications
             (id,kind,repo,pr,thread,event,event_key,source,state)
             VALUES('existing','pull_request','owner/repo','7','thread','closed','key','{}','needs_attention');
             INSERT INTO automatic_pr_pending_reopens
             (repo,pr,source_kind,source_id,event_at_sec,event_at,source)
             VALUES('owner/repo','7','webhook','source',1,'1970-01-01T00:00:01Z','{}');
             ALTER TABLE automatic_pr_notifications DROP COLUMN available_at_ms;
             ALTER TABLE automatic_pr_pending_reopens DROP COLUMN timeline_scanned;",
        )
        .unwrap();
        initialize(&db).unwrap();
        let notification: (String, String, i64) = db
            .query_row(
                "SELECT id,state,available_at_ms FROM automatic_pr_notifications",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let reopen: (String, i64) = db
            .query_row(
                "SELECT source_id,timeline_scanned FROM automatic_pr_pending_reopens",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            notification,
            ("existing".into(), "needs_attention".into(), 0)
        );
        assert_eq!(reopen, ("source".into(), 0));
        initialize(&db).unwrap();
    }

    #[test]
    fn same_second_notifications_keep_insertion_order() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        for (id, event) in [("z", "closed"), ("a", "reopened")] {
            db.execute(
                "INSERT INTO automatic_pr_notifications
                 (id,kind,repo,pr,thread,event,event_key,source,created_at)
                 VALUES(?1,'pull_request','owner/repo','7','thread',?2,?2,'{}','2025-01-01 00:00:00')",
                params![id, event],
            )
            .unwrap();
        }
        assert_eq!(pending(&db).unwrap()[0].event, "closed");
        assert_eq!(
            claim_next(&db, 0, &HashSet::new()).unwrap().unwrap().event,
            "closed"
        );
    }

    #[test]
    fn late_registration_dispatches_journal_in_event_order() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        for (event, key, time) in [
            ("closed", "close-1", 1_735_689_601_i64),
            ("reopened", "reopen-1", 1_735_689_602),
            ("closed", "close-2", 1_735_689_603),
        ] {
            db.execute(
                "INSERT INTO automatic_pr_event_journal
                 (kind,repo,pr,event,event_key,event_at_sec,event_at,source)
                 VALUES('pull_request','owner/repo','7',?1,?2,?3,'2025-01-01T00:00:00Z','{}')",
                params![event, key, time],
            )
            .unwrap();
        }
        register_in_since(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "11111111-1111-4111-8111-111111111111",
            1_735_689_600,
        )
        .unwrap();
        for (key, id) in [("close-1", "z"), ("reopen-1", "y"), ("close-2", "x")] {
            db.execute(
                "UPDATE automatic_pr_notifications SET id=?2,created_at='2025-01-01 00:00:00' WHERE event_key=?1",
                params![key, id],
            )
            .unwrap();
        }
        for expected in ["closed", "reopened", "closed"] {
            let notice = claim_next(&db, 0, &HashSet::new()).unwrap().unwrap();
            assert_eq!(notice.event, expected);
        }
    }
    use serde_json::json;

    fn reopen_key(db: &Connection, closed_at: &str) -> String {
        format!("reopened:{}", timestamp_second(db, closed_at).unwrap())
    }

    #[test]
    fn distinct_events_fan_out_once_and_preserve_old_subscription_delivery() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE waits(repo TEXT,run_id INTEGER,attempt INTEGER,sha TEXT,state TEXT)",
        )
        .unwrap();
        crate::subscriptions::initialize(&db).unwrap();
        crate::rules::initialize(&db).unwrap();
        crate::conditions::initialize(&db).unwrap();
        crate::polling::initialize(&db).unwrap();
        db.execute(
            "INSERT INTO github_poll_state(endpoint,page,cursor,next_poll_ms,backoff_ms,calls)
             VALUES('/repos/owner/repo/pulls/7',0,'old-global-cursor',0,60000,1)",
            [],
        )
        .unwrap();
        let first = "11111111-1111-4111-8111-111111111111";
        let second = "22222222-2222-4222-8222-222222222222";
        let old =
            crate::subscriptions::subscribe(&db, "review", "owner/repo", "7", "submitted", first)
                .unwrap();
        db.execute(
            "UPDATE subscriptions SET state='queued',reason='old_delivery' WHERE id=?1",
            [&old],
        )
        .unwrap();

        assert!(register(&db, "pull_request", "owner/repo", "7", first).unwrap());
        assert!(!register(&db, "pull_request", "owner/repo", "7", first).unwrap());
        register(&db, "pull_request", "owner/repo", "7", second).unwrap();
        register(&db, "review", "owner/repo", "7", first).unwrap();
        register(&db, "review", "owner/repo", "7", second).unwrap();

        let targets = super::super::targets(&db, true).unwrap();
        assert!(
            targets
                .pull_requests
                .iter()
                .any(|r| r.repo == "owner/repo" && r.resource == "7")
        );
        assert!(
            targets
                .reviews
                .iter()
                .any(|r| r.repo == "owner/repo" && r.resource == "7")
        );

        let pr_source = json!({"pull_request":{"number":7,"head":{"sha":"abc"}}});
        let review_source = json!({"review":{"id":91,"state":"approved"}});
        assert!(
            record_event(
                &db,
                "review",
                "owner/repo",
                "7",
                "approved",
                "2020-01-01T00:00:00Z",
                "historical-review",
                &review_source,
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "synchronize",
                "2020-01-01T00:00:00Z",
                "historical-pr-event",
                &pr_source,
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "synchronize",
                "2099-01-01T00:00:00Z",
                "pr-event-1",
                &pr_source,
            )
            .unwrap()
            .len(),
            2
        );
        assert_eq!(
            record_event(
                &db,
                "review",
                "owner/repo",
                "7",
                "approved",
                "2099-01-01T00:00:01Z",
                "review-event-1",
                &review_source,
            )
            .unwrap()
            .len(),
            2
        );
        assert!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "synchronize",
                "2099-01-01T00:00:00Z",
                "pr-event-1",
                &pr_source,
            )
            .unwrap()
            .is_empty()
        );

        let initial_pending = pending(&db).unwrap();
        assert_eq!(initial_pending.len(), 4);
        assert_eq!(
            crate::polling::status(&db).unwrap()["automatic_pr_notifications"]["pending"],
            4
        );
        assert_eq!(
            initial_pending
                .iter()
                .filter(|notification| notification.event_key == "pr-event-1")
                .count(),
            2
        );
        assert!(claim(&db, &initial_pending[0].id).unwrap());
        assert!(mark_uncertain(&db, &initial_pending[0].id).unwrap());
        assert!(!claim(&db, &initial_pending[0].id).unwrap());
        assert_eq!(pending(&db).unwrap().len(), 3);
        assert_eq!(needs_attention(&db).unwrap()[0].state, "needs_attention");
        let status = crate::polling::status(&db).unwrap();
        assert_eq!(status["automatic_pr_notifications"]["pending"], 3);
        assert_eq!(status["automatic_pr_notifications"]["needs_attention"], 1);
        let detail = &status["automatic_pr_notifications"]["attention_details"][0];
        assert_eq!(detail["queue_identity"], initial_pending[0].id);
        assert_eq!(detail["thread"], initial_pending[0].thread);
        assert_eq!(detail["repo"], "owner/repo");
        assert_eq!(detail["pr"], "7");
        assert_eq!(detail["event"], initial_pending[0].event);
        assert_eq!(detail["state"], "needs_attention");
        assert!(detail.get("source").is_none());
        assert!(!mark_queued(&db, &initial_pending[0].id).unwrap());
        let old_delivery: (String, Option<String>) = db
            .query_row(
                "SELECT state,reason FROM subscriptions WHERE id=?1",
                [&old],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(old_delivery, ("queued".into(), Some("old_delivery".into())));
    }

    #[test]
    fn status_limits_uncertain_details_without_exposing_source_or_changing_delivery() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        crate::polling::initialize(&db).unwrap();
        for index in 0..52 {
            db.execute(
                "INSERT INTO automatic_pr_notifications
                (id,kind,repo,pr,thread,event,event_key,source,state,created_at)
                VALUES(?1,'pull_request','owner/repo','7','thread','closed',?1,
                '{\"private\":\"secret-payload\"}',?2,'2000-01-01 00:00:00')",
                params![
                    format!("id-{index:02}"),
                    if index == 51 {
                        "pending"
                    } else if index == 49 {
                        "sending"
                    } else {
                        "needs_attention"
                    }
                ],
            )
            .unwrap();
        }
        let before = db.total_changes();
        let status = crate::polling::status(&db).unwrap();
        assert_eq!(db.total_changes(), before);
        let notifications = &status["automatic_pr_notifications"];
        assert_eq!(notifications["needs_attention"], 51);
        assert_eq!(
            notifications["attention_details"].as_array().unwrap().len(),
            50
        );
        assert_eq!(notifications["attention_details_truncated"], true);
        assert_eq!(
            notifications["attention_details"][0]["queue_identity"],
            "id-00"
        );
        assert_eq!(notifications["attention_details"][49]["state"], "sending");
        assert!(!status.to_string().contains("secret-payload"));
        db.execute_batch("PRAGMA query_only=ON").unwrap();
        let first = attention_page(&db, None).unwrap();
        assert_eq!(first["items"].as_array().unwrap().len(), 50);
        assert_eq!(first["has_more"], true);
        let cursor = first["next_cursor"].as_str().unwrap();
        let second = attention_page(&db, Some(cursor)).unwrap();
        assert_eq!(second["items"].as_array().unwrap().len(), 1);
        assert_eq!(second["items"][0]["queue_identity"], "id-50");
        assert_eq!(second["has_more"], false);
        assert!(second["next_cursor"].is_null());
        assert!(!first.to_string().contains("secret-payload"));
        assert!(!second.to_string().contains("secret-payload"));
        assert!(attention_page(&db, Some("invalid")).is_err());
        assert_eq!(db.total_changes(), before);
    }

    #[test]
    fn authenticated_webhooks_share_poll_event_ids_and_deduplicate_redelivery() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
        register(&db, "review", "owner/repo", "7", thread).unwrap();

        let closed = json!({
            "action":"closed",
            "number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"merged":false,
                "closed_at":"2099-01-01T00:00:00Z"}
        });
        assert_eq!(
            accept_authenticated_webhook(&db, "pull_request", &closed).unwrap(),
            1
        );
        assert_eq!(
            accept_authenticated_webhook(&db, "pull_request", &closed).unwrap(),
            0
        );
        let closed_key = super::super::stable_source_key(
            "pull_request",
            "owner/repo",
            "7",
            "closed",
            "",
            &["2099-01-01T00:00:00Z"],
        );
        assert!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "closed",
                "2099-01-01T00:00:00Z",
                &closed_key,
                &closed,
            )
            .unwrap()
            .is_empty()
        );

        let review = json!({
            "action":"submitted",
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7},
            "review":{"id":99,"state":"APPROVED",
                "submitted_at":"2099-01-01T00:00:01Z"}
        });
        assert_eq!(
            accept_authenticated_webhook(&db, "pull_request_review", &review).unwrap(),
            1
        );
        assert_eq!(
            accept_authenticated_webhook(&db, "pull_request_review", &review).unwrap(),
            0
        );
        let review_key = super::super::stable_source_key(
            "review",
            "owner/repo",
            "7",
            "approved",
            "approved",
            &["99", "2099-01-01T00:00:01Z"],
        );
        assert!(
            record_event(
                &db,
                "review",
                "owner/repo",
                "7",
                "approved",
                "2099-01-01T00:00:01Z",
                &review_key,
                &review,
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(pending(&db).unwrap().len(), 2);
    }

    #[test]
    fn listener_registration_replays_durable_lifecycle_events_once() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let closed = json!({
            "action":"closed","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"merged":false,
                "closed_at":"2099-01-01T00:00:10Z"}
        });
        let closed_key = "provider-close:91";
        assert!(
            record_closed_event(
                &db,
                "owner/repo",
                "7",
                "closed",
                "2099-01-01T00:00:10Z",
                closed_key,
                &closed,
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(
            record_reopened_event_with_id(
                &db,
                "owner/repo",
                "7",
                "webhook",
                "2099-01-01T00:00:20Z",
                "provider-reopen:92",
            )
            .unwrap(),
            0
        );
        assert_eq!(
            record_reopened_event_with_id(
                &db,
                "owner/repo",
                "7",
                "poll",
                "2099-01-01T00:00:20Z",
                "timeline:92",
            )
            .unwrap(),
            0,
            "REST evidence should finalize the pending webhook before listener replay"
        );

        let thread = "11111111-1111-4111-8111-111111111111";
        let boundary = timestamp_second(&db, "2099-01-01T00:00:00Z").unwrap();
        register_in_since(&db, "pull_request", "owner/repo", "7", thread, boundary).unwrap();
        assert_eq!(pending(&db).unwrap().len(), 2);
        assert_eq!(
            replay_listener_events_in(&db, "pull_request", "owner/repo", "7", thread).unwrap(),
            0
        );
        let close = pending(&db)
            .unwrap()
            .into_iter()
            .find(|notice| notice.event == "closed")
            .unwrap();
        assert_eq!(close.event_key, closed_key);
        assert_eq!(close.source, closed);
    }

    #[test]
    fn webhook_only_changes_replay_each_delivery_once() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        let payload = |action: &str, head: &str, base: &str, from: &str| {
            json!({
                "action":action,"number":7,"repository":{"full_name":"Owner/Repo"},
                "pull_request":{"number":7,"updated_at":"2099-01-01T00:00:00Z",
                    "head":{"sha":head},"base":{"ref":base}},
                "changes":{"base":{"ref":{"from":from}}}
            })
        };
        let events = [
            ("h1", payload("synchronize", "b", "main", "main")),
            ("h2", payload("synchronize", "a", "main", "main")),
            ("b1", payload("edited", "a", "release", "main")),
            ("b2", payload("edited", "a", "main", "release")),
        ];
        for (id, event) in &events {
            assert_eq!(
                accept_authenticated_webhook_with_delivery_id(&db, "pull_request", id, event)
                    .unwrap(),
                0
            );
            assert_eq!(
                accept_authenticated_webhook_with_delivery_id(&db, "pull_request", id, event)
                    .unwrap(),
                0
            );
        }
        let boundary = timestamp_second(&db, "2099-01-01T00:00:00Z").unwrap();
        register_in_since(&db, "pull_request", "owner/repo", "7", thread, boundary).unwrap();
        assert_eq!(pending(&db).unwrap().len(), 4);
        assert_eq!(
            replay_listener_events_in(&db, "pull_request", "owner/repo", "7", thread).unwrap(),
            0
        );
    }

    #[test]
    fn unidentified_webhook_stays_pending_and_failed_journal_rolls_back() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
        let payload = json!({"action":"synchronize","number":7,"repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":"2099-01-01T00:00:00Z","head":{"sha":"b"}}});
        assert_eq!(
            accept_authenticated_webhook(&db, "pull_request", &payload).unwrap(),
            0
        );
        assert!(pending(&db).unwrap().is_empty());
        let uncertain: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_event_journal WHERE event='pending_synchronize'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(uncertain, 1);
        db.execute_batch("CREATE TRIGGER reject_change BEFORE INSERT ON automatic_pr_event_journal BEGIN SELECT RAISE(ABORT, 'stop'); END;").unwrap();
        assert!(
            accept_authenticated_webhook_with_delivery_id(
                &db,
                "pull_request",
                "delivery",
                &payload
            )
            .is_err()
        );
        db.execute_batch("DROP TRIGGER reject_change").unwrap();
        assert_eq!(
            accept_authenticated_webhook_with_delivery_id(
                &db,
                "pull_request",
                "delivery",
                &payload
            )
            .unwrap(),
            1
        );
        assert_eq!(pending(&db).unwrap().len(), 1);
    }

    #[test]
    fn listener_registration_replays_journaled_head_and_base_transitions() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let head_source = json!({
            "action":"synchronize","repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"head":{"sha":"b".repeat(40)}}
        });
        let base_source = json!({
            "action":"edited","repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"base":{"ref":"release"}},
            "changes":{"base":{"ref":"main"}}
        });
        assert!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "synchronize",
                "2099-01-01T00:00:20Z",
                "head-transition:1",
                &head_source,
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "base_changed",
                "2099-01-01T00:00:30Z",
                "base-transition:1",
                &base_source,
            )
            .unwrap()
            .is_empty()
        );

        let thread = "11111111-1111-4111-8111-111111111111";
        register_in_since(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            thread,
            timestamp_second(&db, "2099-01-01T00:00:10Z").unwrap(),
        )
        .unwrap();
        let notices = pending(&db).unwrap();
        assert_eq!(notices.len(), 2);
        assert_eq!(
            notices
                .iter()
                .find(|notice| notice.event == "synchronize")
                .unwrap()
                .source,
            head_source
        );
        let base = notices
            .iter()
            .find(|notice| notice.event == "base_changed")
            .unwrap();
        assert_eq!(base.source, base_source);
        assert_eq!(base.source["changes"]["base"]["ref"], "main");
        assert_eq!(base.source["pull_request"]["base"]["ref"], "release");
    }

    #[test]
    fn journal_retry_keeps_original_time_and_source_for_listener_boundary() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register_in_since(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            thread,
            timestamp_second(&db, "2099-01-03T00:00:00Z").unwrap(),
        )
        .unwrap();
        let original_source = json!({
            "action":"synchronize","repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":"2099-01-02T00:00:00Z",
                "head":{"sha":"b".repeat(40)}}
        });
        assert!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "synchronize",
                "2099-01-02T00:00:00Z",
                "transition-stable-key",
                &original_source,
            )
            .unwrap()
            .is_empty()
        );
        let retry_source = json!({
            "action":"synchronize","repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":"2099-01-04T00:00:00Z",
                "head":{"sha":"b".repeat(40)}}
        });
        assert!(
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "synchronize",
                "2099-01-04T00:00:00Z",
                "transition-stable-key",
                &retry_source,
            )
            .unwrap()
            .is_empty()
        );
        let (event_at, source): (String, String) = db
            .query_row(
                "SELECT event_at,source FROM automatic_pr_event_journal
                 WHERE event_key='transition-stable-key'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(event_at, "2099-01-02T00:00:00Z");
        assert_eq!(
            serde_json::from_str::<Value>(&source).unwrap(),
            original_source
        );
        assert!(pending(&db).unwrap().is_empty());
    }

    #[test]
    fn reopen_without_a_known_cycle_stays_pending_until_close_arrives() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        let registration_floor = timestamp_second(&db, "2098-12-31T23:58:00Z").unwrap();
        register_in_since(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            thread,
            registration_floor,
        )
        .unwrap();
        let reopen = json!({
            "action":"reopened","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":"2099-01-01T00:00:00Z"}
        });
        assert_eq!(
            accept_authenticated_webhook(&db, "pull_request", &reopen).unwrap(),
            0
        );
        assert_eq!(
            accept_authenticated_webhook(&db, "pull_request", &reopen).unwrap(),
            0,
            "an identical webhook redelivery must not create another pending source"
        );
        assert_eq!(
            reopen_timeline_floor(&db, "owner/repo", "7").unwrap(),
            (Some(registration_floor), true),
            "an unresolved webhook reopen must trigger timeline recovery even while the PR snapshot is open"
        );
        assert_eq!(pending(&db).unwrap().len(), 0);
        let unresolved: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_pending_reopens",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unresolved, 1);

        let close = json!({
            "action":"closed","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"merged":false,
                "closed_at":"2098-12-31T23:59:00Z"}
        });
        accept_authenticated_webhook(&db, "pull_request", &close).unwrap();
        assert!(
            pending(&db)
                .unwrap()
                .iter()
                .all(|notification| notification.event != "reopened"),
            "a webhook timestamp alone cannot finalize an open-ended cycle"
        );
        assert_eq!(
            record_reopened_event_with_id(
                &db,
                "owner/repo",
                "7",
                "poll",
                "2099-01-01T00:00:00Z",
                "timeline:7001",
            )
            .unwrap(),
            1
        );
        let reopened: Vec<_> = pending(&db)
            .unwrap()
            .into_iter()
            .filter(|notification| notification.event == "reopened")
            .collect();
        assert_eq!(reopened.len(), 1);
        assert_eq!(
            reopened[0].event_key,
            reopen_key(&db, "2098-12-31T23:59:00Z")
        );
        let unresolved: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_pending_reopens",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            unresolved, 1,
            "unattributed webhook evidence remains pending"
        );
    }

    #[test]
    fn late_close_splits_pending_reopens_into_their_actual_intervals() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();

        let close = |at: &str| {
            let payload = json!({"action":"closed","number":7,
                "repository":{"full_name":"owner/repo"},
                "pull_request":{"number":7,"merged":false,"closed_at":at}});
            accept_authenticated_webhook(&db, "pull_request", &payload).unwrap();
        };
        let reopen = |at: &str| {
            let payload = json!({"action":"reopened","number":7,
                "repository":{"full_name":"owner/repo"},
                "pull_request":{"number":7,"updated_at":at}});
            accept_authenticated_webhook(&db, "pull_request", &payload).unwrap();
        };

        reopen("2099-01-01T00:00:20Z");
        reopen("2099-01-01T00:00:40Z");
        close("2099-01-01T00:00:10Z");
        let unresolved: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_pending_reopens",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unresolved, 2);

        close("2099-01-01T00:00:30Z");
        assert!(
            pending(&db)
                .unwrap()
                .iter()
                .all(|notification| notification.event != "reopened")
        );
        for (id, at) in [
            ("timeline:20", "2099-01-01T00:00:20Z"),
            ("timeline:40", "2099-01-01T00:00:40Z"),
        ] {
            record_reopened_event_with_id(&db, "owner/repo", "7", "poll", at, id).unwrap();
        }
        let mut reopened: Vec<_> = pending(&db)
            .unwrap()
            .into_iter()
            .filter(|notification| notification.event == "reopened")
            .map(|notification| notification.event_key)
            .collect();
        reopened.sort();
        assert_eq!(
            reopened,
            [
                reopen_key(&db, "2099-01-01T00:00:10Z"),
                reopen_key(&db, "2099-01-01T00:00:30Z")
            ]
        );
        let unresolved: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_pending_reopens",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            unresolved, 2,
            "unattributed webhook evidence remains pending"
        );
    }

    #[test]
    fn reopen_after_two_closes_is_reconciled_to_the_intervening_cycle() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();

        for closed_at in ["2099-01-01T00:00:10Z", "2099-01-01T00:00:30Z"] {
            let close = json!({"action":"closed","number":7,
                "repository":{"full_name":"owner/repo"},
                "pull_request":{"number":7,"merged":false,"closed_at":closed_at}});
            accept_authenticated_webhook(&db, "pull_request", &close).unwrap();
        }
        let reopen = json!({"action":"reopened","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":"2099-01-01T00:00:20Z"}});
        accept_authenticated_webhook(&db, "pull_request", &reopen).unwrap();
        assert!(
            pending(&db)
                .unwrap()
                .iter()
                .all(|notification| notification.event != "reopened")
        );
        record_reopened_event_with_id(
            &db,
            "owner/repo",
            "7",
            "poll",
            "2099-01-01T00:00:20Z",
            "timeline:20",
        )
        .unwrap();

        let notices = pending(&db).unwrap();
        let reopened: Vec<_> = notices
            .iter()
            .filter(|notification| notification.event == "reopened")
            .collect();
        assert_eq!(reopened.len(), 1);
        assert_eq!(
            reopened[0].event_key,
            reopen_key(&db, "2099-01-01T00:00:10Z")
        );
        let unresolved: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_pending_reopens",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            unresolved, 1,
            "unattributed webhook evidence remains pending"
        );
    }

    #[test]
    fn new_webhook_advances_only_successful_timeline_backoff() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        db.execute_batch("CREATE TABLE github_poll_state(endpoint TEXT,page INTEGER,next_poll_ms INTEGER,backoff_ms INTEGER,error_category TEXT);
            INSERT INTO github_poll_state VALUES('/repos/owner/repo/issues/7/timeline',0,999999,3600000,NULL);").unwrap();
        let insert = |id: &str| {
            store_pending_reopen_in(
                &db,
                "owner/repo",
                "7",
                "webhook",
                id,
                20,
                "1970-01-01T00:00:20Z",
            )
            .unwrap()
        };
        db.execute_batch("SAVEPOINT webhook").unwrap();
        insert("first");
        let next = || -> i64 {
            db.query_row("SELECT next_poll_ms FROM github_poll_state", [], |row| {
                row.get(0)
            })
            .unwrap()
        };
        assert_eq!(next(), 0);
        db.execute_batch("ROLLBACK TO webhook; RELEASE webhook")
            .unwrap();
        assert_eq!(
            next(),
            999999,
            "the reschedule rolls back with webhook evidence"
        );
        insert("first");
        db.execute("UPDATE github_poll_state SET next_poll_ms=12345", [])
            .unwrap();
        insert("first");
        assert_eq!(next(), 12345, "redelivery must not reschedule");
        db.execute(
            "UPDATE github_poll_state SET error_category='rate_limited'",
            [],
        )
        .unwrap();
        insert("second");
        assert_eq!(next(), 12345, "rate-limit deadline must be retained");
        db.execute("UPDATE github_poll_state SET error_category=NULL", [])
            .unwrap();
        insert("third");
        assert_eq!(next(), 0, "new evidence bypasses old ambiguity backoff");
        db.execute("UPDATE github_poll_state SET next_poll_ms=12345", [])
            .unwrap();
        db.execute("INSERT INTO github_poll_state VALUES('/repos/Owner/Repo/issues/7/timeline',0,999999,3600000,'server_error')", []).unwrap();
        insert("fourth");
        let healthy: i64 = db.query_row("SELECT next_poll_ms FROM github_poll_state WHERE endpoint='/repos/owner/repo/issues/7/timeline'", [], |row| row.get(0)).unwrap();
        assert_eq!(
            healthy, 12345,
            "a case variant with an error must retain backoff"
        );
    }

    #[test]
    fn timeline_reopen_survives_an_unmatched_webhook_in_the_same_interval() {
        for webhook_first in [true, false] {
            let db = Connection::open_in_memory().unwrap();
            register(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "11111111-1111-4111-8111-111111111111",
            )
            .unwrap();
            for closed_at in ["2099-01-01T00:00:10Z", "2099-01-01T00:00:30Z"] {
                let close = json!({"action":"closed","number":7,
                    "repository":{"full_name":"owner/repo"},
                    "pull_request":{"number":7,"merged":false,"closed_at":closed_at}});
                accept_authenticated_webhook(&db, "pull_request", &close).unwrap();
            }
            let webhook = json!({"action":"reopened","number":7,
                "repository":{"full_name":"owner/repo"},
                "pull_request":{"number":7,"updated_at":"2099-01-01T00:00:25Z"}});
            let record_webhook = || {
                accept_authenticated_webhook_with_delivery_id(
                    &db,
                    "pull_request",
                    "ambiguous",
                    &webhook,
                )
                .unwrap();
            };
            let record_timeline = || {
                record_reopened_event_with_id(
                    &db,
                    "owner/repo",
                    "7",
                    "poll",
                    "2099-01-01T00:00:20Z",
                    "timeline:20",
                )
                .unwrap();
            };
            if webhook_first {
                record_webhook();
                record_timeline();
            } else {
                record_timeline();
                record_webhook();
            }
            record_timeline();
            record_webhook();

            let reopened: Vec<_> = pending(&db)
                .unwrap()
                .into_iter()
                .filter(|notice| notice.event == "reopened")
                .collect();
            assert_eq!(reopened.len(), 1);
            assert_eq!(
                reopened[0].event_key,
                reopen_key(&db, "2099-01-01T00:00:10Z")
            );
            let unresolved: i64 = db
                .query_row(
                    "SELECT count(*) FROM automatic_pr_pending_reopens
                     WHERE source_kind='webhook' AND source_id='webhook:ambiguous'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(unresolved, 1, "unmatched webhook identity remains pending");
        }
    }

    #[test]
    fn reconciliation_counts_only_new_notifications_for_every_listener() {
        for reopen_last in [false, true] {
            let db = Connection::open_in_memory().unwrap();
            for thread in [
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222",
            ] {
                register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
            }
            let close = |at: &str| {
                json!({"action":"closed","number":7,
                "repository":{"full_name":"owner/repo"},
                "pull_request":{"number":7,"merged":false,"closed_at":at}})
            };
            let c1 = close("2099-01-01T00:00:10Z");
            let c2 = close("2099-01-01T00:00:30Z");
            assert_eq!(
                accept_authenticated_webhook(&db, "pull_request", &c2).unwrap(),
                2
            );
            let reopen = || {
                record_reopened_event_with_id(
                    &db,
                    "owner/repo",
                    "7",
                    "poll",
                    "2099-01-01T00:00:20Z",
                    "timeline:20",
                )
                .unwrap()
            };
            if reopen_last {
                assert_eq!(
                    accept_authenticated_webhook(&db, "pull_request", &c1).unwrap(),
                    2
                );
                assert_eq!(reopen(), 2);
            } else {
                assert_eq!(reopen(), 0);
                db.execute_batch(
                    "CREATE TRIGGER fail_close_count BEFORE INSERT ON automatic_pr_notifications
                    WHEN NEW.event='closed' BEGIN SELECT RAISE(ABORT,'stop'); END;",
                )
                .unwrap();
                assert!(accept_authenticated_webhook(&db, "pull_request", &c1).is_err());
                assert_eq!(pending(&db).unwrap().len(), 2);
                db.execute_batch("DROP TRIGGER fail_close_count").unwrap();
                assert_eq!(
                    accept_authenticated_webhook(&db, "pull_request", &c1).unwrap(),
                    4
                );
            }
            assert_eq!(
                accept_authenticated_webhook(&db, "pull_request", &c1).unwrap(),
                0
            );
            assert_eq!(reopen(), 0);
            let notices = pending(&db).unwrap();
            assert_eq!(notices.len(), 6);
            assert_eq!(
                notices
                    .iter()
                    .filter(|notice| notice.event == "reopened")
                    .count(),
                2
            );
        }
    }

    #[test]
    fn multiple_timeline_reopens_in_one_interval_remain_pending() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        register(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "11111111-1111-4111-8111-111111111111",
        )
        .unwrap();
        for at in ["2099-01-01T00:00:10Z", "2099-01-01T00:00:30Z"] {
            ensure_closed_cycle(&db, "owner/repo", "7", at).unwrap();
        }
        for (id, at) in [
            ("timeline:20", "2099-01-01T00:00:20Z"),
            ("timeline:21", "2099-01-01T00:00:21Z"),
        ] {
            store_pending_reopen_in(
                &db,
                "owner/repo",
                "7",
                "poll",
                id,
                timestamp_second(&db, at).unwrap(),
                at,
            )
            .unwrap();
        }
        reconcile_pending_reopens_in(&db, "owner/repo", "7").unwrap();
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_pending_reopens",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 2);
        assert!(pending(&db).unwrap().is_empty());
    }

    #[test]
    fn reopen_after_observed_cycle_waits_for_late_intervening_close() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
        let close = |at: &str| {
            let payload = json!({"action":"closed","number":7,
                "repository":{"full_name":"owner/repo"},
                "pull_request":{"number":7,"merged":false,"closed_at":at}});
            accept_authenticated_webhook(&db, "pull_request", &payload).unwrap();
        };
        close("2099-01-01T00:00:10Z");
        assert_eq!(
            record_reopened_event(&db, "owner/repo", "7", "poll", "2099-01-01T00:00:20Z",).unwrap(),
            1
        );
        let later_webhook = json!({"action":"reopened","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":"2099-01-01T00:00:40Z"}});
        assert_eq!(
            accept_authenticated_webhook(&db, "pull_request", &later_webhook).unwrap(),
            0
        );
        close("2099-01-01T00:00:30Z");
        assert_eq!(
            pending(&db)
                .unwrap()
                .iter()
                .filter(|notification| notification.event == "reopened")
                .count(),
            1,
            "the delayed second webhook must remain unassigned until timeline evidence"
        );
        record_reopened_event_with_id(
            &db,
            "owner/repo",
            "7",
            "poll",
            "2099-01-01T00:00:40Z",
            "timeline:40",
        )
        .unwrap();

        let mut reopened: Vec<_> = pending(&db)
            .unwrap()
            .into_iter()
            .filter(|notification| notification.event == "reopened")
            .map(|notification| notification.event_key)
            .collect();
        reopened.sort();
        assert_eq!(
            reopened,
            [
                reopen_key(&db, "2099-01-01T00:00:10Z"),
                reopen_key(&db, "2099-01-01T00:00:30Z")
            ]
        );
        let unresolved: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_pending_reopens",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            unresolved, 1,
            "unattributed webhook evidence remains pending"
        );
    }

    #[test]
    fn same_second_reopen_remains_ambiguous_and_retained() {
        let db = Connection::open_in_memory().unwrap();
        let close = json!({"action":"closed","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"merged":false,
                "closed_at":"2099-01-01T00:00:10Z"}});
        accept_authenticated_webhook(&db, "pull_request", &close).unwrap();
        let reopen = json!({"action":"reopened","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":"2099-01-01T00:00:10Z"}});
        accept_authenticated_webhook(&db, "pull_request", &reopen).unwrap();
        let later_close = json!({"action":"closed","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"merged":false,
                "closed_at":"2099-01-01T00:00:20Z"}});
        accept_authenticated_webhook(&db, "pull_request", &later_close).unwrap();
        let unresolved: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_pending_reopens",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unresolved, 1);
    }

    #[test]
    fn inverted_close_arrival_keeps_each_reopen_on_its_close_timestamp() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
        for (delivery, at) in [
            ("reopen-1", "2099-01-01T00:00:20Z"),
            ("reopen-2", "2099-01-01T00:00:40Z"),
        ] {
            let payload = json!({"action":"reopened","number":7,
                "repository":{"full_name":"owner/repo"},
                "pull_request":{"number":7,"updated_at":at}});
            accept_authenticated_webhook_with_delivery_id(&db, "pull_request", delivery, &payload)
                .unwrap();
        }
        for at in ["2099-01-01T00:00:30Z", "2099-01-01T00:00:10Z"] {
            let payload = json!({"action":"closed","number":7,
                "repository":{"full_name":"owner/repo"},
                "pull_request":{"number":7,"merged":false,"closed_at":at}});
            accept_authenticated_webhook_with_delivery_id(
                &db,
                "pull_request",
                "unique-close-id",
                &payload,
            )
            .unwrap();
        }
        assert!(
            pending(&db)
                .unwrap()
                .iter()
                .all(|notification| notification.event != "reopened")
        );
        for (id, at) in [
            ("timeline:20", "2099-01-01T00:00:20Z"),
            ("timeline:40", "2099-01-01T00:00:40Z"),
        ] {
            record_reopened_event_with_id(&db, "owner/repo", "7", "poll", at, id).unwrap();
        }
        let mut keys: Vec<_> = pending(&db)
            .unwrap()
            .into_iter()
            .filter(|notification| notification.event == "reopened")
            .map(|notification| notification.event_key)
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                reopen_key(&db, "2099-01-01T00:00:10Z"),
                reopen_key(&db, "2099-01-01T00:00:30Z")
            ]
        );
    }

    #[test]
    fn pending_delivery_ids_deduplicate_replays_without_collapsing_same_second_events() {
        let db = Connection::open_in_memory().unwrap();
        let payload = json!({"action":"reopened","number":7,
            "repository":{"full_name":"owner/repo"},
            "pull_request":{"number":7,"updated_at":"2099-01-01T00:00:20Z"}});
        for delivery in ["delivery-a", "delivery-a", "delivery-b"] {
            accept_authenticated_webhook_with_delivery_id(&db, "pull_request", delivery, &payload)
                .unwrap();
        }
        let rows: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_pending_reopens",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 2);
    }

    #[test]
    fn repository_case_variants_share_listener_and_event_identity() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "Owner/Repo", "7", thread).unwrap();
        let first = record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "closed",
            "2099-01-01T00:00:00Z",
            "same-provider-event",
            &json!({"action":"closed"}),
        )
        .unwrap();
        let replay = record_event(
            &db,
            "pull_request",
            "OWNER/REPO",
            "7",
            "closed",
            "2099-01-01T00:00:00Z",
            "same-provider-event",
            &json!({"action":"closed"}),
        )
        .unwrap();

        assert_eq!(first.len(), 1);
        assert!(replay.is_empty());
        assert_eq!(pending(&db).unwrap().len(), 1);
        let stored_repo: String = db
            .query_row(
                "SELECT repo FROM automatic_pr_notification_listeners",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored_repo, "owner/repo");
    }

    #[test]
    fn dispatch_uses_claimed_identity_and_never_retries_ambiguous_send() {
        let mut db = Connection::open_in_memory().unwrap();
        register(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "11111111-1111-4111-8111-111111111111",
        )
        .unwrap();
        record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "synchronize",
            "2099-01-01T00:00:00Z",
            "pr-event-1",
            &serde_json::json!({"updated_at":"2026-11-09T00:00:00Z"}),
        )
        .unwrap();
        let mut sent_id = String::new();
        assert_eq!(
            dispatch_with(&mut db, |thread, message, id, resume| {
                assert_eq!(thread, "11111111-1111-4111-8111-111111111111");
                assert!(message.contains("owner/repo#7 synchronize"));
                assert!(resume, "PR notices must wake unloaded chats");
                sent_id = id.to_owned();
                anyhow::bail!("RPC response lost after send")
            })
            .unwrap(),
            1
        );
        assert_eq!(needs_attention(&db).unwrap()[0].id, sent_id);
        let mut resend_count = 0;
        assert_eq!(
            dispatch_with(&mut db, |_, _, _, _| {
                resend_count += 1;
                Ok(("queued".into(), None))
            })
            .unwrap(),
            0
        );
        assert_eq!(resend_count, 0);
    }

    #[test]
    fn accepted_notification_survives_failed_ack_without_resend() {
        let mut db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
        record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "closed",
            "2099-01-01T00:00:00Z",
            "close-ack-failure",
            &json!({"action":"closed"}),
        )
        .unwrap();
        db.execute_batch(
            "CREATE TRIGGER reject_queued BEFORE UPDATE OF state ON automatic_pr_notifications
            WHEN NEW.state='queued' BEGIN SELECT RAISE(ABORT,'ack failed'); END;",
        )
        .unwrap();
        let mut sent = Vec::new();
        let result = dispatch_with_clock(
            &mut db,
            |_, _, id, _| {
                sent.push(id.to_owned());
                Ok(("queued".into(), Some("native_queue_resume_warning".into())))
            },
            || 1_000,
        );
        assert!(result.is_err());
        assert_eq!(sent.len(), 1);
        db.execute_batch("DROP TRIGGER reject_queued").unwrap();
        assert_eq!(
            codex_wake::pr_ci_runtime::recover_native_wake_intents(
                &db,
                1_000 + codex_wake::pr_ci_runtime::NATIVE_WAKE_INTENT_LEASE_MS,
                |destination, ids| {
                    assert_eq!(destination, thread);
                    assert_eq!(ids, sent.as_slice());
                    Ok(())
                }
            )
            .unwrap(),
            1
        );
        let state: String = db
            .query_row(
                "SELECT state FROM automatic_pr_notifications WHERE id=?1",
                [&sent[0]],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "queued");
        assert_eq!(
            dispatch_with(&mut db, |_, _, _, _| panic!("must not resend")).unwrap(),
            0
        );
    }

    #[test]
    fn failed_intent_before_send_retries_without_sending() {
        let mut db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
        record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "closed",
            "2099-01-01T00:00:00Z",
            "close-pre-intent",
            &json!({"action":"closed"}),
        )
        .unwrap();
        codex_wake::pr_ci_runtime::record_native_wake_recovery(
            &db,
            thread,
            "native_queue_resume_warning",
            "11111111-1111-4111-8111-111111111112",
        )
        .unwrap();
        db.execute("DELETE FROM native_wake_recovery", []).unwrap();
        db.execute_batch(
            "CREATE TRIGGER reject_intent BEFORE INSERT ON native_wake_recovery
            BEGIN SELECT RAISE(ABORT,'db unavailable'); END;",
        )
        .unwrap();
        assert_eq!(
            dispatch_with_clock(&mut db, |_, _, _, _| panic!("must not send"), || 1_000).unwrap(),
            1
        );
        let (state, next): (String, i64) = db
            .query_row(
                "SELECT state,available_at_ms FROM automatic_pr_notifications",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((state.as_str(), next), ("pending", 6_000));
        db.execute_batch("DROP TRIGGER reject_intent").unwrap();
        assert_eq!(
            dispatch_with_clock(&mut db, |_, _, _, _| Ok(("queued".into(), None)), || 6_000)
                .unwrap(),
            1
        );
    }

    #[test]
    fn slow_before_send_failure_defers_only_that_destination() {
        let mut db = Connection::open_in_memory().unwrap();
        let failed_thread = "11111111-1111-4111-8111-111111111111";
        let healthy_thread = "22222222-2222-4222-8222-222222222222";
        register(&db, "pull_request", "owner/repo", "7", failed_thread).unwrap();
        register(&db, "pull_request", "owner/repo", "7", healthy_thread).unwrap();
        record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "closed",
            "2099-01-01T00:00:00Z",
            "close-destinations",
            &json!({"action":"closed"}),
        )
        .unwrap();
        db.execute(
            "UPDATE automatic_pr_notifications SET created_at=CASE thread
                WHEN ?1 THEN '2000-01-01 00:00:00' ELSE '2000-01-01 00:00:01' END",
            params![failed_thread],
        )
        .unwrap();

        let clock = std::cell::Cell::new(10_000);
        let mut attempts = Vec::new();
        assert_eq!(
            dispatch_with_clock(
                &mut db,
                |thread, _, _, _| {
                    attempts.push(thread.to_owned());
                    if thread == failed_thread {
                        clock.set(25_000);
                        Err(crate::execution::TargetUnavailableBeforeSend.into())
                    } else {
                        Ok(("queued".into(), None))
                    }
                },
                || clock.get(),
            )
            .unwrap(),
            2
        );
        assert_eq!(attempts, [failed_thread, healthy_thread]);

        let states: Vec<(String, String, i64)> = {
            let mut statement = db
                .prepare(
                    "SELECT thread,state,available_at_ms FROM automatic_pr_notifications
                     ORDER BY thread",
                )
                .unwrap();
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(states[0], (failed_thread.into(), "pending".into(), 30_000));
        assert_eq!(states[1], (healthy_thread.into(), "queued".into(), 0));

        let mut retried = false;
        assert_eq!(
            dispatch_with_clock(
                &mut db,
                |thread, _, _, _| {
                    assert_eq!(thread, failed_thread);
                    retried = true;
                    Ok(("queued".into(), None))
                },
                || 30_000,
            )
            .unwrap(),
            1
        );
        assert!(retried);
    }

    #[test]
    fn claim_order_uses_fractional_creation_time_and_respects_retry_gate() {
        let db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
        for key in ["later", "earlier"] {
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "closed",
                "2099-01-01T00:00:00Z",
                key,
                &json!({"action":"closed"}),
            )
            .unwrap();
        }
        db.execute_batch(
            "UPDATE automatic_pr_notifications SET created_at=CASE event_key
            WHEN 'later' THEN '2000-01-01 00:00:00.750' ELSE '2000-01-01 00:00:00.250' END;",
        )
        .unwrap();
        let selected = claim_next(&db, 946_684_801_000, &HashSet::new())
            .unwrap()
            .unwrap();
        assert_eq!(selected.event_key, "earlier");
        db.execute("UPDATE automatic_pr_notifications SET created_at='invalid',available_at_ms=946684802000 WHERE event_key='later'", []).unwrap();
        assert!(
            claim_next(&db, 946_684_801_999, &HashSet::new())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            claim_next(&db, 946_684_802_000, &HashSet::new())
                .unwrap()
                .unwrap()
                .event_key,
            "later"
        );
    }

    #[test]
    fn slow_retries_do_not_starve_a_newer_notification() {
        let mut db = Connection::open_in_memory().unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
        for index in 0..17 {
            record_event(
                &db,
                "pull_request",
                "owner/repo",
                "7",
                "closed",
                "2099-01-01T00:00:00Z",
                &format!("event-{index:02}"),
                &json!({"action":"closed"}),
            )
            .unwrap();
        }
        db.execute_batch("UPDATE automatic_pr_notifications SET created_at='2000-01-01 00:00:00.250';
            UPDATE automatic_pr_notifications SET created_at='2000-01-01 00:00:00.750' WHERE event_key='event-16';").unwrap();
        let healthy: String = db
            .query_row(
                "SELECT id FROM automatic_pr_notifications WHERE event_key='event-16'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let clock = std::cell::Cell::new(946_684_801_000_i64);
        let mut attempts = Vec::new();
        let mut queue = |_: &str, _: &str, id: &str, _: bool| {
            attempts.push(id.to_owned());
            if id == healthy {
                Ok(("queued".into(), None))
            } else {
                clock.set(clock.get() + 6_000);
                Err(crate::execution::TargetUnavailableBeforeSend.into())
            }
        };
        assert_eq!(
            dispatch_with_clock(&mut db, &mut queue, || clock.get()).unwrap(),
            16
        );
        assert_eq!(
            dispatch_with_clock(&mut db, &mut queue, || clock.get()).unwrap(),
            16
        );
        assert!(!attempts[..16].contains(&healthy));
        assert_eq!(attempts[16], healthy);
        assert_eq!(
            attempts
                .iter()
                .filter(|id| id.as_str() == healthy.as_str())
                .count(),
            1
        );
        let state: String = db
            .query_row(
                "SELECT state FROM automatic_pr_notifications WHERE id=?1",
                [&healthy],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "queued");
    }

    #[test]
    fn before_send_retry_is_not_retried_again_in_same_batch() {
        let mut db = Connection::open_in_memory().unwrap();
        let failed_thread = "11111111-1111-4111-8111-111111111111";
        let healthy_thread = "22222222-2222-4222-8222-222222222222";
        register(&db, "pull_request", "owner/repo", "7", failed_thread).unwrap();
        register(&db, "pull_request", "owner/repo", "7", healthy_thread).unwrap();
        record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "closed",
            "2099-01-01T00:00:00Z",
            "close-retry-batch",
            &json!({"action":"closed"}),
        )
        .unwrap();
        db.execute(
            "UPDATE automatic_pr_notifications SET created_at=CASE thread
                WHEN ?1 THEN '2000-01-01 00:00:00' ELSE '2000-01-01 00:00:01' END",
            params![failed_thread],
        )
        .unwrap();

        let now_calls = std::cell::Cell::new(0);
        let mut fail_once = true;
        let mut attempts = Vec::new();
        assert_eq!(
            dispatch_with_clock(
                &mut db,
                |thread, _, _, _| {
                    attempts.push(thread.to_owned());
                    if thread == failed_thread && fail_once {
                        fail_once = false;
                        Err(crate::execution::TargetUnavailableBeforeSend.into())
                    } else {
                        Ok(("queued".into(), None))
                    }
                },
                || {
                    let call = now_calls.get();
                    now_calls.set(call + 1);
                    match call {
                        0 | 1 => 10_000,
                        _ => 30_000,
                    }
                },
            )
            .unwrap(),
            2
        );
        assert_eq!(attempts, [failed_thread, healthy_thread]);
    }

    #[test]
    fn accepted_queue_resume_warning_is_persisted_without_redelivery() {
        let mut db = Connection::open_in_memory().unwrap();
        register(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "11111111-1111-4111-8111-111111111111",
        )
        .unwrap();
        record_event(
            &db,
            "pull_request",
            "owner/repo",
            "7",
            "synchronize",
            "2099-01-01T00:00:00Z",
            "pr-event-wake-warning",
            &serde_json::json!({"updated_at":"2026-11-09T00:00:00Z"}),
        )
        .unwrap();

        let mut accepted_id = None;
        assert_eq!(
            dispatch_with(&mut db, |_, _, id, _| {
                accepted_id = Some(id.to_owned());
                Ok(("queued".into(), Some("native_queue_resume_warning".into())))
            })
            .unwrap(),
            1
        );
        let (state, recovery_reason, recovery_json): (String, Option<String>, Option<String>) = db
            .query_row(
                "SELECT notification.state,recovery.reason,recovery.client_ids_json
                 FROM automatic_pr_notifications AS notification
                 LEFT JOIN native_wake_recovery AS recovery
                   ON recovery.thread=notification.thread
                 WHERE notification.event_key='pr-event-wake-warning'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, "queued");
        assert_eq!(
            recovery_reason.as_deref(),
            Some("native_queue_resume_warning")
        );
        let recovery_payload: serde_json::Value =
            serde_json::from_str(recovery_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            recovery_payload["client_ids"],
            json!([accepted_id.unwrap()])
        );
        assert_eq!(recovery_payload["unattributed"], json!(false));
        assert_eq!(
            dispatch_with(&mut db, |_, _, _, _| unreachable!()).unwrap(),
            0
        );
    }

    #[test]
    fn register_in_uses_and_does_not_commit_the_callers_transaction() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let tx = db.unchecked_transaction().unwrap();
        assert!(
            register_in(
                &tx,
                "pull_request",
                "owner/repo",
                "7",
                "11111111-1111-4111-8111-111111111111",
            )
            .unwrap()
        );
        assert!(!tx.is_autocommit());
        tx.rollback().unwrap();
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM automatic_pr_notification_listeners",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn first_poll_suppresses_history_but_captures_events_since_registration() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE waits(repo TEXT,run_id INTEGER,attempt INTEGER,sha TEXT,state TEXT)",
        )
        .unwrap();
        crate::subscriptions::initialize(&db).unwrap();
        crate::rules::initialize(&db).unwrap();
        crate::conditions::initialize(&db).unwrap();
        crate::polling::initialize(&db).unwrap();
        let thread = "11111111-1111-4111-8111-111111111111";
        register(&db, "pull_request", "owner/repo", "7", thread).unwrap();
        register(&db, "review", "owner/repo", "7", thread).unwrap();
        db.execute(
            "INSERT INTO github_poll_state(endpoint,page,cursor,next_poll_ms,backoff_ms,calls)
             VALUES('/repos/owner/repo/pulls/7',0,?1,0,60000,1),
                   ('/repos/owner/repo/pulls/7/reviews',0,'{}',0,60000,1)",
            [
                json!({"head":"a".repeat(40),"base":"main","state":"open","poll_seq":1})
                    .to_string(),
            ],
        )
        .unwrap();

        let review =
            |id, submitted_at, state| json!({"id":id,"submitted_at":submitted_at,"state":state});
        let pull_request = |head: &str, updated_at: &str| {
            json!({"number":7,"state":"open","updated_at":updated_at,
                "head":{"sha":head},"base":{"ref":"main"}})
        };
        let response = |body: Value| super::super::HttpResponse {
            status: 200,
            headers: Default::default(),
            body: serde_json::to_vec(&body).unwrap(),
        };
        let old_review = review(10, "2020-01-01T00:00:00Z", "APPROVED");
        let raced_review = review(11, "2099-01-01T00:00:00Z", "APPROVED");
        let initial_pr = pull_request(&"b".repeat(40), "2026-01-01T00:00:00Z");
        super::super::tick_with(&db, 1, |route, _| match route {
            "/repos/owner/repo/pulls/7" => Ok(response(initial_pr.clone())),
            "/repos/owner/repo/issues/7/timeline?per_page=100&page=1" => Ok(response(json!([]))),
            route if route.starts_with("/repos/owner/repo/pulls/7/reviews") => {
                Ok(response(json!([old_review.clone(), raced_review.clone()])))
            }
            _ => panic!("unexpected route {route}"),
        })
        .unwrap();
        let after_first_read = pending(&db).unwrap();
        assert_eq!(after_first_read.len(), 1);
        assert_eq!(after_first_read[0].event, "approved");
        assert_eq!(after_first_read[0].source["review"]["id"], 11);

        let next_pr = pull_request(&"c".repeat(40), "2099-01-01T00:00:00Z");
        let new_review = review(12, "2099-01-01T00:00:00Z", "CHANGES_REQUESTED");
        let mut fetch = |route: &str, _etag: Option<&str>| match route {
            "/repos/owner/repo/pulls/7" => Ok(response(next_pr.clone())),
            "/repos/owner/repo/issues/7/timeline?per_page=100&page=1" => Ok(response(json!([]))),
            route if route.starts_with("/repos/owner/repo/pulls/7/reviews") => {
                Ok(response(json!([
                    old_review.clone(),
                    raced_review.clone(),
                    new_review.clone()
                ])))
            }
            _ => panic!("unexpected route {route}"),
        };
        super::super::tick_with(&db, super::super::INTERVAL_MS + 1, &mut fetch).unwrap();
        let pending_after_events = pending(&db).unwrap();
        assert_eq!(pending_after_events.len(), 3);
        assert!(
            pending_after_events
                .iter()
                .any(|notice| notice.event == "synchronize")
        );
        assert!(
            pending_after_events
                .iter()
                .any(|notice| notice.event == "changes_requested")
        );

        super::super::tick_with(&db, super::super::INTERVAL_MS * 2 + 1, &mut fetch).unwrap();
        assert_eq!(pending(&db).unwrap().len(), 3);
    }

    #[test]
    fn event_in_listener_registration_second_is_included() {
        let db = Connection::open_in_memory().unwrap();
        register(
            &db,
            "review",
            "owner/repo",
            "7",
            "11111111-1111-4111-8111-111111111111",
        )
        .unwrap();
        let registered_second: i64 = db
            .query_row(
                "SELECT registered_at_sec FROM automatic_pr_notification_listeners",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let same_second: String = db
            .query_row(
                "SELECT strftime('%Y-%m-%dT%H:%M:%SZ',?1,'unixepoch')",
                [registered_second],
                |row| row.get(0),
            )
            .unwrap();
        let notifications = record_event(
            &db,
            "review",
            "owner/repo",
            "7",
            "approved",
            &same_second,
            "review-created-in-registration-second",
            &json!({"review":{"id":91}}),
        )
        .unwrap();
        assert_eq!(notifications.len(), 1);
    }
}

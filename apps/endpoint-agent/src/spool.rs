use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::{error::Error, path::Path};

use crate::audit::{MachineAudit, Software, SoftwareChange};
use crate::file_detection::ScanSummary;
use crate::network::Observation;
use std::{
    collections::BTreeSet,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CAPACITY: usize = 2_048;
const BATCH: usize = 32;
const REJECTION_HISTORY: usize = 128;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub struct Spool(Connection);

impl Spool {
    pub fn open(path: Option<&Path>) -> Result<Self> {
        let db = match path {
            Some(path) => Connection::open(path)?,
            None => Connection::open_in_memory()?,
        };
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS pending (
               sequence INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, payload TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS rejected (
               sequence INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE
             );
             CREATE TABLE IF NOT EXISTS telemetry_policy (
               singleton INTEGER PRIMARY KEY CHECK (singleton = 1), network_enabled INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS software_history (
               singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
               inventory TEXT NOT NULL, history TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pending_scan (
               singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
               summary TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS scan_schedule_state (
               singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
               due_at INTEGER NOT NULL, interval_seconds INTEGER NOT NULL
             );",
        )?;
        Ok(Self(db))
    }

    pub fn pending_scan(&self) -> Result<Option<ScanSummary>> {
        let summary: Option<String> = self
            .0
            .query_row(
                "SELECT summary FROM pending_scan WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(summary.as_deref().map(serde_json::from_str).transpose()?)
    }

    pub fn scan_startup_delay(&self, now: u64) -> Result<Duration> {
        let schedule: Option<(u64, u64)> = self
            .0
            .query_row(
                "SELECT due_at, interval_seconds FROM scan_schedule_state WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(schedule.map_or(Duration::ZERO, |(due_at, interval)| {
            Duration::from_secs(due_at.saturating_sub(now).min(interval).min(604_800))
        }))
    }

    pub fn save_scan(
        &mut self,
        summary: &ScanSummary,
        now: u64,
        interval: Option<Duration>,
    ) -> Result<()> {
        let tx = self.0.transaction()?;
        tx.execute(
            "INSERT INTO pending_scan VALUES (1, ?1)
             ON CONFLICT (singleton) DO UPDATE SET summary=excluded.summary",
            [serde_json::to_string(summary)?],
        )?;
        if let Some(interval) = interval {
            tx.execute(
                "INSERT INTO scan_schedule_state VALUES (1, ?1, ?2)
             ON CONFLICT (singleton) DO UPDATE SET due_at=excluded.due_at,
             interval_seconds=excluded.interval_seconds",
                params![now.saturating_add(interval.as_secs()), interval.as_secs()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn acknowledge_scan(&self, summary: &ScanSummary) -> Result<()> {
        self.0.execute(
            "DELETE FROM pending_scan WHERE singleton=1 AND summary=?1",
            [serde_json::to_string(summary)?],
        )?;
        Ok(())
    }

    pub fn track_software(&self, audit: &mut MachineAudit) -> Result<()> {
        let saved: Option<(String, String)> = self
            .0
            .query_row(
                "SELECT inventory, history FROM software_history WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let mut history: Vec<SoftwareChange> = match &saved {
            Some((_, history)) => serde_json::from_str(history)?,
            None => Vec::new(),
        };
        if let Some(snapshot) = audit
            .software
            .as_ref()
            .filter(|_| !audit.software_truncated)
        {
            let current: BTreeSet<Software> = snapshot.iter().cloned().collect();
            let previous = saved
                .map(|(inventory, _)| serde_json::from_str::<BTreeSet<Software>>(&inventory))
                .transpose()?;
            if let Some(previous) = previous {
                let observed_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                for (action, changes) in [
                    ("installed", current.difference(&previous)),
                    ("uninstalled", previous.difference(&current)),
                ] {
                    history.extend(changes.cloned().map(|software| SoftwareChange {
                        action: action.to_owned(),
                        software,
                        observed_at,
                    }));
                }
                let excess = history.len().saturating_sub(128);
                history.drain(..excess);
            }
            self.0.execute(
                "INSERT INTO software_history VALUES (1, ?1, ?2)
                 ON CONFLICT (singleton) DO UPDATE SET inventory=excluded.inventory, history=excluded.history",
                params![serde_json::to_string(&current)?, serde_json::to_string(&history)?],
            )?;
            audit.software_changes = Some(history);
        } else if saved.is_some() {
            audit.software_changes = Some(history);
        }
        Ok(())
    }

    pub fn network_enabled(&self) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT COALESCE((SELECT network_enabled FROM telemetry_policy WHERE singleton=1), 1)",
            [],
            |row| row.get(0),
        )?)
    }

    pub fn set_network_enabled(&self, enabled: bool) -> Result<()> {
        self.0.execute(
            "INSERT INTO telemetry_policy VALUES (1, ?1)
             ON CONFLICT (singleton) DO UPDATE SET network_enabled=excluded.network_enabled",
            [enabled],
        )?;
        Ok(())
    }

    pub fn enqueue(&mut self, observations: Vec<Observation>) -> Result<usize> {
        let tx = self.0.transaction()?;
        let count: usize = tx.query_row("SELECT count(*) FROM pending", [], |row| row.get(0))?;
        let free = CAPACITY.saturating_sub(count);
        let skipped = observations.len().saturating_sub(free);
        for item in observations.into_iter().take(free) {
            tx.execute(
                "INSERT INTO pending(id,payload) VALUES (?1,?2)",
                params![item.observation_id, serde_json::to_string(&item)?],
            )?;
        }
        tx.commit()?;
        Ok(skipped)
    }

    pub fn pending(&self) -> Result<Vec<(String, Value)>> {
        let mut statement = self
            .0
            .prepare("SELECT id,payload FROM pending ORDER BY sequence LIMIT ?1")?;
        let rows = statement.query_map([BATCH], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.map(|row| {
            let (id, payload) = row?;
            Ok((id, serde_json::from_str(&payload)?))
        })
        .collect()
    }

    pub fn acknowledge(
        &mut self,
        sent: &[(String, Value)],
        accepted: &[String],
        conflicts: &[String],
    ) -> Result<()> {
        let mut remaining: std::collections::HashSet<_> = sent.iter().map(|(id, _)| id).collect();
        for id in accepted.iter().chain(conflicts) {
            if !remaining.remove(id) {
                return Err(
                    "server acknowledgment contains a duplicate or unknown observation ID".into(),
                );
            }
        }
        if !remaining.is_empty() {
            return Err("server acknowledgment omitted observations".into());
        }
        let tx = self.0.transaction()?;
        for id in conflicts {
            tx.execute("INSERT OR IGNORE INTO rejected (id) VALUES (?1)", [id])?;
        }
        for id in accepted.iter().chain(conflicts) {
            tx.execute("DELETE FROM pending WHERE id=?1", [id])?;
        }
        if !conflicts.is_empty() {
            tx.execute(
                "DELETE FROM rejected WHERE sequence IN (
                   SELECT sequence FROM rejected ORDER BY sequence DESC LIMIT -1 OFFSET ?1
                 )",
                [REJECTION_HISTORY],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn survives_reopen_and_removes_only_acknowledged_rows() -> Result<()> {
        let path = std::env::temp_dir().join(format!("esp-spool-{}.sqlite", Uuid::new_v4()));
        let result = (|| -> Result<()> {
            let spool = Spool::open(Some(&path))?;
            assert!(spool.pending_scan()?.is_none());
            let mut spool = spool;
            assert_eq!(spool.scan_startup_delay(100)?, Duration::ZERO);
            spool.save_scan(&ScanSummary::default(), 100, Some(Duration::from_secs(300)))?;
            assert!(spool.network_enabled()?);
            spool.set_network_enabled(false)?;
            for id in ["first", "second"] {
                spool
                    .0
                    .execute("INSERT INTO pending(id,payload) VALUES (?1,'{}')", [id])?;
            }
            drop(spool);
            let mut spool = Spool::open(Some(&path))?;
            let pending = spool.pending_scan()?.expect("scan survives restart");
            assert_eq!(spool.scan_startup_delay(120)?, Duration::from_secs(280));
            assert_eq!(spool.scan_startup_delay(0)?, Duration::from_secs(300));
            spool.acknowledge_scan(&pending)?;
            assert!(spool.pending_scan()?.is_none());
            assert_eq!(spool.scan_startup_delay(401)?, Duration::ZERO);
            assert!(!spool.network_enabled()?);
            let batch = spool.pending()?;
            assert_eq!(batch.len(), 2);
            assert!(spool.acknowledge(&batch, &["unknown".into()], &[]).is_err());
            assert!(spool.acknowledge(&batch, &["first".into()], &[]).is_err());
            assert!(spool
                .acknowledge(&batch, &["first".into()], &["first".into()])
                .is_err());
            assert_eq!(spool.pending()?.len(), 2);
            spool.acknowledge(&batch, &["first".into()], &["second".into()])?;
            assert!(spool.pending()?.is_empty());
            let rejected: String = spool
                .0
                .query_row("SELECT id FROM rejected", [], |row| row.get(0))?;
            assert_eq!(rejected, "second");
            Ok(())
        })();
        std::fs::remove_file(path)?;
        result
    }
}

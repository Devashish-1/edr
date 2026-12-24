use rusqlite::{params, Connection};
use serde_json::Value;
use std::{error::Error, path::Path};

use crate::network::Observation;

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
             );",
        )?;
        Ok(Self(db))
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
            assert!(spool.network_enabled()?);
            spool.set_network_enabled(false)?;
            for id in ["first", "second"] {
                spool
                    .0
                    .execute("INSERT INTO pending(id,payload) VALUES (?1,'{}')", [id])?;
            }
            drop(spool);
            let mut spool = Spool::open(Some(&path))?;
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

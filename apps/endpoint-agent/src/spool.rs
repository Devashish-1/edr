use rusqlite::{params, Connection};
use serde_json::Value;
use std::{error::Error, path::Path};

use crate::network::Observation;

const CAPACITY: usize = 2_048;
const BATCH: usize = 32;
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
             );",
        )?;
        Ok(Self(db))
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

    pub fn acknowledge(&mut self, sent: &[(String, Value)], accepted: &[String]) -> Result<()> {
        if accepted
            .iter()
            .any(|id| !sent.iter().any(|(sent_id, _)| sent_id == id))
        {
            return Err("server acknowledgment references an observation outside the batch".into());
        }
        let tx = self.0.transaction()?;
        for id in accepted {
            tx.execute("DELETE FROM pending WHERE id=?1", [id])?;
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
            for id in ["first", "second"] {
                spool
                    .0
                    .execute("INSERT INTO pending(id,payload) VALUES (?1,'{}')", [id])?;
            }
            drop(spool);
            let mut spool = Spool::open(Some(&path))?;
            let batch = spool.pending()?;
            assert_eq!(batch.len(), 2);
            assert!(spool.acknowledge(&batch, &["unknown".into()]).is_err());
            assert_eq!(spool.pending()?.len(), 2);
            spool.acknowledge(&batch, &["first".into()])?;
            assert_eq!(spool.pending()?[0].0, "second");
            Ok(())
        })();
        std::fs::remove_file(path)?;
        result
    }
}

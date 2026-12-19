//! Persistencia del servidor en SQLite (P4 / E.3): emparejamientos y espejo de
//! la auditoría con cadena de hashes. La base sobrevive a reinicios; la fuente
//! tamper-evident de auditoría sigue siendo el log JSONL (`rd-audit`) y aquí se
//! guarda cada registro con su `seq`/`prev`/`hash` para consulta y recuperación.

use std::{
    path::Path,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use rd_audit::AuditRecord;
use rusqlite::{params, Connection};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("SQLite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Emparejamiento persistido en el servidor: qué cliente está autorizado para
/// solicitar sesiones a qué agente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPairing {
    pub agent_device_id: String,
    pub agent_public_key: String,
    pub client_public_key: String,
    pub client_name: String,
    pub paired_at_unix: u64,
}

/// Registro de auditoría tal como se guardó en SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAuditRecord {
    pub seq: u64,
    pub ts_ms: u64,
    pub kind: String,
    pub data_json: String,
    pub prev: String,
    pub hash: String,
}

pub struct ServerStore {
    conn: Mutex<Connection>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl ServerStore {
    /// Abre (o crea) la base SQLite en `path` y aplica el esquema.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS pairings (
                 agent_device_id   TEXT NOT NULL,
                 agent_public_key  TEXT NOT NULL,
                 client_public_key TEXT NOT NULL,
                 client_name       TEXT NOT NULL,
                 paired_at_unix    INTEGER NOT NULL,
                 PRIMARY KEY (agent_device_id, client_public_key)
             );
             CREATE TABLE IF NOT EXISTS audit (
                 seq       INTEGER PRIMARY KEY,
                 ts_ms     INTEGER NOT NULL,
                 kind      TEXT NOT NULL,
                 data_json TEXT NOT NULL,
                 prev      TEXT NOT NULL,
                 hash      TEXT NOT NULL
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn record_pairing(
        &self,
        agent_device_id: &str,
        agent_public_key: &str,
        client_public_key: &str,
        client_name: &str,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO pairings
                 (agent_device_id, agent_public_key, client_public_key, client_name, paired_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(agent_device_id, client_public_key) DO UPDATE SET
                 agent_public_key = excluded.agent_public_key,
                 client_name = excluded.client_name,
                 paired_at_unix = excluded.paired_at_unix",
            params![
                agent_device_id,
                agent_public_key,
                client_public_key,
                client_name,
                now_unix() as i64
            ],
        )?;
        Ok(())
    }

    pub fn is_paired(&self, agent_device_id: &str, client_public_key: &str) -> bool {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT COUNT(*) FROM pairings WHERE agent_device_id = ?1 AND client_public_key = ?2",
            params![agent_device_id, client_public_key],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    pub fn list_pairings(&self) -> Result<Vec<StoredPairing>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT agent_device_id, agent_public_key, client_public_key, client_name, paired_at_unix
             FROM pairings ORDER BY paired_at_unix, agent_device_id, client_public_key",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(StoredPairing {
                agent_device_id: row.get(0)?,
                agent_public_key: row.get(1)?,
                client_public_key: row.get(2)?,
                client_name: row.get(3)?,
                paired_at_unix: row.get::<_, i64>(4)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn record_audit(&self, record: &AuditRecord) -> Result<(), StoreError> {
        let data_json = serde_json::to_string(&record.data).unwrap_or_else(|_| "null".into());
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR IGNORE INTO audit (seq, ts_ms, kind, data_json, prev, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.seq as i64,
                record.ts as i64,
                record.kind,
                data_json,
                record.prev,
                record.hash
            ],
        )?;
        Ok(())
    }

    pub fn audit_count(&self) -> Result<u64, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM audit", [], |row| row.get(0))?;
        Ok(n as u64)
    }

    pub fn audit_records(&self) -> Result<Vec<StoredAuditRecord>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT seq, ts_ms, kind, data_json, prev, hash FROM audit ORDER BY seq",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(StoredAuditRecord {
                seq: row.get::<_, i64>(0)? as u64,
                ts_ms: row.get::<_, i64>(1)? as u64,
                kind: row.get(2)?,
                data_json: row.get(3)?,
                prev: row.get(4)?,
                hash: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_db(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("rd-server-test-{name}-{}.db", rd_crypto::random_hex(6)))
    }

    #[test]
    fn emparejamientos_y_auditoria_sobreviven_a_reabrir_la_base() {
        let path = temp_db("persist");
        {
            let store = ServerStore::open(&path).unwrap();
            store
                .record_pairing("dev1", "agpub", "clipub", "Cliente")
                .unwrap();
            assert!(store.is_paired("dev1", "clipub"));
            assert!(!store.is_paired("dev1", "otro"));
            let log = rd_audit::AuditLog::open(path.with_extension("jsonl")).unwrap();
            let rec = log
                .append_record("prueba", json!({ "x": 1 }))
                .unwrap();
            store.record_audit(&rec).unwrap();
        }
        {
            let store = ServerStore::open(&path).unwrap();
            let pairings = store.list_pairings().unwrap();
            assert_eq!(pairings.len(), 1);
            assert_eq!(pairings[0].agent_device_id, "dev1");
            assert_eq!(pairings[0].client_public_key, "clipub");
            assert_eq!(pairings[0].client_name, "Cliente");
            assert!(store.is_paired("dev1", "clipub"));
            let audit = store.audit_records().unwrap();
            assert_eq!(audit.len(), 1);
            assert_eq!(audit[0].seq, 1);
            assert_eq!(audit[0].kind, "prueba");
            assert_eq!(store.audit_count().unwrap(), 1);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("jsonl"));
        let _ = std::fs::remove_file(path.with_extension("jsonl-wal"));
        let _ = std::fs::remove_file(path.with_extension("jsonl-shm"));
    }

    #[test]
    fn upsert_de_emparejamiento_no_duplica() {
        let store = ServerStore::open_in_memory().unwrap();
        store.record_pairing("dev", "ag", "cli", "A").unwrap();
        store.record_pairing("dev", "ag2", "cli", "B").unwrap();
        let rows = store.list_pairings().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].agent_public_key, "ag2");
        assert_eq!(rows[0].client_name, "B");
    }
}

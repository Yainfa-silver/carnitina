//! Registro de auditoría append-only con cadena de hashes.
//!
//! Cada línea (JSON) contiene el hash de la anterior, de modo que modificar, insertar
//! o eliminar un registro intermedio rompe la cadena y `verify` lo detecta.
//! Limitación: borrar los últimos registros no se detecta solo con la cadena; por eso
//! conviene replicar periódicamente el último hash a un almacén externo (ver docs).

use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Hash previo del primer registro.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("error de E/S en el registro de auditoría: {0}")]
    Io(#[from] std::io::Error),
    #[error("registro ilegible en la línea {0}")]
    Unreadable(usize),
    #[error("cadena de auditoría rota en la línea {0}: el registro fue alterado, insertado o eliminado")]
    Broken(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub entries: u64,
    pub last_hash: String,
}

/// Registro recién añadido al log, con su posición y hash en la cadena. Lo usan
/// los almacenes secundarios (p. ej. SQLite en el servidor) para replicar la
/// auditoría sin volver a calcular la cadena.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: u64,
    pub ts: u64,
    pub kind: String,
    pub data: Value,
    pub prev: String,
    pub hash: String,
}

struct State {
    seq: u64,
    prev: String,
}

pub struct AuditLog {
    path: PathBuf,
    state: Mutex<State>,
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn compute_hash(prev: &str, seq: u64, ts: u64, kind: &str, data_json: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{prev}|{seq}|{ts}|{kind}|{data_json}").as_bytes());
    hex::encode(hasher.finalize())
}

/// Recorre el archivo comprobando la cadena. Devuelve el número de registros y el último hash.
pub fn verify(path: &Path) -> Result<VerifyReport, AuditError> {
    if !path.exists() {
        return Ok(VerifyReport {
            entries: 0,
            last_hash: GENESIS.to_string(),
        });
    }
    let file = fs::File::open(path)?;
    let mut prev = GENESIS.to_string();
    let mut expected_seq: u64 = 0;
    for (idx, line) in BufReader::new(file).lines().enumerate() {
        let line_no = idx + 1;
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: Value = serde_json::from_str(&line).map_err(|_| AuditError::Unreadable(line_no))?;
        let seq = entry["seq"].as_u64().ok_or(AuditError::Unreadable(line_no))?;
        let ts = entry["ts"].as_u64().ok_or(AuditError::Unreadable(line_no))?;
        let kind = entry["kind"].as_str().ok_or(AuditError::Unreadable(line_no))?;
        let stored_prev = entry["prev"].as_str().ok_or(AuditError::Unreadable(line_no))?;
        let stored_hash = entry["hash"].as_str().ok_or(AuditError::Unreadable(line_no))?;
        let data_json = serde_json::to_string(&entry["data"]).map_err(|_| AuditError::Unreadable(line_no))?;

        expected_seq += 1;
        if seq != expected_seq || stored_prev != prev {
            return Err(AuditError::Broken(line_no));
        }
        let computed = compute_hash(&prev, seq, ts, kind, &data_json);
        if computed != stored_hash {
            return Err(AuditError::Broken(line_no));
        }
        prev = computed;
    }
    Ok(VerifyReport {
        entries: expected_seq,
        last_hash: prev,
    })
}

impl AuditLog {
    /// Abre (o crea) el registro. Si la cadena existente está rota, no se escribe nada más.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let report = verify(&path)?;
        Ok(Self {
            path,
            state: Mutex::new(State {
                seq: report.entries,
                prev: report.last_hash,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Añade un registro y lo sincroniza a disco antes de devolver el control.
    pub fn append(&self, kind: &str, data: Value) -> Result<(), AuditError> {
        self.append_record(kind, data).map(|_| ())
    }

    /// Como `append`, pero devuelve el registro con `seq`, `prev` y `hash`.
    pub fn append_record(&self, kind: &str, data: Value) -> Result<AuditRecord, AuditError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let seq = state.seq + 1;
        let ts = now_millis();
        let data_json = serde_json::to_string(&data).map_err(|_| AuditError::Unreadable(0))?;
        let prev = state.prev.clone();
        let hash = compute_hash(&prev, seq, ts, kind, &data_json);
        let line = json!({
            "seq": seq,
            "ts": ts,
            "kind": kind,
            "data": data,
            "prev": prev,
            "hash": hash,
        });
        let mut file = OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{line}")?;
        file.sync_data()?;
        state.seq = seq;
        state.prev = hash.clone();
        Ok(AuditRecord {
            seq,
            ts,
            kind: kind.to_string(),
            data,
            prev,
            hash,
        })
    }

    /// Registra una alerta de seguridad (además de un log de nivel error).
    pub fn alert(&self, reason: &str, data: Value) -> Result<(), AuditError> {
        self.alert_record(reason, data).map(|_| ())
    }

    pub fn alert_record(&self, reason: &str, data: Value) -> Result<AuditRecord, AuditError> {
        tracing::error!(%reason, "ALERTA DE SEGURIDAD");
        self.append_record("alert", json!({ "reason": reason, "details": data }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!("rd-audit-{name}-{}", rd_hex()))
            .join("audit.jsonl")
    }

    fn rd_hex() -> String {
        let mut h = Sha256::new();
        h.update(now_millis().to_be_bytes());
        h.update(std::process::id().to_be_bytes());
        h.update(std::thread::current().name().unwrap_or("").as_bytes());
        hex::encode(&h.finalize()[..6])
    }

    #[test]
    fn cadena_valida_y_reanudable() {
        let path = temp_path("ok");
        {
            let log = AuditLog::open(&path).unwrap();
            log.append("a", json!({"x": 1})).unwrap();
            log.append("b", json!({"y": "dos"})).unwrap();
        }
        let log = AuditLog::open(&path).unwrap();
        log.append("c", json!({})).unwrap();
        let report = verify(&path).unwrap();
        assert_eq!(report.entries, 3);
    }

    #[test]
    fn detecta_modificacion_de_datos() {
        let path = temp_path("mod");
        let log = AuditLog::open(&path).unwrap();
        log.append("a", json!({"permitido": false})).unwrap();
        log.append("b", json!({})).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("\"permitido\":false", "\"permitido\":true")).unwrap();
        assert!(matches!(verify(&path), Err(AuditError::Broken(1))));
    }

    #[test]
    fn detecta_eliminacion_de_registro_intermedio() {
        let path = temp_path("del");
        let log = AuditLog::open(&path).unwrap();
        log.append("a", json!({})).unwrap();
        log.append("b", json!({})).unwrap();
        log.append("c", json!({})).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let kept: Vec<&str> = text.lines().enumerate().filter(|(i, _)| *i != 1).map(|(_, l)| l).collect();
        fs::write(&path, kept.join("\n") + "\n").unwrap();
        assert!(matches!(verify(&path), Err(AuditError::Broken(2))));
    }

    #[test]
    fn no_se_puede_reanudar_una_cadena_rota() {
        let path = temp_path("rota");
        let log = AuditLog::open(&path).unwrap();
        log.append("a", json!({"v": 1})).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("\"v\":1", "\"v\":2")).unwrap();
        assert!(AuditLog::open(&path).is_err());
    }

    #[test]
    fn alerta_queda_registrada() {
        let path = temp_path("alert");
        let log = AuditLog::open(&path).unwrap();
        log.alert("fuerza_bruta", json!({"ip": "10.0.0.1"})).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"kind\":\"alert\""));
        assert_eq!(verify(&path).unwrap().entries, 1);
    }
}

//! Persistencia local del agente: identidad (protegida con DPAPI) y clientes emparejados.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use rd_crypto::{keystore, Identity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedClient {
    pub client_public_key: String,
    pub client_name: String,
    pub paired_at_unix: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("error de E/S: {0}")]
    Io(#[from] std::io::Error),
    #[error("identidad: {0}")]
    Identity(#[from] keystore::KeystoreError),
    #[error("datos de emparejamiento corruptos: {0}")]
    CorruptJson(String),
}

/// Directorio de datos del agente. `RD_DATA_DIR` lo sobrescribe (útil en pruebas).
pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("RD_DATA_DIR") {
        return PathBuf::from(dir);
    }
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("RemoteDesktop").join("agent")
}

fn paired_path(dir: &Path) -> PathBuf {
    dir.join("paired_clients.json")
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Carga la identidad del agente o crea una nueva si no existe.
pub fn load_or_create_identity(dir: &Path) -> Result<Identity, StoreError> {
    Ok(keystore::load_or_create(&dir.join("identity.key"))?)
}

pub fn load_paired(dir: &Path) -> Result<Vec<PairedClient>, StoreError> {
    let path = paired_path(dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    serde_json::from_str(&text).map_err(|e| StoreError::CorruptJson(e.to_string()))
}

fn save_paired(dir: &Path, clients: &[PairedClient]) -> Result<(), StoreError> {
    fs::create_dir_all(dir)?;
    let text = serde_json::to_string_pretty(clients)
        .map_err(|e| StoreError::CorruptJson(e.to_string()))?;
    let tmp = paired_path(dir).with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, paired_path(dir))?;
    Ok(())
}

pub fn is_paired(dir: &Path, client_public_key: &str) -> bool {
    load_paired(dir)
        .map(|clients| {
            clients
                .iter()
                .any(|c| c.client_public_key == client_public_key)
        })
        .unwrap_or(false)
}

pub fn add_paired(dir: &Path, client_public_key: &str, client_name: &str) -> Result<(), StoreError> {
    let mut clients = load_paired(dir)?;
    if !clients
        .iter()
        .any(|c| c.client_public_key == client_public_key)
    {
        clients.push(PairedClient {
            client_public_key: client_public_key.to_string(),
            client_name: client_name.to_string(),
            paired_at_unix: now_unix(),
        });
        save_paired(dir, &clients)?;
    }
    Ok(())
}

/// Revoca los clientes cuya clave empieza por `prefix` (o todos si `prefix == "all"`).
/// Devuelve cuántos se eliminaron.
pub fn revoke(dir: &Path, prefix: &str) -> Result<usize, StoreError> {
    let clients = load_paired(dir)?;
    let before = clients.len();
    let kept: Vec<PairedClient> = clients
        .into_iter()
        .filter(|c| !(prefix == "all" || c.client_public_key.starts_with(prefix)))
        .collect();
    let removed = before - kept.len();
    if removed > 0 {
        save_paired(dir, &kept)?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("rd-agent-test-{name}-{}", rd_crypto::random_hex(4)))
    }

    #[test]
    fn identidad_persistente_entre_cargas() {
        let dir = temp_dir("id");
        let a = load_or_create_identity(&dir).unwrap();
        let b = load_or_create_identity(&dir).unwrap();
        assert_eq!(a.public_key_hex(), b.public_key_hex());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn emparejamiento_persistente_y_sin_duplicados() {
        let dir = temp_dir("paired");
        assert!(!is_paired(&dir, "abc"));
        add_paired(&dir, "abc", "Cliente").unwrap();
        add_paired(&dir, "abc", "Cliente").unwrap();
        assert!(is_paired(&dir, "abc"));
        assert_eq!(load_paired(&dir).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revocar_por_prefijo_y_todos() {
        let dir = temp_dir("revoke");
        add_paired(&dir, "aaa111", "A").unwrap();
        add_paired(&dir, "bbb222", "B").unwrap();
        add_paired(&dir, "bbb333", "C").unwrap();
        assert_eq!(revoke(&dir, "bbb").unwrap(), 2);
        assert!(is_paired(&dir, "aaa111"));
        assert!(!is_paired(&dir, "bbb222"));
        assert_eq!(revoke(&dir, "all").unwrap(), 1);
        assert!(load_paired(&dir).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}

//! Persistencia local del cliente: identidad propia y agentes emparejados.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use rd_crypto::Identity;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedAgent {
    pub device_id: String,
    pub public_key: String,
    pub name: String,
    pub paired_at_unix: u64,
    /// Destino `ip:puerto` del host con el que se emparejó (vacío en datos antiguos).
    #[serde(default)]
    pub host: String,
}

/// Huella TLS confirmada para un destino `ip:puerto`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedHost {
    pub host: String,
    pub fingerprint: String,
    pub saved_at_unix: u64,
}

/// Directorio de datos del cliente. `RD_DATA_DIR` lo sobrescribe.
pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("RD_DATA_DIR") {
        return PathBuf::from(dir);
    }
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("RemoteDesktop").join("client")
}

fn identity_path(dir: &Path) -> PathBuf {
    dir.join("identity.key")
}

fn agents_path(dir: &Path) -> PathBuf {
    dir.join("paired_agents.json")
}

fn known_hosts_path(dir: &Path) -> PathBuf {
    dir.join("known_hosts.json")
}

/// Huellas TLS guardadas (confianza al primer uso).
pub fn load_pins(dir: &Path) -> Vec<PinnedHost> {
    let Ok(text) = fs::read_to_string(known_hosts_path(dir)) else {
        return Vec::new();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

fn save_pins(dir: &Path, pins: &[PinnedHost]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(pins).map_err(|e| e.to_string())?;
    fs::write(known_hosts_path(dir), text).map_err(|e| e.to_string())
}

pub fn pin_for(dir: &Path, host: &str) -> Option<String> {
    load_pins(dir)
        .into_iter()
        .find(|p| p.host == host)
        .map(|p| p.fingerprint)
}

/// Guarda o sustituye la huella de un host. Debe llamarse solo tras la
/// confirmación explícita del usuario (primera vez o huella cambiada).
pub fn save_pin(dir: &Path, host: &str, fingerprint: &str) -> Result<(), String> {
    let mut pins = load_pins(dir);
    pins.retain(|p| p.host != host);
    pins.push(PinnedHost {
        host: host.to_string(),
        fingerprint: fingerprint.to_string(),
        saved_at_unix: now_unix(),
    });
    save_pins(dir, &pins)
}

/// Agente emparejado con un destino concreto, si existe.
pub fn agent_for_host<'a>(agents: &'a [PairedAgent], host: &str) -> Option<&'a PairedAgent> {
    agents.iter().find(|a| a.host == host)
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn load_or_create_identity(dir: &Path) -> Result<Identity, String> {
    let path = identity_path(dir);
    if path.exists() {
        let seed = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        Identity::from_seed_hex(seed.trim()).map_err(|_| "identidad del cliente corrupta".to_string())
    } else {
        let identity = Identity::generate();
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        fs::write(&path, identity.seed_hex()).map_err(|e| e.to_string())?;
        Ok(identity)
    }
}

pub fn load_agents(dir: &Path) -> Vec<PairedAgent> {
    let path = agents_path(dir);
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

fn save_agents(dir: &Path, agents: &[PairedAgent]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(agents).map_err(|e| e.to_string())?;
    fs::write(agents_path(dir), text).map_err(|e| e.to_string())
}

pub fn upsert_agent(dir: &Path, agent: PairedAgent) -> Result<Vec<PairedAgent>, String> {
    let mut agents = load_agents(dir);
    agents.retain(|a| a.device_id != agent.device_id);
    agents.push(agent);
    save_agents(dir, &agents)?;
    Ok(agents)
}

pub fn remove_agent(dir: &Path, device_id: &str) -> Result<Vec<PairedAgent>, String> {
    let mut agents = load_agents(dir);
    agents.retain(|a| a.device_id != device_id);
    save_agents(dir, &agents)?;
    Ok(agents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guardar_y_eliminar_agentes() {
        let dir = std::env::temp_dir().join(format!("rd-client-test-{}", rd_crypto::random_hex(4)));
        let agent = PairedAgent {
            device_id: "abc".into(),
            public_key: "pk".into(),
            name: "Equipo abc".into(),
            paired_at_unix: 1,
            host: "192.168.1.20:8443".into(),
        };
        let agents = upsert_agent(&dir, agent.clone()).unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(load_agents(&dir), vec![agent.clone()]);
        // Upsert no duplica.
        upsert_agent(&dir, agent).unwrap();
        assert_eq!(load_agents(&dir).len(), 1);
        assert!(remove_agent(&dir, "abc").unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn identidad_del_cliente_persistente() {
        let dir = std::env::temp_dir().join(format!("rd-client-id-{}", rd_crypto::random_hex(4)));
        let a = load_or_create_identity(&dir).unwrap();
        let b = load_or_create_identity(&dir).unwrap();
        assert_eq!(a.public_key_hex(), b.public_key_hex());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn huellas_guardadas_por_host() {
        let dir = std::env::temp_dir().join(format!("rd-client-pin-{}", rd_crypto::random_hex(4)));
        assert_eq!(pin_for(&dir, "10.0.0.2:8443"), None);
        save_pin(&dir, "10.0.0.2:8443", &"aa".repeat(32)).unwrap();
        save_pin(&dir, "10.0.0.3:8443", &"bb".repeat(32)).unwrap();
        save_pin(&dir, "10.0.0.2:8443", &"cc".repeat(32)).unwrap();
        assert_eq!(load_pins(&dir).len(), 2);
        assert_eq!(pin_for(&dir, "10.0.0.2:8443"), Some("cc".repeat(32)));
        assert_eq!(pin_for(&dir, "10.0.0.3:8443"), Some("bb".repeat(32)));
        let _ = fs::remove_dir_all(&dir);
    }
}

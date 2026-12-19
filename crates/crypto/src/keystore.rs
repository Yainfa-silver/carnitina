//! Almacenamiento en disco de la clave privada de un dispositivo.
//!
//! En Windows la semilla se cifra con DPAPI (ligada al usuario de Windows).
//! Los ficheros antiguos en texto plano se migran automáticamente al cifrado.

use std::{fs, path::Path};

use crate::{CryptoError, Identity};

const PROTECTED_PREFIX: &str = "dpapi-v1:";

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    #[error("error de E/S en el almacén de claves: {0}")]
    Io(#[from] std::io::Error),
    #[error("la clave guardada no es válida")]
    Corrupt,
    #[error("no se pudo proteger o desproteger la clave: {0}")]
    Protection(String),
}

impl From<CryptoError> for KeystoreError {
    fn from(_: CryptoError) -> Self {
        KeystoreError::Corrupt
    }
}

fn protect(seed_hex: &str) -> Result<String, KeystoreError> {
    if cfg!(windows) {
        let blob = crate::dpapi::protect(seed_hex.as_bytes())
            .map_err(|e| KeystoreError::Protection(e.to_string()))?;
        Ok(format!("{PROTECTED_PREFIX}{}", hex::encode(blob)))
    } else {
        Ok(seed_hex.to_string())
    }
}

fn unprotect(stored: &str) -> Result<(String, bool), KeystoreError> {
    match stored.strip_prefix(PROTECTED_PREFIX) {
        Some(blob_hex) => {
            let blob = hex::decode(blob_hex).map_err(|_| KeystoreError::Corrupt)?;
            let plain = crate::dpapi::unprotect(&blob)
                .map_err(|e| KeystoreError::Protection(e.to_string()))?;
            let text = String::from_utf8(plain).map_err(|_| KeystoreError::Corrupt)?;
            Ok((text, false))
        }
        None => Ok((stored.trim().to_string(), true)),
    }
}

/// Carga la identidad de `path`, o la crea si no existe. Escribe siempre la forma protegida.
pub fn load_or_create(path: &Path) -> Result<Identity, KeystoreError> {
    if path.exists() {
        let stored = fs::read_to_string(path)?;
        let (seed, legacy) = unprotect(stored.trim())?;
        let identity = Identity::from_seed_hex(&seed)?;
        if legacy {
            save(path, &identity)?;
        }
        Ok(identity)
    } else {
        let identity = Identity::generate();
        save(path, &identity)?;
        Ok(identity)
    }
}

fn save(path: &Path, identity: &Identity) -> Result<(), KeystoreError> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let content = protect(&identity.seed_hex())?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crea_y_recarga_la_misma_identidad() {
        let dir = std::env::temp_dir().join(format!("rd-keystore-{}", crate::random_hex(4)));
        let path = dir.join("identity.key");
        let a = load_or_create(&path).unwrap();
        let b = load_or_create(&path).unwrap();
        assert_eq!(a.public_key_hex(), b.public_key_hex());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migra_fichero_en_texto_plano() {
        let dir = std::env::temp_dir().join(format!("rd-keystore-mig-{}", crate::random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.key");
        let original = Identity::generate();
        fs::write(&path, original.seed_hex()).unwrap();
        let loaded = load_or_create(&path).unwrap();
        assert_eq!(loaded.public_key_hex(), original.public_key_hex());
        if cfg!(windows) {
            let stored = fs::read_to_string(&path).unwrap();
            assert!(stored.starts_with(PROTECTED_PREFIX));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rechaza_fichero_corrupto() {
        let dir = std::env::temp_dir().join(format!("rd-keystore-bad-{}", crate::random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.key");
        fs::write(&path, "no-es-una-clave").unwrap();
        assert!(load_or_create(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

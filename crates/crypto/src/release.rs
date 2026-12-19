//! Verificación de actualizaciones firmadas.
//!
//! Un release consiste en un manifiesto JSON con el hash SHA-256 y el tamaño del
//! artefacto, firmado con la clave Ed25519 de publicación. El agente solo instala
//! un artefacto si la firma del manifiesto es válida y el hash del fichero coincide.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::verify_hex;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub artifact: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseError {
    #[error("manifiesto no válido")]
    BadManifest,
    #[error("firma del manifiesto no válida")]
    BadSignature,
    #[error("el artefacto no coincide con el manifiesto (tamaño o hash)")]
    ArtifactMismatch,
    #[error("versión no mayor que la instalada (posible downgrade)")]
    Downgrade,
}

/// Verifica firma, tamaño y hash, y que la versión sea estrictamente mayor que `installed`.
pub fn verify_release(
    publisher_key_hex: &str,
    manifest_json: &[u8],
    signature_hex: &str,
    artifact: &[u8],
    installed_version: &str,
) -> Result<ReleaseManifest, ReleaseError> {
    if !verify_hex(publisher_key_hex, manifest_json, signature_hex) {
        return Err(ReleaseError::BadSignature);
    }
    let manifest: ReleaseManifest =
        serde_json::from_slice(manifest_json).map_err(|_| ReleaseError::BadManifest)?;
    if manifest.size != artifact.len() as u64 {
        return Err(ReleaseError::ArtifactMismatch);
    }
    let digest = hex::encode(Sha256::digest(artifact));
    if !digest.eq_ignore_ascii_case(&manifest.sha256) {
        return Err(ReleaseError::ArtifactMismatch);
    }
    if !is_newer(&manifest.version, installed_version) {
        return Err(ReleaseError::Downgrade);
    }
    Ok(manifest)
}

/// Compara versiones `MAJOR.MINOR.PATCH` numéricamente. Una versión mal formada no es "más nueva".
pub fn is_newer(candidate: &str, installed: &str) -> bool {
    fn parse(v: &str) -> Option<[u64; 3]> {
        let mut parts = v.split('.').map(|p| p.parse::<u64>().ok());
        let a = parts.next()??;
        let b = parts.next()??;
        let c = parts.next()??;
        if parts.next().is_some() {
            return None;
        }
        Some([a, b, c])
    }
    match (parse(candidate), parse(installed)) {
        (Some(c), Some(i)) => c > i,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    fn signed(id: &Identity, manifest: &ReleaseManifest) -> (Vec<u8>, String) {
        let json = serde_json::to_vec(manifest).unwrap();
        let sig = id.sign_hex(&json);
        (json, sig)
    }

    fn manifest_for(artifact: &[u8], version: &str) -> ReleaseManifest {
        ReleaseManifest {
            version: version.into(),
            artifact: "rd-agent.exe".into(),
            sha256: hex::encode(Sha256::digest(artifact)),
            size: artifact.len() as u64,
        }
    }

    #[test]
    fn acepta_release_valido() {
        let key = Identity::generate();
        let artifact = b"binario";
        let (json, sig) = signed(&key, &manifest_for(artifact, "1.2.0"));
        let ok = verify_release(&key.public_key_hex(), &json, &sig, artifact, "1.1.9");
        assert!(ok.is_ok());
    }

    #[test]
    fn rechaza_firma_de_otra_clave() {
        let key = Identity::generate();
        let attacker = Identity::generate();
        let artifact = b"binario";
        let (json, sig) = signed(&attacker, &manifest_for(artifact, "9.9.9"));
        assert_eq!(
            verify_release(&key.public_key_hex(), &json, &sig, artifact, "1.0.0"),
            Err(ReleaseError::BadSignature)
        );
    }

    #[test]
    fn rechaza_artefacto_modificado() {
        let key = Identity::generate();
        let (json, sig) = signed(&key, &manifest_for(b"binario", "1.2.0"));
        assert_eq!(
            verify_release(&key.public_key_hex(), &json, &sig, b"binario-troyano", "1.0.0"),
            Err(ReleaseError::ArtifactMismatch)
        );
    }

    #[test]
    fn rechaza_downgrade() {
        let key = Identity::generate();
        let artifact = b"viejo";
        let (json, sig) = signed(&key, &manifest_for(artifact, "1.0.0"));
        assert_eq!(
            verify_release(&key.public_key_hex(), &json, &sig, artifact, "1.0.0"),
            Err(ReleaseError::Downgrade)
        );
    }

    #[test]
    fn comparacion_de_versiones() {
        assert!(is_newer("1.10.0", "1.9.9"));
        assert!(!is_newer("1.0.0", "1.0.0"));
        assert!(!is_newer("x.y.z", "1.0.0"));
        assert!(!is_newer("1.0", "0.9.0"));
    }
}

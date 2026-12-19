//! Certificado TLS autofirmado del modo Compartir.
//!
//! Se genera una sola vez en el directorio de datos de la app (a partir de la
//! segunda vez se reutiliza tal cual). Incluye SAN para `localhost`,
//! `127.0.0.1`, `::1` y las IPs locales del equipo. La identidad se confirma en
//! el cliente por huella SHA-256 (TOFU).

use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use rcgen::{CertificateParams, DnType, KeyPair, SanType};

#[derive(Debug, Clone)]
pub struct Certificado {
    pub ruta_cert: PathBuf,
    pub ruta_clave: PathBuf,
    pub huella: String,
}

pub fn ruta_certificado(dir_datos: &Path) -> PathBuf {
    dir_datos.join("tls").join("cert.pem")
}

pub fn ruta_clave(dir_datos: &Path) -> PathBuf {
    dir_datos.join("tls").join("key.pem")
}

/// Devuelve el certificado del directorio de datos, generándolo si no existe.
/// Si existe pero está dañado devuelve error (no se regenera en silencio, lo que
/// cambiaría la huella que los clientes tienen guardada).
pub fn asegurar_certificado(dir_datos: &Path, ips_locales: &[IpAddr]) -> Result<Certificado, String> {
    let ruta_cert = ruta_certificado(dir_datos);
    let ruta_clave = ruta_clave(dir_datos);
    if ruta_cert.is_file() && ruta_clave.is_file() {
        let huella = rd_net::fingerprint_from_pem_file(&ruta_cert)
            .map_err(|e| format!("certificado existente no válido: {e}"))?;
        return Ok(Certificado {
            ruta_cert,
            ruta_clave,
            huella,
        });
    }
    if ruta_cert.exists() || ruta_clave.exists() {
        return Err(format!(
            "el certificado o la clave están incompletos en {}; borra la carpeta tls para regenerarlos",
            dir_datos.join("tls").display()
        ));
    }
    let tls_dir = dir_datos.join("tls");
    fs::create_dir_all(&tls_dir).map_err(|e| format!("no se pudo crear {}: {e}", tls_dir.display()))?;

    let mut params = CertificateParams::new(vec!["localhost".to_string()])
        .map_err(|e| format!("parámetros de certificado: {e}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, "Escritorio remoto");
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::from([127, 0, 0, 1])));
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1])));
    for ip in ips_locales {
        if !params
            .subject_alt_names
            .iter()
            .any(|san| matches!(san, SanType::IpAddress(existente) if existente == ip))
        {
            params.subject_alt_names.push(SanType::IpAddress(*ip));
        }
    }
    let key = KeyPair::generate().map_err(|e| format!("clave TLS: {e}"))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("firma del certificado: {e}"))?;
    let pem_cert = cert.pem();
    let huella = rd_net::fingerprint_from_pem(&pem_cert)
        .map_err(|e| format!("huella del certificado nuevo: {e}"))?;
    fs::write(&ruta_cert, pem_cert.as_bytes())
        .map_err(|e| format!("no se pudo escribir {}: {e}", ruta_cert.display()))?;
    fs::write(&ruta_clave, key.serialize_pem().as_bytes())
        .map_err(|e| format!("no se pudo escribir {}: {e}", ruta_clave.display()))?;
    Ok(Certificado {
        ruta_cert,
        ruta_clave,
        huella,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_temporal(nombre: &str) -> PathBuf {
        std::env::temp_dir().join(format!("rd-cert-{nombre}-{}", rd_crypto::random_hex(4)))
    }

    #[test]
    fn genera_una_sola_vez_y_reutiliza_la_misma_huella() {
        let dir = dir_temporal("reuso");
        let ips = vec![
            IpAddr::from([192, 168, 1, 50]),
            IpAddr::from([127, 0, 0, 1]),
        ];
        let primero = asegurar_certificado(&dir, &ips).unwrap();
        assert_eq!(primero.huella.len(), 64);
        assert!(primero.ruta_cert.is_file());
        assert!(primero.ruta_clave.is_file());
        let pem = fs::read_to_string(&primero.ruta_cert).unwrap();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(fs::read_to_string(&primero.ruta_clave)
            .unwrap()
            .contains("BEGIN PRIVATE KEY"));
        assert_eq!(
            rd_net::fingerprint_from_pem_file(&primero.ruta_cert).unwrap(),
            primero.huella
        );
        // Segunda llamada: no regenera ni cambia la huella.
        let segundo = asegurar_certificado(&dir, &ips).unwrap();
        assert_eq!(segundo.huella, primero.huella);
        assert_eq!(fs::read_to_string(&segundo.ruta_cert).unwrap(), pem);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn certificado_incompleto_es_error_en_vez_de_regenerar() {
        let dir = dir_temporal("incompleto");
        fs::create_dir_all(dir.join("tls")).unwrap();
        fs::write(ruta_certificado(&dir), "basura").unwrap();
        assert!(asegurar_certificado(&dir, &[]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

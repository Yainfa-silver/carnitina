//! Genera un certificado TLS autofirmado para desarrollo local.
//!
//! Uso: `cargo run -p rd-server --bin gen_dev_cert -- [directorio]`
//! Crea `cert.pem` y `key.pem`. Para que los clientes confíen en él, define
//! `RD_TLS_CA=<directorio>/cert.pem`. No usar en producción.

use std::{net::IpAddr, path::PathBuf};

use rcgen::{CertificateParams, KeyPair, SanType};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir: PathBuf = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "dev-certs".to_string())
        .into();
    std::fs::create_dir_all(&dir)?;

    let mut params = CertificateParams::new(vec!["localhost".to_string()])?;
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::from([127, 0, 0, 1])));
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;

    std::fs::write(dir.join("cert.pem"), cert.pem())?;
    std::fs::write(dir.join("key.pem"), key.serialize_pem())?;
    println!("Certificado de desarrollo escrito en {}", dir.display());
    println!("Servidor : RD_TLS_CERT={0}/cert.pem RD_TLS_KEY={0}/key.pem", dir.display());
    println!("Clientes : RD_TLS_CA={}/cert.pem", dir.display());
    Ok(())
}

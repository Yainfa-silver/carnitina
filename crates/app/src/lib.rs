//! Aplicación de escritorio única `rd-app`: compartir este equipo o conectar a
//! otro equipo por IP, con TLS por huella (TOFU) y servidor embebido.

pub mod certificado;
pub mod compartir;
pub mod conexion;
pub mod firewall;
pub mod red_local;
pub mod salida;
pub mod textos;
pub mod ui;

use std::sync::Arc;

use rd_agent::consent::ConsentPolicy;

/// Política de consentimiento del usuario normal: diálogos nativos de Windows.
pub fn politica_usuario() -> Arc<dyn ConsentPolicy> {
    #[cfg(windows)]
    {
        Arc::new(rd_agent::consent::DialogConsent)
    }
    #[cfg(not(windows))]
    {
        Arc::new(rd_agent::consent::DenyAll)
    }
}

pub fn dir_datos_cliente() -> std::path::PathBuf {
    rd_client::store::data_dir()
}

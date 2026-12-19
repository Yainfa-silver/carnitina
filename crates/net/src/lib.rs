//! Conexión WebSocket segura para agente y cliente.
//!
//! - Solo `wss://` (TLS 1.3, verificación de certificado con las raíces públicas
//!   más `RD_TLS_CA` opcional para certificados propios).
//! - `ws://` solo se admite con `RD_INSECURE_DEV=1`, pensado para desarrollo local.
//! - `TCP_NODELAY` activado para no añadir latencia de Nagle a los eventos de entrada.

pub mod direct;
pub mod ice;
pub mod turn;

use std::{path::Path, pin::Pin, sync::Arc};

use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, RootCertStore,
};
use tokio::{io::{AsyncRead, AsyncWrite}, net::TcpStream};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    client_async,
    tungstenite::{client::IntoClientRequest, Error as WsError},
    WebSocketStream,
};

pub trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}

pub type Io = Pin<Box<dyn Duplex>>;
pub type Ws = WebSocketStream<Io>;

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("URL no válida: {0}")]
    InvalidUrl(String),
    #[error("se requiere wss:// (usa RD_INSECURE_DEV=1 solo en desarrollo local)")]
    InsecureNotAllowed,
    #[error("configuración TLS no válida: {0}")]
    Tls(String),
    #[error("error de red: {0}")]
    Io(#[from] std::io::Error),
    #[error("error de WebSocket: {0}")]
    WebSocket(#[from] WsError),
}

/// Lee `RD_TLS_CA` si está definido: certificado(s) PEM de una CA propia o autofirmada.
pub fn tls_ca_from_env() -> Option<String> {
    std::env::var("RD_TLS_CA").ok().filter(|s| !s.trim().is_empty())
}

fn insecure_dev_allowed() -> bool {
    std::env::var("RD_INSECURE_DEV").map(|v| v == "1").unwrap_or(false)
}

#[allow(deprecated)]
pub fn client_config(extra_ca: Option<&str>) -> Result<ClientConfig, NetError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = extra_ca {
        let certs = CertificateDer::pem_file_iter(Path::new(path))
            .map_err(|e| NetError::Tls(format!("no se pudo leer {path}: {e}")))?;
        for cert in certs {
            let cert = cert.map_err(|e| NetError::Tls(format!("certificado no válido: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| NetError::Tls(format!("certificado no aceptado: {e}")))?;
        }
    }
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(e.to_string()))
        .map(|builder| builder.with_root_certificates(roots).with_no_client_auth())
}

/// Abre una conexión WebSocket. Usa `RD_TLS_CA` si está definido.
pub async fn connect(url: &str) -> Result<Ws, NetError> {
    let ca = tls_ca_from_env();
    connect_with_ca(url, ca.as_deref()).await
}

pub async fn connect_with_ca(url: &str, extra_ca: Option<&str>) -> Result<Ws, NetError> {
    let request = url
        .into_client_request()
        .map_err(|e| NetError::InvalidUrl(e.to_string()))?;
    let uri = request.uri().clone();
    let host = uri
        .host()
        .ok_or_else(|| NetError::InvalidUrl("falta el host".into()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let secure = match uri.scheme_str() {
        Some("wss") => true,
        Some("ws") => false,
        other => return Err(NetError::InvalidUrl(format!("esquema no soportado: {other:?}"))),
    };
    if !secure && !insecure_dev_allowed() {
        return Err(NetError::InsecureNotAllowed);
    }
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });

    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    tcp.set_nodelay(true)?;

    let io: Io = if secure {
        let connector = TlsConnector::from(Arc::new(client_config(extra_ca)?));
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| NetError::InvalidUrl(e.to_string()))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| NetError::Tls(format!("handshake TLS fallido: {e}")))?;
        Box::pin(tls)
    } else {
        Box::pin(tcp)
    };
    let (ws, _response) = client_async(request, io).await?;
    Ok(ws)
}

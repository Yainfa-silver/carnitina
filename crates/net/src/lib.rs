//! Conexión WebSocket segura para agente y cliente.
//!
//! - Solo `wss://` (TLS 1.3, verificación de certificado con las raíces públicas
//!   más `RD_TLS_CA` opcional para certificados propios).
//! - `ws://` solo se admite con `RD_INSECURE_DEV=1`, pensado para desarrollo local.
//! - `TCP_NODELAY` activado para no añadir latencia de Nagle a los eventos de entrada.

pub mod direct;
pub mod ice;
pub mod turn;

use std::{
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
};

use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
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
    #[error("huella de certificado no válida: {0}")]
    InvalidFingerprint(String),
    #[error("la huella del certificado del servidor ha cambiado: esperada {expected}, recibida {actual}")]
    FingerprintMismatch { expected: String, actual: String },
}

/// Huella SHA-256 en hexadecimal minúsculo (64 caracteres) de un certificado DER.
pub fn sha256_fingerprint(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    hex::encode(digest)
}

/// Normaliza una huella SHA-256 escrita con o sin separadores (`:` `-` espacios).
pub fn normalize_fingerprint(text: &str) -> Option<String> {
    let cleaned: String = text
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t' | '\n' | '\r'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() == 64 && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(cleaned)
    } else {
        None
    }
}

/// Huella en formato legible: mayúsculas separadas por dos puntos.
pub fn fingerprint_display(text: &str) -> String {
    match normalize_fingerprint(text) {
        Some(hex) => hex
            .as_bytes()
            .chunks(2)
            .map(|pair| String::from_utf8_lossy(pair).to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":"),
        None => text.to_string(),
    }
}

fn der_fingerprint(cert: &CertificateDer<'_>) -> [u8; 32] {
    Sha256::digest(cert.as_ref()).into()
}

/// Huella SHA-256 del primer certificado PEM de un texto.
pub fn fingerprint_from_pem(pem: &str) -> Result<String, NetError> {
    let cert = CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| NetError::Tls(format!("certificado PEM no válido: {e}")))?;
    Ok(sha256_fingerprint(cert.as_ref()))
}

/// Huella SHA-256 del primer certificado PEM de un fichero.
pub fn fingerprint_from_pem_file(path: &Path) -> Result<String, NetError> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| NetError::Tls(format!("no se pudo leer {}: {e}", path.display())))?;
    fingerprint_from_pem(&pem)
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Verificador de servidor que calcula la huella del certificado presentado y,
/// si hay una huella esperada, solo acepta la que coincide exactamente. Las
/// firmas del handshake TLS 1.3 se validan siempre con el proveedor del sistema.
#[derive(Debug)]
struct FingerprintVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected: Option<[u8; 32]>,
    seen: Arc<Mutex<Option<[u8; 32]>>>,
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = der_fingerprint(end_entity);
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(digest);
        match self.expected {
            Some(expected) if expected != digest => Err(rustls::Error::General(
                "la huella del certificado no coincide".into(),
            )),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_config_with_verifier(
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<ClientConfig, NetError> {
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(e.to_string()))
        .map(|builder| {
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        })
}

fn parse_tls_url(url: &str) -> Result<(String, u16, bool), NetError> {
    let request = url
        .into_client_request()
        .map_err(|e| NetError::InvalidUrl(e.to_string()))?;
    let uri = request.uri();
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
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    Ok((host, port, secure))
}

async fn tls_stream(
    host: &str,
    port: u16,
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, NetError> {
    let tcp = TcpStream::connect((host, port)).await?;
    tcp.set_nodelay(true)?;
    let connector = TlsConnector::from(Arc::new(client_config_with_verifier(verifier)?));
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|e| NetError::InvalidUrl(e.to_string()))?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| NetError::Tls(format!("handshake TLS fallido: {e}")))
}

/// Consulta la huella del certificado del servidor sin enviar datos de
/// aplicación: completa solo el handshake TLS 1.3 y cierra. Solo `wss://`.
pub async fn probe_fingerprint(url: &str) -> Result<String, NetError> {
    let (host, port, secure) = parse_tls_url(url)?;
    if !secure {
        return Err(NetError::InvalidUrl(
            "la huella TLS solo se consulta en wss://".into(),
        ));
    }
    let seen = Arc::new(Mutex::new(None));
    let verifier = Arc::new(FingerprintVerifier {
        provider: provider(),
        expected: None,
        seen: seen.clone(),
    });
    let _tls = tls_stream(&host, port, verifier).await?;
    let digest = seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .ok_or_else(|| NetError::Tls("el servidor no presentó certificado".into()))?;
    Ok(hex::encode(digest))
}

/// Abre un WebSocket `wss://` aceptando el certificado solo si su huella
/// SHA-256 coincide con la fijada. Un certificado distinto se rechaza.
pub async fn connect_pinned(url: &str, fingerprint: &str) -> Result<Ws, NetError> {
    let expected_hex = normalize_fingerprint(fingerprint)
        .ok_or_else(|| NetError::InvalidFingerprint(fingerprint.to_string()))?;
    let expected: [u8; 32] = hex::decode(&expected_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| NetError::InvalidFingerprint(fingerprint.to_string()))?;
    let (host, port, secure) = parse_tls_url(url)?;
    if !secure && !insecure_dev_allowed() {
        return Err(NetError::InsecureNotAllowed);
    }
    let request = url
        .into_client_request()
        .map_err(|e| NetError::InvalidUrl(e.to_string()))?;
    let seen = Arc::new(Mutex::new(None));
    let io: Io = if secure {
        let verifier = Arc::new(FingerprintVerifier {
            provider: provider(),
            expected: Some(expected),
            seen: seen.clone(),
        });
        match tls_stream(&host, port, verifier).await {
            Ok(tls) => Box::pin(tls),
            Err(NetError::Tls(detail)) => {
                let actual = seen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .map(hex::encode);
                if let Some(actual) = actual {
                    if actual != expected_hex {
                        return Err(NetError::FingerprintMismatch {
                            expected: expected_hex,
                            actual,
                        });
                    }
                }
                return Err(NetError::Tls(detail));
            }
            Err(e) => return Err(e),
        }
    } else {
        let tcp = TcpStream::connect((host.as_str(), port)).await?;
        tcp.set_nodelay(true)?;
        Box::pin(tcp)
    };
    let (ws, _response) = client_async(request, io).await?;
    Ok(ws)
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
    let (host, port, secure) = parse_tls_url(url)?;
    if !secure && !insecure_dev_allowed() {
        return Err(NetError::InsecureNotAllowed);
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, SanType};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn servidor_tls() -> (String, tokio::task::JoinHandle<()>, rcgen::Certificate) {
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = tokio_tungstenite::accept_async(tls).await;
                    }
                });
            }
        });
        (format!("wss://127.0.0.1:{port}/ws"), task, cert)
    }

    #[test]
    fn huellas_se_normalizan_y_se_muestran_por_pares() {
        let fp = "ab".repeat(32);
        assert_eq!(normalize_fingerprint(&fp).as_deref(), Some(fp.as_str()));
        let legible = fp
            .as_bytes()
            .chunks(2)
            .map(|p| String::from_utf8_lossy(p).to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(normalize_fingerprint(&legible).as_deref(), Some(fp.as_str()));
        assert_eq!(fingerprint_display(&fp), legible);
        assert!(normalize_fingerprint("zz").is_none());
        assert!(normalize_fingerprint(&"ab".repeat(31)).is_none());
    }

    #[tokio::test]
    async fn primera_consulta_de_huella_y_conexion_fijada() {
        let (url, task, cert) = servidor_tls();
        let cert_der = cert.der();
        let esperada = sha256_fingerprint(cert_der.as_ref());
        assert_eq!(esperada.len(), 64);
        assert_eq!(
            fingerprint_from_pem(&cert.pem()).unwrap(),
            esperada,
            "la huella PEM debe coincidir con la del DER"
        );

        let observada = tokio::time::timeout(Duration::from_secs(5), probe_fingerprint(&url))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observada, esperada);

        let ws = tokio::time::timeout(Duration::from_secs(5), connect_pinned(&url, &esperada))
            .await
            .unwrap()
            .expect("la huella correcta debe permitir conectar");
        drop(ws);

        let mut otra = esperada.clone();
        otra.replace_range(..2, if esperada.starts_with("00") { "ff" } else { "00" });
        let err = match tokio::time::timeout(Duration::from_secs(5), connect_pinned(&url, &otra))
            .await
            .unwrap()
        {
            Ok(_) => panic!("una huella distinta no debe conectar"),
            Err(e) => e,
        };
        match err {
            NetError::FingerprintMismatch { expected, actual } => {
                assert_eq!(expected, otra);
                assert_eq!(actual, esperada);
            }
            other => panic!("se esperaba FingerprintMismatch, llegó {other:?}"),
        }

        assert!(matches!(
            probe_fingerprint("ws://127.0.0.1:1/ws").await,
            Err(NetError::InvalidUrl(_))
        ));
        task.abort();
    }
}

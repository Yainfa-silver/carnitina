//! Transporte directo P2P sobre QUIC (UDP), pensado para equipos en la misma red.
//!
//! - El cliente (viewer) actúa de servidor QUIC efímero en un puerto UDP aleatorio;
//!   el agente se conecta saliente hacia él, igual que con el servidor de señalización.
//! - La autenticación real es la del canal de sesión (claves X25519 firmadas y
//!   `Confirm` cifrado). Por eso el certificado TLS autofirmado de QUIC no se valida:
//!   un intermediario que aceptara la conexión no puede completar el `Confirm`.
//! - QUIC aporta entrega fiable, control de congestión y cifrado de transporte;
//!   el contenido sigue yendo cifrado extremo a extremo con ChaCha20-Poly1305.

#![allow(unsafe_code)]

use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};

const ALPN: &[u8] = b"rd-direct-v1";
const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const KEEP_ALIVE: Duration = Duration::from_secs(2);

#[derive(Debug, thiserror::Error)]
pub enum DirectError {
    #[error("configuración QUIC no válida: {0}")]
    Config(String),
    #[error("error de E/S: {0}")]
    Io(#[from] std::io::Error),
    #[error("no se pudo conectar el canal directo: {0}")]
    Connect(String),
    #[error("canal directo cerrado: {0}")]
    Closed(String),
    #[error("trama directa inválida: {0}")]
    Frame(String),
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Acepta cualquier certificado de servidor QUIC. La identidad se comprueba en la
/// capa de aplicación con las claves de sesión firmadas (`SecureChannel` + `Confirm`).
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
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
            &self.0.signature_verification_algorithms,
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
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn apply_transport(config: &mut quinn::TransportConfig) {
    config.max_idle_timeout(Some(
        IDLE_TIMEOUT
            .try_into()
            .expect("10 s cabe en VarInt"),
    ));
    config.keep_alive_interval(Some(KEEP_ALIVE));
}

/// Extremo de escucha QUIC que ofrece el cliente (viewer) para la conexión directa.
pub struct Listener {
    endpoint: quinn::Endpoint,
}

impl Listener {
    pub fn bind() -> Result<Self, DirectError> {
        let certified = rcgen::generate_simple_self_signed(vec!["rd-direct".to_string()])
            .map_err(|e| DirectError::Config(e.to_string()))?;
        let cert_der = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.key_pair.serialize_der(),
        ));
        #[allow(deprecated)]
        let mut crypto = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| DirectError::Config(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .map_err(|e| DirectError::Config(e.to_string()))?;
        crypto.alpn_protocols = vec![ALPN.to_vec()];
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(crypto).map_err(|e| DirectError::Config(e.to_string()))?,
        ));
        if let Some(transport) = Arc::get_mut(&mut config.transport) {
            apply_transport(transport);
        }
        let endpoint = quinn::Endpoint::server(config, SocketAddr::from(([0, 0, 0, 0], 0)))?;
        Ok(Self { endpoint })
    }

    pub fn port(&self) -> u16 {
        self.endpoint.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// Espera una conexión entrante (el agente que se conecta). No bloquea al resto
    /// de conexiones rechazándolas: solo acepta la primera que llegue.
    pub async fn accept(&self) -> Result<DirectConn, DirectError> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| DirectError::Closed("listener cerrado".into()))?;
        let conn = incoming
            .await
            .map_err(|e| DirectError::Connect(e.to_string()))?;
        Ok(DirectConn {
            conn,
            endpoint: None,
        })
    }
}

/// Conexión QUIC directa ya establecida.
pub struct DirectConn {
    conn: quinn::Connection,
    /// Endpoint propio cuando este extremo marcó (dial). El listener conserva el
    /// suyo y lo comparte con las conexiones aceptadas. Mantenerlo aquí es lo que
    /// permite cerrarlo al terminar: si se pierde el handle, el socket y la tarea
    /// del endpoint quedan vivos hasta que termina el proceso.
    endpoint: Option<quinn::Endpoint>,
}

impl DirectConn {
    /// El agente se conecta al candidato `ip:puerto` del cliente.
    pub async fn dial(addr: SocketAddr) -> Result<Self, DirectError> {
        let provider = provider();
        #[allow(deprecated)]
        let mut crypto = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| DirectError::Config(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider)))
            .with_no_client_auth();
        crypto.alpn_protocols = vec![ALPN.to_vec()];
        let mut config = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(crypto).map_err(|e| DirectError::Config(e.to_string()))?,
        ));
        let mut transport = quinn::TransportConfig::default();
        apply_transport(&mut transport);
        config.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::client(SocketAddr::from(([0, 0, 0, 0], 0)))?;
        let connecting = endpoint
            .connect_with(config, addr, "rd-direct")
            .map_err(|e| DirectError::Connect(e.to_string()))?;
        let conn = connecting
            .await
            .map_err(|e| DirectError::Connect(e.to_string()))?;
        Ok(Self {
            conn,
            endpoint: Some(endpoint),
        })
    }

    /// Abre el stream de envío propio. Nota: en QUIC un stream unidireccional no es
    /// visible para el otro extremo hasta que se escribe el primer byte, así que hay
    /// que enviar algo (p. ej. el `Confirm`) antes de esperar `accept_recv`.
    pub async fn open_send(&self) -> Result<FramedSend, DirectError> {
        let send = self
            .conn
            .open_uni()
            .await
            .map_err(|e| DirectError::Closed(e.to_string()))?;
        Ok(FramedSend { send })
    }

    pub async fn accept_recv(&self) -> Result<FramedRecv, DirectError> {
        let recv = self
            .conn
            .accept_uni()
            .await
            .map_err(|e| DirectError::Connect(e.to_string()))?;
        Ok(FramedRecv { recv })
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"fin");
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"fin");
        }
    }
}

impl Drop for DirectConn {
    fn drop(&mut self) {
        self.close();
    }
}

/// Envío con marco de longitud (u32 big-endian) sobre un stream unidireccional QUIC.
pub struct FramedSend {
    send: quinn::SendStream,
}

impl FramedSend {
    pub async fn send(&mut self, data: &[u8]) -> Result<(), DirectError> {
        if data.len() > MAX_FRAME_BYTES {
            return Err(DirectError::Frame("trama demasiado grande".into()));
        }
        let mut buf = Vec::with_capacity(4 + data.len());
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buf.extend_from_slice(data);
        self.send
            .write_all(&buf)
            .await
            .map_err(|e| DirectError::Closed(e.to_string()))
    }
}

/// Recepción con marco de longitud sobre un stream unidireccional QUIC.
pub struct FramedRecv {
    recv: quinn::RecvStream,
}

impl FramedRecv {
    pub async fn recv(&mut self) -> Result<Vec<u8>, DirectError> {
        let mut len = [0u8; 4];
        self.recv
            .read_exact(&mut len)
            .await
            .map_err(|e| DirectError::Closed(e.to_string()))?;
        let n = u32::from_be_bytes(len) as usize;
        if n == 0 || n > MAX_FRAME_BYTES {
            return Err(DirectError::Frame("longitud inválida".into()));
        }
        let mut data = vec![0u8; n];
        self.recv
            .read_exact(&mut data)
            .await
            .map_err(|e| DirectError::Closed(e.to_string()))?;
        Ok(data)
    }
}

/// IP local de la interfaz que se usaría para llegar al servidor de señalización.
/// Es el candidato que se ofrece al agente para conectar directamente en la LAN.
pub async fn local_ip_for(server_url: &str) -> Option<IpAddr> {
    let rest = server_url.split_once("://").map(|(_, r)| r).unwrap_or(server_url);
    let authority = rest.split('/').next()?;
    let default_port = if server_url.starts_with("wss://") { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.trim_start_matches('[').trim_end_matches(']'), p.parse().ok()?)
        }
        _ => (authority.trim_start_matches('[').trim_end_matches(']'), default_port),
    };
    let addr = tokio::net::lookup_host((host, port)).await.ok()?.next()?;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect(addr).ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn conexion_directa_loopback_y_tramas_grandes() {
        let listener = Listener::bind().unwrap();
        let port = listener.port();
        assert_ne!(port, 0);

        let server = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let mut send = conn.open_send().await.unwrap();
            let mut recv = conn.accept_recv().await.unwrap();
            // Primer envío antes de leer: hace visible el stream al otro extremo.
            send.send(b"listo").await.unwrap();
            let first = recv.recv().await.unwrap();
            assert_eq!(first, b"hola desde el agente");
            let big = recv.recv().await.unwrap();
            assert_eq!(big.len(), 300_000);
            assert!(big.iter().all(|b| *b == 0xAB));
            send.send(b"respuesta del cliente").await.unwrap();
            send.send(&vec![7u8; 200_000]).await.unwrap();
            // Mantener viva la conexión hasta que el otro extremo termine.
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let conn = DirectConn::dial(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
        let mut send = conn.open_send().await.unwrap();
        send.send(b"hola desde el agente").await.unwrap();
        let mut recv = conn.accept_recv().await.unwrap();
        assert_eq!(recv.recv().await.unwrap(), b"listo");
        send.send(&vec![0xABu8; 300_000]).await.unwrap();
        let reply = recv.recv().await.unwrap();
        assert_eq!(reply, b"respuesta del cliente");
        let big = recv.recv().await.unwrap();
        assert_eq!(big.len(), 200_000);
        conn.close();
        server.await.unwrap();
    }

    /// Cierra y libera 50 conexiones seguidas: el endpoint de cada dial debe quedar
    /// inactivo al cerrar (antes se filtraba con `mem::forget`).
    #[tokio::test]
    async fn cerrar_no_deja_endpoints_vivos() {
        const N: usize = 50;
        let listener = Listener::bind().unwrap();
        let port = listener.port();
        let server = tokio::spawn(async move {
            for _ in 0..N {
                match tokio::time::timeout(Duration::from_secs(10), listener.accept()).await {
                    Ok(Ok(conn)) => conn.close(),
                    _ => panic!("el listener no aceptó una conexión a tiempo"),
                }
            }
        });
        for i in 0..N {
            let conn = tokio::time::timeout(
                Duration::from_secs(10),
                DirectConn::dial(SocketAddr::from(([127, 0, 0, 1], port))),
            )
            .await
            .unwrap_or_else(|_| panic!("dial {i} tardó demasiado"))
            .unwrap_or_else(|e| panic!("dial {i} falló: {e}"));
            let endpoint = conn
                .endpoint
                .clone()
                .expect("el dial debe conservar su endpoint");
            conn.close();
            drop(conn);
            tokio::time::timeout(Duration::from_secs(5), endpoint.wait_idle())
                .await
                .unwrap_or_else(|_| panic!("el endpoint {i} no quedó inactivo tras cerrar"));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dial_a_puerto_cerrado_falla() {
        // Puerto UDP sin listener: el dial debe fallar en poco tiempo, no colgarse.
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            DirectConn::dial(SocketAddr::from(([127, 0, 0, 1], 9))),
        )
        .await;
        match result {
            Ok(Err(_)) => {}
            Err(_) => panic!("el dial a un puerto cerrado no terminó a tiempo"),
            Ok(Ok(_)) => panic!("no debería conectar"),
        }
    }

    #[tokio::test]
    async fn ip_local_para_url_loopback() {
        let ip = tokio::time::timeout(
            Duration::from_secs(5),
            local_ip_for("ws://127.0.0.1:8080/ws"),
        )
        .await
        .expect("la resolución no debe colgarse");
        assert!(ip.is_some(), "debe devolver la IP local usada hacia el servidor");
    }
}

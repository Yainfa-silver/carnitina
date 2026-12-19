//! Transporte directo P2P sobre QUIC (UDP), pensado para equipos en la misma red.
//!
//! - El cliente (viewer) actúa de servidor QUIC efímero en un puerto UDP aleatorio;
//!   el agente se conecta saliente hacia él, igual que con el servidor de señalización.
//! - La autenticación real es la del canal de sesión (claves X25519 firmadas y
//!   `Confirm` cifrado). Por eso el certificado TLS autofirmado de QUIC no se valida:
//!   un intermediario que aceptara la conexión no puede completar el `Confirm`.
//! - QUIC aporta entrega fiable, control de congestión y cifrado de transporte;
//!   el contenido sigue yendo cifrado extremo a extremo con ChaCha20-Poly1305.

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

fn server_quic_config() -> Result<quinn::ServerConfig, DirectError> {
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
    Ok(config)
}

/// Extremo de escucha QUIC que ofrece el cliente (viewer) para la conexión directa.
pub struct Listener {
    endpoint: quinn::Endpoint,
}

impl Listener {
    /// Liga el listener QUIC a una única interfaz (`ip:0`), nunca a `0.0.0.0`.
    /// El cliente ofrece después `SocketAddr::new(ip, port)` al agente.
    pub fn bind_on(ip: IpAddr) -> Result<Self, DirectError> {
        let sock = std::net::UdpSocket::bind(SocketAddr::new(ip, 0))?;
        sock.set_nonblocking(true)?;
        Self::bind_socket(sock)
    }

    /// Construye el listener sobre un socket UDP ya ligado (por ejemplo el que
    /// acaba de hacer el Binding STUN, para que el puerto reflexivo sea el real).
    pub fn bind_socket(sock: std::net::UdpSocket) -> Result<Self, DirectError> {
        let config = server_quic_config()?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| DirectError::Config("no hay runtime async para quinn".into()))?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(config),
            sock,
            runtime,
        )?;
        Ok(Self { endpoint })
    }

    /// Listener cuyo transporte va dentro de una asignación TURN sobre TCP.
    pub async fn bind_turn(config: &crate::turn::TurnConfig) -> Result<Self, DirectError> {
        let socket = crate::turn::connect(config)
            .await
            .map_err(|e| DirectError::Config(format!("TURN: {e}")))?;
        let server_config = server_quic_config()?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| DirectError::Config("no hay runtime async para quinn".into()))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        )?;
        Ok(Self { endpoint })
    }

    /// Liga un socket UDP, consulta un servidor STUN opcional sobre ese mismo
    /// socket y construye el listener QUIC. Devuelve el listener y la dirección
    /// reflexiva observada (solo si STUN respondió).
    pub async fn bind_with_stun(
        ip: IpAddr,
        stun_server: Option<SocketAddr>,
        timeout: Duration,
    ) -> Result<(Self, Option<SocketAddr>), DirectError> {
        let sock = std::net::UdpSocket::bind(SocketAddr::new(ip, 0))?;
        sock.set_nonblocking(true)?;
        let (sock, mapped) = if let Some(server) = stun_server {
            let tokio_sock = tokio::net::UdpSocket::from_std(sock)?;
            let mapped = crate::ice::stun_binding(&tokio_sock, server, timeout)
                .await
                .ok();
            let sock = tokio_sock.into_std()?;
            (sock, mapped)
        } else {
            (sock, None)
        };
        let listener = Self::bind_socket(sock)?;
        Ok((listener, mapped))
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.endpoint.local_addr().ok()
    }

    pub fn port(&self) -> u16 {
        self.endpoint.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// IP a la que quedó ligado el listener (la interfaz elegida).
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.endpoint.local_addr().ok().map(|a| a.ip())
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

fn client_quic_config() -> Result<quinn::ClientConfig, DirectError> {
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
    Ok(config)
}

impl DirectConn {
    /// El agente se conecta al candidato `ip:puerto` del cliente.
    pub async fn dial(addr: SocketAddr) -> Result<Self, DirectError> {
        let config = client_quic_config()?;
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

    /// El agente marca al candidato relayado del cliente a través de su propia
    /// asignación TURN sobre TCP (el paquete QUIC viaja encapsulado).
    pub async fn dial_turn(
        turn: &crate::turn::TurnConfig,
        addr: SocketAddr,
    ) -> Result<Self, DirectError> {
        let config = client_quic_config()?;
        let socket = crate::turn::connect(turn)
            .await
            .map_err(|e| DirectError::Connect(format!("TURN: {e}")))?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| DirectError::Config("no hay runtime async para quinn".into()))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )?;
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
        let n = frame_payload_len(len)?;
        let mut data = vec![0u8; n];
        self.recv
            .read_exact(&mut data)
            .await
            .map_err(|e| DirectError::Closed(e.to_string()))?;
        Ok(data)
    }
}

/// Valida la cabecera de longitud (4 bytes big-endian) de una trama del canal
/// directo: `0` o más de `MAX_FRAME_BYTES` se rechazan.
fn frame_payload_len(header: [u8; 4]) -> Result<usize, DirectError> {
    let n = u32::from_be_bytes(header) as usize;
    if n == 0 || n > MAX_FRAME_BYTES {
        return Err(DirectError::Frame("longitud inválida".into()));
    }
    Ok(n)
}

/// Vista pura del parser de tramas del canal directo: dado un búfer con
/// `prefijo u32 big-endian + carga`, devuelve la carga. La usan el harness de
/// fuzzing (`direct_frame`) y las pruebas; el decoder de streams aplica la
/// misma validación con `frame_payload_len`.
pub fn parse_framed_frame(data: &[u8]) -> Result<&[u8], DirectError> {
    if data.len() < 4 {
        return Err(DirectError::Frame("cabecera de trama incompleta".into()));
    }
    let n = frame_payload_len([data[0], data[1], data[2], data[3]])?;
    if data.len() < 4 + n {
        return Err(DirectError::Frame("carga de trama incompleta".into()));
    }
    Ok(&data[4..4 + n])
}

/// IP de una red local privada: RFC 1918 en IPv4 (10/8, 172.16/12, 192.168/16)
/// y ULA en IPv6 (`fc00::/7`). No incluye loopback, enlace local, no especificadas
/// ni multicast.
pub fn is_private_candidate(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_candidate(IpAddr::V4(v4));
            }
            (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Decide si el agente acepta un candidato directo reenviado por el servidor:
/// - IP privada de red local → sí (misma LAN);
/// - loopback → solo con `allow_loopback` (modo desarrollo);
/// - cualquier otra IP (pública) → solo si coincide con la IP del cliente que
///   declaró el servidor en `client_ip`;
/// - puerto 0, IP no especificada o multicast → no.
pub fn agent_accepts_candidate(
    addr: SocketAddr,
    client_ip: Option<IpAddr>,
    allow_loopback: bool,
) -> bool {
    let ip = addr.ip();
    if addr.port() == 0 || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if is_private_candidate(ip) {
        return true;
    }
    if ip.is_loopback() {
        return allow_loopback;
    }
    client_ip == Some(ip)
}

/// Decide si el agente acepta un candidato `relay` del cliente: el agente solo
/// enviará tráfico TURN hacia direcciones relayadas en el servidor TURN que él
/// mismo tiene configurado, nunca hacia una IP arbitraria.
pub fn agent_accepts_relay_candidate(addr: SocketAddr, turn_server_ip: IpAddr) -> bool {
    let ip = addr.ip();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip == turn_server_ip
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
        let localhost = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let listener = Listener::bind_on(localhost).unwrap();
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
        let listener = Listener::bind_on(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)).unwrap();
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
    async fn listener_se_liga_solo_a_la_ip_elegida() {
        let localhost = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let listener = Listener::bind_on(localhost).unwrap();
        assert_eq!(listener.local_ip(), Some(localhost));
        assert_ne!(listener.port(), 0);
    }

    #[test]
    fn parseo_de_trama_con_prefijo_de_longitud() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&4u32.to_be_bytes());
        buf.extend_from_slice(b"hola");
        buf.extend_from_slice(b"resto");
        assert_eq!(parse_framed_frame(&buf).unwrap(), b"hola");
        assert!(parse_framed_frame(&[0, 0, 0]).is_err());
        assert!(parse_framed_frame(&[0, 0, 0, 0]).is_err());
        assert!(parse_framed_frame(&[0, 0, 0, 5, 1, 2]).is_err());
        assert!(parse_framed_frame(&[0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    }

    #[test]
    fn valida_candidatos_del_agente() {
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let public_client: IpAddr = "203.0.113.10".parse().unwrap();
        // Privadas (RFC 1918 / ULA): misma LAN, aunque el servidor vea una pública (NAT).
        for c in [
            "10.0.0.5:1",
            "172.16.0.1:1",
            "172.31.255.255:1",
            "192.168.1.50:40000",
            "[fd00::1]:40000",
        ] {
            assert!(
                agent_accepts_candidate(c.parse().unwrap(), Some(public_client), false),
                "{c} debería aceptarse como candidato de LAN"
            );
        }
        // Públicas: solo si coinciden con la IP del cliente declarada por el servidor.
        assert!(agent_accepts_candidate(
            "203.0.113.10:40000".parse().unwrap(),
            Some(public_client),
            false
        ));
        assert!(!agent_accepts_candidate(
            "8.8.8.8:40000".parse().unwrap(),
            Some(public_client),
            false
        ));
        assert!(!agent_accepts_candidate(
            "203.0.113.19:40000".parse().unwrap(),
            Some(public_client),
            false
        ));
        assert!(!agent_accepts_candidate(
            "203.0.113.10:40000".parse().unwrap(),
            None,
            false
        ));
        // Loopback: rechazado salvo modo desarrollo, aunque sea la IP declarada.
        assert!(!agent_accepts_candidate(
            "127.0.0.1:40000".parse().unwrap(),
            Some(loopback),
            false
        ));
        assert!(agent_accepts_candidate(
            "127.0.0.1:40000".parse().unwrap(),
            Some(loopback),
            true
        ));
        // Fuera de rangos privados y casos no válidos.
        assert!(is_private_candidate("192.168.1.50".parse().unwrap()));
        assert!(!is_private_candidate("172.32.0.1".parse().unwrap()));
        assert!(!is_private_candidate("192.0.2.1".parse().unwrap()));
        assert!(!is_private_candidate("169.254.1.1".parse().unwrap()));
        assert!(!is_private_candidate("127.0.0.1".parse().unwrap()));
        assert!(!agent_accepts_candidate(
            "0.0.0.0:40000".parse().unwrap(),
            Some(public_client),
            true
        ));
        assert!(!agent_accepts_candidate(
            "224.0.0.1:40000".parse().unwrap(),
            Some(public_client),
            true
        ));
        assert!(!agent_accepts_candidate(
            "192.168.1.50:0".parse().unwrap(),
            Some(public_client),
            true
        ));
        let turn_ip: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(agent_accepts_relay_candidate(
            "198.51.100.7:3478".parse().unwrap(),
            turn_ip
        ));
        assert!(!agent_accepts_relay_candidate(
            "198.51.100.8:3478".parse().unwrap(),
            turn_ip
        ));
        assert!(!agent_accepts_relay_candidate(
            "198.51.100.7:0".parse().unwrap(),
            turn_ip
        ));
    }

    #[tokio::test]
    async fn bind_with_stun_usa_el_mismo_socket_que_el_listener() {
        let fake = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fake_addr = fake.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (n, from) = fake.recv_from(&mut buf).await.unwrap();
            let req = crate::ice::StunMessage::decode(&buf[..n]).unwrap();
            let mut resp =
                crate::ice::StunMessage::with_txid(crate::ice::BINDING_SUCCESS, req.txid);
            // El servidor ve la IP pública y el mismo puerto de origen.
            let mapped: SocketAddr =
                format!("203.0.113.10:{}", from.port()).parse().unwrap();
            resp.add_xor_address(crate::ice::ATTR_XOR_MAPPED_ADDRESS, mapped);
            fake.send_to(&resp.encode(), from).await.unwrap();
        });
        let localhost = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let (listener, mapped) = Listener::bind_with_stun(
            localhost,
            Some(fake_addr),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let mapped = mapped.expect("respuesta STUN");
        assert_eq!(mapped.ip().to_string(), "203.0.113.10");
        assert_eq!(mapped.port(), listener.port());
        task.await.unwrap();
    }

    /// C.3: al abortar la tarea dueña de la conexión (fin de sesión), el otro
    /// extremo ve el cierre de inmediato en lugar de esperar el timeout de inactividad.
    #[tokio::test]
    async fn abortar_tarea_duena_cierra_la_conexion_de_inmediato() {
        let listener = Listener::bind_on(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)).unwrap();
        let port = listener.port();
        let owner = tokio::spawn(async move {
            let conn = DirectConn::dial(SocketAddr::from(([127, 0, 0, 1], port)))
                .await
                .unwrap();
            let mut send = conn.open_send().await.unwrap();
            send.send(b"hola").await.unwrap();
            // Mantiene viva la conexión (y su endpoint) hasta que la aborten.
            std::future::pending::<()>().await;
            drop(send);
            drop(conn);
        });
        let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("accept a tiempo")
            .unwrap();
        let mut recv = accepted.accept_recv().await.unwrap();
        assert_eq!(recv.recv().await.unwrap(), b"hola");
        owner.abort();
        let _ = owner.await;
        let started = std::time::Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(2), recv.recv())
            .await
            .expect("el canal no se cerró de inmediato tras abortar la tarea dueña");
        assert!(res.is_err(), "recv debe fallar al cerrarse la conexión");
        assert!(started.elapsed() < Duration::from_secs(2));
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

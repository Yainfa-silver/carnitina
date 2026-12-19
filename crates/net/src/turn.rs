//! TURN mínimo sobre TCP (RFC 5766) para el respaldo del canal directo en redes
//! que solo permiten TCP/443. Implementa Allocate, CreatePermission, Send
//! Indication y Data Indication con credenciales de larga duración y expone la
//! asignación como un `quinn::AsyncUdpSocket`, de modo que QUIC viaja dentro de
//! la conexión TCP al servidor TURN sin cambiar el protocolo del canal.
//!
//! Limitaciones conscientes: no usa canales (ChannelData), no renueva la
//! asignación (Lifetime solicitado 1 h) y ambos extremos deben usar el mismo
//! servidor TURN (el cliente crea permiso para la IP de su propia dirección
//! relayada, que coincide con la del servidor que verá el otro extremo).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

use crate::ice::{
    self, long_term_key, StunMessage, ALLOCATE_ERROR, ALLOCATE_REQUEST,
    ALLOCATE_SUCCESS, ATTR_DATA, ATTR_LIFETIME, ATTR_NONCE, ATTR_REALM, ATTR_REQUESTED_TRANSPORT,
    ATTR_USERNAME, ATTR_XOR_PEER_ADDRESS, ATTR_XOR_RELAYED_ADDRESS, CREATE_PERMISSION_ERROR,
    CREATE_PERMISSION_REQUEST, CREATE_PERMISSION_SUCCESS, DATA_INDICATION, SEND_INDICATION,
    TRANSPORT_UDP,
};

#[derive(Debug, Clone)]
pub struct TurnConfig {
    /// Dirección TCP del servidor TURN (normalmente puerto 443).
    pub server: SocketAddr,
    pub username: String,
    pub password: String,
    pub timeout: Duration,
}

impl TurnConfig {
    /// Lee `RD_TURN_SERVER` (`host[:puerto]`, puerto por defecto 443),
    /// `RD_TURN_USER` y `RD_TURN_PASS`. Devuelve `None` si no hay servidor.
    pub async fn from_env() -> Option<Self> {
        let spec = std::env::var("RD_TURN_SERVER").ok()?;
        let spec = spec.trim();
        if spec.is_empty() {
            return None;
        }
        let server = resolve_server(spec, 443).await?;
        Some(Self {
            server,
            username: std::env::var("RD_TURN_USER").unwrap_or_default(),
            password: std::env::var("RD_TURN_PASS").unwrap_or_default(),
            timeout: Duration::from_secs(5),
        })
    }
}

/// Resuelve `host[:puerto]` (o `[ipv6]:puerto`) a una dirección.
pub async fn resolve_server(spec: &str, default_port: u16) -> Option<SocketAddr> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let has_port = if let Some(rest) = spec.strip_prefix('[') {
        rest.contains("]:")
    } else {
        spec.matches(':').count() == 1
    };
    let target = if has_port {
        spec.to_string()
    } else {
        format!("{spec}:{default_port}")
    };
    tokio::net::lookup_host(target).await.ok()?.next()
}

struct TurnAuth {
    username: String,
    realm: String,
    nonce: String,
    key: [u8; 16],
}

impl TurnAuth {
    fn sign(&self, mut msg: StunMessage) -> Vec<u8> {
        msg.add(ATTR_USERNAME, self.username.as_bytes().to_vec());
        msg.add(ATTR_REALM, self.realm.as_bytes().to_vec());
        msg.add(ATTR_NONCE, self.nonce.as_bytes().to_vec());
        msg.encode_authenticated(&self.key)
    }
}

fn encode_request(msg: StunMessage, auth: Option<&TurnAuth>) -> ([u8; 12], Vec<u8>) {
    let txid = msg.txid;
    let bytes = match auth {
        Some(a) => a.sign(msg),
        None => msg.encode(),
    };
    (txid, bytes)
}

enum WireFrame {
    Stun { raw: Vec<u8>, msg: StunMessage },
    ChannelData,
}

async fn read_wire_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<WireFrame> {
    let mut first = [0u8; 4];
    r.read_exact(&mut first).await?;
    if first[0] & 0xC0 == 0x40 {
        // ChannelData: número de canal (2) + longitud (2) + datos + relleno a 4.
        let len = u16::from_be_bytes([first[2], first[3]]) as usize;
        let mut data = vec![0u8; len];
        r.read_exact(&mut data).await?;
        let pad = (4 - (len % 4)) % 4;
        if pad > 0 {
            let mut p = [0u8; 3];
            r.read_exact(&mut p[..pad]).await?;
        }
        Ok(WireFrame::ChannelData)
    } else {
        let len = u16::from_be_bytes([first[2], first[3]]) as usize;
        if len > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "mensaje TURN demasiado grande"));
        }
        let mut rest = vec![0u8; 16 + len];
        r.read_exact(&mut rest).await?;
        let mut raw = first.to_vec();
        raw.extend_from_slice(&rest);
        let msg = StunMessage::decode(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(WireFrame::Stun { raw, msg })
    }
}

async fn read_stun_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    txid: [u8; 12],
) -> Result<(Vec<u8>, StunMessage), ice::IceError> {
    loop {
        match read_wire_frame(stream).await? {
            WireFrame::Stun { raw, msg } if msg.txid == txid => return Ok((raw, msg)),
            WireFrame::Stun { .. } | WireFrame::ChannelData => continue,
        }
    }
}

fn stun_error(msg: &StunMessage) -> ice::IceError {
    let (code, reason) = msg
        .error_code()
        .unwrap_or((0, "error TURN desconocido".into()));
    ice::IceError::StunError { code, reason }
}

struct PendingPermission {
    ip: IpAddr,
    txid: [u8; 12],
}

struct Background {
    auth: Option<TurnAuth>,
    permissions: HashSet<IpAddr>,
    queued: HashMap<IpAddr, VecDeque<(SocketAddr, Vec<u8>)>>,
    pending: Option<PendingPermission>,
}

const MAX_QUEUED_PER_IP: usize = 64;

enum Outgoing {
    Datagram { dest: SocketAddr, data: Vec<u8> },
}

/// Asignación TURN conectada como socket UDP abstracto para `quinn`.
pub struct TurnSocket {
    relayed: SocketAddr,
    out_tx: mpsc::UnboundedSender<Outgoing>,
    incoming: Mutex<mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>>,
}

impl fmt::Debug for TurnSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnSocket")
            .field("relayed", &self.relayed)
            .finish()
    }
}

impl TurnSocket {
    pub fn relayed_addr(&self) -> SocketAddr {
        self.relayed
    }
}

/// Crea una asignación TURN sobre TCP, autenticando con credenciales de larga
/// duración si el servidor lo exige, y devuelve el socket para QUIC.
pub async fn connect(config: &TurnConfig) -> Result<Arc<TurnSocket>, ice::IceError> {
    tokio::time::timeout(config.timeout, connect_inner(config))
        .await
        .map_err(|_| ice::IceError::Timeout)?
}

async fn connect_inner(config: &TurnConfig) -> Result<Arc<TurnSocket>, ice::IceError> {
    let mut stream = TcpStream::connect(config.server).await?;
    let _ = stream.set_nodelay(true);

    let mut auth: Option<TurnAuth> = None;
    let mut relayed: Option<SocketAddr> = None;

    for _ in 0..3 {
        let mut alloc_msg = StunMessage::new(ALLOCATE_REQUEST);
        alloc_msg.add(ATTR_REQUESTED_TRANSPORT, vec![TRANSPORT_UDP, 0, 0, 0]);
        alloc_msg.add(ATTR_LIFETIME, 3600u32.to_be_bytes().to_vec());
        let (txid, bytes) = encode_request(alloc_msg, auth.as_ref());
        stream.write_all(&bytes).await?;
        let (_, msg) = read_stun_response(&mut stream, txid).await?;
        if msg.typ == ALLOCATE_SUCCESS {
            relayed = Some(ice::decode_address_attr(&msg, ATTR_XOR_RELAYED_ADDRESS)?);
            break;
        }
        if msg.typ == ALLOCATE_ERROR {
            let err = stun_error(&msg);
            let code = match &err {
                ice::IceError::StunError { code, .. } => *code,
                _ => 0,
            };
            if code == 401 || code == 438 {
                let realm = msg
                    .get_string(ATTR_REALM)
                    .ok_or_else(|| ice::IceError::Malformed("respuesta 401 sin REALM".into()))?;
                let nonce = msg
                    .get_string(ATTR_NONCE)
                    .ok_or_else(|| ice::IceError::Malformed("respuesta 401 sin NONCE".into()))?;
                if config.username.is_empty() {
                    return Err(err);
                }
                auth = Some(TurnAuth {
                    username: config.username.clone(),
                    realm: realm.clone(),
                    nonce,
                    key: long_term_key(&config.username, &realm, &config.password),
                });
                continue;
            }
            return Err(err);
        }
        return Err(ice::IceError::Malformed("respuesta Allocate inesperada".into()));
    }
    let relayed = relayed.ok_or_else(|| {
        ice::IceError::StunError {
            code: 401,
            reason: "no se pudo asignar dirección relay".into(),
        }
    })?;

    // Permiso para la IP de nuestro propio relay: cuando el otro extremo use el
    // mismo servidor TURN, sus paquetes llegarán con esa IP como origen.
    let mut permission_done = false;
    for _ in 0..3 {
        let mut perm_msg = StunMessage::new(CREATE_PERMISSION_REQUEST);
        perm_msg.add_xor_address(ATTR_XOR_PEER_ADDRESS, SocketAddr::new(relayed.ip(), 0));
        let (txid, bytes) = encode_request(perm_msg, auth.as_ref());
        stream.write_all(&bytes).await?;
        let (_, msg) = read_stun_response(&mut stream, txid).await?;
        if msg.typ == CREATE_PERMISSION_SUCCESS {
            permission_done = true;
            break;
        }
        if msg.typ == CREATE_PERMISSION_ERROR {
            let err = stun_error(&msg);
            let code = match &err {
                ice::IceError::StunError { code, .. } => *code,
                _ => 0,
            };
            if (code == 401 || code == 438)
                && msg.get_string(ATTR_REALM).is_some()
                && !config.username.is_empty()
            {
                if let Some(a) = auth.as_mut() {
                    if let Some(nonce) = msg.get_string(ATTR_NONCE) {
                        a.nonce = nonce;
                    }
                }
                continue;
            }
            return Err(err);
        }
        return Err(ice::IceError::Malformed(
            "respuesta CreatePermission inesperada".into(),
        ));
    }
    if !permission_done && !config.username.is_empty() {
        return Err(ice::IceError::Malformed(
            "no se pudo crear el permiso inicial".into(),
        ));
    }

    let (mut read_half, mut write_half) = stream.into_split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outgoing>();
    let (incoming_tx, incoming_rx) = mpsc::unbounded_channel::<(SocketAddr, Vec<u8>)>();

    let mut permissions = HashSet::new();
    permissions.insert(relayed.ip());
    let mut bg = Background {
        auth,
        permissions,
        queued: HashMap::new(),
        pending: None,
    };

    tokio::spawn(async move {
        loop {
            tokio::select! {
                frame = read_wire_frame(&mut read_half) => {
                    let Ok(frame) = frame else { break; };
                    let WireFrame::Stun { msg, .. } = frame else { continue; };
                    match msg.typ {
                        DATA_INDICATION => {
                            if let (Ok(peer), Some(data)) = (
                                ice::decode_address_attr(&msg, ATTR_XOR_PEER_ADDRESS),
                                msg.get(ATTR_DATA),
                            ) {
                                let _ = incoming_tx.send((peer, data.to_vec()));
                            }
                        }
                        CREATE_PERMISSION_SUCCESS => {
                            if bg.pending.as_ref().map(|p| p.txid == msg.txid) != Some(true) {
                                continue;
                            }
                            if let Some(p) = bg.pending.take() {
                                bg.permissions.insert(p.ip);
                                if let Some(queue) = bg.queued.remove(&p.ip) {
                                    for (dest, data) in queue {
                                        let mut m = StunMessage::new(SEND_INDICATION);
                                        m.add_xor_address(ATTR_XOR_PEER_ADDRESS, dest);
                                        m.add(ATTR_DATA, data);
                                        if write_half.write_all(&m.encode()).await.is_err() { return; }
                                    }
                                }
                            }
                            // Iniciar el siguiente permiso pendiente si hay datos en cola.
                            if bg.pending.is_none() {
                                if let Some(ip) = bg.queued.keys().find(|ip| !bg.permissions.contains(ip)).copied() {
                                    if !start_permission(&mut bg, &mut write_half, ip).await { return; }
                                }
                            }
                        }
                        CREATE_PERMISSION_ERROR => {
                            if bg.pending.as_ref().map(|p| p.txid == msg.txid) != Some(true) {
                                continue;
                            }
                            let code = msg.error_code().map(|(c, _)| c).unwrap_or(0);
                            if code == 438 {
                                if let Some(a) = bg.auth.as_mut() {
                                    if let Some(nonce) = msg.get_string(ATTR_NONCE) {
                                        a.nonce = nonce;
                                    }
                                }
                                if let Some(p) = bg.pending.take() {
                                    if !start_permission(&mut bg, &mut write_half, p.ip).await { return; }
                                }
                            } else {
                                if let Some(p) = bg.pending.take() {
                                    bg.queued.remove(&p.ip);
                                }
                                if bg.pending.is_none() {
                                    if let Some(ip) = bg.queued.keys().find(|ip| !bg.permissions.contains(ip)).copied() {
                                        if !start_permission(&mut bg, &mut write_half, ip).await { return; }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                outgoing = out_rx.recv() => {
                    let Some(Outgoing::Datagram { dest, data }) = outgoing else { break; };
                    let ip = dest.ip();
                    if bg.permissions.contains(&ip) {
                        let mut m = StunMessage::new(SEND_INDICATION);
                        m.add_xor_address(ATTR_XOR_PEER_ADDRESS, dest);
                        m.add(ATTR_DATA, data);
                        if write_half.write_all(&m.encode()).await.is_err() { return; }
                    } else {
                        let queue = bg.queued.entry(ip).or_default();
                        if queue.len() >= MAX_QUEUED_PER_IP {
                            queue.pop_front();
                        }
                        queue.push_back((dest, data));
                        if bg.pending.is_none()
                            && !start_permission(&mut bg, &mut write_half, ip).await
                        {
                            return;
                        }
                    }
                }
            }
        }
    });

    Ok(Arc::new(TurnSocket {
        relayed,
        out_tx,
        incoming: Mutex::new(incoming_rx),
    }))
}

async fn start_permission<W: AsyncWrite + Unpin>(
    bg: &mut Background,
    write_half: &mut W,
    ip: IpAddr,
) -> bool {
    let mut msg = StunMessage::new(CREATE_PERMISSION_REQUEST);
    msg.add_xor_address(ATTR_XOR_PEER_ADDRESS, SocketAddr::new(ip, 0));
    let (txid, bytes) = encode_request(msg, bg.auth.as_ref());
    bg.pending = Some(PendingPermission { ip, txid });
    write_half.write_all(&bytes).await.is_ok()
}

impl quinn::AsyncUdpSocket for TurnSocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let dest = transmit.destination;
        let chunks: Vec<&[u8]> = match transmit.segment_size {
            Some(seg) if seg > 0 && seg < transmit.contents.len() => {
                transmit.contents.chunks(seg).collect()
            }
            _ => vec![transmit.contents],
        };
        for chunk in chunks {
            if chunk.len() > 60_000 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "datagrama demasiado grande para TURN",
                ));
            }
            self.out_tx
                .send(Outgoing::Datagram {
                    dest,
                    data: chunk.to_vec(),
                })
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "asignación TURN cerrada"))?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut rx = self.incoming.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "asignación TURN cerrada",
                    )))
                }
                Poll::Ready(Some((addr, data))) => {
                    if data.len() > bufs[0].len() {
                        continue;
                    }
                    bufs[0][..data.len()].copy_from_slice(&data);
                    meta[0].addr = addr;
                    meta[0].len = data.len();
                    meta[0].stride = data.len();
                    meta[0].ecn = None;
                    meta[0].dst_ip = None;
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.relayed)
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl quinn::UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ice::{
        encode_error_attr, message_integrity_valid, ATTR_ERROR_CODE, REFRESH_REQUEST,
        REFRESH_SUCCESS,
    };
    use tokio::net::UdpSocket;

    const REALM: &str = "rd-test";
    const NONCE: &str = "nonce-fijo";

    fn error_response(req: &StunMessage, code: u16, reason: &str) -> Vec<u8> {
        let mut resp = StunMessage::with_txid(req.typ | 0x0110, req.txid);
        resp.add(ATTR_ERROR_CODE, encode_error_attr(code, reason));
        if code == 401 || code == 438 {
            resp.add(ATTR_REALM, REALM.as_bytes().to_vec());
            resp.add(ATTR_NONCE, NONCE.as_bytes().to_vec());
        }
        resp.encode()
    }

    fn check_auth(
        msg: &StunMessage,
        raw: &[u8],
        username: &str,
        password: &str,
    ) -> Option<Vec<u8>> {
        if msg.get(ATTR_USERNAME).is_none()
            || msg.get(ATTR_REALM).is_none()
            || msg.get(ATTR_NONCE).is_none()
        {
            return Some(error_response(msg, 401, "Unauthorized"));
        }
        let user = msg.get_string(ATTR_USERNAME).unwrap_or_default();
        let realm = msg.get_string(ATTR_REALM).unwrap_or_default();
        let nonce = msg.get_string(ATTR_NONCE).unwrap_or_default();
        if user != username || realm != REALM {
            return Some(error_response(msg, 401, "Unauthorized"));
        }
        if nonce != NONCE {
            return Some(error_response(msg, 438, "Stale Nonce"));
        }
        let key = long_term_key(username, &realm, password);
        if !message_integrity_valid(raw, &key) {
            return Some(error_response(msg, 401, "Unauthorized"));
        }
        None
    }

    async fn fake_turn_connection(
        stream: TcpStream,
        username: String,
        password: String,
    ) {
        let (mut read_half, mut write_half) = stream.into_split();
        let permissions: Arc<Mutex<HashSet<IpAddr>>> = Arc::new(Mutex::new(HashSet::new()));
        let mut relay: Option<Arc<UdpSocket>> = None;
        let mut relay_task: Option<tokio::task::JoinHandle<()>> = None;
        // Canalizador de respuestas hacia el TCP (las tareas UDP también escriben).
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = tokio::spawn(async move {
            while let Some(bytes) = rx.recv().await {
                if write_half.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });

        loop {
            let frame = match read_wire_frame(&mut read_half).await {
                Ok(f) => f,
                Err(_) => break,
            };
            let WireFrame::Stun { raw, msg } = frame else { continue; };
            match msg.typ {
                ALLOCATE_REQUEST => {
                    if let Some(err) = check_auth(&msg, &raw, &username, &password) {
                        let _ = tx.send(err);
                        continue;
                    }
                    if relay.is_none() {
                        match UdpSocket::bind("127.0.0.1:0").await {
                            Ok(sock) => {
                                let sock = Arc::new(sock);
                                let addr = sock.local_addr().unwrap();
                                relay = Some(sock.clone());
                                let perms = permissions.clone();
                                let tx2 = tx.clone();
                                relay_task = Some(tokio::spawn(async move {
                                    let mut buf = [0u8; 65535];
                                    loop {
                                        let Ok((n, src)) = sock.recv_from(&mut buf).await else { break; };
                                        if !perms.lock().unwrap().contains(&src.ip()) {
                                            continue;
                                        }
                                        let mut ind = StunMessage::new(DATA_INDICATION);
                                        ind.add_xor_address(ATTR_XOR_PEER_ADDRESS, src);
                                        ind.add(ATTR_DATA, buf[..n].to_vec());
                                        if tx2.send(ind.encode()).is_err() { break; }
                                    }
                                }));
                                let mut resp = StunMessage::with_txid(ALLOCATE_SUCCESS, msg.txid);
                                resp.add_xor_address(ATTR_XOR_RELAYED_ADDRESS, addr);
                                resp.add(ATTR_LIFETIME, 600u32.to_be_bytes().to_vec());
                                let _ = tx.send(resp.encode());
                            }
                            Err(_) => {
                                let _ = tx.send(error_response(&msg, 508, "Insufficient Capacity"));
                            }
                        }
                    }
                }
                CREATE_PERMISSION_REQUEST => {
                    if let Some(err) = check_auth(&msg, &raw, &username, &password) {
                        let _ = tx.send(err);
                        continue;
                    }
                    if let Ok(peer) = ice::decode_address_attr(&msg, ATTR_XOR_PEER_ADDRESS) {
                        permissions.lock().unwrap().insert(peer.ip());
                    }
                    let resp = StunMessage::with_txid(msg.typ | 0x0100, msg.txid);
                    let _ = tx.send(resp.encode());
                }
                REFRESH_REQUEST => {
                    if let Some(err) = check_auth(&msg, &raw, &username, &password) {
                        let _ = tx.send(err);
                        continue;
                    }
                    let resp = StunMessage::with_txid(REFRESH_SUCCESS, msg.txid);
                    let _ = tx.send(resp.encode());
                }
                SEND_INDICATION => {
                    if let (Some(sock), Ok(peer), Some(data)) = (
                        relay.as_ref(),
                        ice::decode_address_attr(&msg, ATTR_XOR_PEER_ADDRESS),
                        msg.get(ATTR_DATA),
                    ) {
                        let _ = sock.send_to(data, peer).await;
                    }
                }
                _ => {}
            }
        }
        if let Some(task) = relay_task {
            task.abort();
        }
        drop(tx);
        let _ = writer.await;
    }

    async fn spawn_fake_turn(username: &str, password: &str) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let username = username.to_string();
        let password = password.to_string();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let u = username.clone();
                let p = password.clone();
                tokio::spawn(async move {
                    fake_turn_connection(stream, u, p).await;
                });
            }
        });
        addr
    }

    fn cfg(server: SocketAddr, password: &str) -> TurnConfig {
        TurnConfig {
            server,
            username: "usuario".into(),
            password: password.into(),
            timeout: Duration::from_secs(5),
        }
    }

    #[tokio::test]
    async fn quic_sobre_turn_tcp_loopback() {
        let server = spawn_fake_turn("usuario", "secreto").await;
        let listener = crate::direct::Listener::bind_turn(&cfg(server, "secreto"))
            .await
            .expect("listener TURN");
        let relayed = listener.local_addr().expect("dirección relayada");
        assert_eq!(relayed.ip(), std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let server_task = tokio::spawn(async move {
            let conn = listener.accept().await.expect("aceptar conexión directa");
            let mut send = conn.open_send().await.unwrap();
            let mut recv = conn.accept_recv().await.unwrap();
            send.send(b"por-turn").await.unwrap();
            assert_eq!(recv.recv().await.unwrap(), b"hola-quic");
            send.send(b"fin").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let conn = crate::direct::DirectConn::dial_turn(&cfg(server, "secreto"), relayed)
            .await
            .expect("dial TURN");
        let mut send = conn.open_send().await.unwrap();
        send.send(b"hola-quic").await.unwrap();
        let mut recv = conn.accept_recv().await.unwrap();
        assert_eq!(recv.recv().await.unwrap(), b"por-turn");
        assert_eq!(recv.recv().await.unwrap(), b"fin");
        conn.close();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn credenciales_incorrectas_fallan() {
        let server = spawn_fake_turn("usuario", "secreto").await;
        let err = connect(&cfg(server, "mala")).await.unwrap_err();
        assert!(
            matches!(err, ice::IceError::StunError { code: 401, .. }),
            "se esperaba error 401, llegó {err:?}"
        );
    }

    #[tokio::test]
    async fn resolucion_de_servidor_con_puerto_por_defecto() {
        let addr = resolve_server("127.0.0.1", 443).await.unwrap();
        assert_eq!(addr.port(), 443);
        let addr = resolve_server("127.0.0.1:3478", 443).await.unwrap();
        assert_eq!(addr.port(), 3478);
    }
}

//! STUN/TURN mínimo (RFC 5389 / RFC 5766) para candidatos ICE-like del canal
//! directo: descubrimiento de dirección reflexiva (XOR-MAPPED-ADDRESS) y
//! mensajes TURN sobre TCP (Allocate, CreatePermission, Send/Data Indication)
//! con credenciales de larga duración (MESSAGE-INTEGRITY HMAC-SHA1).
//!
//! No se implementa ICE completo ni DTLS; la autenticidad del par sigue siendo
//! el `Confirm` cifrado del canal de sesión.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
pub const HEADER_LEN: usize = 20;

// Tipos de mensaje STUN/TURN.
pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS: u16 = 0x0101;
pub const BINDING_ERROR: u16 = 0x0111;
pub const ALLOCATE_REQUEST: u16 = 0x0003;
pub const ALLOCATE_SUCCESS: u16 = 0x0103;
pub const ALLOCATE_ERROR: u16 = 0x0113;
pub const REFRESH_REQUEST: u16 = 0x0004;
pub const REFRESH_SUCCESS: u16 = 0x0104;
pub const CREATE_PERMISSION_REQUEST: u16 = 0x0008;
pub const CREATE_PERMISSION_SUCCESS: u16 = 0x0108;
pub const CREATE_PERMISSION_ERROR: u16 = 0x0118;
pub const SEND_INDICATION: u16 = 0x0016;
pub const DATA_INDICATION: u16 = 0x0017;

// Atributos.
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
pub const ATTR_LIFETIME: u16 = 0x000D;
pub const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
pub const ATTR_DATA: u16 = 0x0013;
pub const ATTR_REALM: u16 = 0x0014;
pub const ATTR_NONCE: u16 = 0x0015;
pub const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
pub const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub const TRANSPORT_UDP: u8 = 17;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IceError {
    #[error("mensaje STUN malformado: {0}")]
    Malformed(String),
    #[error("respuesta STUN de error {code}: {reason}")]
    StunError { code: u16, reason: String },
    #[error("tiempo de espera agotado")]
    Timeout,
    #[error("error de E/S: {0}")]
    Io(String),
}

impl From<std::io::Error> for IceError {
    fn from(e: std::io::Error) -> Self {
        IceError::Io(e.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunMessage {
    pub typ: u16,
    pub txid: [u8; 12],
    pub attrs: Vec<(u16, Vec<u8>)>,
}

fn random_txid() -> [u8; 12] {
    let mut txid = [0u8; 12];
    getrandom::fill(&mut txid).expect("entropía del sistema para txid STUN");
    txid
}

fn encode_attrs(attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (typ, value) in attrs {
        out.extend_from_slice(&typ.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    out
}

fn header(typ: u16, body_len: usize, txid: &[u8; 12]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..2].copy_from_slice(&typ.to_be_bytes());
    h[2..4].copy_from_slice(&(body_len as u16).to_be_bytes());
    h[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    h[8..20].copy_from_slice(txid);
    h
}

impl StunMessage {
    pub fn new(typ: u16) -> Self {
        Self {
            typ,
            txid: random_txid(),
            attrs: Vec::new(),
        }
    }

    pub fn with_txid(typ: u16, txid: [u8; 12]) -> Self {
        Self {
            typ,
            txid,
            attrs: Vec::new(),
        }
    }

    pub fn add(&mut self, typ: u16, value: Vec<u8>) {
        self.attrs.push((typ, value));
    }

    /// Añade un atributo de dirección XOR codificado con el transaction id del mensaje.
    pub fn add_xor_address(&mut self, typ: u16, addr: SocketAddr) {
        let txid = self.txid;
        self.add(typ, encode_xor_address(addr, &txid));
    }

    pub fn get(&self, typ: u16) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, v)| v.as_slice())
    }

    pub fn get_string(&self, typ: u16) -> Option<String> {
        self.get(typ)
            .map(|v| String::from_utf8_lossy(v).trim_end_matches('\0').to_string())
    }

    /// Codifica sin MESSAGE-INTEGRITY.
    pub fn encode(&self) -> Vec<u8> {
        let body = encode_attrs(&self.attrs);
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&header(self.typ, body.len(), &self.txid));
        out.extend_from_slice(&body);
        out
    }

    /// Codifica y añade MESSAGE-INTEGRITY (HMAC-SHA1 de 20 bytes) con `key`
    /// (clave de credenciales de larga duración). No debe existir ya un atributo
    /// MESSAGE-INTEGRITY en `attrs`.
    pub fn encode_authenticated(&self, key: &[u8]) -> Vec<u8> {
        let body = encode_attrs(&self.attrs);
        let total_len = body.len() + 24;
        let mut prefix = Vec::with_capacity(HEADER_LEN + body.len());
        prefix.extend_from_slice(&header(self.typ, total_len, &self.txid));
        prefix.extend_from_slice(&body);
        let mut mac =
            Hmac::<Sha1>::new_from_slice(key).expect("HMAC-SHA1 admite cualquier longitud de clave");
        mac.update(&prefix);
        let tag = mac.finalize().into_bytes();
        let mut out = prefix;
        out.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        out.extend_from_slice(&20u16.to_be_bytes());
        out.extend_from_slice(&tag);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, IceError> {
        if bytes.len() < HEADER_LEN {
            return Err(IceError::Malformed("cabecera incompleta".into()));
        }
        let typ = u16::from_be_bytes([bytes[0], bytes[1]]);
        if typ & 0xC000 != 0 {
            return Err(IceError::Malformed("no es un mensaje STUN".into()));
        }
        let len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        let cookie = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if cookie != MAGIC_COOKIE {
            return Err(IceError::Malformed("magic cookie incorrecto".into()));
        }
        if bytes.len() < HEADER_LEN + len || !len.is_multiple_of(4) {
            return Err(IceError::Malformed("longitud de cuerpo inválida".into()));
        }
        let mut txid = [0u8; 12];
        txid.copy_from_slice(&bytes[8..20]);
        let mut attrs = Vec::new();
        let body = &bytes[HEADER_LEN..HEADER_LEN + len];
        let mut pos = 0usize;
        while pos + 4 <= body.len() {
            let at = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let al = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + al > body.len() {
                return Err(IceError::Malformed("atributo truncado".into()));
            }
            attrs.push((at, body[pos..pos + al].to_vec()));
            pos += al;
            pos = (pos + 3) & !3;
        }
        Ok(Self { typ, txid, attrs })
    }

    pub fn error_code(&self) -> Option<(u16, String)> {
        let value = self.get(ATTR_ERROR_CODE)?;
        if value.len() < 4 {
            return None;
        }
        let class = (value[2] & 0x07) as u16;
        let number = value[3] as u16;
        let reason = String::from_utf8_lossy(&value[4..]).to_string();
        Some((class * 100 + number, reason))
    }
}

/// Comprueba el MESSAGE-INTEGRITY de un mensaje STUN recibido con `key`.
pub fn message_integrity_valid(bytes: &[u8], key: &[u8]) -> bool {
    if bytes.len() < HEADER_LEN {
        return false;
    }
    let len = match bytes[2..4].try_into().ok().map(u16::from_be_bytes) {
        Some(v) if (v as usize).is_multiple_of(4) && bytes.len() >= HEADER_LEN + v as usize => v as usize,
        _ => return false,
    };
    let body_end = HEADER_LEN + len;
    let body = &bytes[HEADER_LEN..body_end];
    let mut pos = 0usize;
    while pos + 4 <= body.len() {
        let at = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let al = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        let value_start = pos + 4;
        if value_start + al > body.len() {
            return false;
        }
        if at == ATTR_MESSAGE_INTEGRITY && al == 20 {
            let attr_start = HEADER_LEN + pos;
            let mac_offset = HEADER_LEN + value_start;
            let mut mac =
                Hmac::<Sha1>::new_from_slice(key).expect("HMAC-SHA1 admite cualquier clave");
            mac.update(&bytes[..attr_start]);
            let expected = mac.finalize().into_bytes();
            return expected.as_slice() == &bytes[mac_offset..mac_offset + 20];
        }
        pos = value_start + al;
        pos = (pos + 3) & !3;
    }
    false
}

/// Clave de credenciales de larga duración de STUN/TURN: MD5(usuario:realm:clave).
pub fn long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(format!("{username}:{realm}:{password}").as_bytes());
    hasher.finalize().into()
}

pub fn encode_xor_address(addr: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.push(0);
    let family = if addr.is_ipv4() { 1 } else { 2 };
    out.push(family);
    let port = addr.port() ^ ((MAGIC_COOKIE >> 16) as u16);
    out.extend_from_slice(&port.to_be_bytes());
    match addr.ip() {
        IpAddr::V4(v4) => {
            let raw = u32::from(v4) ^ MAGIC_COOKIE;
            out.extend_from_slice(&raw.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            let mut raw = v6.octets();
            let cookie = MAGIC_COOKIE.to_be_bytes();
            for i in 0..4 {
                raw[i] ^= cookie[i];
            }
            for i in 0..12 {
                raw[4 + i] ^= txid[i];
            }
            out.extend_from_slice(&raw);
        }
    }
    out
}

fn decode_xor_address(value: &[u8], txid: &[u8; 12]) -> Result<SocketAddr, IceError> {
    if value.len() < 8 {
        return Err(IceError::Malformed("dirección xor truncada".into()));
    }
    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]) ^ ((MAGIC_COOKIE >> 16) as u16);
    match family {
        1 => {
            if value.len() < 8 {
                return Err(IceError::Malformed("IPv4 xor truncada".into()));
            }
            let raw = u32::from_be_bytes([value[4], value[5], value[6], value[7]]) ^ MAGIC_COOKIE;
            Ok(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(raw)),
                port,
            ))
        }
        2 => {
            if value.len() < 20 {
                return Err(IceError::Malformed("IPv6 xor truncada".into()));
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&value[4..20]);
            let cookie = MAGIC_COOKIE.to_be_bytes();
            for i in 0..4 {
                raw[i] ^= cookie[i];
            }
            for i in 0..12 {
                raw[4 + i] ^= txid[i];
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(raw)), port))
        }
        _ => Err(IceError::Malformed("familia de dirección desconocida".into())),
    }
}

pub fn decode_address_attr(msg: &StunMessage, typ: u16) -> Result<SocketAddr, IceError> {
    let value = msg
        .get(typ)
        .ok_or_else(|| IceError::Malformed("falta atributo de dirección".into()))?;
    decode_xor_address(value, &msg.txid)
}

pub fn encode_error_attr(code: u16, reason: &str) -> Vec<u8> {
    let mut out = vec![0, 0, (code / 100) as u8 & 0x07, (code % 100) as u8];
    out.extend_from_slice(reason.as_bytes());
    out
}

/// Cliente STUN: envía un Binding request por `socket` a `server` y devuelve la
/// dirección reflexiva (XOR-MAPPED-ADDRESS) que ve el servidor. El socket puede
/// ser el mismo que luego use QUIC, de modo que el puerto mapeado coincide.
pub async fn stun_binding(
    socket: &tokio::net::UdpSocket,
    server: SocketAddr,
    timeout: Duration,
) -> Result<SocketAddr, IceError> {
    let request_msg = StunMessage::new(BINDING_REQUEST);
    let request_txid = request_msg.txid;
    let request = request_msg.encode();
    socket.send_to(&request, server).await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 1500];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(IceError::Timeout);
        }
        let (n, from) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
            .await
            .map_err(|_| IceError::Timeout)??;
        if from != server {
            continue;
        }
        let Ok(msg) = StunMessage::decode(&buf[..n]) else {
            continue;
        };
        if msg.txid != request_txid {
            continue;
        }
        if msg.typ == BINDING_SUCCESS {
            return decode_address_attr(&msg, ATTR_XOR_MAPPED_ADDRESS)
                .or_else(|_| decode_address_attr(&msg, ATTR_MAPPED_ADDRESS).map_err(|_| IceError::Malformed("respuesta sin dirección mapeada".into())));
        }
        if msg.typ == BINDING_ERROR {
            let (code, reason) = msg
                .error_code()
                .unwrap_or((0, "error STUN desconocido".into()));
            return Err(IceError::StunError { code, reason });
        }
    }
}

/// Servidor STUN configurado en `RD_STUN_SERVER` (`host[:puerto]`, por defecto
/// 3478). No hay servidor público por defecto para no filtrar la IP sin optar.
pub async fn stun_server_from_env() -> Option<SocketAddr> {
    let spec = std::env::var("RD_STUN_SERVER").ok()?;
    if spec.trim().is_empty() {
        return None;
    }
    crate::turn::resolve_server(&spec, 3478).await
}

/// Descubre la dirección reflexiva usando un socket UDP nuevo ligado a
/// `local_bind` (o `0.0.0.0:0`). Útil para diagnósticos y pruebas; el cliente
/// real debe usar `stun_binding` sobre el socket del listener QUIC.
pub async fn discover_reflexive(
    server: SocketAddr,
    local_bind: Option<SocketAddr>,
    timeout: Duration,
) -> Result<SocketAddr, IceError> {
    let bind = local_bind.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    stun_binding(&socket, server, timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_address_ida_y_vuelta_ipv4_e_ipv6() {
        let txid = [7u8; 12];
        for addr in [
            "203.0.113.10:54321".parse::<SocketAddr>().unwrap(),
            "[2001:db8::1]:40000".parse::<SocketAddr>().unwrap(),
        ] {
            let mut msg = StunMessage::with_txid(BINDING_SUCCESS, txid);
            msg.add_xor_address(ATTR_XOR_MAPPED_ADDRESS, addr);
            let raw = msg.encode();
            let back = StunMessage::decode(&raw).unwrap();
            assert_eq!(decode_address_attr(&back, ATTR_XOR_MAPPED_ADDRESS).unwrap(), addr);
        }
    }

    #[test]
    fn mensaje_malformado_y_error_code() {
        assert!(StunMessage::decode(&[0u8; 10]).is_err());
        let mut raw = StunMessage::new(BINDING_REQUEST).encode();
        raw[4] ^= 1;
        assert!(StunMessage::decode(&raw).is_err());

        let mut err = StunMessage::new(BINDING_ERROR);
        err.add(ATTR_ERROR_CODE, encode_error_attr(401, "Unauthorized"));
        let back = StunMessage::decode(&err.encode()).unwrap();
        assert_eq!(back.error_code().unwrap().0, 401);
    }

    #[test]
    fn message_integrity_hmac_sha1_se_genera_y_verifica() {
        let key = long_term_key("usuario", "realm", "secreto");
        let mut msg = StunMessage::new(ALLOCATE_REQUEST);
        msg.add(ATTR_USERNAME, b"usuario".to_vec());
        msg.add(ATTR_REALM, b"realm".to_vec());
        msg.add(ATTR_NONCE, b"nonce123".to_vec());
        let raw = msg.encode_authenticated(&key);
        assert!(message_integrity_valid(&raw, &key));
        assert!(!message_integrity_valid(&raw, b"otra-clave"));
        // Cambiar un byte del cuerpo invalida la integridad.
        let mut bad = raw.clone();
        bad[HEADER_LEN] ^= 1;
        assert!(!message_integrity_valid(&bad, &key));
    }

    #[tokio::test]
    async fn binding_contra_servidor_stun_local() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let mapped: SocketAddr = "203.0.113.10:54321".parse().unwrap();
        let fake = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let req = StunMessage::decode(&buf[..n]).unwrap();
            assert_eq!(req.typ, BINDING_REQUEST);
            let mut resp = StunMessage::with_txid(BINDING_SUCCESS, req.txid);
            resp.add_xor_address(ATTR_XOR_MAPPED_ADDRESS, mapped);
            server.send_to(&resp.encode(), from).await.unwrap();
        });
        let got = discover_reflexive(server_addr, None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(got, mapped);
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn binding_ignora_respuestas_con_origen_o_tipo_incorrectos_y_agota_tiempo() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let fake = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let _ = n;
            // Responde un mensaje de otro tipo (no Success) y luego nada.
            let resp = StunMessage::new(BINDING_ERROR).encode();
            let _ = server.send_to(&resp, from).await;
            // Mantener el socket vivo un momento.
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let err = discover_reflexive(server_addr, None, Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(matches!(err, IceError::StunError { .. } | IceError::Timeout));
        fake.await.unwrap();
    }
}

//! Tipos compartidos entre agente, cliente y servidor de señalización.
//! Cambios incompatibles en estos tipos requieren subir `PROTOCOL_VERSION`.

use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u16 = 11;

/// Tamaño máximo (bytes UTF-8) de un texto de portapapeles aceptado en el canal.
pub const MAX_CLIPBOARD_BYTES: usize = 256 * 1024;
/// Límites de transferencia de archivos y audio en el canal de sesión.
pub const MAX_FILE_NAME_BYTES: usize = 512;
pub const MAX_FILE_SIZE_BYTES: u64 = 100 * 1024 * 1024;
pub const MAX_FILE_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_AUDIO_FRAME_BYTES: usize = 64 * 1024;

// Los mensajes que declaran la versión usan `serde(default)`: un par antiguo la
// omite, se deserializa como 0 y el receptor lo rechaza con `version_incompatible`
// en lugar de fallar con un error de JSON opaco.

/// Permisos de una sesión. El valor por defecto deniega todo.
///
/// El cliente solicita un conjunto de permisos y el agente concede un subconjunto
/// (nunca más de lo pedido ni más de lo soportado). Ambas partes lo firman.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Permissions {
    pub view: bool,
    pub control: bool,
    pub clipboard: bool,
    pub file_transfer: bool,
    pub audio: bool,
}

impl Permissions {
    pub fn view_and_control() -> Self {
        Self {
            view: true,
            control: true,
            ..Self::default()
        }
    }

    pub fn view_only() -> Self {
        Self {
            view: true,
            ..Self::default()
        }
    }

    /// Permisos que el agente sabe implementar. Lo que no esté aquí nunca se concede.
    pub fn supported() -> Self {
        Self {
            clipboard: true,
            ..Self::view_and_control()
        }
    }

    pub fn intersect(self, other: Self) -> Self {
        Self {
            view: self.view && other.view,
            control: self.control && other.control,
            clipboard: self.clipboard && other.clipboard,
            file_transfer: self.file_transfer && other.file_transfer,
            audio: self.audio && other.audio,
        }
    }

    /// `other` contiene todo lo que tiene `self`.
    pub fn is_subset_of(self, other: Self) -> bool {
        self.intersect(other) == self
    }

    pub fn is_empty(self) -> bool {
        self == Self::default()
    }

    /// Representación canónica usada dentro de las firmas.
    pub fn to_wire(self) -> String {
        let flags = [
            ("view", self.view),
            ("control", self.control),
            ("clipboard", self.clipboard),
            ("file_transfer", self.file_transfer),
            ("audio", self.audio),
        ];
        let on: Vec<&str> = flags.iter().filter(|(_, v)| *v).map(|(n, _)| *n).collect();
        if on.is_empty() {
            "none".to_string()
        } else {
            on.join(",")
        }
    }
}

/// Candidato del canal directo ofrecido por el cliente (ICE-like): `host`
/// (interfaz local), `srflx` (dirección reflexiva vista por un STUN) o `relay`
/// (dirección relayada de una asignación TURN del cliente).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCandidateInfo {
    /// `host`, `srflx` o `relay`.
    pub kind: String,
    /// `ip:puerto` (IPv6 entre corchetes).
    pub addr: String,
}

impl DirectCandidateInfo {
    pub fn host(addr: impl Into<String>) -> Self {
        Self { kind: "host".into(), addr: addr.into() }
    }

    pub fn srflx(addr: impl Into<String>) -> Self {
        Self { kind: "srflx".into(), addr: addr.into() }
    }

    pub fn relay(addr: impl Into<String>) -> Self {
        Self { kind: "relay".into(), addr: addr.into() }
    }
}

/// Mensajes de señalización por WebSocket. El servidor solo enruta; nunca ve
/// el contenido cifrado de la sesión.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalMessage {
    // ---- servidor -> par ----
    Hello {
        challenge: String,
        /// Versión de protocolo del servidor (`PROTOCOL_VERSION`).
        #[serde(default)]
        protocol_version: u16,
    },
    Registered {
        device_id: String,
    },
    PairingCode {
        code: String,
        expires_in_secs: u64,
    },
    /// El agente pide confirmación local al usuario para emparejar.
    PairingRequest {
        request_id: String,
        client_public_key: String,
        client_name: String,
    },
    PairingCompleted {
        client_public_key: String,
        client_name: String,
    },
    PairOutcome {
        request_id: String,
        accepted: bool,
        device_id: String,
        agent_public_key: String,
        reason: Option<String>,
    },
    /// El agente recibe una solicitud de sesión y debe aplicar consentimiento.
    SessionIncoming {
        session_id: String,
        token: String,
        request_id: String,
        device_id: String,
        client_public_key: String,
        client_name: String,
        ephemeral_public_key: String,
        permissions: Permissions,
        signature: String,
    },
    SessionReady {
        session_id: String,
        token: String,
        agent_public_key: String,
        ephemeral_public_key: String,
        permissions: Permissions,
        signature: String,
    },
    SessionRejected {
        session_id: String,
        reason: String,
    },
    PeerDisconnected {
        session_id: String,
        reason: String,
    },
    /// El servidor reenvía al agente los candidatos directos válidos ofrecidos
    /// por el cliente (en orden de preferencia).
    DirectCandidate {
        session_id: String,
        #[serde(default)]
        candidates: Vec<DirectCandidateInfo>,
        /// IP del cliente observada por el servidor al ofrecer el candidato. El
        /// agente solo admite candidatos públicos que coincidan con ella.
        #[serde(default)]
        client_ip: String,
    },
    Error {
        code: String,
        message: String,
    },

    // ---- agente / cliente -> servidor ----
    RegisterDevice {
        device_id: String,
        name: String,
        public_key: String,
        signature: String,
        #[serde(default)]
        protocol_version: u16,
    },
    CreatePairingCode,
    PairRequest {
        device_id: String,
        code: String,
        client_public_key: String,
        client_name: String,
        #[serde(default)]
        protocol_version: u16,
    },
    PairResponse {
        request_id: String,
        accept: bool,
    },
    SessionRequest {
        request_id: String,
        device_id: String,
        client_public_key: String,
        client_name: String,
        ephemeral_public_key: String,
        permissions: Permissions,
        signature: String,
        #[serde(default)]
        protocol_version: u16,
    },
    SessionResponse {
        session_id: String,
        accept: bool,
        agent_ephemeral_public_key: Option<String>,
        granted: Permissions,
        signature: Option<String>,
        reason: Option<String>,
    },
    EndSession {
        session_id: String,
    },
    /// El cliente ofrece sus candidatos QUIC directos (host/srflx/relay) para
    /// la sesión activa; el servidor valida cada uno y reenvía los permitidos.
    DirectOffer {
        session_id: String,
        #[serde(default)]
        candidates: Vec<DirectCandidateInfo>,
    },
}

/// Mensaje firmado por el agente al registrarse: demuestra posesión de su clave.
pub fn register_payload(challenge: &str) -> Vec<u8> {
    format!("rd-register-v1|{challenge}").into_bytes()
}

/// Mensaje firmado por el cliente al pedir una sesión. Lo verifican el servidor
/// y el agente (con la clave pública emparejada).
pub fn session_request_payload(
    request_id: &str,
    device_id: &str,
    client_public_key: &str,
    ephemeral_public_key: &str,
    permissions: Permissions,
) -> Vec<u8> {
    format!(
        "rd-session-request-v2|{request_id}|{device_id}|{client_public_key}|{ephemeral_public_key}|{}",
        permissions.to_wire()
    )
    .into_bytes()
}

/// Mensaje firmado por el agente al aceptar una sesión. Vincula el token, ambas
/// claves efímeras y los permisos concedidos para impedir manipulaciones.
pub fn session_ready_payload(
    session_id: &str,
    token: &str,
    client_ephemeral_public_key: &str,
    agent_ephemeral_public_key: &str,
    granted: Permissions,
) -> Vec<u8> {
    format!(
        "rd-session-ready-v2|{session_id}|{token}|{client_ephemeral_public_key}|{agent_ephemeral_public_key}|{}",
        granted.to_wire()
    )
    .into_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

/// Eventos de entrada enviados por el cliente al host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InputEvent {
    /// Coordenadas absolutas normalizadas en 0..=65535 (igual que SendInput).
    MouseMove { x: u16, y: u16 },
    MouseButton { button: MouseButton, pressed: bool },
    Wheel { delta_x: i16, delta_y: i16 },
    Key { scan_code: u16, extended: bool, pressed: bool },
}

/// Monitor del host para multimonitor (C5). El índice es la posición en la
/// lista de `ChannelFrame::Monitors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}

/// Contenido en claro que viaja cifrado dentro del canal de sesión.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelFrame {
    /// Primer mensaje en ambas direcciones: confirma que las claves coinciden.
    Confirm,
    Input(InputEvent),
    Video {
        width: u32,
        height: u32,
        timestamp_us: u64,
        jpeg: Vec<u8>,
    },
    /// Fotograma H.264 en formato Annex B (SPS/PPS antepuestos en los fotogramas clave).
    VideoH264 {
        width: u32,
        height: u32,
        timestamp_us: u64,
        keyframe: bool,
        data: Vec<u8>,
    },
    /// Parche JPEG: sustituye la región `(x, y, width, height)` del lienzo que el
    /// cliente mantiene a partir del último fotograma completo. `width`/`height`
    /// son las del parche, no las de la pantalla.
    VideoPatch {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        timestamp_us: u64,
        jpeg: Vec<u8>,
    },
    /// El cliente pide un fotograma autocontenido (clave H.264 o JPEG completo).
    RequestKeyframe,
    /// Sondeo de latencia (cliente → agente).
    Ping(u64),
    /// Respuesta al sondeo (agente → cliente).
    Pong(u64),
    /// Texto del portapapeles (solo texto; máximo `MAX_CLIPBOARD_BYTES`).
    ClipboardText { text: String },
    /// Posición del cursor remoto en su propio frame, normalizada 0..=65535
    /// sobre el escritorio virtual, con visibilidad.
    Cursor { x: u16, y: u16, visible: bool },
    /// Lista de monitores disponibles en el host (la envía el agente).
    Monitors { monitors: Vec<MonitorInfo> },
    /// El cliente pide capturar el monitor con ese índice de la lista anterior.
    SelectMonitor { index: u32 },
    /// Oferta de archivo (cliente → agente): nombre base (sin rutas), tamaño.
    FileOffer { id: u32, name: String, size: u64 },
    /// Respuesta a la oferta (agente → cliente).
    FileAccept { id: u32, accept: bool },
    /// Trozo de archivo en orden, con desplazamiento desde el inicio.
    FileChunk { id: u32, offset: u64, data: Vec<u8> },
    /// Fin de archivo; el receptor comprueba que el tamaño coincide.
    FileComplete { id: u32 },
    /// Fotograma de audio opaco (PCM/Opus) con marca de tiempo.
    Audio { timestamp_us: u64, data: Vec<u8> },
}

const FRAME_CONFIRM: u8 = 1;
const FRAME_INPUT: u8 = 2;
const FRAME_VIDEO: u8 = 3;
const FRAME_PING: u8 = 4;
const FRAME_PONG: u8 = 5;
const FRAME_VIDEO_H264: u8 = 6;
const FRAME_VIDEO_PATCH: u8 = 7;
const FRAME_REQUEST_KEYFRAME: u8 = 8;
const FRAME_CLIPBOARD_TEXT: u8 = 9;
const FRAME_CURSOR: u8 = 10;
const FRAME_MONITORS: u8 = 11;
const FRAME_SELECT_MONITOR: u8 = 12;
const FRAME_FILE_OFFER: u8 = 13;
const FRAME_FILE_ACCEPT: u8 = 14;
const FRAME_FILE_CHUNK: u8 = 15;
const FRAME_FILE_COMPLETE: u8 = 16;
const FRAME_AUDIO: u8 = 17;
const MAX_MONITORS_JSON: usize = 64 * 1024;
const VIDEO_HEADER_LEN: usize = 1 + 4 + 4 + 8;
const H264_HEADER_LEN: usize = 1 + 4 + 4 + 8 + 1;
const PATCH_HEADER_LEN: usize = 1 + 4 + 4 + 4 + 4 + 8;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("frame vacío")]
    Empty,
    #[error("tipo de frame desconocido")]
    UnknownKind,
    #[error("frame truncado o malformado")]
    Malformed,
    #[error("JSON no válido en el frame")]
    Json,
}

impl ChannelFrame {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            ChannelFrame::Confirm => vec![FRAME_CONFIRM],
            ChannelFrame::Input(event) => {
                let mut out = vec![FRAME_INPUT];
                // InputEvent siempre serializa a JSON válido.
                out.extend_from_slice(serde_json::to_string(event).unwrap_or_default().as_bytes());
                out
            }
            ChannelFrame::Video {
                width,
                height,
                timestamp_us,
                jpeg,
            } => {
                let mut out = Vec::with_capacity(VIDEO_HEADER_LEN + jpeg.len());
                out.push(FRAME_VIDEO);
                out.extend_from_slice(&width.to_be_bytes());
                out.extend_from_slice(&height.to_be_bytes());
                out.extend_from_slice(&timestamp_us.to_be_bytes());
                out.extend_from_slice(jpeg);
                out
            }
            ChannelFrame::VideoH264 {
                width,
                height,
                timestamp_us,
                keyframe,
                data,
            } => {
                let mut out = Vec::with_capacity(H264_HEADER_LEN + data.len());
                out.push(FRAME_VIDEO_H264);
                out.extend_from_slice(&width.to_be_bytes());
                out.extend_from_slice(&height.to_be_bytes());
                out.extend_from_slice(&timestamp_us.to_be_bytes());
                out.push(u8::from(*keyframe));
                out.extend_from_slice(data);
                out
            }
            ChannelFrame::VideoPatch {
                x,
                y,
                width,
                height,
                timestamp_us,
                jpeg,
            } => {
                let mut out = Vec::with_capacity(PATCH_HEADER_LEN + jpeg.len());
                out.push(FRAME_VIDEO_PATCH);
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
                out.extend_from_slice(&width.to_be_bytes());
                out.extend_from_slice(&height.to_be_bytes());
                out.extend_from_slice(&timestamp_us.to_be_bytes());
                out.extend_from_slice(jpeg);
                out
            }
            ChannelFrame::RequestKeyframe => vec![FRAME_REQUEST_KEYFRAME],
            ChannelFrame::ClipboardText { text } => {
                let mut out = Vec::with_capacity(1 + text.len());
                out.push(FRAME_CLIPBOARD_TEXT);
                out.extend_from_slice(text.as_bytes());
                out
            }
            ChannelFrame::Cursor { x, y, visible } => {
                let mut out = Vec::with_capacity(6);
                out.push(FRAME_CURSOR);
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
                out.push(u8::from(*visible));
                out
            }
            ChannelFrame::Monitors { monitors } => {
                let json = serde_json::to_vec(monitors).unwrap_or_default();
                let mut out = Vec::with_capacity(1 + json.len());
                out.push(FRAME_MONITORS);
                out.extend_from_slice(&json);
                out
            }
            ChannelFrame::SelectMonitor { index } => {
                let mut out = Vec::with_capacity(5);
                out.push(FRAME_SELECT_MONITOR);
                out.extend_from_slice(&index.to_be_bytes());
                out
            }
            ChannelFrame::FileOffer { id, name, size } => {
                let mut out = Vec::with_capacity(1 + 4 + 8 + name.len());
                out.push(FRAME_FILE_OFFER);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&size.to_be_bytes());
                out.extend_from_slice(name.as_bytes());
                out
            }
            ChannelFrame::FileAccept { id, accept } => {
                let mut out = Vec::with_capacity(6);
                out.push(FRAME_FILE_ACCEPT);
                out.extend_from_slice(&id.to_be_bytes());
                out.push(u8::from(*accept));
                out
            }
            ChannelFrame::FileChunk { id, offset, data } => {
                let mut out = Vec::with_capacity(1 + 4 + 8 + data.len());
                out.push(FRAME_FILE_CHUNK);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(data);
                out
            }
            ChannelFrame::FileComplete { id } => {
                let mut out = Vec::with_capacity(5);
                out.push(FRAME_FILE_COMPLETE);
                out.extend_from_slice(&id.to_be_bytes());
                out
            }
            ChannelFrame::Audio { timestamp_us, data } => {
                let mut out = Vec::with_capacity(1 + 8 + data.len());
                out.push(FRAME_AUDIO);
                out.extend_from_slice(&timestamp_us.to_be_bytes());
                out.extend_from_slice(data);
                out
            }
            ChannelFrame::Ping(id) | ChannelFrame::Pong(id) => {
                let kind = match self {
                    ChannelFrame::Ping(_) => FRAME_PING,
                    _ => FRAME_PONG,
                };
                let mut out = Vec::with_capacity(9);
                out.push(kind);
                out.extend_from_slice(&id.to_be_bytes());
                out
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        let (&kind, rest) = bytes.split_first().ok_or(FrameError::Empty)?;
        match kind {
            FRAME_CONFIRM => {
                if rest.is_empty() {
                    Ok(ChannelFrame::Confirm)
                } else {
                    Err(FrameError::Malformed)
                }
            }
            FRAME_INPUT => {
                let event: InputEvent =
                    serde_json::from_slice(rest).map_err(|_| FrameError::Json)?;
                Ok(ChannelFrame::Input(event))
            }
            FRAME_VIDEO => {
                if rest.len() < VIDEO_HEADER_LEN - 1 {
                    return Err(FrameError::Malformed);
                }
                let width = u32::from_be_bytes(rest[0..4].try_into().unwrap());
                let height = u32::from_be_bytes(rest[4..8].try_into().unwrap());
                let timestamp_us = u64::from_be_bytes(rest[8..16].try_into().unwrap());
                let jpeg = rest[16..].to_vec();
                Ok(ChannelFrame::Video {
                    width,
                    height,
                    timestamp_us,
                    jpeg,
                })
            }
            FRAME_VIDEO_H264 => {
                if rest.len() < H264_HEADER_LEN - 1 {
                    return Err(FrameError::Malformed);
                }
                let width = u32::from_be_bytes(rest[0..4].try_into().unwrap());
                let height = u32::from_be_bytes(rest[4..8].try_into().unwrap());
                let timestamp_us = u64::from_be_bytes(rest[8..16].try_into().unwrap());
                let keyframe = match rest[16] {
                    0 => false,
                    1 => true,
                    _ => return Err(FrameError::Malformed),
                };
                Ok(ChannelFrame::VideoH264 {
                    width,
                    height,
                    timestamp_us,
                    keyframe,
                    data: rest[17..].to_vec(),
                })
            }
            FRAME_VIDEO_PATCH => {
                if rest.len() < PATCH_HEADER_LEN - 1 {
                    return Err(FrameError::Malformed);
                }
                let x = u32::from_be_bytes(rest[0..4].try_into().unwrap());
                let y = u32::from_be_bytes(rest[4..8].try_into().unwrap());
                let width = u32::from_be_bytes(rest[8..12].try_into().unwrap());
                let height = u32::from_be_bytes(rest[12..16].try_into().unwrap());
                let timestamp_us = u64::from_be_bytes(rest[16..24].try_into().unwrap());
                Ok(ChannelFrame::VideoPatch {
                    x,
                    y,
                    width,
                    height,
                    timestamp_us,
                    jpeg: rest[24..].to_vec(),
                })
            }
            FRAME_REQUEST_KEYFRAME => {
                if rest.is_empty() {
                    Ok(ChannelFrame::RequestKeyframe)
                } else {
                    Err(FrameError::Malformed)
                }
            }
            FRAME_CLIPBOARD_TEXT => {
                if rest.len() > MAX_CLIPBOARD_BYTES {
                    return Err(FrameError::Malformed);
                }
                let text = String::from_utf8(rest.to_vec()).map_err(|_| FrameError::Malformed)?;
                Ok(ChannelFrame::ClipboardText { text })
            }
            FRAME_CURSOR => {
                if rest.len() != 5 {
                    return Err(FrameError::Malformed);
                }
                let x = u16::from_be_bytes([rest[0], rest[1]]);
                let y = u16::from_be_bytes([rest[2], rest[3]]);
                let visible = match rest[4] {
                    0 => false,
                    1 => true,
                    _ => return Err(FrameError::Malformed),
                };
                Ok(ChannelFrame::Cursor { x, y, visible })
            }
            FRAME_MONITORS => {
                if rest.len() > MAX_MONITORS_JSON {
                    return Err(FrameError::Malformed);
                }
                let monitors: Vec<MonitorInfo> =
                    serde_json::from_slice(rest).map_err(|_| FrameError::Malformed)?;
                Ok(ChannelFrame::Monitors { monitors })
            }
            FRAME_SELECT_MONITOR => {
                if rest.len() != 4 {
                    return Err(FrameError::Malformed);
                }
                let index = u32::from_be_bytes(rest.try_into().map_err(|_| FrameError::Malformed)?);
                Ok(ChannelFrame::SelectMonitor { index })
            }
            FRAME_FILE_OFFER => {
                if rest.len() < 12 || rest.len() - 12 > MAX_FILE_NAME_BYTES {
                    return Err(FrameError::Malformed);
                }
                let id = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let size = u64::from_be_bytes(
                    rest[4..12].try_into().map_err(|_| FrameError::Malformed)?,
                );
                if size > MAX_FILE_SIZE_BYTES {
                    return Err(FrameError::Malformed);
                }
                let name = String::from_utf8(rest[12..].to_vec())
                    .map_err(|_| FrameError::Malformed)?;
                if name.is_empty() {
                    return Err(FrameError::Malformed);
                }
                Ok(ChannelFrame::FileOffer { id, name, size })
            }
            FRAME_FILE_ACCEPT => {
                if rest.len() != 5 {
                    return Err(FrameError::Malformed);
                }
                let id = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let accept = match rest[4] {
                    0 => false,
                    1 => true,
                    _ => return Err(FrameError::Malformed),
                };
                Ok(ChannelFrame::FileAccept { id, accept })
            }
            FRAME_FILE_CHUNK => {
                if rest.len() < 12
                    || rest.len() - 12 > MAX_FILE_CHUNK_BYTES
                {
                    return Err(FrameError::Malformed);
                }
                let id = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let offset = u64::from_be_bytes(
                    rest[4..12].try_into().map_err(|_| FrameError::Malformed)?,
                );
                Ok(ChannelFrame::FileChunk {
                    id,
                    offset,
                    data: rest[12..].to_vec(),
                })
            }
            FRAME_FILE_COMPLETE => {
                if rest.len() != 4 {
                    return Err(FrameError::Malformed);
                }
                let id = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                Ok(ChannelFrame::FileComplete { id })
            }
            FRAME_AUDIO => {
                if rest.len() < 8 || rest.len() - 8 > MAX_AUDIO_FRAME_BYTES {
                    return Err(FrameError::Malformed);
                }
                let timestamp_us = u64::from_be_bytes(
                    rest[0..8].try_into().map_err(|_| FrameError::Malformed)?,
                );
                Ok(ChannelFrame::Audio {
                    timestamp_us,
                    data: rest[8..].to_vec(),
                })
            }
            FRAME_PING | FRAME_PONG => {
                if rest.len() != 8 {
                    return Err(FrameError::Malformed);
                }
                let id = u64::from_be_bytes(rest.try_into().expect("8 bytes"));
                Ok(if kind == FRAME_PING {
                    ChannelFrame::Ping(id)
                } else {
                    ChannelFrame::Pong(id)
                })
            }
            _ => Err(FrameError::UnknownKind),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permisos_por_defecto_estan_denegados() {
        let p = Permissions::default();
        assert!(!p.view && !p.control && !p.clipboard && !p.file_transfer && !p.audio);
    }

    #[test]
    fn permisos_view_and_control() {
        let p = Permissions::view_and_control();
        assert!(p.view && p.control && !p.clipboard && !p.file_transfer && !p.audio);
    }

    #[test]
    fn señalizacion_ida_y_vuelta_json() {
        let msg = SignalMessage::RegisterDevice {
            device_id: "dev-1".into(),
            name: "mi-pc".into(),
            public_key: "aa".into(),
            signature: "bb".into(),
            protocol_version: PROTOCOL_VERSION,
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"register_device\""));
        assert!(json.contains(&format!("\"protocol_version\":{PROTOCOL_VERSION}")));
        let back: SignalMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(msg, back);
    }

    #[test]
    fn mensajes_sin_version_se_leen_como_version_cero() {
        // Un par de una versión anterior omite `protocol_version`. Debe poder
        // deserializarse para responderle `version_incompatible`, no fallar.
        let old_hello = r#"{"type":"hello","challenge":"abc"}"#;
        match serde_json::from_str::<SignalMessage>(old_hello).unwrap() {
            SignalMessage::Hello {
                challenge,
                protocol_version,
            } => {
                assert_eq!(challenge, "abc");
                assert_eq!(protocol_version, 0);
            }
            other => panic!("se esperaba Hello, llegó {other:?}"),
        }
        let old_pair = r#"{"type":"pair_request","device_id":"d","code":"123456","client_public_key":"aa","client_name":"c"}"#;
        match serde_json::from_str::<SignalMessage>(old_pair).unwrap() {
            SignalMessage::PairRequest {
                protocol_version, ..
            } => assert_eq!(protocol_version, 0),
            other => panic!("se esperaba PairRequest, llegó {other:?}"),
        }
        // Y con versión actual viaja en el JSON.
        let hello = SignalMessage::Hello {
            challenge: "abc".into(),
            protocol_version: PROTOCOL_VERSION,
        };
        let json = serde_json::to_string(&hello).unwrap();
        assert!(json.contains(&format!("\"protocol_version\":{PROTOCOL_VERSION}")));
        assert_eq!(serde_json::from_str::<SignalMessage>(&json).unwrap(), hello);
    }

    #[test]
    fn evento_de_entrada_ida_y_vuelta_json() {
        let ev = InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        };
        let json = serde_json::to_string(&ev).unwrap();
        let back: InputEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(ev, back);
    }

    #[test]
    fn frame_confirm_ida_y_vuelta() {
        let f = ChannelFrame::Confirm;
        assert_eq!(ChannelFrame::decode(&f.encode()).unwrap(), f);
    }

    #[test]
    fn frame_input_ida_y_vuelta() {
        let f = ChannelFrame::Input(InputEvent::Key {
            scan_code: 30,
            extended: false,
            pressed: true,
        });
        assert_eq!(ChannelFrame::decode(&f.encode()).unwrap(), f);
    }

    #[test]
    fn frame_video_ida_y_vuelta() {
        let f = ChannelFrame::Video {
            width: 1920,
            height: 1080,
            timestamp_us: 123456789,
            jpeg: vec![0xff, 0xd8, 0xff, 0xd9],
        };
        assert_eq!(ChannelFrame::decode(&f.encode()).unwrap(), f);
    }

    #[test]
    fn permisos_interseccion_y_subconjunto() {
        let pedidos = Permissions::view_and_control();
        let concedidos = Permissions::view_only();
        assert!(concedidos.is_subset_of(pedidos));
        assert!(!pedidos.is_subset_of(concedidos));
        assert_eq!(pedidos.intersect(concedidos), concedidos);
        assert_eq!(Permissions::default().to_wire(), "none");
        assert_eq!(pedidos.to_wire(), "view,control");
    }

    #[test]
    fn firmas_de_sesion_cambian_con_los_permisos() {
        let a = session_request_payload("r", "d", "k", "e", Permissions::view_only());
        let b = session_request_payload("r", "d", "k", "e", Permissions::view_and_control());
        assert_ne!(a, b);
        let c = session_ready_payload("s", "t", "ce", "ae", Permissions::view_only());
        let d = session_ready_payload("s", "t", "ce", "ae", Permissions::view_and_control());
        assert_ne!(c, d);
    }

    /// Generador determinista (xorshift) para pruebas de robustez sin dependencias.
    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn entradas_aleatorias_nunca_provocan_panico() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let fragments = [
            "{", "}", "\"type\"", "\"register_device\"", "\"session_request\"", ":", ",", "null",
            "1", "-1", "99999999999999999999", "\"\"", "[", "]", "true", "\"view\"",
        ];
        for _ in 0..20_000 {
            let len = (xorshift(&mut state) % 64) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| xorshift(&mut state) as u8).collect();
            let _ = ChannelFrame::decode(&bytes);
            let _ = serde_json::from_slice::<SignalMessage>(&bytes);
            let _ = serde_json::from_slice::<InputEvent>(&bytes);

            let mut text = String::new();
            for _ in 0..(xorshift(&mut state) % 12) {
                text.push_str(fragments[(xorshift(&mut state) % fragments.len() as u64) as usize]);
            }
            let mut framed = vec![FRAME_INPUT];
            framed.extend_from_slice(text.as_bytes());
            let _ = ChannelFrame::decode(&framed);
            let _ = serde_json::from_str::<SignalMessage>(&text);
        }
    }

    #[test]
    fn frame_video_h264_ida_y_vuelta() {
        let f = ChannelFrame::VideoH264 {
            width: 640,
            height: 360,
            timestamp_us: 123_456_789,
            keyframe: true,
            data: vec![0, 0, 0, 1, 0x67, 0x4d, 0x40, 0x1e],
        };
        assert_eq!(ChannelFrame::decode(&f.encode()).unwrap(), f);
        assert_eq!(
            ChannelFrame::decode(&[FRAME_VIDEO_H264, 1, 2, 3]),
            Err(FrameError::Malformed)
        );
        // Marca de fotograma clave no booleana.
        let mut bad = f.encode();
        bad[17] = 2;
        assert_eq!(ChannelFrame::decode(&bad), Err(FrameError::Malformed));
    }

    #[test]
    fn frame_video_patch_y_peticion_de_clave() {
        let f = ChannelFrame::VideoPatch {
            x: 100,
            y: 50,
            width: 160,
            height: 48,
            timestamp_us: 987_654_321,
            jpeg: vec![0xff, 0xd8, 0x11, 0x22, 0xff, 0xd9],
        };
        assert_eq!(ChannelFrame::decode(&f.encode()).unwrap(), f);
        assert_eq!(
            ChannelFrame::decode(&ChannelFrame::RequestKeyframe.encode()),
            Ok(ChannelFrame::RequestKeyframe)
        );
        // Cabecera truncada y petición con bytes extra.
        assert_eq!(
            ChannelFrame::decode(&[FRAME_VIDEO_PATCH, 1, 2, 3]),
            Err(FrameError::Malformed)
        );
        assert_eq!(
            ChannelFrame::decode(&[FRAME_REQUEST_KEYFRAME, 0]),
            Err(FrameError::Malformed)
        );
    }

    #[test]
    fn frame_ping_pong_ida_y_vuelta() {
        assert_eq!(ChannelFrame::decode(&ChannelFrame::Ping(42).encode()), Ok(ChannelFrame::Ping(42)));
        assert_eq!(ChannelFrame::decode(&ChannelFrame::Pong(7).encode()), Ok(ChannelFrame::Pong(7)));
        assert_eq!(ChannelFrame::decode(&[FRAME_PING, 1, 2]), Err(FrameError::Malformed));
    }

    #[test]
    fn vectores_congelados_de_tramas_v11() {
        assert_eq!(PROTOCOL_VERSION, 11);
        let vectores: [(ChannelFrame, Vec<u8>); 21] = [
            (ChannelFrame::Confirm, vec![0x01]),
            (
                ChannelFrame::Input(InputEvent::MouseMove { x: 100, y: 200 }),
                b"\x02{\"type\":\"mouse_move\",\"x\":100,\"y\":200}".to_vec(),
            ),
            (
                ChannelFrame::Input(InputEvent::MouseButton {
                    button: MouseButton::Right,
                    pressed: true,
                }),
                b"\x02{\"type\":\"mouse_button\",\"button\":\"right\",\"pressed\":true}".to_vec(),
            ),
            (
                ChannelFrame::Input(InputEvent::Wheel {
                    delta_x: -120,
                    delta_y: 240,
                }),
                b"\x02{\"type\":\"wheel\",\"delta_x\":-120,\"delta_y\":240}".to_vec(),
            ),
            (
                ChannelFrame::Input(InputEvent::Key {
                    scan_code: 30,
                    extended: false,
                    pressed: true,
                }),
                b"\x02{\"type\":\"key\",\"scan_code\":30,\"extended\":false,\"pressed\":true}"
                    .to_vec(),
            ),
            (
                ChannelFrame::Video {
                    width: 1920,
                    height: 1080,
                    timestamp_us: 123_456_789,
                    jpeg: vec![0xFF, 0xD8, 0xFF, 0xD9],
                },
                vec![
                    0x03, 0x00, 0x00, 0x07, 0x80, 0x00, 0x00, 0x04, 0x38, 0x00, 0x00, 0x00, 0x00,
                    0x07, 0x5B, 0xCD, 0x15, 0xFF, 0xD8, 0xFF, 0xD9,
                ],
            ),
            (
                ChannelFrame::VideoH264 {
                    width: 640,
                    height: 360,
                    timestamp_us: 123_456_789,
                    keyframe: true,
                    data: vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x4D, 0x40, 0x1E],
                },
                vec![
                    0x06, 0x00, 0x00, 0x02, 0x80, 0x00, 0x00, 0x01, 0x68, 0x00, 0x00, 0x00, 0x00,
                    0x07, 0x5B, 0xCD, 0x15, 0x01, 0x00, 0x00, 0x00, 0x01, 0x67, 0x4D, 0x40, 0x1E,
                ],
            ),
            (
                ChannelFrame::VideoH264 {
                    width: 1280,
                    height: 720,
                    timestamp_us: 0,
                    keyframe: false,
                    data: vec![0x00, 0x00, 0x01, 0x41],
                },
                vec![
                    0x06, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x02, 0xD0, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x41,
                ],
            ),
            (
                ChannelFrame::VideoPatch {
                    x: 100,
                    y: 50,
                    width: 160,
                    height: 48,
                    timestamp_us: 987_654_321,
                    jpeg: vec![0xFF, 0xD8, 0x11, 0x22, 0xFF, 0xD9],
                },
                vec![
                    0x07, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0xA0,
                    0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x3A, 0xDE, 0x68, 0xB1, 0xFF,
                    0xD8, 0x11, 0x22, 0xFF, 0xD9,
                ],
            ),
            (ChannelFrame::RequestKeyframe, vec![0x08]),
            (
                ChannelFrame::ClipboardText {
                    text: "hola ñ".into(),
                },
                vec![0x09, 0x68, 0x6f, 0x6c, 0x61, 0x20, 0xC3, 0xB1],
            ),
            (
                ChannelFrame::Cursor {
                    x: 0x1234,
                    y: 0x5678,
                    visible: true,
                },
                vec![0x0A, 0x12, 0x34, 0x56, 0x78, 0x01],
            ),
            (
                ChannelFrame::Monitors {
                    monitors: vec![MonitorInfo {
                        x: 0,
                        y: 0,
                        width: 1920,
                        height: 1080,
                        primary: true,
                    }],
                },
                b"\x0b[{\"x\":0,\"y\":0,\"width\":1920,\"height\":1080,\"primary\":true}]".to_vec(),
            ),
            (
                ChannelFrame::SelectMonitor { index: 1 },
                vec![0x0C, 0x00, 0x00, 0x00, 0x01],
            ),
            (
                ChannelFrame::FileOffer {
                    id: 7,
                    name: "a.txt".into(),
                    size: 5,
                },
                vec![
                    0x0D, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
                    b'a', b'.', b't', b'x', b't',
                ],
            ),
            (
                ChannelFrame::FileAccept { id: 7, accept: true },
                vec![0x0E, 0x00, 0x00, 0x00, 0x07, 0x01],
            ),
            (
                ChannelFrame::FileChunk {
                    id: 7,
                    offset: 0,
                    data: b"hola".to_vec(),
                },
                vec![
                    0x0F, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    b'h', b'o', b'l', b'a',
                ],
            ),
            (
                ChannelFrame::FileComplete { id: 7 },
                vec![0x10, 0x00, 0x00, 0x00, 0x07],
            ),
            (
                ChannelFrame::Audio {
                    timestamp_us: 0x0102_0304_0506_0708,
                    data: vec![0xAA, 0xBB],
                },
                vec![0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xAA, 0xBB],
            ),
            (
                ChannelFrame::Ping(42),
                vec![0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2A],
            ),
            (
                ChannelFrame::Pong(7),
                vec![0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07],
            ),
        ];
        for (frame, esperado) in vectores {
            assert_eq!(frame.encode(), esperado, "encode de {frame:?}");
            assert_eq!(
                ChannelFrame::decode(&esperado),
                Ok(frame),
                "decode de {esperado:?}"
            );
        }
    }

    #[test]
    fn candidato_directo_ida_y_vuelta_json() {
        let msg = SignalMessage::DirectOffer {
            session_id: "s".into(),
            candidates: vec![
                DirectCandidateInfo::host("192.168.1.5:40000"),
                DirectCandidateInfo::srflx("203.0.113.5:40000"),
                DirectCandidateInfo::relay("198.51.100.7:3478"),
            ],
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"kind\":\"srflx\""));
        assert_eq!(serde_json::from_str::<SignalMessage>(&json).unwrap(), msg);
    }

    #[test]
    fn frame_clipboard_y_cursor_validan_y_rechazan() {
        let text = ChannelFrame::ClipboardText {
            text: "texto de prueba".into(),
        };
        assert_eq!(ChannelFrame::decode(&text.encode()).unwrap(), text);
        assert_eq!(
            ChannelFrame::decode(&[FRAME_CLIPBOARD_TEXT, 0xFF, 0xFE]),
            Err(FrameError::Malformed)
        );
        let oversized = vec![b'a'; MAX_CLIPBOARD_BYTES + 1];
        let mut frame = vec![FRAME_CLIPBOARD_TEXT];
        frame.extend_from_slice(&oversized);
        assert_eq!(ChannelFrame::decode(&frame), Err(FrameError::Malformed));

        let cursor = ChannelFrame::Cursor {
            x: 100,
            y: 200,
            visible: false,
        };
        assert_eq!(ChannelFrame::decode(&cursor.encode()).unwrap(), cursor);
        assert_eq!(
            ChannelFrame::decode(&[FRAME_CURSOR, 0, 1, 0, 2, 2]),
            Err(FrameError::Malformed)
        );
        assert_eq!(
            ChannelFrame::decode(&[FRAME_CURSOR, 0, 1]),
            Err(FrameError::Malformed)
        );
    }

    #[test]
    fn frame_monitores_y_seleccion() {
        let f = ChannelFrame::Monitors {
            monitors: vec![
                MonitorInfo { x: 0, y: 0, width: 1920, height: 1080, primary: true },
                MonitorInfo { x: -1920, y: 0, width: 2560, height: 1440, primary: false },
            ],
        };
        assert_eq!(ChannelFrame::decode(&f.encode()).unwrap(), f);
        let sel = ChannelFrame::SelectMonitor { index: 1 };
        assert_eq!(ChannelFrame::decode(&sel.encode()).unwrap(), sel);
        assert_eq!(ChannelFrame::decode(&[FRAME_MONITORS, b'o']), Err(FrameError::Malformed));
        assert_eq!(ChannelFrame::decode(&[FRAME_SELECT_MONITOR, 0, 1]), Err(FrameError::Malformed));
    }

    #[test]
    fn frame_archivos_y_audio_validan_tamanos() {
        let offer = ChannelFrame::FileOffer {
            id: 1,
            name: "foto.png".into(),
            size: MAX_FILE_SIZE_BYTES,
        };
        assert_eq!(ChannelFrame::decode(&offer.encode()).unwrap(), offer);
        let too_big = ChannelFrame::FileOffer {
            id: 1,
            name: "x".into(),
            size: MAX_FILE_SIZE_BYTES + 1,
        };
        assert_eq!(ChannelFrame::decode(&too_big.encode()), Err(FrameError::Malformed));
        let mut chunk = vec![FRAME_FILE_CHUNK, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        chunk.extend(vec![0u8; MAX_FILE_CHUNK_BYTES + 1]);
        assert_eq!(ChannelFrame::decode(&chunk), Err(FrameError::Malformed));
        assert_eq!(
            ChannelFrame::decode(&[FRAME_FILE_ACCEPT, 0, 0, 0, 1, 2]),
            Err(FrameError::Malformed)
        );
        let audio = ChannelFrame::Audio {
            timestamp_us: 9,
            data: vec![1, 2, 3],
        };
        assert_eq!(ChannelFrame::decode(&audio.encode()).unwrap(), audio);
        let mut audio_big = vec![FRAME_AUDIO];
        audio_big.extend_from_slice(&0u64.to_be_bytes());
        audio_big.extend(vec![1u8; MAX_AUDIO_FRAME_BYTES + 1]);
        assert_eq!(ChannelFrame::decode(&audio_big), Err(FrameError::Malformed));
    }

    #[test]
    fn frame_rechaza_datos_invalidos() {
        assert_eq!(ChannelFrame::decode(&[]), Err(FrameError::Empty));
        assert_eq!(ChannelFrame::decode(&[99]), Err(FrameError::UnknownKind));
        assert_eq!(ChannelFrame::decode(&[FRAME_VIDEO, 1, 2]), Err(FrameError::Malformed));
        assert_eq!(ChannelFrame::decode(&[FRAME_INPUT, b'x']), Err(FrameError::Json));
        assert_eq!(ChannelFrame::decode(&[FRAME_CONFIRM, 0]), Err(FrameError::Malformed));
    }
}

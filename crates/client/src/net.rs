//! Tareas de red del cliente: emparejamiento, sesión cifrada, canal directo P2P y
//! medición de RTT.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use eframe::egui::Context;
use futures_util::{SinkExt, StreamExt};
use rd_crypto::{
    device_id_from_public_key, verify_hex, Ephemeral, Identity, Role, SecureChannel, SessionKeys,
};
use rd_net::{direct::Listener, Ws};
use rd_proto::{
    session_ready_payload, session_request_payload, ChannelFrame, DirectCandidateInfo,
    InputEvent, MonitorInfo, Permissions, SignalMessage, PROTOCOL_VERSION,
};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio_tungstenite::tungstenite::Message;

use crate::errores::{self, ErrorConexion};
use crate::resilience::{FrameLossDetector, WatchdogEvent};
use crate::store::PairedAgent;
use crate::textos;

/// Cómo se valida el certificado TLS del servidor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeguridadTls {
    /// Raíces públicas más `RD_TLS_CA` (comportamiento clásico; solo opciones avanzadas).
    DelSistema,
    /// Certificado fijado por huella SHA-256 (confianza al primer uso).
    Huella(String),
}

fn direccion_de_url(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.split('/').next().unwrap_or(rest).to_string()
}

async fn abrir(server_url: &str, seguridad: &SeguridadTls) -> Result<Ws, rd_net::NetError> {
    match seguridad {
        SeguridadTls::DelSistema => rd_net::connect(server_url).await,
        SeguridadTls::Huella(huella) => rd_net::connect_pinned(server_url, huella).await,
    }
}

/// Fotograma de vídeo recibido (JPEG completo, parche JPEG o H.264 Annex B).
#[derive(Debug, Clone)]
pub enum FrameData {
    /// Fotograma JPEG completo (autocontenido).
    Jpeg { timestamp_us: u64, jpeg: Vec<u8> },
    /// Parche JPEG que sustituye la región `(x, y, width, height)` del lienzo
    /// formado por el último JPEG completo.
    JpegPatch {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        timestamp_us: u64,
        jpeg: Vec<u8>,
    },
    H264 {
        width: u32,
        height: u32,
        keyframe: bool,
        timestamp_us: u64,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
pub enum NetEvent {
    PairOutcome {
        accepted: bool,
        device_id: String,
        agent_public_key: String,
        reason: Option<String>,
    },
    SessionActive {
        permissions: Permissions,
    },
    Frame {
        data: FrameData,
        /// `true` si llegó por el canal directo P2P, `false` si por el relay.
        direct: bool,
    },
    /// Indica si el vídeo/entrada van por el canal directo P2P o por el relay.
    Transport {
        direct: bool,
    },
    /// RTT medido con Ping/Pong por el camino activo.
    Rtt {
        ms: f32,
    },
    /// Texto recibido del portapapeles del equipo remoto.
    ClipboardText {
        text: String,
    },
    /// Posición del cursor remoto (normalizada 0..=65535) y visibilidad.
    Cursor {
        x: u16,
        y: u16,
        visible: bool,
    },
    /// Monitores disponibles en el host para elegir cuál ver.
    Monitors {
        monitors: Vec<MonitorInfo>,
    },
    /// No llegan fotogramas en el tiempo esperado (aviso de imagen congelada).
    Stalled {
        seconds: u64,
    },
    Closed {
        reason: String,
        /// `true` si un reintento automático de sesión tiene sentido (caída de
        /// red, servidor caído, pérdida de vídeo); `false` si fue decisión del
        /// usuario, rechazo del host/autenticación o versión incompatible.
        retryable: bool,
    },
    /// Clasificación estructurada del fallo de la sesión (para mensajes con acción).
    FalloConexion {
        error: ErrorConexion,
    },
}

impl NetEvent {
    /// Solo mensajes de error del host rechazan sin reintento.
    pub fn fallo_de(&self) -> Option<&ErrorConexion> {
        match self {
            NetEvent::FalloConexion { error } => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum NetCommand {
    Input(InputEvent),
    /// Pide al agente un fotograma autocontenido (clave H.264 o JPEG completo)
    /// para resincronizar tras una pérdida o un error del decodificador.
    RequestKeyframe,
    /// Envía texto local al portapapeles del host (requiere permiso clipboard).
    ClipboardText(String),
    /// Pide capturar otro monitor del host (índice de `NetEvent::Monitors`).
    SelectMonitor(u32),
    EndSession,
}

#[derive(Debug, Clone)]
enum DirectCmd {
    Input(InputEvent),
    Ping(u64),
    RequestKeyframe,
    ClipboardText(String),
    SelectMonitor(u32),
}

struct DirectLink {
    cmd_tx: mpsc::UnboundedSender<DirectCmd>,
    active: Arc<AtomicBool>,
    /// Tarea del listener/canal directo. Al soltar el enlace (fin de sesión,
    /// desconexión, error…) se aborta de inmediato: el listener y la conexión
    /// QUIC se cierran sin esperar al timeout de inactividad.
    task: tokio::task::JoinHandle<()>,
}

impl Drop for DirectLink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Último Ping enviado y cuándo, para calcular el RTT al recibir su Pong.
type PendingPing = Arc<Mutex<Option<(u64, Instant)>>>;

fn take_rtt(pending: &PendingPing, id: u64) -> Option<f32> {
    let mut guard = pending.lock().unwrap_or_else(|e| e.into_inner());
    match &*guard {
        Some((pid, sent)) if *pid == id => {
            let ms = sent.elapsed().as_secs_f32() * 1000.0;
            *guard = None;
            Some(ms)
        }
        _ => None,
    }
}

fn direct_aad(session_id: &str) -> Vec<u8> {
    format!("{session_id}|direct").into_bytes()
}

async fn connect(server_url: &str, seguridad: &SeguridadTls) -> Result<Ws, String> {
    abrir(server_url, seguridad).await.map_err(|e| {
        eprintln!("conexión al servidor: {e}");
        textos::ERROR_SERVIDOR_INACCESIBLE.to_string()
    })
}

/// Lee la siguiente señal con límite de tiempo y errores clasificados para la app.
async fn leer_senal(ws: &mut Ws, timeout: Duration) -> Result<SignalMessage, ErrorConexion> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ErrorConexion::ServidorNoDisponible {
                detalle: "sin respuesta a tiempo".into(),
            });
        }
        match tokio::time::timeout(remaining, ws.next()).await {
            Err(_) => {
                return Err(ErrorConexion::ServidorNoDisponible {
                    detalle: "sin respuesta a tiempo".into(),
                })
            }
            Ok(None) => {
                return Err(ErrorConexion::ServidorNoDisponible {
                    detalle: "el servidor cerró la conexión".into(),
                })
            }
            Ok(Some(Err(e))) => {
                eprintln!("señalización: {e}");
                return Err(ErrorConexion::ServidorNoDisponible {
                    detalle: e.to_string(),
                });
            }
            Ok(Some(Ok(Message::Text(text)))) => {
                return serde_json::from_str(&text).map_err(|e| {
                    eprintln!("respuesta del servidor: {e}");
                    ErrorConexion::RespuestaInesperada
                });
            }
            Ok(Some(Ok(Message::Close(_)))) => {
                return Err(ErrorConexion::ServidorNoDisponible {
                    detalle: "el servidor cerró la conexión".into(),
                })
            }
            Ok(Some(Ok(_))) => continue,
        }
    }
}

async fn enviar_senal(ws: &mut Ws, msg: &SignalMessage) -> Result<(), ErrorConexion> {
    let text = serde_json::to_string(msg).map_err(|_| ErrorConexion::RespuestaInesperada)?;
    ws.send(Message::Text(text)).await.map_err(|e| {
        eprintln!("envío al servidor: {e}");
        ErrorConexion::ServidorNoDisponible {
            detalle: e.to_string(),
        }
    })
}

#[derive(Debug, Clone)]
pub struct ResultadoEmparejamiento {
    pub device_id: String,
    pub agent_public_key: String,
}

/// Empareja el cliente con el host usando solo su IP/puerto y el código de
/// acceso: el servidor resuelve el equipo por el código activo (device_id vacío).
pub async fn emparejar(
    server_url: &str,
    seguridad: &SeguridadTls,
    identity: &Identity,
    code: &str,
    client_name: &str,
) -> Result<ResultadoEmparejamiento, ErrorConexion> {
    let direccion = direccion_de_url(server_url);
    let mut ws = abrir(server_url, seguridad)
        .await
        .map_err(|e| errores::error_de_net(&e, &direccion))?;
    match leer_senal(&mut ws, Duration::from_secs(15)).await? {
        SignalMessage::Hello {
            protocol_version, ..
        } if protocol_version == PROTOCOL_VERSION => {}
        SignalMessage::Hello { .. } => return Err(ErrorConexion::VersionIncompatible),
        _ => return Err(ErrorConexion::RespuestaInesperada),
    }
    enviar_senal(
        &mut ws,
        &SignalMessage::PairRequest {
            device_id: String::new(),
            code: code.to_string(),
            client_public_key: identity.public_key_hex(),
            client_name: client_name.to_string(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;
    loop {
        match leer_senal(&mut ws, Duration::from_secs(120)).await? {
            SignalMessage::PairOutcome {
                accepted: true,
                device_id,
                agent_public_key,
                ..
            } => {
                if device_id_from_public_key(&agent_public_key).as_deref()
                    != Some(device_id.as_str())
                {
                    return Err(ErrorConexion::EquipoDesconectado);
                }
                return Ok(ResultadoEmparejamiento {
                    device_id,
                    agent_public_key,
                });
            }
            SignalMessage::PairOutcome {
                accepted: false, ..
            } => return Err(ErrorConexion::HostRechazo),
            SignalMessage::Error { code, message } => {
                return Err(errores::error_de_codigo_servidor(&code, &message));
            }
            SignalMessage::Hello {
                protocol_version, ..
            } if protocol_version == PROTOCOL_VERSION => continue,
            SignalMessage::Hello { .. } => return Err(ErrorConexion::VersionIncompatible),
            _ => return Err(ErrorConexion::RespuestaInesperada),
        }
    }
}

async fn send_json(ws: &mut Ws, msg: &SignalMessage) -> Result<(), String> {
    let text = serde_json::to_string(msg).map_err(|e| e.to_string())?;
    ws.send(Message::Text(text)).await.map_err(|e| {
        eprintln!("envío al servidor: {e}");
        textos::ERROR_ENVIO.to_string()
    })
}

/// Lee el siguiente mensaje de texto (señalización) con un tiempo límite.
async fn next_signal(ws: &mut Ws, timeout: Duration) -> Result<SignalMessage, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(textos::ERROR_SIN_RESPUESTA.into());
        }
        match tokio::time::timeout(remaining, ws.next()).await {
            Err(_) => return Err(textos::ERROR_SIN_RESPUESTA.into()),
            Ok(None) => return Err(textos::ERROR_SERVIDOR_CERRADO.into()),
            Ok(Some(Err(e))) => {
                eprintln!("señalización: {e}");
                return Err(textos::ERROR_RED.into());
            }
            Ok(Some(Ok(Message::Text(text)))) => {
                return serde_json::from_str(&text).map_err(|e| {
                    eprintln!("respuesta del servidor: {e}");
                    textos::ERROR_RESPUESTA_RARA.to_string()
                });
            }
            Ok(Some(Ok(Message::Close(_)))) => {
                return Err(textos::ERROR_SERVIDOR_CERRADO.into());
            }
            Ok(Some(Ok(_))) => continue,
        }
    }
}

/// Comprueba la versión que declara el servidor en `Hello`.
fn check_server_version(server_version: u16) -> Result<(), String> {
    if server_version == PROTOCOL_VERSION {
        return Ok(());
    }
    eprintln!("versión del servidor: {server_version}, esperada: {PROTOCOL_VERSION}");
    Err(textos::ERROR_VERSION.into())
}

/// Traduce un `Error` del servidor a un texto para el usuario.
fn server_error_text(code: &str, message: &str) -> String {
    match code {
        "version_incompatible" => textos::ERROR_VERSION.to_string(),
        "rate_limited" => textos::ERROR_DEMASIADOS_INTENTOS.to_string(),
        _ => {
            eprintln!("error del servidor ({code}): {message}");
            textos::ERROR_SERVIDOR_GENERICO.to_string()
        }
    }
}

fn pair_error_text(code: &str, message: &str) -> String {
    match code {
        "pairing_failed" => textos::ERROR_PAREJA_DATOS.to_string(),
        "agent_offline" => textos::ERROR_EQUIPO_NO_CONECTADO.to_string(),
        _ => server_error_text(code, message),
    }
}

/// Empareja este cliente con un agente usando su ID y el código de un solo uso.
pub async fn pair(
    server_url: String,
    identity: Identity,
    device_id: String,
    code: String,
    client_name: String,
    events: UnboundedSender<NetEvent>,
) {
    let outcome = match pair_inner(
        &server_url,
        &SeguridadTls::DelSistema,
        &identity,
        &device_id,
        &code,
        &client_name,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(reason) => NetEvent::PairOutcome {
            accepted: false,
            device_id,
            agent_public_key: String::new(),
            reason: Some(reason),
        },
    };
    let _ = events.send(outcome);
}

async fn pair_inner(
    server_url: &str,
    seguridad: &SeguridadTls,
    identity: &Identity,
    device_id: &str,
    code: &str,
    client_name: &str,
) -> Result<NetEvent, String> {
    let mut ws = connect(server_url, seguridad).await?;
    match next_signal(&mut ws, Duration::from_secs(15)).await? {
        SignalMessage::Hello {
            protocol_version, ..
        } => check_server_version(protocol_version)?,
        other => {
            eprintln!("respuesta inesperada del servidor: {other:?}");
            return Err(textos::ERROR_MENSAJE_INESPERADO.into());
        }
    }
    send_json(
        &mut ws,
        &SignalMessage::PairRequest {
            device_id: device_id.to_string(),
            code: code.to_string(),
            client_public_key: identity.public_key_hex(),
            client_name: client_name.to_string(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;
    loop {
        match next_signal(&mut ws, Duration::from_secs(120)).await? {
            SignalMessage::PairOutcome {
                accepted,
                device_id,
                agent_public_key,
                reason,
                ..
            } => {
                return Ok(NetEvent::PairOutcome {
                    accepted,
                    device_id,
                    agent_public_key,
                    reason,
                });
            }
            SignalMessage::Error { code, message } => {
                return Ok(NetEvent::PairOutcome {
                    accepted: false,
                    device_id: device_id.to_string(),
                    agent_public_key: String::new(),
                    reason: Some(pair_error_text(&code, &message)),
                });
            }
            SignalMessage::Hello {
                protocol_version, ..
            } => {
                check_server_version(protocol_version)?;
                continue;
            }
            other => {
                eprintln!("respuesta inesperada del servidor: {other:?}");
                return Err(textos::ERROR_MENSAJE_INESPERADO.into());
            }
        }
    }
}

fn human_rejection(reason: &str) -> String {
    match reason {
        "denegado_por_el_host" | "denegado_por_el_usuario" => {
            textos::ERROR_RECHAZO_HOST.to_string()
        }
        "agente_desconectado" => textos::ERROR_EQUIPO_DESCONECTADO.to_string(),
        "sesion_en_curso" => textos::ERROR_SESION_EN_CURSO.to_string(),
        "no_autorizado" => textos::ERROR_NO_AUTORIZADO.to_string(),
        "permisos_no_validos" => textos::ERROR_PERMISOS.to_string(),
        other => {
            eprintln!("sesión rechazada: {other}");
            textos::ERROR_RECHAZO_SESION.to_string()
        }
    }
}

fn human_close(reason: &str) -> String {
    match reason {
        "finalizada_por_el_otro_extremo" => textos::ERROR_FIN_OTRO.to_string(),
        "corte_local" => textos::ERROR_CORTE_REMOTO.to_string(),
        "inactividad" => textos::ERROR_INACTIVIDAD.to_string(),
        "duracion_maxima" => textos::ERROR_DURACION.to_string(),
        other => {
            eprintln!("conexión cerrada: {other}");
            textos::ERROR_FIN_GENERICO.to_string()
        }
    }
}

/// Acepta la conexión directa del agente, verifica el `Confirm` cifrado y a partir
/// de ahí cursa vídeo (recibir) y entrada/sondeos (enviar) por QUIC.
#[allow(clippy::too_many_arguments)]
async fn direct_accept_task(
    listeners: Vec<Listener>,
    keys: SessionKeys,
    aad: Vec<u8>,
    mut cmd_rx: mpsc::UnboundedReceiver<DirectCmd>,
    active: Arc<AtomicBool>,
    pending_ping: PendingPing,
    last_video_at: Arc<Mutex<Instant>>,
    events: UnboundedSender<NetEvent>,
    ctx: Context,
) {
    let result: Result<(), String> = async {
        let conn = tokio::time::timeout(Duration::from_secs(15), async {
            let (res, _, _) = futures_util::future::select_all(
                listeners.iter().map(|l| Box::pin(l.accept())),
            )
            .await;
            res
        })
        .await
        .map_err(|_| "tiempo de espera agotado esperando al agente".to_string())?
        .map_err(|e| e.to_string())?;
        // Los listeners no elegidos (p. ej. TURN si ganó el host) se cierran.
        drop(listeners);
        let mut send = conn.open_send().await.map_err(|e| e.to_string())?;
        let mut recv = conn.accept_recv().await.map_err(|e| e.to_string())?;
        let mut channel = SecureChannel::new(&keys, Role::Client, &aad);
        let confirm = channel
            .seal(&ChannelFrame::Confirm.encode())
            .map_err(|e| e.to_string())?;
        send.send(&confirm).await.map_err(|e| e.to_string())?;
        let first = recv.recv().await.map_err(|e| e.to_string())?;
        let plain = channel.open(&first).map_err(|e| e.to_string())?;
        if !matches!(ChannelFrame::decode(&plain), Ok(ChannelFrame::Confirm)) {
            return Err("el primer frame directo no es Confirm".into());
        }
        active.store(true, Ordering::SeqCst);
        let _ = events.send(NetEvent::Transport { direct: true });
        ctx.request_repaint();

        loop {
            tokio::select! {
                data = recv.recv() => {
                    let data = data.map_err(|e| e.to_string())?;
                    let plain = channel.open(&data).map_err(|e| e.to_string())?;
                    match ChannelFrame::decode(&plain).map_err(|e| e.to_string())? {
                        ChannelFrame::Video { jpeg, timestamp_us, .. } => {
                            *last_video_at.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                            let _ = events.send(NetEvent::Frame {
                                data: FrameData::Jpeg { timestamp_us, jpeg },
                                direct: true,
                            });
                            ctx.request_repaint();
                        }
                        ChannelFrame::VideoPatch {
                            x,
                            y,
                            width,
                            height,
                            timestamp_us,
                            jpeg,
                        } => {
                            *last_video_at.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                            let _ = events.send(NetEvent::Frame {
                                data: FrameData::JpegPatch {
                                    x,
                                    y,
                                    width,
                                    height,
                                    timestamp_us,
                                    jpeg,
                                },
                                direct: true,
                            });
                            ctx.request_repaint();
                        }
                        ChannelFrame::VideoH264 {
                            width,
                            height,
                            keyframe,
                            timestamp_us,
                            data,
                        } => {
                            *last_video_at.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                            let _ = events.send(NetEvent::Frame {
                                data: FrameData::H264 {
                                    width,
                                    height,
                                    keyframe,
                                    timestamp_us,
                                    data,
                                },
                                direct: true,
                            });
                            ctx.request_repaint();
                        }
                        ChannelFrame::Pong(id) => {
                            if let Some(ms) = take_rtt(&pending_ping, id) {
                                let _ = events.send(NetEvent::Rtt { ms });
                            }
                        }
                        ChannelFrame::Cursor { x, y, visible } => {
                            let _ = events.send(NetEvent::Cursor { x, y, visible });
                            ctx.request_repaint();
                        }
                        ChannelFrame::ClipboardText { text } => {
                            let _ = events.send(NetEvent::ClipboardText { text });
                            ctx.request_repaint();
                        }
                        ChannelFrame::Monitors { monitors } => {
                            let _ = events.send(NetEvent::Monitors { monitors });
                            ctx.request_repaint();
                        }
                        _ => {}
                    }
                }
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { return Ok(()); };
                    let frame = match cmd {
                        DirectCmd::Input(event) => ChannelFrame::Input(event),
                        DirectCmd::Ping(id) => ChannelFrame::Ping(id),
                        DirectCmd::RequestKeyframe => ChannelFrame::RequestKeyframe,
                        DirectCmd::ClipboardText(text) => ChannelFrame::ClipboardText { text },
                        DirectCmd::SelectMonitor(index) => ChannelFrame::SelectMonitor { index },
                    };
                    let ct = channel.seal(&frame.encode()).map_err(|e| e.to_string())?;
                    send.send(&ct).await.map_err(|e| e.to_string())?;
                }
            }
        }
    }
    .await;
    if let Err(e) = result {
        // El fallo del canal directo no es fatal: se sigue por el relay.
        let _ = e;
    }
    active.store(false, Ordering::SeqCst);
    let _ = events.send(NetEvent::Transport { direct: false });
    ctx.request_repaint();
}

struct SessionEnd {
    reason: String,
    retryable: bool,
}

struct SessionError {
    reason: String,
    retryable: bool,
    clase: ErrorConexion,
}

impl From<String> for SessionError {
    fn from(reason: String) -> Self {
        // Por defecto los errores son de red/servidor y admiten reintento; los
        // rechazos explícitos se construyen con `SessionError::fatal`.
        Self {
            clase: ErrorConexion::Otro(reason.clone()),
            reason,
            retryable: true,
        }
    }
}

impl SessionError {
    fn fatal(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            retryable: false,
            clase: ErrorConexion::RespuestaInesperada,
        }
    }

    fn con(reason: impl Into<String>, retryable: bool, clase: ErrorConexion) -> Self {
        Self {
            reason: reason.into(),
            retryable,
            clase,
        }
    }
}

/// Ejecuta una sesión completa con la validación TLS clásica (avanzado).
#[allow(clippy::too_many_arguments)]
pub async fn run_session(
    server_url: String,
    identity: Identity,
    agent: PairedAgent,
    client_name: String,
    requested: Permissions,
    events: UnboundedSender<NetEvent>,
    commands: UnboundedReceiver<NetCommand>,
    ctx: Context,
) {
    run_session_con(
        server_url,
        SeguridadTls::DelSistema,
        identity,
        agent,
        client_name,
        requested,
        events,
        commands,
        ctx,
    )
    .await;
}

/// Ejecuta una sesión completa con el modo de seguridad TLS indicado. Emite
/// `FalloConexion` (clasificado) y `Closed` al terminar.
#[allow(clippy::too_many_arguments)]
pub async fn run_session_con(
    server_url: String,
    seguridad: SeguridadTls,
    identity: Identity,
    agent: PairedAgent,
    client_name: String,
    requested: Permissions,
    events: UnboundedSender<NetEvent>,
    commands: UnboundedReceiver<NetCommand>,
    ctx: Context,
) {
    let (reason, retryable, clase) = match session_inner(
        &server_url,
        &seguridad,
        &identity,
        &agent,
        &client_name,
        requested,
        &events,
        commands,
        &ctx,
    )
    .await
    {
        Ok(end) => (end.reason, end.retryable, None),
        Err(err) => (err.reason, err.retryable, Some(err.clase)),
    };
    if let Some(error) = clase {
        let _ = events.send(NetEvent::FalloConexion { error });
    }
    let _ = events.send(NetEvent::Closed { reason, retryable });
    ctx.request_repaint();
}

#[allow(clippy::too_many_arguments)]
async fn session_inner(
    server_url: &str,
    seguridad: &SeguridadTls,
    identity: &Identity,
    agent: &PairedAgent,
    client_name: &str,
    requested: Permissions,
    events: &UnboundedSender<NetEvent>,
    mut commands: UnboundedReceiver<NetCommand>,
    ctx: &Context,
) -> Result<SessionEnd, SessionError> {
    let mut ws = match abrir(server_url, seguridad).await {
        Ok(ws) => ws,
        Err(e) => {
            let direccion = direccion_de_url(server_url);
            let error = errores::error_de_net(&e, &direccion);
            return Err(SessionError::con(
                textos::ERROR_SERVIDOR_INACCESIBLE,
                true,
                error,
            ));
        }
    };
    match next_signal(&mut ws, Duration::from_secs(15)).await? {
        SignalMessage::Hello {
            protocol_version, ..
        } if protocol_version == PROTOCOL_VERSION => {}
        SignalMessage::Hello { .. } => {
            return Err(SessionError::con(
                textos::ERROR_VERSION,
                false,
                ErrorConexion::VersionIncompatible,
            ))
        }
        other => {
            eprintln!("respuesta inesperada del servidor: {other:?}");
            return Err(SessionError::con(
                textos::ERROR_MENSAJE_INESPERADO,
                false,
                ErrorConexion::RespuestaInesperada,
            ));
        }
    }

    // Claves efímeras + firma de la solicitud (incluye los permisos pedidos).
    let eph = Ephemeral::generate();
    let client_eph_pub = eph.public_hex();
    let request_id = rd_crypto::random_hex(8);
    let client_pub = identity.public_key_hex();
    let signature = identity.sign_hex(&session_request_payload(
        &request_id,
        &agent.device_id,
        &client_pub,
        &client_eph_pub,
        requested,
    ));
    send_json(
        &mut ws,
        &SignalMessage::SessionRequest {
            request_id,
            device_id: agent.device_id.clone(),
            client_public_key: client_pub,
            client_name: client_name.to_string(),
            ephemeral_public_key: client_eph_pub.clone(),
            permissions: requested,
            signature,
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;
    ctx.request_repaint();

    // Espera la aceptación del host (puede tardar lo que tarde el usuario).
    let (session_id, token, agent_eph, ready_sig, agent_pub, granted) = loop {
        match next_signal(&mut ws, Duration::from_secs(180)).await? {
            SignalMessage::SessionReady {
                session_id,
                token,
                agent_public_key,
                ephemeral_public_key,
                permissions,
                signature,
            } => {
                break (
                    session_id,
                    token,
                    ephemeral_public_key,
                    signature,
                    agent_public_key,
                    permissions,
                )
            }
            SignalMessage::SessionRejected { reason, .. } => {
                return Err(SessionError::con(
                    human_rejection(&reason),
                    false,
                    errores::error_de_rechazo_sesion(&reason),
                ))
            }
            SignalMessage::Error { code, message } => {
                return Err(SessionError::con(
                    server_error_text(&code, &message),
                    false,
                    errores::error_de_codigo_servidor(&code, &message),
                ));
            }
            SignalMessage::Hello {
                protocol_version, ..
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    return Err(SessionError::con(
                        textos::ERROR_VERSION,
                        false,
                        ErrorConexion::VersionIncompatible,
                    ));
                }
                continue;
            }
            other => {
                eprintln!("respuesta inesperada del servidor: {other:?}");
                return Err(SessionError::con(
                    textos::ERROR_MENSAJE_INESPERADO,
                    false,
                    ErrorConexion::RespuestaInesperada,
                ));
            }
        }
    };

    // Autenticación del agente contra la clave fijada durante el emparejamiento.
    if agent_pub != agent.public_key {
        return Err(SessionError::fatal(textos::ERROR_SEGURIDAD_CLAVE));
    }
    if device_id_from_public_key(&agent_pub).as_deref() != Some(agent.device_id.as_str()) {
        return Err(SessionError::fatal(textos::ERROR_SEGURIDAD_CLAVE));
    }
    if granted.is_empty() || !granted.is_subset_of(requested) {
        return Err(SessionError::fatal(textos::ERROR_PERMISOS));
    }
    if !verify_hex(
        &agent_pub,
        &session_ready_payload(&session_id, &token, &client_eph_pub, &agent_eph, granted),
        &ready_sig,
    ) {
        return Err(SessionError::fatal(textos::ERROR_SEGURIDAD_FIRMA));
    }
    let keys = eph
        .derive_keys(&agent_eph, &session_id, &token, &client_eph_pub, &agent_eph)
        .map_err(|e| {
            eprintln!("acuerdo de claves: {e}");
            SessionError::fatal(textos::ERROR_SEGURIDAD_CLAVE)
        })?;
    let mut channel = SecureChannel::new(&keys, Role::Client, session_id.as_bytes());
    let confirm = channel
        .seal(&ChannelFrame::Confirm.encode())
        .map_err(|e| {
            eprintln!("sellado inicial: {e}");
            textos::ERROR_DESCIFRADO.to_string()
        })?;
    ws.send(Message::Binary(confirm)).await.map_err(|e| {
        eprintln!("envío al servidor: {e}");
        textos::ERROR_ENVIO.to_string()
    })?;

    let _ = events.send(NetEvent::SessionActive {
        permissions: granted,
    });
    ctx.request_repaint();

    // --- Candidatos del canal directo P2P (ICE-like sobre QUIC) ---
    // host: IP local de la interfaz hacia el servidor (C.2, nunca 0.0.0.0).
    // srflx: dirección que ve `RD_STUN_SERVER` sobre el mismo socket UDP.
    // relay: dirección relayada de una asignación TURN TCP (`RD_TURN_SERVER`),
    // pensada para redes que solo permiten TCP/443.
    // Si el agente no confirma ningún candidato, la sesión sigue por relay.
    let pending_ping: PendingPing = Arc::new(Mutex::new(None));
    let last_video_at: Arc<Mutex<Instant>> = Arc::new(Mutex::new(Instant::now()));
    let mut direct: Option<DirectLink> = None;
    let mut direct_listeners: Vec<Listener> = Vec::new();
    let mut candidates: Vec<DirectCandidateInfo> = Vec::new();
    let stun_server = rd_net::ice::stun_server_from_env().await;
    if let Some(ip) = rd_net::direct::local_ip_for(server_url).await {
        match Listener::bind_with_stun(ip, stun_server, Duration::from_secs(2)).await {
            Ok((listener, mapped)) => {
                if let Some(local) = listener.local_addr() {
                    candidates.push(DirectCandidateInfo::host(local.to_string()));
                    if let Some(seen) = mapped {
                        if seen != local {
                            candidates.push(DirectCandidateInfo::srflx(seen.to_string()));
                        }
                    }
                }
                direct_listeners.push(listener);
            }
            Err(e) => eprintln!("canal directo: no se pudo abrir el listener local: {e}"),
        }
    }
    if let Some(turn_cfg) = rd_net::turn::TurnConfig::from_env().await {
        match Listener::bind_turn(&turn_cfg).await {
            Ok(listener) => {
                if let Some(relayed) = listener.local_addr() {
                    candidates.push(DirectCandidateInfo::relay(relayed.to_string()));
                    direct_listeners.push(listener);
                }
            }
            Err(e) => eprintln!("canal directo: TURN no disponible: {e}"),
        }
    }
    if !direct_listeners.is_empty()
        && !candidates.is_empty()
        && send_json(
            &mut ws,
            &SignalMessage::DirectOffer {
                session_id: session_id.clone(),
                candidates,
            },
        )
        .await
        .is_ok()
    {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<DirectCmd>();
        let active = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(direct_accept_task(
            direct_listeners,
            keys.derive_subkeys("direct"),
            direct_aad(&session_id),
            cmd_rx,
            active.clone(),
            pending_ping.clone(),
            last_video_at.clone(),
            events.clone(),
            ctx.clone(),
        ));
        direct = Some(DirectLink {
            cmd_tx,
            active,
            task,
        });
    }

    let mut ping_timer = tokio::time::interval(Duration::from_secs(1));
    ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut watchdog_timer = tokio::time::interval(Duration::from_millis(500));
    watchdog_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut watchdog = FrameLossDetector::new(Duration::from_secs(5), Duration::from_secs(15));
    let mut next_ping: u64 = 1;

    loop {
        tokio::select! {
            _ = watchdog_timer.tick() => {
                let since_last = last_video_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed();
                match watchdog.check(since_last) {
                    WatchdogEvent::Ok => {}
                    WatchdogEvent::Stalled => {
                        let _ = events.send(NetEvent::Stalled {
                            seconds: since_last.as_secs(),
                        });
                        ctx.request_repaint();
                        let via_direct = match &direct {
                            Some(d) if d.active.load(Ordering::SeqCst) => {
                                d.cmd_tx.send(DirectCmd::RequestKeyframe).is_ok()
                            }
                            _ => false,
                        };
                        if !via_direct {
                            let ct = channel
                                .seal(&ChannelFrame::RequestKeyframe.encode())
                                .map_err(|e| {
                                    eprintln!("sellado de fotograma clave: {e}");
                                    textos::ERROR_DESCIFRADO.to_string()
                                })?;
                            ws.send(Message::Binary(ct)).await.map_err(|e| {
                                eprintln!("envío al servidor: {e}");
                                textos::ERROR_ENVIO.to_string()
                            })?;
                        }
                    }
                    WatchdogEvent::Lost => {
                        return Err(textos::ERROR_RED.to_string().into());
                    }
                }
            }
            _ = ping_timer.tick() => {
                let id = next_ping;
                next_ping = next_ping.wrapping_add(1);
                *pending_ping.lock().unwrap_or_else(|e| e.into_inner()) = Some((id, Instant::now()));
                let via_direct = match &direct {
                    Some(d) if d.active.load(Ordering::SeqCst) => {
                        d.cmd_tx.send(DirectCmd::Ping(id)).is_ok()
                    }
                    _ => false,
                };
                if !via_direct {
                    let ct = channel
                        .seal(&ChannelFrame::Ping(id).encode())
                        .map_err(|e| {
                            eprintln!("sellado de ping: {e}");
                            textos::ERROR_DESCIFRADO.to_string()
                        })?;
                    ws.send(Message::Binary(ct)).await.map_err(|e| {
                        eprintln!("envío al servidor: {e}");
                        textos::ERROR_ENVIO.to_string()
                    })?;
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Binary(data))) => {
                        let plain = channel.open(&data).map_err(|e| {
                            eprintln!("descifrado fallido: {e}");
                            textos::ERROR_DESCIFRADO.to_string()
                        })?;
                        match ChannelFrame::decode(&plain).map_err(|e| {
                            eprintln!("trama malformada: {e}");
                            textos::ERROR_MENSAJE_INESPERADO.to_string()
                        })? {
                            ChannelFrame::Video {
                                jpeg,
                                timestamp_us,
                                ..
                            } => {
                                *last_video_at.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                                let _ = events.send(NetEvent::Frame {
                                    data: FrameData::Jpeg { timestamp_us, jpeg },
                                    direct: false,
                                });
                                ctx.request_repaint();
                            }
                            ChannelFrame::VideoPatch {
                                x,
                                y,
                                width,
                                height,
                                timestamp_us,
                                jpeg,
                            } => {
                                *last_video_at.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                                let _ = events.send(NetEvent::Frame {
                                    data: FrameData::JpegPatch {
                                        x,
                                        y,
                                        width,
                                        height,
                                        timestamp_us,
                                        jpeg,
                                    },
                                    direct: false,
                                });
                                ctx.request_repaint();
                            }
                            ChannelFrame::VideoH264 {
                                width,
                                height,
                                keyframe,
                                timestamp_us,
                                data,
                            } => {
                                *last_video_at.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                                let _ = events.send(NetEvent::Frame {
                                    data: FrameData::H264 {
                                        width,
                                        height,
                                        keyframe,
                                        timestamp_us,
                                        data,
                                    },
                                    direct: false,
                                });
                                ctx.request_repaint();
                            }
                            ChannelFrame::Pong(id) => {
                                if let Some(ms) = take_rtt(&pending_ping, id) {
                                    let _ = events.send(NetEvent::Rtt { ms });
                                }
                            }
                            ChannelFrame::Cursor { x, y, visible } => {
                                let _ = events.send(NetEvent::Cursor { x, y, visible });
                                ctx.request_repaint();
                            }
                            ChannelFrame::ClipboardText { text } => {
                                let _ = events.send(NetEvent::ClipboardText { text });
                                ctx.request_repaint();
                            }
                            ChannelFrame::Monitors { monitors } => {
                                let _ = events.send(NetEvent::Monitors { monitors });
                                ctx.request_repaint();
                            }
                            ChannelFrame::Confirm
                            | ChannelFrame::Ping(_)
                            | ChannelFrame::RequestKeyframe => {}
                            ChannelFrame::Input(_)
                            | ChannelFrame::SelectMonitor { .. }
                            | ChannelFrame::FileOffer { .. }
                            | ChannelFrame::FileAccept { .. }
                            | ChannelFrame::FileChunk { .. }
                            | ChannelFrame::FileComplete { .. }
                            | ChannelFrame::Audio { .. } => {
                                return Err(SessionError::fatal(
                                    textos::ERROR_MENSAJE_INESPERADO,
                                ));
                            }
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(sig) = serde_json::from_str::<SignalMessage>(&text) {
                            match sig {
                                SignalMessage::PeerDisconnected { reason, .. } => {
                                    return Ok(SessionEnd {
                                        reason: human_close(&reason),
                                        retryable: false,
                                    })
                                }
                                SignalMessage::Error { code, message } => {
                                    return Err(SessionError::con(
                                        server_error_text(&code, &message),
                                        false,
                                        errores::error_de_codigo_servidor(&code, &message),
                                    ));
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Ok(SessionEnd {
                            reason: textos::ERROR_SERVIDOR_CERRADO.into(),
                            retryable: true,
                        });
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        eprintln!("sesión: {e}");
                        return Err(textos::ERROR_RED.to_string().into());
                    }
                }
            }
            cmd = commands.recv() => {
                match cmd {
                    Some(NetCommand::Input(event)) => {
                        if !granted.control {
                            continue;
                        }
                        let via_direct = match &direct {
                            Some(d) if d.active.load(Ordering::SeqCst) => {
                                d.cmd_tx.send(DirectCmd::Input(event)).is_ok()
                            }
                            _ => false,
                        };
                        if !via_direct {
                            let frame = ChannelFrame::Input(event);
                            let ct = channel.seal(&frame.encode()).map_err(|e| {
                                eprintln!("sellado de entrada: {e}");
                                textos::ERROR_DESCIFRADO.to_string()
                            })?;
                            ws.send(Message::Binary(ct)).await.map_err(|e| {
                                eprintln!("envío al servidor: {e}");
                                textos::ERROR_ENVIO.to_string()
                            })?;
                        }
                    }
                    Some(NetCommand::RequestKeyframe) => {
                        let via_direct = match &direct {
                            Some(d) if d.active.load(Ordering::SeqCst) => {
                                d.cmd_tx.send(DirectCmd::RequestKeyframe).is_ok()
                            }
                            _ => false,
                        };
                        if !via_direct {
                            let ct = channel
                                .seal(&ChannelFrame::RequestKeyframe.encode())
                                .map_err(|e| {
                                    eprintln!("sellado de fotograma clave: {e}");
                                    textos::ERROR_DESCIFRADO.to_string()
                                })?;
                            ws.send(Message::Binary(ct)).await.map_err(|e| {
                                eprintln!("envío al servidor: {e}");
                                textos::ERROR_ENVIO.to_string()
                            })?;
                        }
                    }
                    Some(NetCommand::ClipboardText(text)) => {
                        if !granted.clipboard || text.len() > rd_proto::MAX_CLIPBOARD_BYTES {
                            continue;
                        }
                        let via_direct = match &direct {
                            Some(d) if d.active.load(Ordering::SeqCst) => {
                                d.cmd_tx.send(DirectCmd::ClipboardText(text.clone())).is_ok()
                            }
                            _ => false,
                        };
                        if !via_direct {
                            let frame = ChannelFrame::ClipboardText { text };
                            let ct = channel.seal(&frame.encode()).map_err(|e| {
                                eprintln!("sellado de portapapeles: {e}");
                                textos::ERROR_DESCIFRADO.to_string()
                            })?;
                            ws.send(Message::Binary(ct)).await.map_err(|e| {
                                eprintln!("envío al servidor: {e}");
                                textos::ERROR_ENVIO.to_string()
                            })?;
                        }
                    }
                    Some(NetCommand::SelectMonitor(index)) => {
                        let via_direct = match &direct {
                            Some(d) if d.active.load(Ordering::SeqCst) => {
                                d.cmd_tx.send(DirectCmd::SelectMonitor(index)).is_ok()
                            }
                            _ => false,
                        };
                        if !via_direct {
                            let ct = channel
                                .seal(&ChannelFrame::SelectMonitor { index }.encode())
                                .map_err(|e| {
                                    eprintln!("sellado de monitor: {e}");
                                    textos::ERROR_DESCIFRADO.to_string()
                                })?;
                            ws.send(Message::Binary(ct)).await.map_err(|e| {
                                eprintln!("envío al servidor: {e}");
                                textos::ERROR_ENVIO.to_string()
                            })?;
                        }
                    }
                    Some(NetCommand::EndSession) | None => {
                        let text = serde_json::to_string(&SignalMessage::EndSession { session_id })
                            .map_err(|e| e.to_string())?;
                        let _ = ws.send(Message::Text(text)).await;
                        let _ = ws.send(Message::Close(None)).await;
                        return Ok(SessionEnd {
                            reason: textos::HAS_TERMINADO.into(),
                            retryable: false,
                        });
                    }
                }
            }
        }
    }
}

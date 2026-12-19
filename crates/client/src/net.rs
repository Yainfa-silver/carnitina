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
    session_ready_payload, session_request_payload, ChannelFrame, InputEvent, Permissions,
    SignalMessage, PROTOCOL_VERSION,
};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio_tungstenite::tungstenite::Message;

use crate::store::PairedAgent;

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
    Closed {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub enum NetCommand {
    Input(InputEvent),
    /// Pide al agente un fotograma autocontenido (clave H.264 o JPEG completo)
    /// para resincronizar tras una pérdida o un error del decodificador.
    RequestKeyframe,
    EndSession,
}

#[derive(Debug, Clone)]
enum DirectCmd {
    Input(InputEvent),
    Ping(u64),
    RequestKeyframe,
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

async fn connect(server_url: &str) -> Result<Ws, String> {
    rd_net::connect(server_url)
        .await
        .map_err(|e| format!("No se pudo conectar al servidor: {e}"))
}

async fn send_json(ws: &mut Ws, msg: &SignalMessage) -> Result<(), String> {
    let text = serde_json::to_string(msg).map_err(|e| e.to_string())?;
    ws.send(Message::Text(text)).await.map_err(|e| e.to_string())
}

/// Lee el siguiente mensaje de texto (señalización) con un tiempo límite.
async fn next_signal(ws: &mut Ws, timeout: Duration) -> Result<SignalMessage, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("tiempo de espera agotado".into());
        }
        match tokio::time::timeout(remaining, ws.next()).await {
            Err(_) => return Err("tiempo de espera agotado".into()),
            Ok(None) => return Err("conexión cerrada por el servidor".into()),
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(Some(Ok(Message::Text(text)))) => {
                return serde_json::from_str(&text).map_err(|e| e.to_string());
            }
            Ok(Some(Ok(Message::Close(_)))) => {
                return Err("conexión cerrada por el servidor".into());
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
    if server_version == 0 {
        Err(format!(
            "El servidor usa una versión de protocolo anterior (v0) y esta aplicación necesita la v{PROTOCOL_VERSION}. Actualiza el servidor."
        ))
    } else {
        Err(format!(
            "Versión de protocolo incompatible: el servidor usa la v{server_version} y esta aplicación la v{PROTOCOL_VERSION}. Actualiza cliente, agente y servidor a la misma versión."
        ))
    }
}

/// Traduce un `Error` del servidor a un texto para el usuario.
fn server_error_text(code: &str, message: &str) -> String {
    match code {
        "version_incompatible" => format!("Versión de protocolo incompatible: {message}"),
        "rate_limited" => "Demasiados intentos; espera un minuto".into(),
        _ => format!("Error del servidor ({code}): {message}"),
    }
}

fn pair_error_text(code: &str, message: &str) -> String {
    match code {
        "pairing_failed" => "Código o ID incorrectos, o código caducado".into(),
        "agent_offline" => "El dispositivo no está conectado".into(),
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
    let outcome = match pair_inner(&server_url, &identity, &device_id, &code, &client_name).await {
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
    identity: &Identity,
    device_id: &str,
    code: &str,
    client_name: &str,
) -> Result<NetEvent, String> {
    let mut ws = connect(server_url).await?;
    match next_signal(&mut ws, Duration::from_secs(15)).await? {
        SignalMessage::Hello {
            protocol_version, ..
        } => check_server_version(protocol_version)?,
        other => return Err(format!("Respuesta inesperada del servidor: {other:?}")),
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
            other => return Err(format!("Respuesta inesperada del servidor: {other:?}")),
        }
    }
}

fn human_rejection(reason: &str) -> String {
    match reason {
        "denegado_por_el_host" | "denegado_por_el_usuario" => {
            "El usuario del equipo remoto denegó la sesión".into()
        }
        "agente_desconectado" => "El dispositivo no está conectado".into(),
        "sesion_en_curso" => "El dispositivo ya tiene una sesión activa".into(),
        "no_autorizado" => "Este cliente no está emparejado con el dispositivo".into(),
        "permisos_no_validos" => "El dispositivo concedió permisos no válidos".into(),
        other => format!("Sesión rechazada: {other}"),
    }
}

fn human_close(reason: &str) -> String {
    match reason {
        "finalizada_por_el_otro_extremo" => "Sesión finalizada por el otro extremo".into(),
        "corte_local" => "El usuario del equipo remoto cortó la sesión".into(),
        "inactividad" => "Sesión cerrada por inactividad".into(),
        "duracion_maxima" => "Sesión cerrada por alcanzar la duración máxima".into(),
        other => format!("Sesión finalizada: {other}"),
    }
}

/// Acepta la conexión directa del agente, verifica el `Confirm` cifrado y a partir
/// de ahí cursa vídeo (recibir) y entrada/sondeos (enviar) por QUIC.
#[allow(clippy::too_many_arguments)]
async fn direct_accept_task(
    listener: Listener,
    keys: SessionKeys,
    aad: Vec<u8>,
    mut cmd_rx: mpsc::UnboundedReceiver<DirectCmd>,
    active: Arc<AtomicBool>,
    pending_ping: PendingPing,
    events: UnboundedSender<NetEvent>,
    ctx: Context,
) {
    let result: Result<(), String> = async {
        let conn = tokio::time::timeout(Duration::from_secs(15), listener.accept())
            .await
            .map_err(|_| "tiempo de espera agotado esperando al agente".to_string())?
            .map_err(|e| e.to_string())?;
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
                        _ => {}
                    }
                }
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { return Ok(()); };
                    let frame = match cmd {
                        DirectCmd::Input(event) => ChannelFrame::Input(event),
                        DirectCmd::Ping(id) => ChannelFrame::Ping(id),
                        DirectCmd::RequestKeyframe => ChannelFrame::RequestKeyframe,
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

/// Ejecuta una sesión completa. Emite eventos al interfaz y obedece sus comandos.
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
    let reason = match session_inner(
        &server_url,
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
        Ok(reason) => reason,
        Err(reason) => reason,
    };
    let _ = events.send(NetEvent::Closed { reason });
    ctx.request_repaint();
}

#[allow(clippy::too_many_arguments)]
async fn session_inner(
    server_url: &str,
    identity: &Identity,
    agent: &PairedAgent,
    client_name: &str,
    requested: Permissions,
    events: &UnboundedSender<NetEvent>,
    mut commands: UnboundedReceiver<NetCommand>,
    ctx: &Context,
) -> Result<String, String> {
    let mut ws = connect(server_url).await?;
    match next_signal(&mut ws, Duration::from_secs(15)).await? {
        SignalMessage::Hello {
            protocol_version, ..
        } => check_server_version(protocol_version)?,
        other => return Err(format!("Respuesta inesperada del servidor: {other:?}")),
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
            SignalMessage::SessionRejected { reason, .. } => return Err(human_rejection(&reason)),
            SignalMessage::Error { code, message } => {
                return Err(server_error_text(&code, &message));
            }
            SignalMessage::Hello {
                protocol_version, ..
            } => {
                check_server_version(protocol_version)?;
                continue;
            }
            other => return Err(format!("Respuesta inesperada del servidor: {other:?}")),
        }
    };

    // Autenticación del agente contra la clave fijada durante el emparejamiento.
    if agent_pub != agent.public_key {
        return Err("La clave del agente no coincide con la emparejada".into());
    }
    if device_id_from_public_key(&agent_pub).as_deref() != Some(agent.device_id.as_str()) {
        return Err("El ID del agente no corresponde a su clave".into());
    }
    if granted.is_empty() || !granted.is_subset_of(requested) {
        return Err("El agente concedió más permisos de los solicitados".into());
    }
    if !verify_hex(
        &agent_pub,
        &session_ready_payload(&session_id, &token, &client_eph_pub, &agent_eph, granted),
        &ready_sig,
    ) {
        return Err("La firma del agente no es válida".into());
    }
    let keys = eph
        .derive_keys(&agent_eph, &session_id, &token, &client_eph_pub, &agent_eph)
        .map_err(|e| format!("Acuerdo de claves fallido: {e}"))?;
    let mut channel = SecureChannel::new(&keys, Role::Client, session_id.as_bytes());
    let confirm = channel
        .seal(&ChannelFrame::Confirm.encode())
        .map_err(|e| e.to_string())?;
    ws.send(Message::Binary(confirm))
        .await
        .map_err(|e| e.to_string())?;

    let _ = events.send(NetEvent::SessionActive {
        permissions: granted,
    });
    ctx.request_repaint();

    // --- Intento de canal directo P2P (QUIC/UDP) ---
    // Se ofrece la IP local de la interfaz hacia el servidor: útil en la misma LAN.
    // Si el agente no logra conectar, la sesión sigue por el relay sin interrupción.
    let pending_ping: PendingPing = Arc::new(Mutex::new(None));
    let mut direct: Option<DirectLink> = None;
    // C.2: el listener QUIC se liga solo a la IP local de la interfaz hacia el
    // servidor, nunca a 0.0.0.0. El candidato se formatea como SocketAddr para
    // que IPv6 quede entre corchetes (`[fd00::1]:puerto`).
    if let Some(ip) = rd_net::direct::local_ip_for(server_url).await {
        if let Ok(listener) = Listener::bind_on(ip) {
            let candidate = std::net::SocketAddr::new(ip, listener.port()).to_string();
            if send_json(
                &mut ws,
                &SignalMessage::DirectOffer {
                    session_id: session_id.clone(),
                    candidate,
                },
            )
            .await
            .is_ok()
            {
                let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<DirectCmd>();
                let active = Arc::new(AtomicBool::new(false));
                let task = tokio::spawn(direct_accept_task(
                    listener,
                    keys.derive_subkeys("direct"),
                    direct_aad(&session_id),
                    cmd_rx,
                    active.clone(),
                    pending_ping.clone(),
                    events.clone(),
                    ctx.clone(),
                ));
                direct = Some(DirectLink {
                    cmd_tx,
                    active,
                    task,
                });
            }
        }
    }

    let mut ping_timer = tokio::time::interval(Duration::from_secs(1));
    ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut next_ping: u64 = 1;

    loop {
        tokio::select! {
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
                        .map_err(|e| e.to_string())?;
                    ws.send(Message::Binary(ct)).await.map_err(|e| e.to_string())?;
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Binary(data))) => {
                        let plain = channel
                            .open(&data)
                            .map_err(|e| format!("Descifrado fallido (sesión cerrada): {e}"))?;
                        match ChannelFrame::decode(&plain).map_err(|e| e.to_string())? {
                            ChannelFrame::Video {
                                jpeg,
                                timestamp_us,
                                ..
                            } => {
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
                            ChannelFrame::Confirm
                            | ChannelFrame::Ping(_)
                            | ChannelFrame::RequestKeyframe => {}
                            ChannelFrame::Input(_) => {
                                return Err("El agente envió un mensaje de entrada inesperado".into());
                            }
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(sig) = serde_json::from_str::<SignalMessage>(&text) {
                            match sig {
                                SignalMessage::PeerDisconnected { reason, .. } => return Ok(human_close(&reason)),
                                SignalMessage::Error { code, message } => return Err(server_error_text(&code, &message)),
                                _ => {}
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Ok("El servidor cerró la conexión".into());
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(e.to_string()),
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
                            let ct = channel.seal(&frame.encode()).map_err(|e| e.to_string())?;
                            ws.send(Message::Binary(ct)).await.map_err(|e| e.to_string())?;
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
                                .map_err(|e| e.to_string())?;
                            ws.send(Message::Binary(ct)).await.map_err(|e| e.to_string())?;
                        }
                    }
                    Some(NetCommand::EndSession) | None => {
                        let text = serde_json::to_string(&SignalMessage::EndSession { session_id })
                            .map_err(|e| e.to_string())?;
                        let _ = ws.send(Message::Text(text)).await;
                        let _ = ws.send(Message::Close(None)).await;
                        return Ok("Sesión finalizada por el usuario".into());
                    }
                }
            }
        }
    }
}

//! Bucle de red del agente: señalización, consentimiento, sesión cifrada,
//! captura de pantalla e inyección de entrada.

use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use rd_audit::AuditLog;
use rd_crypto::{verify_hex, Ephemeral, Identity, Role, SecureChannel, SessionKeys};
use rd_net::direct::DirectConn;
use rd_proto::{
    register_payload, session_ready_payload, session_request_payload, ChannelFrame, Permissions,
    SignalMessage, PROTOCOL_VERSION,
};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::{
    capture::{open_source_on, CaptureBackend, CaptureError, FrameSource},
    clipboard::{platform_clipboard, ClipboardGuard, ClipboardMonitor, PlatformClipboard},
    config::{Config, VideoMode},
    consent::{ConsentPolicy, ConsentRequest, Decision},
    encode::{EncodePipeline, EncodedPacket, VideoCodec, VideoGate},
    input::{platform_injector, InputInjector},
    store,
    win::{cursor_position, ControlIndicator},
};

type WsError = tokio_tungstenite::tungstenite::Error;

/// Eventos que el agente comunica a la interfaz que lo embebe (app `rd-app`).
#[derive(Debug, Clone)]
pub enum AgentEvento {
    CodigoEmparejamiento { codigo: String, caduca_en: u64 },
    EmparejamientoResultado { cliente: String, aceptado: bool },
    SesionIniciada {
        cliente: String,
        permisos: Permissions,
    },
    SesionTerminada {
        cliente: String,
        motivo: String,
    },
}

/// Todo lo que necesita el bucle principal del agente.
pub struct AgentContext {
    pub config: Config,
    pub identity: Identity,
    pub policy: Arc<dyn ConsentPolicy>,
    pub data_dir: std::path::PathBuf,
    pub audit: Arc<AuditLog>,
    /// Canal opcional de eventos hacia la interfaz (modo app).
    pub eventos: Option<mpsc::UnboundedSender<AgentEvento>>,
    /// Señal opcional de parada ordenada (modo app). `None` en la CLI.
    pub parada: Option<tokio::sync::watch::Receiver<bool>>,
}

fn emitir(eventos: &Option<mpsc::UnboundedSender<AgentEvento>>, evento: AgentEvento) {
    if let Some(tx) = eventos {
        let _ = tx.send(evento);
    }
}

/// Mensajes que el hilo/tarea del canal directo envía al bucle principal del agente.
enum DirectEvent {
    /// El `Confirm` del cliente llegó por el canal directo: ya se puede enviar vídeo por él.
    Ready,
    Input(rd_proto::InputEvent),
    /// El cliente pide un fotograma autocontenido (clave / completo).
    RequestKeyframe,
    /// El cliente envía texto para el portapapeles del host.
    ClipboardText(String),
    /// El cliente pide cambiar al monitor indicado.
    SelectMonitor(u32),
    /// El canal directo se cerró o nunca llegó a establecerse: se vuelve al relay.
    Closed,
}

struct DirectState {
    /// Tramos de vídeo en claro (sin cifrar) que la tarea sella y envía por QUIC.
    plain_tx: mpsc::Sender<Vec<u8>>,
    events_rx: mpsc::UnboundedReceiver<DirectEvent>,
    ready: bool,
    /// Tarea del canal directo (listener no; el agente marca). Al soltar el estado
    /// (fin de sesión, PeerDisconnected, corte local…) se aborta de inmediato: la
    /// conexión QUIC se cierra y su endpoint se libera sin esperar timeouts.
    task: tokio::task::JoinHandle<()>,
}

impl Drop for DirectState {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn insecure_dev() -> bool {
    std::env::var("RD_INSECURE_DEV").map(|v| v == "1").unwrap_or(false)
}

struct ActiveSession {
    session_id: String,
    channel: SecureChannel,
    keys: SessionKeys,
    injector: Box<dyn InputInjector>,
    /// Captura + codificación en sus propios hilos (no bloquean la red ni la captura).
    pipeline: EncodePipeline,
    /// Garantiza que al decodificador remoto nunca le llega un paquete dependiente
    /// sin sus referencias (H.264 sin clave o parche JPEG sin lienzo válido).
    video_gate: VideoGate,
    confirmed: bool,
    started: Instant,
    last_activity: Instant,
    clipboard: ClipboardGuard<PlatformClipboard>,
    clipboard_monitor: ClipboardMonitor,
    last_cursor: Option<(u16, u16, bool)>,
    /// Monitor elegido por el cliente (lo lee el hilo de captura).
    monitor_select: Arc<std::sync::atomic::AtomicU32>,
    _indicator: Option<ControlIndicator>,
    direct: Option<DirectState>,
}

fn apply_remote_clipboard(sess: &mut ActiveSession, text: &str) {
    match sess.clipboard.set_text(text) {
        Ok(()) => {
            if let Ok(seq) = sess.clipboard.sequence() {
                sess.clipboard_monitor.mark_seen(seq);
            }
        }
        Err(e) => tracing::debug!("portapapeles remoto no aplicado: {e}"),
    }
}

fn direct_aad(session_id: &str) -> Vec<u8> {
    format!("{session_id}|direct").into_bytes()
}

#[derive(Clone)]
struct DirectTarget {
    addr: SocketAddr,
    /// Si está presente, el intento se encapsula en una asignación TURN TCP.
    turn: Option<rd_net::turn::TurnConfig>,
}

/// Intenta establecer el canal directo probando los candidatos en orden (el
/// agente marca, el cliente escucha QUIC o su asignación TURN). Solo tras
/// verificar el `Confirm` cifrado se emite `Ready` y se cambia de ruta. La tarea
/// termina sola si ninguno confirma o si se cierra el canal; siempre emite `Closed`.
/// Devuelve el emisor de tramos en claro y el `JoinHandle` para poder abortarla.
fn spawn_direct_agent(
    targets: Vec<DirectTarget>,
    keys: SessionKeys,
    aad: Vec<u8>,
    events: mpsc::UnboundedSender<DirectEvent>,
) -> (mpsc::Sender<Vec<u8>>, tokio::task::JoinHandle<()>) {
    let (plain_tx, mut plain_rx) = mpsc::channel::<Vec<u8>>(2);
    let task = tokio::spawn(async move {
        let result: Result<(), String> = async {
            let mut last_error = "sin candidatos directos".to_string();
            let mut established = None;
            for target in targets {
                let addr = target.addr;
                let keys = keys.clone();
                let aad = aad.clone();
                let dial = async {
                    match target.turn.as_ref() {
                        Some(cfg) => DirectConn::dial_turn(cfg, addr).await,
                        None => DirectConn::dial(addr).await,
                    }
                };
                let conn = match tokio::time::timeout(Duration::from_secs(6), dial).await {
                    Ok(Ok(conn)) => conn,
                    Ok(Err(e)) => {
                        last_error = format!("{addr}: {e}");
                        tracing::debug!("candidato directo {addr} falló: {e}; se prueba el siguiente");
                        continue;
                    }
                    Err(_) => {
                        last_error = format!("{addr}: tiempo de espera agotado");
                        tracing::debug!("candidato directo {addr}: tiempo agotado");
                        continue;
                    }
                };
                let confirm = async move {
                    let mut send = conn.open_send().await.map_err(|e| e.to_string())?;
                    let mut channel = SecureChannel::new(&keys, Role::Agent, &aad);
                    let confirm = channel
                        .seal(&ChannelFrame::Confirm.encode())
                        .map_err(|e| e.to_string())?;
                    // Enviar antes de aceptar el stream del par: un stream uni de
                    // QUIC no es visible hasta que se escribe el primer byte.
                    send.send(&confirm).await.map_err(|e| e.to_string())?;
                    let mut recv = conn.accept_recv().await.map_err(|e| e.to_string())?;
                    // El primer mensaje del cliente debe ser su Confirm.
                    let first = recv.recv().await.map_err(|e| e.to_string())?;
                    let plain = channel.open(&first).map_err(|e| e.to_string())?;
                    match ChannelFrame::decode(&plain) {
                        Ok(ChannelFrame::Confirm) => Ok((conn, send, recv, channel)),
                        _ => Err("el primer frame directo no es Confirm".to_string()),
                    }
                };
                match tokio::time::timeout(Duration::from_secs(3), confirm).await {
                    Ok(Ok(tuple)) => {
                        established = Some(tuple);
                        break;
                    }
                    Ok(Err(e)) => {
                        last_error = format!("{addr}: {e}");
                        tracing::debug!("candidato directo {addr} no confirmó: {e}");
                    }
                    Err(_) => {
                        last_error = format!("{addr}: confirmación agotada");
                        tracing::debug!("candidato directo {addr}: Confirm agotado");
                    }
                }
            }
            let (_conn, mut send, mut recv, mut channel) =
                established.ok_or(last_error)?;
            let _ = events.send(DirectEvent::Ready);

            loop {
                tokio::select! {
                    plain = plain_rx.recv() => {
                        let Some(plain) = plain else { return Ok(()); };
                        let ct = channel.seal(&plain).map_err(|e| e.to_string())?;
                        send.send(&ct).await.map_err(|e| e.to_string())?;
                    }
                    data = recv.recv() => {
                        let data = data.map_err(|e| e.to_string())?;
                        let plain = channel.open(&data).map_err(|e| e.to_string())?;
                        match ChannelFrame::decode(&plain).map_err(|e| e.to_string())? {
                            ChannelFrame::Input(event) => {
                                let _ = events.send(DirectEvent::Input(event));
                            }
                            ChannelFrame::RequestKeyframe => {
                                let _ = events.send(DirectEvent::RequestKeyframe);
                            }
                            ChannelFrame::Ping(id) => {
                                let ct = channel
                                    .seal(&ChannelFrame::Pong(id).encode())
                                    .map_err(|e| e.to_string())?;
                                send.send(&ct).await.map_err(|e| e.to_string())?;
                            }
                            ChannelFrame::ClipboardText { text } => {
                                let _ = events.send(DirectEvent::ClipboardText(text));
                            }
                            ChannelFrame::SelectMonitor { index } => {
                                let _ = events.send(DirectEvent::SelectMonitor(index));
                            }
                            ChannelFrame::Confirm | ChannelFrame::Pong(_) => {}
                            ChannelFrame::Cursor { .. } | ChannelFrame::Monitors { .. } => {}
                            _ => return Err("frame inesperado en el canal directo".into()),
                        }
                    }
                }
            }
        }
        .await;
        if let Err(e) = result {
            tracing::debug!("canal directo no disponible: {e}");
        }
        let _ = events.send(DirectEvent::Closed);
    });
    (plain_tx, task)
}

fn audit(log: &AuditLog, kind: &str, data: serde_json::Value) {
    if let Err(e) = log.append(kind, data) {
        tracing::error!("no se pudo escribir en la auditoría: {e}");
    }
}

async fn send_signal<S>(sink: &mut S, msg: &SignalMessage) -> Result<(), String>
where
    S: Sink<Message> + Unpin,
    S::Error: std::fmt::Display,
{
    let text = serde_json::to_string(msg).map_err(|e| e.to_string())?;
    sink.send(Message::Text(text)).await.map_err(|e| e.to_string())
}

async fn send_binary<S>(sink: &mut S, data: Vec<u8>) -> Result<(), String>
where
    S: Sink<Message> + Unpin,
    S::Error: std::fmt::Display,
{
    sink.send(Message::Binary(data)).await.map_err(|e| e.to_string())
}

async fn next_signal<R>(stream: &mut R) -> Result<SignalMessage, String>
where
    R: Stream<Item = Result<Message, WsError>> + Unpin,
{
    loop {
        match stream.next().await {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(&text).map_err(|e| e.to_string());
            }
            Some(Ok(Message::Close(_))) | None => {
                return Err("conexión cerrada por el servidor".into());
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(_)) => return Err("mensaje inesperado durante el saludo".into()),
            Some(Err(e)) => return Err(e.to_string()),
        }
    }
}

/// Lo que despierta al bucle principal durante una sesión: vídeo capturado o
/// eventos del canal directo. Se combinan en un solo futuro para poder usar `select!`.
enum AgentIo {
    Packet(Option<EncodedPacket>),
    Direct(DirectEvent),
}

async fn next_io(active: &mut Option<ActiveSession>) -> AgentIo {
    match active.as_mut() {
        None => std::future::pending().await,
        Some(sess) => match sess.direct.as_mut() {
            Some(d) => tokio::select! {
                pkt = sess.pipeline.packets_rx.recv() => AgentIo::Packet(pkt),
                ev = d.events_rx.recv() => AgentIo::Direct(ev.unwrap_or(DirectEvent::Closed)),
            },
            None => AgentIo::Packet(sess.pipeline.packets_rx.recv().await),
        },
    }
}

fn banner_pairing(device_id: &str, code: &str, expires_in_secs: u64) {
    println!();
    println!("===================== ESCRITORIO REMOTO =====================");
    println!("  Número de este equipo : {device_id}");
    println!("  Código de acceso       : {code}  (caduca en {expires_in_secs} s)");
    println!("  Escribe estos dos datos en el otro equipo para conectar por primera vez.");
    println!("===========================================================");
}

/// Espera a que la señal de parada pase a `true`. Sin señal, nunca termina.
async fn esperar_parada(parada: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    match parada {
        None => std::future::pending::<()>().await,
        Some(rx) => loop {
            if *rx.borrow() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        },
    }
}

fn parada_pedida(parada: &Option<tokio::sync::watch::Receiver<bool>>) -> bool {
    parada.as_ref().map(|rx| *rx.borrow()).unwrap_or(false)
}

/// Ejecuta el agente hasta que se pide parar (modo app) o indefinidamente
/// (CLI). Con `parada`, al activarse se cancela la conexión/sesión en curso, se
/// cierra el atajo global y se espera a su hilo antes de volver.
pub async fn run_agent(mut ctx: AgentContext) {
    let (kill_tx, mut kill_rx) = mpsc::unbounded_channel::<()>();
    let hotkey_stop = Arc::new(AtomicBool::new(false));
    let hotkey = crate::win::spawn_kill_hotkey_cancelable(kill_tx.clone(), hotkey_stop.clone());
    let mut parada = ctx.parada.take();

    while !parada_pedida(&parada) {
        let resultado = {
            let conexion = run_connection(&ctx, &mut kill_rx, &kill_tx);
            tokio::pin!(conexion);
            tokio::select! {
                r = &mut conexion => Some(r),
                _ = esperar_parada(&mut parada) => None,
            }
        };
        if parada_pedida(&parada) {
            break;
        }
        match resultado {
            Some(Ok(())) => tracing::info!("conexión cerrada; reconectando"),
            Some(Err(e)) => tracing::warn!("conexión con el servidor perdida: {e}"),
            None => break,
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            _ = esperar_parada(&mut parada) => break,
        }
    }

    hotkey_stop.store(true, Ordering::SeqCst);
    if let Some(handle) = hotkey {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = handle.join();
        })
        .await;
    }
}

async fn run_connection(
    ctx: &AgentContext,
    kill_rx: &mut mpsc::UnboundedReceiver<()>,
    kill_tx: &mpsc::UnboundedSender<()>,
) -> Result<(), String> {
    let identity = &ctx.identity;
    let data_dir: &Path = &ctx.data_dir;
    let audit_log = ctx.audit.as_ref();

    let ws = match &ctx.config.tls_ca {
        Some(path) => {
            let ca = path.to_string_lossy();
            rd_net::connect_with_ca(&ctx.config.server_url, Some(ca.as_ref())).await
        }
        None => rd_net::connect(&ctx.config.server_url).await,
    }
    .map_err(|e| e.to_string())?;
    let (mut write, mut read) = ws.split();

    // --- Registro firmado del dispositivo ---
    let challenge = match next_signal(&mut read).await? {
        SignalMessage::Hello {
            challenge,
            protocol_version,
        } => {
            if protocol_version != PROTOCOL_VERSION {
                return Err(format!(
                    "versión de protocolo incompatible: el servidor usa la v{protocol_version} y el agente la v{PROTOCOL_VERSION}; actualiza servidor y agente"
                ));
            }
            challenge
        }
        other => return Err(format!("se esperaba Hello, llegó {other:?}")),
    };
    let signature = identity.sign_hex(&register_payload(&challenge));
    send_signal(
        &mut write,
        &SignalMessage::RegisterDevice {
            device_id: identity.device_id(),
            name: ctx.config.device_name.clone(),
            public_key: identity.public_key_hex(),
            signature,
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;
    match next_signal(&mut read).await? {
        SignalMessage::Registered { .. } => {}
        SignalMessage::Error { code, message } if code == "version_incompatible" => {
            return Err(message);
        }
        SignalMessage::Error { code, message } => {
            return Err(format!("registro rechazado ({code}): {message}"));
        }
        other => return Err(format!("se esperaba Registered, llegó {other:?}")),
    }
    send_signal(&mut write, &SignalMessage::CreatePairingCode).await?;

    let mut code_timer = tokio::time::interval(Duration::from_secs(240));
    code_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    code_timer.reset();
    let mut limits_timer = tokio::time::interval(Duration::from_secs(1));
    limits_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cursor_timer = tokio::time::interval(Duration::from_millis(50));
    cursor_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut clipboard_timer = tokio::time::interval(Duration::from_millis(250));
    clipboard_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Configuración TURN del agente (si `RD_TURN_SERVER` está definido): se usa
    // para los candidatos `relay` del cliente. Se resuelve una vez por conexión.
    let agent_turn = rd_net::turn::TurnConfig::from_env().await;
    let mut active: Option<ActiveSession> = None;

    loop {
        tokio::select! {
            incoming = read.next() => {
                let Some(item) = incoming else { break; };
                let msg = item.map_err(|e| e.to_string())?;
                match msg {
                    Message::Text(text) => {
                        let Ok(sig) = serde_json::from_str::<SignalMessage>(&text) else {
                            tracing::warn!("mensaje de señalización ilegible");
                            continue;
                        };
                        match sig {
                            SignalMessage::PairingCode { code, expires_in_secs } => {
                                if ctx.eventos.is_none() {
                                    banner_pairing(&identity.device_id(), &code, expires_in_secs);
                                }
                                emitir(
                                    &ctx.eventos,
                                    AgentEvento::CodigoEmparejamiento {
                                        codigo: code,
                                        caduca_en: expires_in_secs,
                                    },
                                );
                                code_timer.reset();
                            }
                            SignalMessage::PairingRequest { request_id, client_name, client_public_key } => {
                                let p = ctx.policy.clone();
                                let name = client_name.clone();
                                let approved = tokio::task::spawn_blocking(move || p.confirm_pairing(&name))
                                    .await
                                    .unwrap_or(false);
                                audit(audit_log, if approved { "pair_approved_locally" } else { "pair_denied_locally" },
                                    json!({ "client_name": client_name, "client_key": &client_public_key[..16.min(client_public_key.len())] }));
                                emitir(
                                    &ctx.eventos,
                                    AgentEvento::EmparejamientoResultado {
                                        cliente: client_name.clone(),
                                        aceptado: approved,
                                    },
                                );
                                send_signal(&mut write, &SignalMessage::PairResponse { request_id, accept: approved }).await?;
                            }
                            SignalMessage::PairingCompleted { client_public_key, client_name } => {
                                if let Err(e) = store::add_paired(data_dir, &client_public_key, &client_name) {
                                    tracing::error!("no se pudo guardar el cliente emparejado: {e}");
                                } else {
                                    audit(audit_log, "client_paired", json!({ "client_name": client_name }));
                                    tracing::info!(cliente = %client_name, "cliente emparejado guardado");
                                }
                                if active.is_none() {
                                    send_signal(&mut write, &SignalMessage::CreatePairingCode).await?;
                                }
                            }
                            SignalMessage::SessionIncoming {
                                session_id,
                                token,
                                request_id,
                                device_id,
                                client_public_key,
                                client_name,
                                ephemeral_public_key,
                                permissions,
                                signature,
                            } => {
                                if active.is_some() {
                                    send_signal(&mut write, &SignalMessage::SessionResponse {
                                        session_id,
                                        accept: false,
                                        agent_ephemeral_public_key: None,
                                        granted: Permissions::default(),
                                        signature: None,
                                        reason: Some("sesion_en_curso".into()),
                                    }).await?;
                                    continue;
                                }
                                let paired = store::is_paired(data_dir, &client_public_key);
                                let sig_ok = verify_hex(
                                    &client_public_key,
                                    &session_request_payload(&request_id, &device_id, &client_public_key, &ephemeral_public_key, permissions),
                                    &signature,
                                );
                                if !paired || !sig_ok || device_id != identity.device_id() || permissions.is_empty() {
                                    audit(audit_log, "session_unauthorized", json!({ "client_name": client_name, "paired": paired, "signature_ok": sig_ok }));
                                    tracing::warn!(cliente = %client_name, "solicitud de sesión no autorizada");
                                    send_signal(&mut write, &SignalMessage::SessionResponse {
                                        session_id,
                                        accept: false,
                                        agent_ephemeral_public_key: None,
                                        granted: Permissions::default(),
                                        signature: None,
                                        reason: Some("no_autorizado".into()),
                                    }).await?;
                                    continue;
                                }
                                let request = ConsentRequest {
                                    session_id: session_id.clone(),
                                    requester: client_name.clone(),
                                    requested: permissions,
                                };
                                let p = ctx.policy.clone();
                                let decision = tokio::task::spawn_blocking(move || p.decide(&request))
                                    .await
                                    .unwrap_or(Decision::Deny);
                                // Nunca se concede más de lo solicitado ni más de lo soportado.
                                let granted = match decision {
                                    Decision::Allow(p) => p.intersect(permissions).intersect(Permissions::supported()),
                                    Decision::Deny => Permissions::default(),
                                };
                                audit(audit_log, "session_decision", json!({
                                    "session_id": session_id,
                                    "client_name": client_name,
                                    "requested": permissions.to_wire(),
                                    "granted": granted.to_wire(),
                                }));
                                if granted.is_empty() {
                                    tracing::info!(cliente = %client_name, "sesión denegada por el usuario");
                                    send_signal(&mut write, &SignalMessage::SessionResponse {
                                        session_id,
                                        accept: false,
                                        agent_ephemeral_public_key: None,
                                        granted: Permissions::default(),
                                        signature: None,
                                        reason: Some("denegado_por_el_usuario".into()),
                                    }).await?;
                                    continue;
                                }

                                let eph = Ephemeral::generate();
                                let agent_eph = eph.public_hex();
                                let keys = match eph.derive_keys(
                                    &ephemeral_public_key,
                                    &session_id,
                                    &token,
                                    &ephemeral_public_key,
                                    &agent_eph,
                                ) {
                                    Ok(k) => k,
                                    Err(e) => {
                                        tracing::error!("acuerdo de claves fallido: {e}");
                                        send_signal(&mut write, &SignalMessage::SessionResponse {
                                            session_id,
                                            accept: false,
                                            agent_ephemeral_public_key: None,
                                            granted: Permissions::default(),
                                            signature: None,
                                            reason: Some("error_de_claves".into()),
                                        }).await?;
                                        continue;
                                    }
                                };
                                let mut channel = SecureChannel::new(&keys.clone(), Role::Agent, session_id.as_bytes());
                                let ready_sig = identity.sign_hex(&session_ready_payload(
                                    &session_id,
                                    &token,
                                    &ephemeral_public_key,
                                    &agent_eph,
                                    granted,
                                ));
                                send_signal(&mut write, &SignalMessage::SessionResponse {
                                    session_id: session_id.clone(),
                                    accept: true,
                                    agent_ephemeral_public_key: Some(agent_eph),
                                    granted,
                                    signature: Some(ready_sig),
                                    reason: None,
                                }).await?;
                                let confirm = channel
                                    .seal(&ChannelFrame::Confirm.encode())
                                    .map_err(|e| e.to_string())?;
                                send_binary(&mut write, confirm).await?;
                                let (pipeline, monitor_select) = spawn_capture(
                                    ctx.config.fps,
                                    ctx.config.jpeg_quality,
                                    granted.view,
                                    ctx.config.video_mode,
                                    ctx.config.video_bitrate_kbps,
                                );
                                let indicator = ControlIndicator::show(
                                    granted.control,
                                    &client_name,
                                    kill_tx.clone(),
                                );
                                if ctx.eventos.is_none() {
                                    println!("\n[RD] «{client_name}» está conectado. Usa el botón «Terminar ahora» o Ctrl+Alt+F12 para cortar.\n");
                                }
                                audit(audit_log, "session_started", json!({ "session_id": session_id, "granted": granted.to_wire() }));
                                tracing::info!(%session_id, cliente = %client_name, "sesión iniciada");
                                emitir(
                                    &ctx.eventos,
                                    AgentEvento::SesionIniciada {
                                        cliente: client_name.clone(),
                                        permisos: granted,
                                    },
                                );
                                active = Some(ActiveSession {
                                    session_id,
                                    channel,
                                    keys,
                                    injector: Box::new(platform_injector(granted)),
                                    pipeline,
                                    video_gate: VideoGate::new(),
                                    confirmed: false,
                                    started: Instant::now(),
                                    last_activity: Instant::now(),
                                    clipboard: platform_clipboard(granted),
                                    clipboard_monitor: ClipboardMonitor::new(),
                                    last_cursor: None,
                                    monitor_select,
                                    _indicator: indicator,
                                    direct: None,
                                });
                            }
                            SignalMessage::PeerDisconnected { session_id, reason } => {
                                if active.as_ref().map(|s| s.session_id == session_id).unwrap_or(false) {
                                    tracing::info!(%session_id, %reason, "sesión finalizada");
                                    audit(audit_log, "session_ended", json!({ "session_id": session_id, "reason": reason }));
                                    active = None;
                                }
                            }
                            SignalMessage::DirectCandidate { session_id, candidates, client_ip } => {
                                // Un solo intento a la vez; si ningún candidato confirma
                                // se sigue por el relay. Se prueban en orden de preferencia.
                                if let Some(sess) = active.as_mut() {
                                    if sess.session_id == session_id && sess.direct.is_none() {
                                        let declared_client =
                                            client_ip.parse::<std::net::IpAddr>().ok();
                                        let mut targets: Vec<DirectTarget> = Vec::new();
                                        for info in candidates {
                                            let Ok(addr) = info.addr.parse::<SocketAddr>() else {
                                                tracing::warn!("candidato directo no válido: {}", info.addr);
                                                continue;
                                            };
                                            let accepted = match info.kind.as_str() {
                                                "host" | "srflx" => {
                                                    // Defensa en profundidad: aunque el servidor ya
                                                    // filtra, el agente solo conecta a IPs privadas
                                                    // de LAN, a la IP declarada del cliente o a
                                                    // loopback en desarrollo. Nunca a terceros.
                                                    rd_net::direct::agent_accepts_candidate(
                                                        addr,
                                                        declared_client,
                                                        insecure_dev(),
                                                    )
                                                }
                                                "relay" => match agent_turn.as_ref() {
                                                    Some(cfg) => rd_net::direct::agent_accepts_relay_candidate(
                                                        addr,
                                                        cfg.server.ip(),
                                                    ),
                                                    None => false,
                                                },
                                                _ => false,
                                            };
                                            if accepted {
                                                let turn = if info.kind == "relay" {
                                                    agent_turn.clone()
                                                } else {
                                                    None
                                                };
                                                targets.push(DirectTarget { addr, turn });
                                            } else {
                                                audit(audit_log, "direct_candidate_rejected", json!({ "session_id": session_id, "candidate": info.addr, "kind": info.kind, "client_ip": client_ip }));
                                                tracing::warn!(candidate = %info.addr, kind = %info.kind, %client_ip, "candidato directo rechazado por política");
                                            }
                                        }
                                        if !targets.is_empty() {
                                            let log_candidates: Vec<serde_json::Value> = targets
                                                .iter()
                                                .map(|t| json!({
                                                    "addr": t.addr.to_string(),
                                                    "via": if t.turn.is_some() { "turn" } else { "udp" },
                                                }))
                                                .collect();
                                            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                                            let (plain_tx, task) = spawn_direct_agent(
                                                targets,
                                                sess.keys.derive_subkeys("direct"),
                                                direct_aad(&sess.session_id),
                                                ev_tx,
                                            );
                                            audit(audit_log, "direct_attempt", json!({ "session_id": session_id, "candidates": log_candidates, "client_ip": client_ip }));
                                            sess.direct = Some(DirectState { plain_tx, events_rx: ev_rx, ready: false, task });
                                        }
                                    }
                                }
                            }
                            SignalMessage::Error { code, message } => {
                                tracing::warn!(%code, %message, "error del servidor");
                            }
                            _ => {}
                        }
                    }
                    Message::Binary(data) => {
                        let mut end_reason: Option<&str> = None;
                        let mut ping_reply: Option<u64> = None;
                        let mut send_monitors = false;
                        if let Some(sess) = active.as_mut() {
                            match sess.channel.open(&data) {
                                Ok(plain) => match ChannelFrame::decode(&plain) {
                                    Ok(ChannelFrame::Confirm) if !sess.confirmed => {
                                        sess.confirmed = true;
                                        send_monitors = true;
                                    }
                                    Ok(ChannelFrame::Input(event)) if sess.confirmed => {
                                        sess.last_activity = Instant::now();
                                        if let Err(e) = sess.injector.inject(&event) {
                                            tracing::debug!("entrada no aplicada: {e}");
                                        }
                                    }
                                    Ok(ChannelFrame::RequestKeyframe) if sess.confirmed => {
                                        sess.pipeline.keyframe_request.store(true, Ordering::SeqCst);
                                    }
                                    Ok(ChannelFrame::Ping(id)) if sess.confirmed => {
                                        ping_reply = Some(id);
                                    }
                                    Ok(ChannelFrame::Pong(_)) if sess.confirmed => {}
                                    Ok(ChannelFrame::ClipboardText { text }) if sess.confirmed => {
                                        sess.last_activity = Instant::now();
                                        apply_remote_clipboard(sess, &text);
                                    }
                                    Ok(ChannelFrame::SelectMonitor { index }) if sess.confirmed => {
                                        sess.monitor_select.store(index, Ordering::SeqCst);
                                        sess.last_activity = Instant::now();
                                        tracing::info!(monitor = index, "monitor seleccionado por el cliente");
                                    }
                                    Ok(_) => {
                                        end_reason = Some("frame_inesperado");
                                    }
                                    Err(_) => {
                                        end_reason = Some("frame_malformado");
                                    }
                                },
                                Err(_) => {
                                    end_reason = Some("descifrado_fallido");
                                }
                            }
                        }
                        if let Some(id) = ping_reply {
                            if let Some(sess) = active.as_mut() {
                                if let Ok(ct) = sess.channel.seal(&ChannelFrame::Pong(id).encode()) {
                                    send_binary(&mut write, ct).await?;
                                }
                            }
                        }
                        if send_monitors {
                            if let Some(sess) = active.as_mut() {
                                let monitors = crate::capture::list_monitors();
                                if !monitors.is_empty() {
                                    let frame = ChannelFrame::Monitors { monitors };
                                    if let Ok(ct) = sess.channel.seal(&frame.encode()) {
                                        send_binary(&mut write, ct).await?;
                                    }
                                }
                            }
                        }
                        if let Some(reason) = end_reason {
                            if reason == "descifrado_fallido" {
                                if let Err(e) = ctx.audit.alert("descifrado_fallido", json!({})) {
                                    tracing::error!("no se pudo registrar la alerta: {e}");
                                }
                            }
                            end_active(&mut active, &mut write, audit_log, reason).await?;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }

            io = next_io(&mut active), if active.is_some() => {
                match io {
                    AgentIo::Packet(Some(pkt)) => {
                        if let Some(sess) = active.as_mut() {
                            let dropped_before = sess.pipeline.dropped.swap(false, Ordering::SeqCst);
                            let sent = sess.video_gate.check(pkt.keyframe, dropped_before);
                            if sent.request_keyframe {
                                sess.pipeline.keyframe_request.store(true, Ordering::SeqCst);
                            }
                            if sent.send {
                                let frame = packet_to_frame(pkt);
                                let direct_ready = sess.direct.as_ref().map(|d| d.ready).unwrap_or(false);
                                if direct_ready {
                                    // El canal directo sella y envía. Si va lleno se descarta el
                                    // paquete y se pide un fotograma completo/clave: el gate
                                    // descartará lo dependiente hasta recibirlo.
                                    if let Some(d) = sess.direct.as_ref() {
                                        if d.plain_tx.try_send(frame.encode()).is_err() {
                                            sess.video_gate.mark_dropped();
                                            sess.pipeline.keyframe_request.store(true, Ordering::SeqCst);
                                        }
                                    }
                                } else {
                                    match sess.channel.seal(&frame.encode()) {
                                        Ok(ct) => send_binary(&mut write, ct).await?,
                                        Err(e) => tracing::error!("no se pudo cifrar el vídeo: {e}"),
                                    }
                                }
                            }
                        }
                    }
                    AgentIo::Packet(None) => {
                        tracing::error!("la captura de pantalla se detuvo; cerrando la sesión");
                        end_active(&mut active, &mut write, audit_log, "captura_detenida").await?;
                    }
                    AgentIo::Direct(DirectEvent::Ready) => {
                        if let Some(sess) = active.as_mut() {
                            if let Some(d) = sess.direct.as_mut() {
                                d.ready = true;
                            }
                            sess.last_cursor = None;
                            // El codificador remoto no tiene las referencias del flujo que
                            // iba por el relay: el primer paquete por el canal directo
                            // debe ser autocontenido (clave / completo).
                            sess.video_gate.mark_path_changed();
                            sess.pipeline.keyframe_request.store(true, Ordering::SeqCst);
                            audit(audit_log, "direct_active", json!({ "session_id": sess.session_id }));
                            tracing::info!(session_id = %sess.session_id, "canal directo P2P activo");
                        }
                    }
                    AgentIo::Direct(DirectEvent::Input(event)) => {
                        if let Some(sess) = active.as_mut() {
                            sess.last_activity = Instant::now();
                            if let Err(e) = sess.injector.inject(&event) {
                                tracing::debug!("entrada directa no aplicada: {e}");
                            }
                        }
                    }
                    AgentIo::Direct(DirectEvent::RequestKeyframe) => {
                        if let Some(sess) = active.as_mut() {
                            // El cliente perdió sincronía: el codificador forzará el
                            // siguiente paquete autocontenido y el gate ya espera uno.
                            sess.video_gate.mark_path_changed();
                            sess.pipeline.keyframe_request.store(true, Ordering::SeqCst);
                        }
                    }
                    AgentIo::Direct(DirectEvent::ClipboardText(text)) => {
                        if let Some(sess) = active.as_mut() {
                            sess.last_activity = Instant::now();
                            apply_remote_clipboard(sess, &text);
                        }
                    }
                    AgentIo::Direct(DirectEvent::SelectMonitor(index)) => {
                        if let Some(sess) = active.as_mut() {
                            sess.monitor_select.store(index, Ordering::SeqCst);
                            sess.last_activity = Instant::now();
                            sess.video_gate.mark_path_changed();
                            sess.pipeline.keyframe_request.store(true, Ordering::SeqCst);
                            tracing::info!(monitor = index, "monitor seleccionado por el cliente (directo)");
                        }
                    }
                    AgentIo::Direct(DirectEvent::Closed) => {
                        if let Some(sess) = active.as_mut() {
                            if let Some(prev) = sess.direct.take() {
                                if prev.ready {
                                    // Se vuelve al relay a mitad de flujo: resincronizar con un
                                    // paquete completo/clave antes de reanudar el vídeo por WS.
                                    sess.video_gate.mark_path_changed();
                                    sess.pipeline.keyframe_request.store(true, Ordering::SeqCst);
                                    tracing::info!(session_id = %sess.session_id, "canal directo cerrado; se continúa por el relay");
                                }
                            }
                        }
                    }
                }
            }

            Some(()) = kill_rx.recv() => {
                if active.is_some() {
                    tracing::info!("desconexión de emergencia solicitada (Ctrl+Alt+F12)");
                    end_active(&mut active, &mut write, audit_log, "corte_local").await?;
                }
            }

            _ = limits_timer.tick() => {
                if let Some(sess) = active.as_ref() {
                    let reason = if sess.started.elapsed() > Duration::from_secs(ctx.config.max_session_secs) {
                        Some("duracion_maxima")
                    } else if sess.last_activity.elapsed() > Duration::from_secs(ctx.config.idle_timeout_secs) {
                        Some("inactividad")
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        tracing::info!(%reason, "sesión cerrada por límite de seguridad");
                        end_active(&mut active, &mut write, audit_log, reason).await?;
                    }
                }
            }

            _ = code_timer.tick() => {
                if active.is_none() {
                    send_signal(&mut write, &SignalMessage::CreatePairingCode).await?;
                }
            }

            _ = cursor_timer.tick() => {
                if let Some(pos) = cursor_position() {
                    if let Some(sess) = active.as_mut() {
                        if sess.confirmed && sess.last_cursor != Some(pos) {
                            sess.last_cursor = Some(pos);
                            let frame = ChannelFrame::Cursor {
                                x: pos.0,
                                y: pos.1,
                                visible: pos.2,
                            };
                            let direct_ready = sess.direct.as_ref().map(|d| d.ready).unwrap_or(false);
                            if direct_ready {
                                if let Some(d) = sess.direct.as_ref() {
                                    let _ = d.plain_tx.try_send(frame.encode());
                                }
                            } else if let Ok(ct) = sess.channel.seal(&frame.encode()) {
                                send_binary(&mut write, ct).await?;
                            }
                        }
                    }
                }
            }

            _ = clipboard_timer.tick() => {
                if let Some(sess) = active.as_mut() {
                    if sess.confirmed && sess.clipboard.is_allowed() {
                        if let Ok(seq) = sess.clipboard.sequence() {
                            if sess.clipboard_monitor.is_new(seq) {
                                if let Ok(Some(text)) = sess.clipboard.get_text() {
                                    if text.len() <= rd_proto::MAX_CLIPBOARD_BYTES {
                                        let frame = ChannelFrame::ClipboardText { text };
                                        let direct_ready =
                                            sess.direct.as_ref().map(|d| d.ready).unwrap_or(false);
                                        if direct_ready {
                                            if let Some(d) = sess.direct.as_ref() {
                                                let _ = d.plain_tx.try_send(frame.encode());
                                            }
                                        } else if let Ok(ct) = sess.channel.seal(&frame.encode()) {
                                            send_binary(&mut write, ct).await?;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// Cierra la sesión activa (si existe), notifica al servidor y registra el motivo.
async fn end_active<S>(
    active: &mut Option<ActiveSession>,
    write: &mut S,
    audit_log: &AuditLog,
    reason: &str,
) -> Result<(), String>
where
    S: Sink<Message> + Unpin,
    S::Error: std::fmt::Display,
{
    if let Some(sess) = active.take() {
        audit(audit_log, "session_ended", json!({ "session_id": sess.session_id, "reason": reason }));
        let _ = send_signal(write, &SignalMessage::EndSession { session_id: sess.session_id }).await;
    }
    Ok(())
}

/// Traduce un paquete codificado al frame del protocolo correspondiente.
fn packet_to_frame(pkt: EncodedPacket) -> ChannelFrame {
    match pkt.codec {
        VideoCodec::Jpeg => match pkt.region {
            Some(r) => ChannelFrame::VideoPatch {
                x: r.x,
                y: r.y,
                width: r.width,
                height: r.height,
                timestamp_us: pkt.timestamp_us,
                jpeg: pkt.data,
            },
            None => ChannelFrame::Video {
                width: pkt.width,
                height: pkt.height,
                timestamp_us: pkt.timestamp_us,
                jpeg: pkt.data,
            },
        },
        VideoCodec::H264 => ChannelFrame::VideoH264 {
            width: pkt.width,
            height: pkt.height,
            timestamp_us: pkt.timestamp_us,
            keyframe: pkt.keyframe,
            data: pkt.data,
        },
    }
}

/// Lanza el hilo de captura (y el de codificación dentro del pipeline).
/// El hilo de captura nunca codifica ni espera al codificador: entrega el
/// fotograma a una cola acotada y, si está llena, lo descarta y devuelve los
/// cambios a la fuente para que no se pierdan.
fn spawn_capture(
    fps: u32,
    jpeg_quality: u8,
    view: bool,
    video_mode: VideoMode,
    bitrate_kbps: u32,
) -> (EncodePipeline, Arc<std::sync::atomic::AtomicU32>) {
    let pipeline = EncodePipeline::spawn(fps, jpeg_quality, video_mode, bitrate_kbps);
    let monitor_select = Arc::new(std::sync::atomic::AtomicU32::new(0));
    if !view {
        return (pipeline, monitor_select);
    }
    let frames_tx = pipeline.frames_tx.clone();
    let fps = fps.clamp(1, 60);
    let backend = CaptureBackend::from_env();
    let selector = monitor_select.clone();
    let spawned = std::thread::Builder::new()
        .name("rd-capture".into())
        .spawn(move || {
            let mut source: Option<Box<dyn FrameSource>> = None;
            let mut current_monitor = u32::MAX;
            let period = Duration::from_millis(1000 / u64::from(fps));
            loop {
                let start = Instant::now();
                let target = selector.load(Ordering::SeqCst);
                if source.is_some() && current_monitor != target {
                    // Cambio de monitor: se descarta la fuente anterior y se abre
                    // la nueva; su primer fotograma es completo.
                    source = None;
                }
                if source.is_none() {
                    current_monitor = target;
                    match open_source_on(backend, target as usize) {
                        Ok(s) => source = Some(s),
                        Err(e) => {
                            tracing::error!(monitor = target, "captura no disponible: {e}");
                            std::thread::sleep(Duration::from_millis(500));
                            continue;
                        }
                    }
                }
                let frame_result = source
                    .as_mut()
                    .expect("fuente abierta")
                    .next_frame();
                match frame_result {
                    Ok(Some(frame)) => match frames_tx.try_send(frame) {
                        Ok(()) => {}
                        Err(std::sync::mpsc::TrySendError::Full(frame)) => {
                            // El codificador va ocupado: se descarta esta captura y
                            // se le devuelven los cambios a la fuente para que la
                            // próxima entrega los incluya (sin acumular latencia).
                            let dirty = frame.dirty_rects.clone();
                            drop(frame);
                            if let Some(src) = source.as_mut() {
                                src.recover_delivery(&dirty);
                            }
                        }
                        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return,
                    },
                    Ok(None) => {}
                    Err(CaptureError::Lost(reason)) => {
                        tracing::warn!("captura perdida ({reason}); reiniciando");
                        source = None;
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!("error de captura: {e}");
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
                let elapsed = start.elapsed();
                if elapsed < period {
                    std::thread::sleep(period - elapsed);
                }
            }
        });
    if let Err(e) = spawned {
        tracing::error!("no se pudo lanzar el hilo de captura: {e}");
    }
    (pipeline, monitor_select)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Rect;

    #[test]
    fn paquete_jpeg_con_region_se_traduce_a_video_patch() {
        let region = Rect {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        };
        let patch = EncodedPacket {
            width: 640,
            height: 360,
            timestamp_us: 9,
            keyframe: false,
            codec: VideoCodec::Jpeg,
            region: Some(region),
            data: vec![0xff, 0xd8, 0xff, 0xd9],
        };
        match packet_to_frame(patch) {
            ChannelFrame::VideoPatch {
                x,
                y,
                width,
                height,
                timestamp_us,
                jpeg,
            } => {
                assert_eq!((x, y, width, height), (10, 20, 30, 40));
                assert_eq!(timestamp_us, 9);
                assert_eq!(jpeg, vec![0xff, 0xd8, 0xff, 0xd9]);
            }
            other => panic!("se esperaba VideoPatch, llegó {other:?}"),
        }

        let full = EncodedPacket {
            width: 640,
            height: 360,
            timestamp_us: 10,
            keyframe: true,
            codec: VideoCodec::Jpeg,
            region: None,
            data: vec![0xff, 0xd8, 0xff, 0xd9],
        };
        match packet_to_frame(full) {
            ChannelFrame::Video {
                width,
                height,
                timestamp_us,
                ..
            } => {
                assert_eq!((width, height), (640, 360));
                assert_eq!(timestamp_us, 10);
            }
            other => panic!("se esperaba Video, llegó {other:?}"),
        }
    }

    fn test_session_keys() -> SessionKeys {
        let ce = Ephemeral::generate();
        let ae = Ephemeral::generate();
        let c_pub = ce.public_hex();
        let a_pub = ae.public_hex();
        ce.derive_keys(&a_pub, "s", "t", &c_pub, &a_pub)
            .expect("claves de prueba")
    }

    /// C.4: un servidor QUIC falso (sin las subclaves de sesión) no puede completar
    /// el `Confirm`; el agente rechaza el intento, cierra y emite `Closed` (y sigue
    /// por el relay en el bucle principal). El agente nunca manda su Confirm en claro.
    #[tokio::test]
    async fn quic_falso_no_completa_confirm_y_emite_closed() {
        let localhost: std::net::IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
        let listener = rd_net::direct::Listener::bind_on(localhost).unwrap();
        let addr = SocketAddr::new(localhost, listener.port());
        let keys = test_session_keys();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let (_plain_tx, task) = spawn_direct_agent(
            vec![DirectTarget { addr, turn: None }],
            keys.derive_subkeys("direct"),
            direct_aad("sesion-falsa"),
            ev_tx,
        );

        let fake = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("el agente no conectó al listener falso")
            .unwrap();
        // Primer mensaje del agente: su Confirm cifrado (no se puede leer en claro).
        let mut recv = fake.accept_recv().await.unwrap();
        let agent_ct = recv.recv().await.unwrap();
        assert_ne!(
            agent_ct,
            ChannelFrame::Confirm.encode(),
            "el Confirm no debe viajar en claro"
        );
        assert!(
            agent_ct.len() >= 17,
            "el Confirm cifrado debe incluir el tag de autenticación (len {})",
            agent_ct.len()
        );
        // El falso no conoce las subclaves: cualquier cosa que envíe será rechazada.
        let mut send = fake.open_send().await.unwrap();
        send.send(&[0x5A; 64]).await.unwrap();

        let ev = tokio::time::timeout(Duration::from_secs(3), ev_rx.recv())
            .await
            .expect("la tarea directa no terminó tras un Confirm inválido")
            .expect("canal de eventos cerrado");
        assert!(
            matches!(ev, DirectEvent::Closed),
            "se esperaba DirectEvent::Closed"
        );
        // El agente además cerró la conexión QUIC: el extremo falso lo observa.
        let closed = tokio::time::timeout(Duration::from_secs(3), recv.recv()).await;
        assert!(
            matches!(closed, Ok(Err(_))),
            "el agente debió cerrar la conexión con el extremo falso"
        );
        let _ = task.await;
    }

    /// Fase 5 (E.1): si el primer candidato no completa el `Confirm`, el agente
    /// sigue con el siguiente y solo emite `Ready` tras verificar el Confirm.
    #[tokio::test]
    async fn candidato_que_no_confirma_pasa_al_siguiente() {
        use rd_net::direct::Listener;
        let localhost: std::net::IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
        let first = Listener::bind_on(localhost).unwrap();
        let second = Listener::bind_on(localhost).unwrap();
        let addr1 = SocketAddr::new(localhost, first.port());
        let addr2 = SocketAddr::new(localhost, second.port());
        let keys = test_session_keys();
        let aad = direct_aad("multi-candidato");

        let fake1 = tokio::spawn(async move {
            let conn = tokio::time::timeout(Duration::from_secs(5), first.accept())
                .await
                .expect("el agente no probó el primer candidato")
                .unwrap();
            let mut recv = conn.accept_recv().await.unwrap();
            let _ = recv.recv().await.unwrap();
            let mut send = conn.open_send().await.unwrap();
            let _ = send.send(&[0x55; 48]).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let client_keys = keys.derive_subkeys("direct");
        let client_aad = aad.clone();
        let second_task = tokio::spawn(async move {
            let conn = tokio::time::timeout(Duration::from_secs(8), second.accept())
                .await
                .expect("el agente no probó el segundo candidato tras fallar el primero")
                .unwrap();
            let mut send = conn.open_send().await.unwrap();
            let mut channel = SecureChannel::new(&client_keys, Role::Client, &client_aad);
            let confirm = channel.seal(&ChannelFrame::Confirm.encode()).unwrap();
            send.send(&confirm).await.unwrap();
            let mut recv = conn.accept_recv().await.unwrap();
            let first_msg = recv.recv().await.unwrap();
            let plain = channel.open(&first_msg).unwrap();
            assert_eq!(ChannelFrame::decode(&plain).unwrap(), ChannelFrame::Confirm);
            tokio::time::sleep(Duration::from_millis(300)).await;
        });

        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let (plain_tx, task) = spawn_direct_agent(
            vec![
                DirectTarget { addr: addr1, turn: None },
                DirectTarget { addr: addr2, turn: None },
            ],
            keys.derive_subkeys("direct"),
            aad,
            ev_tx,
        );
        let ready = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match ev_rx.recv().await {
                    Some(DirectEvent::Ready) => return true,
                    Some(DirectEvent::Closed) | None => return false,
                    Some(_) => continue,
                }
            }
        })
        .await
        .expect("sin Ready ni Closed a tiempo");
        assert!(ready, "solo se cambia de ruta tras verificar el Confirm del segundo candidato");
        drop(plain_tx);
        task.abort();
        let _ = fake1.await;
        let _ = second_task.await;
    }

    /// C.3: al soltar `DirectState` (fin de sesión), su `Drop` aborta la tarea del
    /// canal directo y la conexión QUIC se cierra de inmediato, sin esperar timeouts.
    #[tokio::test]
    async fn soltar_direct_state_aborta_la_tarea_y_cierra_la_conexion() {
        let localhost: std::net::IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
        let listener = rd_net::direct::Listener::bind_on(localhost).unwrap();
        let addr = SocketAddr::new(localhost, listener.port());
        let keys = test_session_keys();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let (plain_tx, task) = spawn_direct_agent(
            vec![DirectTarget { addr, turn: None }],
            keys.derive_subkeys("direct"),
            direct_aad("sesion-cierre"),
            ev_tx,
        );
        let state = DirectState {
            plain_tx,
            events_rx: ev_rx,
            ready: false,
            task,
        };

        let fake = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("el agente no conectó")
            .unwrap();
        // El agente ya envió su Confirm cifrado y espera el del cliente.
        let mut recv = fake.accept_recv().await.unwrap();
        let agent_ct = recv.recv().await.unwrap();
        assert!(agent_ct.len() >= 17);

        drop(state);
        let res = tokio::time::timeout(Duration::from_secs(2), recv.recv())
            .await
            .expect("soltar DirectState no cerró el canal directo de inmediato");
        assert!(res.is_err(), "recv debe fallar al cerrarse la conexión");
    }
}
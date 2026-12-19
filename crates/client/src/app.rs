use std::{path::PathBuf, sync::OnceLock};

use eframe::egui::{self, Color32, ColorImage, Context, Rect, Sense, TextureHandle, TextureOptions};
use rd_crypto::{device_id_from_public_key, Identity};
use rd_proto::{InputEvent, MonitorInfo, MouseButton, Permissions};
use tokio::sync::mpsc as tokio_mpsc;

use crate::{
    decode::DecodeWorker,
    keys,
    net::{self, NetCommand, NetEvent},
    resilience::{CongestionDetector, ReconnectPolicy},
    store::{self, PairedAgent},
    textos,
};

const MAX_RECONNECT_ATTEMPTS: u32 = 5;
const ALTO_BOTON: f32 = 48.0;
const COLOR_BIEN: Color32 = Color32::from_rgb(120, 230, 150);
const COLOR_ATENCION: Color32 = Color32::from_rgb(255, 200, 100);
const COLOR_ERROR: Color32 = Color32::from_rgb(255, 130, 130);
const COLOR_TEXTO: Color32 = Color32::from_rgb(240, 240, 240);

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("no se pudo crear el runtime de tokio")
    })
}

enum Screen {
    Home,
    Pair,
    MyDevices,
    ChoosePermission,
    Connecting,
    InSession,
}

#[derive(Clone)]
enum Pending {
    Pairing { device_id: String },
    Session { agent: PairedAgent },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionState {
    Ready,
    Connecting,
    Connected,
    Offline,
}

impl ConnectionState {
    fn label(self) -> &'static str {
        match self {
            Self::Ready => textos::LISTO,
            Self::Connecting => textos::CONECTANDO,
            Self::Connected => textos::CONECTADO,
            Self::Offline => textos::SIN_CONEXION,
        }
    }

    fn color(self) -> Color32 {
        match self {
            Self::Ready | Self::Connected => COLOR_BIEN,
            Self::Connecting => COLOR_ATENCION,
            Self::Offline => COLOR_ERROR,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusTone {
    Info,
    Good,
    Attention,
    Error,
}

impl StatusTone {
    fn color(self) -> Color32 {
        match self {
            Self::Info => COLOR_TEXTO,
            Self::Good => COLOR_BIEN,
            Self::Attention => COLOR_ATENCION,
            Self::Error => COLOR_ERROR,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CalidadConexion {
    Comprobando,
    Buena,
    Regular,
    Mala,
}

impl CalidadConexion {
    fn label(self) -> &'static str {
        match self {
            Self::Comprobando => textos::CALIDAD_COMPROBANDO,
            Self::Buena => textos::CALIDAD_BUENA,
            Self::Regular => textos::CALIDAD_REGULAR,
            Self::Mala => textos::CALIDAD_MALA,
        }
    }

    fn color(self) -> Color32 {
        match self {
            Self::Comprobando => COLOR_TEXTO,
            Self::Buena => COLOR_BIEN,
            Self::Regular => COLOR_ATENCION,
            Self::Mala => COLOR_ERROR,
        }
    }
}

fn calidad_de_conexion(rtt_ms: Option<f32>, congestionada: bool) -> CalidadConexion {
    if congestionada {
        return CalidadConexion::Mala;
    }
    match rtt_ms {
        None => CalidadConexion::Comprobando,
        Some(ms) if ms <= 100.0 => CalidadConexion::Buena,
        Some(ms) if ms <= 250.0 => CalidadConexion::Regular,
        Some(_) => CalidadConexion::Mala,
    }
}

fn boton(ui: &mut egui::Ui, texto: &str, ancho: f32) -> egui::Response {
    ui.add_sized(
        [ancho, ALTO_BOTON],
        egui::Button::new(egui::RichText::new(texto).size(18.0)),
    )
}

pub struct ClientApp {
    server_url: String,
    identity: Identity,
    data_dir: PathBuf,
    agents: Vec<PairedAgent>,
    screen: Screen,
    conn_state: ConnectionState,
    pending: Option<Pending>,
    permission_agent: Option<PairedAgent>,
    events_tx: tokio_mpsc::UnboundedSender<NetEvent>,
    events_rx: tokio_mpsc::UnboundedReceiver<NetEvent>,
    net_cmds: Option<tokio_mpsc::UnboundedSender<NetCommand>>,
    status: String,
    status_tone: StatusTone,
    pair_device_id: String,
    pair_code: String,
    client_name: String,
    session_label: String,
    clipboard_enabled: bool,
    clipboard_allowed: bool,
    remote_cursor: Option<(u16, u16)>,
    monitors: Vec<MonitorInfo>,
    selected_monitor: u32,
    reconnect: ReconnectPolicy,
    reconnect_at: Option<std::time::Instant>,
    last_agent: Option<PairedAgent>,
    last_requested: Option<Permissions>,
    congestion: CongestionDetector,
    control_allowed: bool,
    direct_path: bool,
    rtt_ms: Option<f32>,
    stalled_seconds: Option<u64>,
    end_requested: bool,
    fullscreen_active: bool,
    /// Hilo de decodificación de vídeo (JPEG/H.264); la UI no decodifica.
    decode: Option<DecodeWorker>,
    texture: Option<TextureHandle>,
    frame_size: (u32, u32),
    last_mouse: Option<(u16, u16)>,
    prev_mods: (bool, bool, bool),
}

impl ClientApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let server_url = std::env::var("RD_SERVER_URL")
            .unwrap_or_else(|_| "ws://127.0.0.1:8080/ws".to_string());
        let data_dir = store::data_dir();
        let identity = match store::load_or_create_identity(&data_dir) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("no se pudo cargar la identidad del cliente: {e}");
                Identity::generate()
            }
        };
        let agents = store::load_agents(&data_dir);
        let (events_tx, events_rx) = tokio_mpsc::unbounded_channel();
        let mut visuals = egui::Visuals::dark();
        visuals.widgets.noninteractive.fg_stroke.color = COLOR_TEXTO;
        visuals.widgets.inactive.fg_stroke.color = COLOR_TEXTO;
        visuals.widgets.hovered.fg_stroke.color = Color32::WHITE;
        visuals.widgets.active.fg_stroke.color = Color32::WHITE;
        cc.egui_ctx.set_visuals(visuals);
        cc.egui_ctx.style_mut(|style| {
            style.text_styles.insert(
                egui::TextStyle::Small,
                egui::FontId::proportional(16.0),
            );
            style.text_styles.insert(
                egui::TextStyle::Body,
                egui::FontId::proportional(18.0),
            );
            style.text_styles.insert(
                egui::TextStyle::Button,
                egui::FontId::proportional(18.0),
            );
            style.text_styles.insert(
                egui::TextStyle::Heading,
                egui::FontId::proportional(26.0),
            );
            style.text_styles.insert(
                egui::TextStyle::Monospace,
                egui::FontId::monospace(16.0),
            );
            style.spacing.interact_size.y = 44.0;
        });
        Self {
            server_url,
            identity,
            data_dir,
            agents,
            screen: Screen::Home,
            conn_state: ConnectionState::Ready,
            pending: None,
            permission_agent: None,
            events_tx,
            events_rx,
            net_cmds: None,
            status: textos::ANUNCIO_INICIAL.to_string(),
            status_tone: StatusTone::Info,
            pair_device_id: String::new(),
            pair_code: String::new(),
            client_name: std::env::var("USERNAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| textos::NOMBRE_POR_DEFECTO.into()),
            session_label: String::new(),
            clipboard_enabled: false,
            clipboard_allowed: false,
            remote_cursor: None,
            monitors: Vec::new(),
            selected_monitor: 0,
            reconnect: ReconnectPolicy::new(
                MAX_RECONNECT_ATTEMPTS,
                std::time::Duration::from_secs(1),
                std::time::Duration::from_secs(8),
            ),
            reconnect_at: None,
            last_agent: None,
            last_requested: None,
            congestion: CongestionDetector::default(),
            control_allowed: false,
            direct_path: false,
            rtt_ms: None,
            stalled_seconds: None,
            end_requested: false,
            fullscreen_active: false,
            decode: None,
            texture: None,
            frame_size: (0, 0),
            last_mouse: None,
            prev_mods: (false, false, false),
        }
    }

    fn set_status(&mut self, text: &str, tone: StatusTone) {
        self.status = text.to_string();
        self.status_tone = tone;
    }

    fn friendly_name_for(&self, device_id: &str) -> String {
        match self.agents.iter().position(|a| a.device_id == device_id) {
            Some(index) => textos::equipo_numero(index + 1),
            None => textos::EQUIPO_REMOTO.to_string(),
        }
    }

    fn quality(&self) -> CalidadConexion {
        calidad_de_conexion(self.rtt_ms, self.congestion.is_congested())
    }

    fn start_pairing(&mut self, ctx: &Context) {
        let device_id = self.pair_device_id.trim().to_lowercase();
        let code = self.pair_code.trim().to_string();
        if device_id.is_empty() || code.is_empty() {
            self.set_status(textos::FALTA_NUMERO_O_CODIGO, StatusTone::Error);
            return;
        }
        self.pending = Some(Pending::Pairing {
            device_id: device_id.clone(),
        });
        self.screen = Screen::Connecting;
        self.conn_state = ConnectionState::Connecting;
        self.end_requested = false;
        self.stalled_seconds = None;
        self.set_status(textos::CONECTANDO_POR_PRIMERA_VEZ, StatusTone::Attention);
        let server_url = self.server_url.clone();
        let identity = self.identity.clone();
        let name = self.clean_client_name();
        let tx = self.events_tx.clone();
        runtime().spawn(async move {
            net::pair(server_url, identity, device_id, code, name, tx).await;
        });
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
    }

    fn start_session(&mut self, ctx: &Context, agent: PairedAgent, requested: Permissions) {
        let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
        self.net_cmds = Some(cmd_tx);
        self.last_agent = Some(agent.clone());
        self.last_requested = Some(requested);
        self.reconnect_at = None;
        self.congestion.reset();
        self.pending = Some(Pending::Session {
            agent: agent.clone(),
        });
        self.screen = Screen::Connecting;
        self.conn_state = ConnectionState::Connecting;
        self.end_requested = false;
        self.stalled_seconds = None;
        self.set_status(textos::PIDIENDO_PERMISO, StatusTone::Attention);
        self.texture = None;
        self.frame_size = (0, 0);
        self.last_mouse = None;
        self.prev_mods = (false, false, false);
        self.direct_path = false;
        self.rtt_ms = None;
        self.clipboard_allowed = false;
        self.remote_cursor = None;
        self.monitors.clear();
        self.selected_monitor = 0;
        self.decode = None;
        let server_url = self.server_url.clone();
        let identity = self.identity.clone();
        let name = self.clean_client_name();
        let tx = self.events_tx.clone();
        let ctx2 = ctx.clone();
        runtime().spawn(async move {
            net::run_session(server_url, identity, agent, name, requested, tx, cmd_rx, ctx2).await;
        });
    }

    fn cancel_pending(&mut self) {
        let was_pairing = matches!(self.pending, Some(Pending::Pairing { .. }));
        let was_session = matches!(self.pending, Some(Pending::Session { .. }));
        if was_session {
            self.net_cmds = None;
        }
        self.reconnect_at = None;
        self.reconnect.reset();
        self.last_agent = None;
        self.last_requested = None;
        self.congestion.reset();
        self.decode = None;
        self.stalled_seconds = None;
        self.pending = None;
        self.end_requested = false;
        self.conn_state = ConnectionState::Ready;
        self.screen = if was_pairing {
            Screen::Pair
        } else if was_session {
            Screen::MyDevices
        } else {
            Screen::Home
        };
        self.set_status(textos::CANCELADO, StatusTone::Info);
    }

    fn request_end(&mut self) {
        self.end_requested = true;
        self.set_status(textos::TERMINANDO_CONEXION, StatusTone::Attention);
        if let Some(cmds) = &self.net_cmds {
            let _ = cmds.send(NetCommand::EndSession);
        }
    }

    fn clean_client_name(&self) -> String {
        let trimmed = self.client_name.trim();
        if trimmed.is_empty() {
            textos::NOMBRE_POR_DEFECTO.into()
        } else {
            trimmed.chars().take(64).collect()
        }
    }

    fn remove_agent(&mut self, agent: &PairedAgent) {
        // Eliminar un agente local no revoca nada en el host: solo olvida la clave fijada.
        let nombre = self.friendly_name_for(&agent.device_id);
        match store::remove_agent(&self.data_dir, &agent.device_id) {
            Ok(agents) => {
                self.agents = agents;
                self.set_status(
                    &textos::equipo_quitado(&nombre),
                    StatusTone::Attention,
                );
            }
            Err(e) => {
                eprintln!("no se pudo quitar el equipo: {e}");
                self.set_status(textos::ERROR_QUITAR_EQUIPO, StatusTone::Error);
            }
        }
    }

    fn drain_events(&mut self, ctx: &Context) {
        while let Ok(event) = self.events_rx.try_recv() {
            match event {
                NetEvent::PairOutcome {
                    accepted,
                    device_id,
                    agent_public_key,
                    reason,
                } => {
                    let Some(Pending::Pairing {
                        device_id: pending_id,
                    }) = self.pending.clone()
                    else {
                        continue;
                    };
                    if pending_id != device_id {
                        continue;
                    }
                    self.pending = None;
                    if accepted {
                        if device_id_from_public_key(&agent_public_key).as_deref()
                            != Some(device_id.as_str())
                        {
                            self.screen = Screen::Pair;
                            self.conn_state = ConnectionState::Offline;
                            self.set_status(textos::IDENTIDAD_NO_COINCIDE, StatusTone::Error);
                        } else {
                            let agent = PairedAgent {
                                device_id: device_id.clone(),
                                public_key: agent_public_key,
                                name: textos::equipo_numero(self.agents.len() + 1),
                                paired_at_unix: store::now_unix(),
                                host: String::new(),
                            };
                            match store::upsert_agent(&self.data_dir, agent.clone()) {
                                Ok(agents) => {
                                    self.agents = agents;
                                    self.pair_device_id.clear();
                                    self.pair_code.clear();
                                    self.permission_agent = Some(agent);
                                    self.conn_state = ConnectionState::Ready;
                                    self.screen = Screen::ChoosePermission;
                                    self.set_status(textos::EQUIPO_ANADIDO, StatusTone::Good);
                                }
                                Err(e) => {
                                    eprintln!("no se pudo guardar el equipo: {e}");
                                    self.screen = Screen::Pair;
                                    self.conn_state = ConnectionState::Offline;
                                    self.set_status(
                                        textos::ERROR_GUARDAR_EQUIPO,
                                        StatusTone::Error,
                                    );
                                }
                            }
                        }
                    } else {
                        let reason =
                            reason.unwrap_or_else(|| textos::RECHAZO_POR_DEFECTO.into());
                        self.screen = Screen::Pair;
                        self.conn_state = ConnectionState::Offline;
                        self.set_status(&textos::con_ayuda(&reason), StatusTone::Error);
                    }
                }
                NetEvent::SessionActive { permissions } => {
                    if let Some(Pending::Session { agent }) = self.pending.take() {
                        self.session_label = self.friendly_name_for(&agent.device_id);
                        self.control_allowed = permissions.control;
                        self.clipboard_allowed = permissions.clipboard;
                        self.remote_cursor = None;
                        self.monitors.clear();
                        self.selected_monitor = 0;
                        self.reconnect.reset();
                        self.reconnect_at = None;
                        self.congestion.reset();
                        self.stalled_seconds = None;
                        self.end_requested = false;
                        self.conn_state = ConnectionState::Connected;
                        self.screen = Screen::InSession;
                        self.last_mouse = None;
                        self.prev_mods = (false, false, false);
                        self.direct_path = false;
                        self.rtt_ms = None;
                        // La decodificación ocurre en su propio hilo: la UI solo
                        // entrega fotogramas y sube el último RGBA a textura.
                        self.decode = Some(DecodeWorker::spawn(ctx.clone()));
                        self.set_status(textos::CONECTADO_OK, StatusTone::Good);
                    }
                }
                NetEvent::Frame { data, direct } => {
                    // Durante un cambio de camino se descartan los fotogramas del camino
                    // anterior para no mezclar imágenes ni latencias.
                    if direct == self.direct_path {
                        if self.stalled_seconds.take().is_some() {
                            self.set_status(textos::IMAGEN_RECUPERADA, StatusTone::Good);
                        }
                        if let Some(worker) = &self.decode {
                            worker.submit(data);
                        }
                    }
                }
                NetEvent::Transport { direct } => {
                    if matches!(self.screen, Screen::InSession) && self.direct_path != direct {
                        self.direct_path = direct;
                        // La ruta cambió: se invalida el estado del decodificador y se
                        // pide un fotograma autocontenido (el agente también lo fuerza).
                        if let Some(worker) = &self.decode {
                            worker.mark_discontinuity();
                        }
                        if direct {
                            self.set_status(
                                textos::CONEXION_RAPIDA_ACTIVADA,
                                StatusTone::Good,
                            );
                        } else {
                            self.set_status(
                                textos::CONEXION_INTERNET_ACTIVADA,
                                StatusTone::Attention,
                            );
                        }
                    }
                }
                NetEvent::Rtt { ms } => {
                    self.rtt_ms = Some(ms);
                    if let Some(congested) = self.congestion.observe_rtt(ms) {
                        if congested {
                            self.set_status(textos::CONEXION_LENTA, StatusTone::Attention);
                        } else if self.status == textos::CONEXION_LENTA {
                            self.set_status(textos::CONEXION_ESTABLE, StatusTone::Good);
                        }
                    }
                }
                NetEvent::ClipboardText { text } => {
                    if matches!(self.screen, Screen::InSession) {
                        ctx.copy_text(text);
                        self.set_status(textos::TEXTO_RECIBIDO, StatusTone::Good);
                    }
                }
                NetEvent::Cursor { x, y, visible } => {
                    if matches!(self.screen, Screen::InSession) {
                        self.remote_cursor = if visible { Some((x, y)) } else { None };
                    }
                }
                NetEvent::Monitors { monitors } => {
                    if matches!(self.screen, Screen::InSession) {
                        self.monitors = monitors;
                        self.selected_monitor = 0;
                    }
                }
                NetEvent::Stalled { seconds } => {
                    if matches!(self.screen, Screen::InSession) {
                        self.stalled_seconds = Some(seconds);
                        self.set_status(textos::NO_LLEGA_IMAGEN, StatusTone::Attention);
                    }
                }
                NetEvent::FalloConexion { .. } => {}
                NetEvent::Closed { reason, retryable } => {
                    if matches!(self.pending, Some(Pending::Pairing { .. })) {
                        continue;
                    }
                    let was_involved =
                        self.pending.is_some() || matches!(self.screen, Screen::InSession);
                    if was_involved {
                        if retryable && self.last_agent.is_some() && self.last_requested.is_some() {
                            if let Some(delay) = self.reconnect.next_delay() {
                                self.texture = None;
                                self.frame_size = (0, 0);
                                self.net_cmds = None;
                                self.direct_path = false;
                                self.rtt_ms = None;
                                self.clipboard_allowed = false;
                                self.remote_cursor = None;
                                self.monitors.clear();
                                self.selected_monitor = 0;
                                self.congestion.reset();
                                self.control_allowed = false;
                                self.stalled_seconds = None;
                                self.decode = None;
                                self.reconnect_at = Some(std::time::Instant::now() + delay);
                                self.screen = Screen::Connecting;
                                self.conn_state = ConnectionState::Offline;
                                if let Some(agent) = self.last_agent.clone() {
                                    self.pending = Some(Pending::Session { agent });
                                }
                                let attempt = self.reconnect.attempts();
                                self.set_status(
                                    &textos::reconectando_en(
                                        delay.as_secs().max(1),
                                        attempt,
                                        MAX_RECONNECT_ATTEMPTS,
                                    ),
                                    StatusTone::Attention,
                                );
                                while self.events_rx.try_recv().is_ok() {}
                                return;
                            }
                        }
                        let was_user_end = self.end_requested;
                        self.pending = None;
                        self.texture = None;
                        self.frame_size = (0, 0);
                        self.net_cmds = None;
                        self.direct_path = false;
                        self.rtt_ms = None;
                        self.clipboard_allowed = false;
                        self.remote_cursor = None;
                        self.monitors.clear();
                        self.selected_monitor = 0;
                        self.reconnect_at = None;
                        self.reconnect.reset();
                        self.last_agent = None;
                        self.last_requested = None;
                        self.permission_agent = None;
                        self.congestion.reset();
                        self.control_allowed = false;
                        self.stalled_seconds = None;
                        self.decode = None;
                        self.end_requested = false;
                        self.screen = if self.agents.is_empty() {
                            Screen::Home
                        } else {
                            Screen::MyDevices
                        };
                        if was_user_end {
                            self.conn_state = ConnectionState::Ready;
                            self.set_status(textos::HAS_TERMINADO, StatusTone::Good);
                        } else if !retryable {
                            self.conn_state = ConnectionState::Offline;
                            self.set_status(
                                &textos::con_ayuda(&reason),
                                StatusTone::Error,
                            );
                        } else {
                            self.conn_state = ConnectionState::Offline;
                            self.set_status(
                                textos::NO_SE_PUDO_RECONECTAR,
                                StatusTone::Error,
                            );
                        }
                        while self.events_rx.try_recv().is_ok() {}
                        return;
                    }
                }
            }
        }

        // La UI solo sube a textura el último fotograma ya decodificado por el
        // hilo trabajador; si llega más rápido que el refresco de pantalla, los
        // intermedios se sustituyen sin decodificar en el hilo de interfaz.
        let (latest_frame, requested_keyframe) = if let Some(worker) = &self.decode {
            (worker.take_latest(), worker.take_keyframe_request())
        } else {
            (None, false)
        };
        if let Some(frame) = latest_frame {
            self.show_rgba_frame(ctx, frame.width, frame.height, &frame.rgba);
        }
        if requested_keyframe {
            if let Some(cmds) = &self.net_cmds {
                let _ = cmds.send(NetCommand::RequestKeyframe);
            }
        }
    }

    /// Sube un fotograma RGBA a la textura visible y actualiza el tamaño del vídeo.
    fn show_rgba_frame(&mut self, ctx: &Context, width: u32, height: u32, rgba: &[u8]) {
        if width == 0 || height == 0 || rgba.len() != width as usize * height as usize * 4 {
            return;
        }
        let color = ColorImage::from_rgba_unmultiplied([width as usize, height as usize], rgba);
        if let Some(texture) = &mut self.texture {
            texture.set(color, TextureOptions::LINEAR);
        } else {
            self.texture =
                Some(ctx.load_texture("remote-frame", color, TextureOptions::LINEAR));
        }
        self.frame_size = (width, height);
    }

    fn ui_home(&mut self, ui: &mut egui::Ui, _ctx: &Context) {
        ui.add_space(36.0);
        ui.vertical_centered(|ui| {
            ui.label(
                egui::RichText::new(textos::INICIO_PREGUNTA)
                    .size(30.0)
                    .strong(),
            );
            ui.label(egui::RichText::new(textos::INICIO_EXPLICACION).size(18.0));
            ui.add_space(28.0);
            if boton(ui, textos::CONECTAR_A_OTRO_EQUIPO, 380.0).clicked() {
                self.screen = Screen::Pair;
                self.conn_state = ConnectionState::Ready;
                self.set_status(textos::PRIMERA_VEZ_AYUDA, StatusTone::Info);
            }
            ui.add_space(14.0);
            if boton(ui, textos::MIS_EQUIPOS, 380.0).clicked() {
                self.screen = Screen::MyDevices;
                self.conn_state = ConnectionState::Ready;
                self.set_status(textos::INICIO_EXPLICACION, StatusTone::Info);
            }
        });
        ui.add_space(32.0);
        ui.horizontal(|ui| {
            ui.add_space(32.0);
            ui.vertical(|ui| self.ui_avanzado(ui));
        });
    }

    fn ui_avanzado(&self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new(textos::OPCIONES_AVANZADAS)
            .default_open(false)
            .show(ui, |ui| {
                ui.label(format!(
                    "{}: {}",
                    textos::SERVIDOR_ETIQUETA,
                    self.server_url
                ));
                ui.label(textos::CERTIFICADOS_INFO);
                ui.label(format!(
                    "{}: {}",
                    textos::MI_NUMERO_ETIQUETA,
                    self.identity.device_id()
                ));
                ui.label(textos::OPCIONES_AVANZADAS_AYUDA);
            });
    }

    fn ui_pair(&mut self, ui: &mut egui::Ui, ctx: &Context) {
        ui.add_space(18.0);
        ui.vertical_centered(|ui| {
            ui.label(
                egui::RichText::new(textos::PRIMERA_VEZ_TITULO)
                    .size(26.0)
                    .strong(),
            );
            ui.label(egui::RichText::new(textos::PRIMERA_VEZ_EXPLICACION).size(17.0));
            ui.add_space(18.0);
            ui.label(
                egui::RichText::new(textos::NUMERO_CAMPO)
                    .size(18.0)
                    .strong(),
            );
            ui.add_sized(
                [440.0, ALTO_BOTON],
                egui::TextEdit::singleline(&mut self.pair_device_id)
                    .hint_text(textos::NUMERO_PISTA),
            );
            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(textos::CODIGO_CAMPO)
                    .size(18.0)
                    .strong(),
            );
            ui.add_sized(
                [440.0, ALTO_BOTON],
                egui::TextEdit::singleline(&mut self.pair_code).hint_text(textos::CODIGO_PISTA),
            );
            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(textos::TU_NOMBRE_CAMPO)
                    .size(18.0)
                    .strong(),
            );
            ui.add_sized(
                [440.0, ALTO_BOTON],
                egui::TextEdit::singleline(&mut self.client_name),
            );
            ui.add_space(18.0);
            if boton(ui, textos::CONECTAR_POR_PRIMERA_VEZ, 380.0).clicked() {
                self.start_pairing(ctx);
            }
            ui.add_space(10.0);
            if boton(ui, textos::VOLVER, 220.0).clicked() {
                self.screen = Screen::Home;
                self.conn_state = ConnectionState::Ready;
                self.set_status(textos::ANUNCIO_INICIAL, StatusTone::Info);
            }
        });
        ui.add_space(20.0);
        ui.horizontal(|ui| {
            ui.add_space(32.0);
            ui.vertical(|ui| self.ui_avanzado(ui));
        });
    }

    fn ui_my_devices(&mut self, ui: &mut egui::Ui) {
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if boton(ui, textos::VOLVER, 140.0).clicked() {
                self.screen = Screen::Home;
                self.conn_state = ConnectionState::Ready;
                self.set_status(textos::ANUNCIO_INICIAL, StatusTone::Info);
            }
            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(textos::MIS_EQUIPOS)
                    .size(26.0)
                    .strong(),
            );
        });
        ui.add_space(12.0);
        let agents = self.agents.clone();
        if agents.is_empty() {
            ui.label(egui::RichText::new(textos::SIN_EQUIPOS).size(18.0));
            ui.add_space(12.0);
            if boton(ui, textos::CONECTAR_A_OTRO_EQUIPO, 380.0).clicked() {
                self.screen = Screen::Pair;
                self.conn_state = ConnectionState::Ready;
                self.set_status(textos::PRIMERA_VEZ_AYUDA, StatusTone::Info);
            }
        }
        for agent in &agents {
            let nombre = self.friendly_name_for(&agent.device_id);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_min_width(680.0);
                    ui.set_max_width(760.0);
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(&nombre).size(24.0).strong());
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if boton(ui, textos::QUITAR, 120.0).clicked() {
                                    self.remove_agent(agent);
                                }
                                if boton(ui, textos::CONECTAR, 150.0).clicked() {
                                    self.permission_agent = Some(agent.clone());
                                    self.screen = Screen::ChoosePermission;
                                    self.conn_state = ConnectionState::Ready;
                                    self.set_status(
                                        textos::ELIGE_PERMISO_AYUDA,
                                        StatusTone::Info,
                                    );
                                }
                            },
                        );
                    });
                    egui::CollapsingHeader::new(textos::DETALLES)
                        .id_salt(format!("detalles-{}", agent.device_id))
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.label(format!(
                                "{}: {}",
                                textos::NUMERO_EQUIPO_DETALLE,
                                agent.device_id
                            ));
                            ui.label(textos::ANADIDO_DETALLE);
                        });
                });
            });
        }
        ui.add_space(18.0);
        ui.label(egui::RichText::new(textos::QUITAR_EXPLICACION).size(16.0));
    }

    fn ui_choose_permission(&mut self, ui: &mut egui::Ui, ctx: &Context) {
        let Some(agent) = self.permission_agent.clone() else {
            self.screen = Screen::MyDevices;
            return;
        };
        let nombre = self.friendly_name_for(&agent.device_id);
        ui.add_space(24.0);
        ui.vertical_centered(|ui| {
            ui.label(
                egui::RichText::new(textos::ELIGE_PERMISO_PREGUNTA)
                    .size(28.0)
                    .strong(),
            );
            ui.label(egui::RichText::new(&nombre).size(20.0).strong());
            ui.add_space(22.0);
            if boton(ui, textos::SOLO_MIRAR, 420.0).clicked() {
                let mut requested = Permissions::view_only();
                requested.clipboard = self.clipboard_enabled;
                self.reconnect.reset();
                self.start_session(ctx, agent.clone(), requested);
            }
            ui.label(
                egui::RichText::new(textos::SOLO_MIRAR_EXPLICACION).size(16.5),
            );
            ui.add_space(18.0);
            if boton(ui, textos::MIRAR_Y_CONTROLAR, 420.0).clicked() {
                let mut requested = Permissions::view_and_control();
                requested.clipboard = self.clipboard_enabled;
                self.reconnect.reset();
                self.start_session(ctx, agent.clone(), requested);
            }
            ui.label(
                egui::RichText::new(textos::MIRAR_Y_CONTROLAR_EXPLICACION).size(16.5),
            );
            ui.add_space(18.0);
            ui.checkbox(
                &mut self.clipboard_enabled,
                egui::RichText::new(textos::COMPARTIR_TEXTO).size(17.0),
            );
            ui.add_space(18.0);
            if boton(ui, textos::VOLVER, 220.0).clicked() {
                self.screen = Screen::MyDevices;
                self.permission_agent = None;
                self.conn_state = ConnectionState::Ready;
                self.set_status(textos::ANUNCIO_INICIAL, StatusTone::Info);
            }
        });
    }

    fn ui_connecting(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(80.0);
            ui.spinner();
            ui.add_space(16.0);
            if let Some(at) = self.reconnect_at {
                let restante = at.saturating_duration_since(std::time::Instant::now());
                let segundos = restante.as_secs() + u64::from(restante.subsec_nanos() > 0);
                ui.label(
                    egui::RichText::new(textos::SIN_CONEXION)
                        .size(26.0)
                        .strong()
                        .color(COLOR_ERROR),
                );
                ui.label(
                    egui::RichText::new(textos::reconectando_en(
                        segundos,
                        self.reconnect.attempts(),
                        MAX_RECONNECT_ATTEMPTS,
                    ))
                    .size(19.0)
                    .color(COLOR_ATENCION),
                );
                ui.label(egui::RichText::new(textos::RECONEXION_AVISO).size(16.0));
            } else {
                ui.label(
                    egui::RichText::new(textos::PIDE_QUE_ACEPTE)
                        .size(26.0)
                        .strong(),
                );
                let detalle = match &self.pending {
                    Some(Pending::Pairing { .. }) => textos::ESPERANDO_PRIMERA_VEZ,
                    _ => textos::ESPERANDO_SESION,
                };
                ui.label(egui::RichText::new(detalle).size(17.0));
            }
            ui.add_space(20.0);
            if boton(ui, textos::CANCELAR, 220.0).clicked() {
                self.cancel_pending();
            }
        });
    }

    fn ui_session(&mut self, ui: &mut egui::Ui, ctx: &Context) {
        let avail = ui.available_size();
        let (rect, _response) = ui.allocate_exact_size(avail, Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, Color32::BLACK);
        let image_rect = if let Some(texture) = &self.texture {
            let (fw, fh) = self.frame_size;
            if fw == 0 || fh == 0 {
                None
            } else {
                let scale = (rect.width() / fw as f32).min(rect.height() / fh as f32);
                let size = egui::vec2(fw as f32 * scale, fh as f32 * scale);
                let image_rect = Rect::from_center_size(rect.center(), size);
                painter.image(
                    texture.id(),
                    image_rect,
                    Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                    Color32::WHITE,
                );
                Some(image_rect)
            }
        } else {
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                textos::ESPERANDO_IMAGEN,
                egui::FontId::proportional(18.0),
                COLOR_TEXTO,
            );
            None
        };
        let remote_cursor = self.remote_cursor;
        if let Some(image_rect) = image_rect {
            if self.stalled_seconds.is_none() {
                self.handle_remote_input(ctx, image_rect);
            }
            if let Some((cx, cy)) = remote_cursor {
                let pos = egui::pos2(
                    image_rect.left() + f32::from(cx) / 65535.0 * image_rect.width(),
                    image_rect.top() + f32::from(cy) / 65535.0 * image_rect.height(),
                );
                painter.circle_filled(pos, 5.0, Color32::from_rgb(255, 220, 0));
                painter.circle_stroke(
                    pos,
                    6.0,
                    egui::Stroke::new(1.5_f32, Color32::from_rgb(20, 20, 20)),
                );
            }
        }
        if let Some(seconds) = self.stalled_seconds {
            let mut reintentar = false;
            egui::Area::new(egui::Id::new("aviso_sin_imagen"))
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style())
                        .fill(Color32::from_rgb(48, 38, 16))
                        .show(ui, |ui| {
                            ui.set_max_width(480.0);
                            ui.label(
                                egui::RichText::new(textos::NO_LLEGA_IMAGEN)
                                    .size(22.0)
                                    .strong()
                                    .color(COLOR_ATENCION),
                            );
                            ui.label(
                                egui::RichText::new(textos::sin_imagen_hace(seconds))
                                    .size(17.0),
                            );
                            ui.add_space(10.0);
                            if boton(ui, textos::REINTENTAR, 220.0).clicked() {
                                reintentar = true;
                            }
                        });
                });
            if reintentar {
                if let Some(cmds) = &self.net_cmds {
                    let _ = cmds.send(NetCommand::RequestKeyframe);
                }
                self.set_status(textos::REINTENTANDO_IMAGEN, StatusTone::Attention);
            }
        }
    }

    /// Ctrl+V (evento Paste de egui) durante una sesión con permiso de
    /// portapapeles envía el texto local al host.
    fn handle_clipboard_paste(&mut self, ctx: &Context) {
        if !matches!(self.screen, Screen::InSession) || !self.clipboard_allowed {
            return;
        }
        let pasted: Vec<String> = ctx.input(|i| {
            i.events
                .iter()
                .filter_map(|e| match e {
                    egui::Event::Paste(text)
                        if !text.is_empty()
                            && text.len() <= rd_proto::MAX_CLIPBOARD_BYTES =>
                    {
                        Some(text.clone())
                    }
                    _ => None,
                })
                .collect()
        });
        if pasted.is_empty() {
            return;
        }
        let Some(cmds) = &self.net_cmds else {
            return;
        };
        let mut sent = false;
        for text in pasted {
            if cmds.send(NetCommand::ClipboardText(text)).is_ok() {
                sent = true;
            }
        }
        if sent {
            self.set_status(textos::TEXTO_ENVIADO, StatusTone::Good);
        }
    }

    fn handle_remote_input(&mut self, ctx: &Context, image_rect: Rect) {
        if !self.control_allowed || image_rect.width() <= 0.0 || image_rect.height() <= 0.0 {
            return;
        }
        let events = ctx.input(|i| i.events.clone());
        let (scroll_delta, hover_pos, modifiers, any_down, interact_pos) = ctx.input(|i| {
            (
                i.smooth_scroll_delta,
                i.pointer.hover_pos(),
                i.modifiers,
                i.pointer.any_down(),
                i.pointer.interact_pos(),
            )
        });

        let mut out: Vec<InputEvent> = Vec::new();

        // Modificadores (Mayús, Ctrl, Alt) sintetizados como pulsaciones de tecla.
        let mods = (modifiers.shift, modifiers.ctrl, modifiers.alt);
        if mods != self.prev_mods {
            let before = [self.prev_mods.0, self.prev_mods.1, self.prev_mods.2];
            let after = [mods.0, mods.1, mods.2];
            for i in 0..3 {
                if before[i] != after[i] {
                    out.push(InputEvent::Key {
                        scan_code: keys::MODIFIER_SCAN_CODES[i],
                        extended: false,
                        pressed: after[i],
                    });
                }
            }
            self.prev_mods = mods;
        }

        // Movimiento del ratón.
        let pointer_pos = hover_pos.or(if any_down { interact_pos } else { None });
        if let Some(pos) = pointer_pos {
            if image_rect.contains(pos) || any_down {
                let nx = ((pos.x - image_rect.left()) / image_rect.width()).clamp(0.0, 1.0);
                let ny = ((pos.y - image_rect.top()) / image_rect.height()).clamp(0.0, 1.0);
                let norm = (
                    (nx * 65535.0).round() as u16,
                    (ny * 65535.0).round() as u16,
                );
                if self.last_mouse != Some(norm) {
                    self.last_mouse = Some(norm);
                    out.push(InputEvent::MouseMove {
                        x: norm.0,
                        y: norm.1,
                    });
                }
            }
        }

        // Botones y teclas.
        for event in &events {
            match event {
                egui::Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    ..
                } if image_rect.contains(*pos) => {
                    let button = match button {
                        egui::PointerButton::Primary => MouseButton::Left,
                        egui::PointerButton::Secondary => MouseButton::Right,
                        egui::PointerButton::Middle => MouseButton::Middle,
                        egui::PointerButton::Extra1 => MouseButton::X1,
                        egui::PointerButton::Extra2 => MouseButton::X2,
                    };
                    out.push(InputEvent::MouseButton {
                        button,
                        pressed: *pressed,
                    });
                }
                egui::Event::Key {
                    key,
                    pressed,
                    repeat: false,
                    ..
                } => {
                    if let Some((scan_code, extended)) = keys::scan_code(*key) {
                        out.push(InputEvent::Key {
                            scan_code,
                            extended,
                            pressed: *pressed,
                        });
                    }
                }
                _ => {}
            }
        }

        // Rueda del ratón: un "clic" de rueda equivale a 120 unidades en Windows.
        if let Some(pos) = hover_pos {
            if image_rect.contains(pos) && scroll_delta != egui::Vec2::ZERO {
                let dx = if scroll_delta.x.abs() > 10.0 {
                    (scroll_delta.x.signum() * 120.0) as i16
                } else {
                    0
                };
                let dy = if scroll_delta.y.abs() > 10.0 {
                    (scroll_delta.y.signum() * 120.0) as i16
                } else {
                    0
                };
                if dx != 0 || dy != 0 {
                    out.push(InputEvent::Wheel {
                        delta_x: dx,
                        delta_y: dy,
                    });
                }
            }
        }

        if let Some(cmds) = &self.net_cmds {
            for event in out {
                let _ = cmds.send(NetCommand::Input(event));
            }
        }
    }
}

impl eframe::App for ClientApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        if let Some(at) = self.reconnect_at {
            let ahora = std::time::Instant::now();
            if ahora >= at {
                self.reconnect_at = None;
                if let (Some(agent), Some(requested)) =
                    (self.last_agent.clone(), self.last_requested)
                {
                    self.start_session(ctx, agent, requested);
                }
            } else {
                let restante = at.saturating_duration_since(ahora);
                let segundos = restante.as_secs() + u64::from(restante.subsec_nanos() > 0);
                self.conn_state = ConnectionState::Offline;
                self.set_status(
                    &textos::reconectando_en(
                        segundos,
                        self.reconnect.attempts(),
                        MAX_RECONNECT_ATTEMPTS,
                    ),
                    StatusTone::Attention,
                );
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
            }
        }
        self.drain_events(ctx);

        let en_sesion = matches!(self.screen, Screen::InSession);
        if en_sesion != self.fullscreen_active {
            self.fullscreen_active = en_sesion;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(en_sesion));
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if matches!(self.screen, Screen::InSession) {
                    ui.label(
                        egui::RichText::new(&self.session_label)
                            .size(21.0)
                            .strong(),
                    );
                    ui.separator();
                    ui.label(
                        egui::RichText::new(format!(
                            "{}: {}",
                            textos::ESTADO,
                            self.conn_state.label()
                        ))
                        .size(18.0)
                        .strong()
                        .color(self.conn_state.color()),
                    );
                    if !self.control_allowed {
                        ui.separator();
                        ui.label(
                            egui::RichText::new(textos::SOLO_MIRAR_INDICADOR).size(17.0),
                        );
                    }
                    if self.monitors.len() > 1 {
                        ui.separator();
                        ui.label(textos::PANTALLA_ETIQUETA);
                        let mut selected = self.selected_monitor as usize;
                        egui::ComboBox::from_id_salt("monitor-select")
                            .selected_text(textos::pantalla_numero(selected + 1))
                            .show_ui(ui, |ui| {
                                for (i, m) in self.monitors.iter().enumerate() {
                                    ui.selectable_value(
                                        &mut selected,
                                        i,
                                        textos::pantalla_detalle(i + 1, m.width, m.height),
                                    );
                                }
                            });
                        if selected != self.selected_monitor as usize {
                            self.selected_monitor = selected as u32;
                            if let Some(cmds) = &self.net_cmds {
                                let _ = cmds.send(NetCommand::SelectMonitor(selected as u32));
                            }
                        }
                    }
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if boton(ui, textos::TERMINAR, 170.0).clicked() {
                                self.request_end();
                            }
                        },
                    );
                } else {
                    ui.heading(textos::APP_TITLE);
                    ui.separator();
                    ui.label(
                        egui::RichText::new(format!(
                            "{}: {}",
                            textos::ESTADO,
                            self.conn_state.label()
                        ))
                        .size(18.0)
                        .strong()
                        .color(self.conn_state.color()),
                    );
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if boton(ui, textos::CERRAR, 120.0).clicked() {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        },
                    );
                }
            });
            ui.add_space(4.0);
        });

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.add_space(2.0);
            let texto_estado = if self.status.is_empty() {
                textos::SIN_NOVEDAD
            } else {
                self.status.as_str()
            };
            ui.label(
                egui::RichText::new(texto_estado)
                    .size(17.0)
                    .color(self.status_tone.color()),
            );
            if matches!(self.screen, Screen::InSession) {
                ui.horizontal_wrapped(|ui| {
                    let calidad = self.quality();
                    ui.label(
                        egui::RichText::new(textos::calidad_etiqueta(calidad.label()))
                            .size(16.0)
                            .color(calidad.color()),
                    );
                    ui.separator();
                    ui.label(
                        egui::RichText::new(if self.direct_path {
                            textos::CONEXION_RAPIDA
                        } else {
                            textos::CONEXION_POR_INTERNET
                        })
                        .size(16.0),
                    );
                    if self.clipboard_allowed {
                        ui.separator();
                        ui.label(
                            egui::RichText::new(textos::PORTAPAPELES_AYUDA).size(16.0),
                        );
                    }
                });
            }
            ui.add_space(2.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.screen {
            Screen::Home => self.ui_home(ui, ctx),
            Screen::Pair => self.ui_pair(ui, ctx),
            Screen::MyDevices => self.ui_my_devices(ui),
            Screen::ChoosePermission => self.ui_choose_permission(ui, ctx),
            Screen::Connecting => self.ui_connecting(ui),
            Screen::InSession => self.ui_session(ui, ctx),
        });

        if matches!(self.screen, Screen::InSession) {
            self.handle_clipboard_paste(ctx);
        }
        if matches!(self.screen, Screen::Connecting) {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calidad_de_conexion_en_palabras() {
        assert_eq!(
            calidad_de_conexion(Some(8.0), false),
            CalidadConexion::Buena
        );
        assert_eq!(
            calidad_de_conexion(Some(150.0), false),
            CalidadConexion::Regular
        );
        assert_eq!(
            calidad_de_conexion(Some(400.0), false),
            CalidadConexion::Mala
        );
        assert_eq!(
            calidad_de_conexion(Some(20.0), true),
            CalidadConexion::Mala
        );
        assert_eq!(calidad_de_conexion(None, false), CalidadConexion::Comprobando);
        assert_eq!(
            textos::calidad_etiqueta(calidad_de_conexion(Some(8.0), false).label()),
            "Conexión: buena"
        );
    }

    #[test]
    fn estados_y_textos_principales() {
        assert_eq!(ConnectionState::Ready.label(), "Listo");
        assert_eq!(ConnectionState::Connecting.label(), "Conectando");
        assert_eq!(ConnectionState::Connected.label(), "Conectado");
        assert_eq!(ConnectionState::Offline.label(), "Sin conexión");
        assert_eq!(textos::NO_LLEGA_IMAGEN, "No llega la imagen. Esperando…");
        assert_eq!(
            textos::PIDE_QUE_ACEPTE,
            "Pide a la persona del otro equipo que acepte"
        );
        assert_eq!(
            textos::ELIGE_PERMISO_PREGUNTA,
            "¿Solo quieres mirar o también controlar?"
        );
        assert_eq!(
            textos::PRIMERA_VEZ_TITULO,
            "Escribe el número y el código que aparecen en el otro equipo"
        );
        assert!(textos::con_ayuda("Fallo raro").contains("vuelve a intentarlo"));
        assert_eq!(
            textos::con_ayuda(textos::ERROR_RECHAZO_HOST),
            textos::ERROR_RECHAZO_HOST
        );
    }
}

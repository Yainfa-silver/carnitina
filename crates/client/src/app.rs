use std::{path::PathBuf, sync::OnceLock};

use eframe::egui::{self, Color32, ColorImage, Context, Rect, Sense, TextureHandle, TextureOptions};
use rd_crypto::{device_id_from_public_key, Identity};
use rd_proto::{InputEvent, MouseButton, Permissions};
use tokio::sync::mpsc as tokio_mpsc;

use crate::{
    decode::DecodeWorker,
    keys,
    net::{self, NetCommand, NetEvent},
    store::{self, PairedAgent},
};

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
    Connecting,
    InSession,
}

#[derive(Clone)]
enum Pending {
    Pairing { device_id: String },
    Session { agent: PairedAgent },
}

pub struct ClientApp {
    server_url: String,
    identity: Identity,
    data_dir: PathBuf,
    agents: Vec<PairedAgent>,
    screen: Screen,
    pending: Option<Pending>,
    events_tx: tokio_mpsc::UnboundedSender<NetEvent>,
    events_rx: tokio_mpsc::UnboundedReceiver<NetEvent>,
    net_cmds: Option<tokio_mpsc::UnboundedSender<NetCommand>>,
    status: String,
    status_is_error: bool,
    pair_device_id: String,
    pair_code: String,
    client_name: String,
    session_label: String,
    view_only: bool,
    control_allowed: bool,
    direct_path: bool,
    rtt_ms: Option<f32>,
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
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        Self {
            server_url,
            identity,
            data_dir,
            agents,
            screen: Screen::Home,
            pending: None,
            events_tx,
            events_rx,
            net_cmds: None,
            status: String::new(),
            status_is_error: false,
            pair_device_id: String::new(),
            pair_code: String::new(),
            client_name: std::env::var("USERNAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "Cliente".into()),
            session_label: String::new(),
            view_only: false,
            control_allowed: false,
            direct_path: false,
            rtt_ms: None,
            decode: None,
            texture: None,
            frame_size: (0, 0),
            last_mouse: None,
            prev_mods: (false, false, false),
        }
    }

    fn set_status(&mut self, text: &str, is_error: bool) {
        self.status = text.to_string();
        self.status_is_error = is_error;
    }

    fn start_pairing(&mut self, ctx: &Context) {
        let device_id = self.pair_device_id.trim().to_lowercase();
        let code = self.pair_code.trim().to_string();
        if device_id.is_empty() || code.is_empty() {
            self.set_status("Introduce el ID del equipo y el código de emparejamiento", true);
            return;
        }
        self.pending = Some(Pending::Pairing {
            device_id: device_id.clone(),
        });
        self.screen = Screen::Connecting;
        self.set_status("Emparejando...", false);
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
        self.pending = Some(Pending::Session {
            agent: agent.clone(),
        });
        self.screen = Screen::Connecting;
        self.set_status("Solicitando sesión...", false);
        self.texture = None;
        self.frame_size = (0, 0);
        self.last_mouse = None;
        self.prev_mods = (false, false, false);
        self.direct_path = false;
        self.rtt_ms = None;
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
        if matches!(self.pending, Some(Pending::Session { .. })) {
            self.net_cmds = None;
        }
        self.decode = None;
        self.pending = None;
        self.screen = Screen::Home;
        self.set_status("Cancelado", false);
    }

    fn request_end(&mut self) {
        if let Some(cmds) = &self.net_cmds {
            let _ = cmds.send(NetCommand::EndSession);
        }
    }

    fn clean_client_name(&self) -> String {
        let trimmed = self.client_name.trim();
        if trimmed.is_empty() {
            "Cliente".into()
        } else {
            trimmed.chars().take(64).collect()
        }
    }

    fn remove_agent(&mut self, agent: &PairedAgent) {
        // Eliminar un agente local no revoca nada en el host: solo olvida la clave fijada.
        match store::remove_agent(&self.data_dir, &agent.device_id) {
            Ok(agents) => {
                self.agents = agents;
                self.set_status(&format!("Dispositivo {} eliminado", agent.device_id), false);
            }
            Err(e) => self.set_status(&format!("No se pudo eliminar: {e}"), true),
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
                    self.screen = Screen::Home;
                    if accepted {
                        if device_id_from_public_key(&agent_public_key).as_deref()
                            != Some(device_id.as_str())
                        {
                            self.set_status(
                                "El servidor devolvió una identidad que no coincide con el ID; emparejamiento descartado",
                                true,
                            );
                        } else {
                            let agent = PairedAgent {
                                device_id: device_id.clone(),
                                public_key: agent_public_key,
                                name: format!("Equipo {device_id}"),
                                paired_at_unix: store::now_unix(),
                            };
                            match store::upsert_agent(&self.data_dir, agent) {
                                Ok(agents) => {
                                    self.agents = agents;
                                    self.pair_device_id.clear();
                                    self.pair_code.clear();
                                    self.set_status(
                                        &format!("Emparejado con el equipo {device_id}"),
                                        false,
                                    );
                                }
                                Err(e) => self.set_status(
                                    &format!("No se pudo guardar el emparejamiento: {e}"),
                                    true,
                                ),
                            }
                        }
                    } else {
                        let reason =
                            reason.unwrap_or_else(|| "Emparejamiento rechazado".into());
                        self.set_status(&reason, true);
                    }
                }
                NetEvent::SessionActive { permissions } => {
                    if let Some(Pending::Session { agent }) = self.pending.take() {
                        self.session_label = format!(
                            "Sesión activa con Equipo {}{}",
                            agent.device_id,
                            if permissions.control { "" } else { " (solo vista)" }
                        );
                        self.control_allowed = permissions.control;
                        self.screen = Screen::InSession;
                        self.last_mouse = None;
                        self.prev_mods = (false, false, false);
                        self.direct_path = false;
                        self.rtt_ms = None;
                        // La decodificación ocurre en su propio hilo: la UI solo
                        // entrega fotogramas y sube el último RGBA a textura.
                        self.decode = Some(DecodeWorker::spawn(ctx.clone()));
                        self.set_status("Sesión activa (relay)", false);
                    }
                }
                NetEvent::Frame { data, direct } => {
                    // Durante un cambio de camino se descartan los fotogramas del camino
                    // anterior para no mezclar imágenes ni latencias.
                    if direct == self.direct_path {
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
                        self.set_status(
                            if direct {
                                "Canal directo P2P activo"
                            } else {
                                "Canal directo cerrado; usando el relay del servidor"
                            },
                            false,
                        );
                    }
                }
                NetEvent::Rtt { ms } => {
                    self.rtt_ms = Some(ms);
                }
                NetEvent::Closed { reason } => {
                    if matches!(self.pending, Some(Pending::Pairing { .. })) {
                        continue;
                    }
                    let was_involved =
                        self.pending.is_some() || matches!(self.screen, Screen::InSession);
                    if was_involved {
                        self.pending = None;
                        self.screen = Screen::Home;
                        self.texture = None;
                        self.frame_size = (0, 0);
                        self.net_cmds = None;
                        self.direct_path = false;
                        self.rtt_ms = None;
                        self.decode = None;
                        let is_error = !reason.to_lowercase().contains("finalizada");
                        self.set_status(&reason, is_error);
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

    fn ui_home(&mut self, ui: &mut egui::Ui, ctx: &Context) {
        ui.add_space(8.0);
        ui.heading("Dispositivos emparejados");
        ui.checkbox(
            &mut self.view_only,
            "Solo ver (sin control de ratón y teclado)",
        );
        let agents = self.agents.clone();
        if agents.is_empty() {
            ui.label("Aún no hay dispositivos emparejados.");
        }
        for agent in &agents {
            ui.horizontal(|ui| {
                ui.label(&agent.name);
                if ui.button("Conectar").clicked() {
                    let requested = if self.view_only {
                        Permissions::view_only()
                    } else {
                        Permissions::view_and_control()
                    };
                    self.start_session(ctx, agent.clone(), requested);
                }
                if ui.button("Eliminar").clicked() {
                    self.remove_agent(agent);
                }
            });
        }
        ui.add_space(12.0);
        ui.separator();
        ui.heading("Emparejar un dispositivo nuevo");
        ui.label("En el equipo remoto, el agente muestra un ID y un código de 6 dígitos.");
        ui.add_space(6.0);
        egui::Grid::new("pair_form")
            .num_columns(2)
            .spacing([10.0, 8.0])
            .show(ui, |ui| {
                ui.label("ID del equipo");
                ui.add(
                    egui::TextEdit::singleline(&mut self.pair_device_id)
                        .desired_width(260.0)
                        .hint_text("16 caracteres hexadecimales"),
                );
                ui.end_row();
                ui.label("Código");
                ui.add(
                    egui::TextEdit::singleline(&mut self.pair_code)
                        .desired_width(260.0)
                        .hint_text("6 dígitos"),
                );
                ui.end_row();
                ui.label("Tu nombre (visible en el host)");
                ui.add(egui::TextEdit::singleline(&mut self.client_name).desired_width(260.0));
                ui.end_row();
            });
        ui.add_space(6.0);
        if ui.button("Emparejar").clicked() {
            self.start_pairing(ctx);
        }
    }

    fn ui_connecting(&mut self, ui: &mut egui::Ui) {
        let message = match &self.pending {
            Some(Pending::Pairing { .. }) => {
                "Emparejando... acepta la solicitud en el equipo remoto."
            }
            _ => "Solicitando sesión... acepta la solicitud en el equipo remoto.",
        };
        ui.vertical_centered(|ui| {
            ui.add_space(80.0);
            ui.spinner();
            ui.add_space(12.0);
            ui.label(message);
            ui.add_space(12.0);
            if ui.button("Cancelar").clicked() {
                self.cancel_pending();
            }
        });
    }

    fn ui_session(&mut self, ui: &mut egui::Ui, ctx: &Context) {
        ui.horizontal(|ui| {
            ui.label(&self.session_label);
            if ui.button("Desconectar").clicked() {
                self.request_end();
            }
        });
        ui.separator();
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
                "Esperando imagen del equipo remoto...",
                egui::FontId::proportional(16.0),
                Color32::GRAY,
            );
            None
        };
        if let Some(image_rect) = image_rect {
            self.handle_remote_input(ctx, image_rect);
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
        self.drain_events(ctx);

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Remote Desktop");
                ui.separator();
                ui.label(format!("Servidor: {}", self.server_url));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Cerrar").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
        });

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if self.status.is_empty() {
                    ui.label("Listo");
                } else {
                    let color = if self.status_is_error {
                        Color32::from_rgb(255, 120, 120)
                    } else {
                        Color32::from_rgb(140, 220, 140)
                    };
                    ui.colored_label(color, &self.status);
                }
                if matches!(self.screen, Screen::InSession) {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let rtt = match self.rtt_ms {
                            Some(ms) => format!("{ms:.1} ms"),
                            None => "—".to_string(),
                        };
                        ui.label(format!("RTT: {rtt}"));
                        ui.separator();
                        ui.label(if self.direct_path {
                            "Canal: Directo (P2P)"
                        } else {
                            "Canal: Relay (servidor)"
                        });
                    });
                }
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.screen {
            Screen::Home => self.ui_home(ui, ctx),
            Screen::Connecting => self.ui_connecting(ui),
            Screen::InSession => self.ui_session(ui, ctx),
        });

        if matches!(self.screen, Screen::Connecting) {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }
}

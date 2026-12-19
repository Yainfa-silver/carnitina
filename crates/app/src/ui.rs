//! Interfaz eframe/egui de la aplicación única.

use std::{
    path::PathBuf,
    sync::{mpsc as std_mpsc, OnceLock},
    time::{Duration, Instant},
};

use eframe::egui::{
    self, Color32, ColorImage, Context, Rect, Sense, TextureHandle, TextureOptions,
};
use rd_client::{
    decode::{DecodeWorker, DecodedFrame},
    errores::{clasificar_error, CategoriaError, ErrorConexion, MensajeError},
    keys,
    net::{self, NetCommand, NetEvent, SeguridadTls},
    store::{self},
};
use rd_crypto::Identity;
use rd_proto::{InputEvent, MouseButton, Permissions};
use tokio::sync::mpsc as tokio_mpsc;

use crate::{
    compartir::{Compartir, ConfigCompartir, EventoCompartir, InfoCompartir},
    conexion::{self, Destino, PasoHuella},
    firewall::{self, ReglaFirewall, ResultadoFirewall},
    textos,
};

const ALTO_BOTON: f32 = 44.0;
const COLOR_BIEN: Color32 = Color32::from_rgb(120, 230, 150);
const COLOR_ATENCION: Color32 = Color32::from_rgb(255, 200, 100);
const COLOR_ERROR: Color32 = Color32::from_rgb(255, 130, 130);
const COLOR_TEXTO: Color32 = Color32::from_rgb(240, 240, 240);

fn runtime_cliente() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("no se pudo crear el runtime del cliente")
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pantalla {
    Inicio,
    Compartir,
    Conectar,
    Sesion,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tono {
    Info,
    Bien,
    Atencion,
    Error,
}

impl Tono {
    fn color(self) -> Color32 {
        match self {
            Self::Info => COLOR_TEXTO,
            Self::Bien => COLOR_BIEN,
            Self::Atencion => COLOR_ATENCION,
            Self::Error => COLOR_ERROR,
        }
    }
}

#[derive(Clone)]
enum EstadoConexion {
    Editando,
    Sondeando,
    ConfirmarPrimera { destino: Destino, huella: String },
    ConfirmarCambio { destino: Destino, anterior: String, nueva: String },
    PreparandoSesion,
    PidiendoSesion,
    EnSesion,
    Error { mensaje: MensajeError },
}

enum FirewallEstado {
    Inactivo,
    Pidiendo,
    Aplicada,
    Cancelada { instrucciones: String },
    Error { detalle: String, instrucciones: String },
}

enum EventoTarea {
    HuellaLista {
        destino: Destino,
        huella: String,
    },
    PrimeraVez {
        destino: Destino,
        huella: String,
    },
    HuellaCambiada {
        destino: Destino,
        anterior: String,
        nueva: String,
    },
    Error {
        error: ErrorConexion,
    },
    SesionLista {
        cmd_tx: tokio_mpsc::UnboundedSender<NetCommand>,
        net_rx: tokio_mpsc::UnboundedReceiver<NetEvent>,
    },
    Firewall {
        resultado: ResultadoFirewall,
    },
}

fn boton(ui: &mut egui::Ui, texto: &str, ancho: f32) -> egui::Response {
    ui.add_sized(
        [ancho, ALTO_BOTON],
        egui::Button::new(egui::RichText::new(texto).size(18.0)),
    )
}

fn campo(ui: &mut egui::Ui, texto: &mut String, pista: &str, ancho: f32) -> egui::Response {
    ui.add_sized(
        [ancho, 40.0],
        egui::TextEdit::singleline(texto).hint_text(pista),
    )
}

pub struct AppUnica {
    data_dir: PathBuf,
    identity: Identity,
    pantalla: Pantalla,
    estado_texto: String,
    tono: Tono,
    // --- Compartir ---
    compartir: Option<Compartir>,
    compartir_info: Option<InfoCompartir>,
    compartir_error: Option<String>,
    codigo: Option<(String, u64, Instant)>,
    emparejamiento_linea: Option<String>,
    sesion_compartida: Option<(String, Permissions)>,
    firewall_estado: FirewallEstado,
    firewall_regla: Option<ReglaFirewall>,
    // --- Conectar ---
    ip: String,
    puerto: String,
    codigo_cliente: String,
    nombre: String,
    usar_tls_clasico: bool,
    estado: EstadoConexion,
    ultimo_destino: Option<Destino>,
    tareas_tx: std_mpsc::Sender<EventoTarea>,
    tareas_rx: std_mpsc::Receiver<EventoTarea>,
    // --- Sesión remota (cliente) ---
    net_cmds: Option<tokio_mpsc::UnboundedSender<NetCommand>>,
    net_rx: Option<tokio_mpsc::UnboundedReceiver<NetEvent>>,
    fallo_sesion: Option<ErrorConexion>,
    decode: Option<DecodeWorker>,
    texture: Option<TextureHandle>,
    frame_size: (u32, u32),
    remote_cursor: Option<(u16, u16)>,
    last_mouse: Option<(u16, u16)>,
    prev_mods: (bool, bool, bool),
    permisos_sesion: Option<Permissions>,
    control_allowed: bool,
    direct_path: bool,
    rtt_ms: Option<f32>,
    stalled_seconds: Option<u64>,
    fin_solicitado: bool,
    fullscreen_active: bool,
}

impl AppUnica {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let data_dir = crate::dir_datos_cliente();
        let identity = store::load_or_create_identity(&data_dir)
            .unwrap_or_else(|e| {
                eprintln!("no se pudo cargar la identidad del cliente: {e}");
                Identity::generate()
            });
        let (tareas_tx, tareas_rx) = std_mpsc::channel();
        let mut visuals = egui::Visuals::dark();
        visuals.widgets.noninteractive.fg_stroke.color = COLOR_TEXTO;
        visuals.widgets.inactive.fg_stroke.color = COLOR_TEXTO;
        visuals.widgets.hovered.fg_stroke.color = Color32::WHITE;
        visuals.widgets.active.fg_stroke.color = Color32::WHITE;
        cc.egui_ctx.set_visuals(visuals);
        cc.egui_ctx.style_mut(|style| {
            style.text_styles.insert(
                egui::TextStyle::Body,
                egui::FontId::proportional(17.0),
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
                egui::FontId::monospace(17.0),
            );
            style.spacing.interact_size.y = 40.0;
        });
        let nombre = std::env::var("USERNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| rd_client::textos::NOMBRE_POR_DEFECTO.to_string());
        Self {
            data_dir,
            identity,
            pantalla: Pantalla::Inicio,
            estado_texto: String::new(),
            tono: Tono::Info,
            compartir: None,
            compartir_info: None,
            compartir_error: None,
            codigo: None,
            emparejamiento_linea: None,
            sesion_compartida: None,
            firewall_estado: FirewallEstado::Inactivo,
            firewall_regla: None,
            ip: String::new(),
            puerto: String::new(),
            codigo_cliente: String::new(),
            nombre,
            usar_tls_clasico: false,
            estado: EstadoConexion::Editando,
            ultimo_destino: None,
            tareas_tx,
            tareas_rx,
            net_cmds: None,
            net_rx: None,
            fallo_sesion: None,
            decode: None,
            texture: None,
            frame_size: (0, 0),
            remote_cursor: None,
            last_mouse: None,
            prev_mods: (false, false, false),
            permisos_sesion: None,
            control_allowed: false,
            direct_path: false,
            rtt_ms: None,
            stalled_seconds: None,
            fin_solicitado: false,
            fullscreen_active: false,
        }
    }

    fn set_estado(&mut self, texto: impl Into<String>, tono: Tono) {
        self.estado_texto = texto.into();
        self.tono = tono;
    }

    // ---------------------------------------------------------------------
    // Compartir este equipo
    // ---------------------------------------------------------------------

    fn iniciar_compartir(&mut self) {
        self.compartir_info = None;
        self.compartir_error = None;
        self.codigo = None;
        self.emparejamiento_linea = None;
        self.sesion_compartida = None;
        self.firewall_estado = FirewallEstado::Inactivo;
        self.firewall_regla = None;
        let config = ConfigCompartir::para_usuario(crate::politica_usuario());
        self.compartir = Some(Compartir::iniciar(config));
        self.pantalla = Pantalla::Compartir;
        self.set_estado(textos::INICIANDO_COMPARTIR, Tono::Atencion);
    }

    fn dejar_de_compartir(&mut self) {
        self.compartir = None;
        self.compartir_info = None;
        self.compartir_error = None;
        self.codigo = None;
        self.emparejamiento_linea = None;
        self.sesion_compartida = None;
        self.firewall_estado = FirewallEstado::Inactivo;
        self.firewall_regla = None;
    }

    fn procesar_compartir(&mut self) {
        let eventos: Vec<EventoCompartir> = match self.compartir.as_mut() {
            Some(c) => c.drenar(),
            None => return,
        };
        for evento in eventos {
            match evento {
                EventoCompartir::Iniciado { info } => {
                    self.compartir_info = Some(info);
                    self.compartir_error = None;
                    self.set_estado(textos::COMPARTIENDO, Tono::Bien);
                }
                EventoCompartir::Codigo { codigo, caduca_en } => {
                    self.codigo = Some((codigo, caduca_en, Instant::now()));
                }
                EventoCompartir::EmparejamientoResultado { cliente, aceptado } => {
                    self.emparejamiento_linea = Some(if aceptado {
                        format!("«{cliente}» se ha emparejado con este equipo.")
                    } else {
                        format!("Has rechazado el emparejamiento de «{cliente}».")
                    });
                }
                EventoCompartir::SesionIniciada { cliente, permisos } => {
                    self.sesion_compartida = Some((cliente, permisos));
                }
                EventoCompartir::Error { mensaje } => {
                    self.compartir = None;
                    self.compartir_error = Some(mensaje);
                    self.set_estado("No se pudo empezar a compartir.", Tono::Error);
                }
                EventoCompartir::Detenido => {
                    if self.compartir.is_some() {
                        self.compartir = None;
                        if self.compartir_error.is_none() {
                            self.set_estado("Se detuvo el modo compartir.", Tono::Atencion);
                        }
                    }
                }
            }
        }
    }

    fn lanzar_firewall(&mut self) {
        let Some(info) = &self.compartir_info else {
            return;
        };
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("rd-app.exe"));
        let regla = ReglaFirewall::nueva(info.puerto, exe);
        self.firewall_regla = Some(regla.clone());
        self.firewall_estado = FirewallEstado::Pidiendo;
        let tx = self.tareas_tx.clone();
        std::thread::Builder::new()
            .name("rd-firewall".into())
            .spawn(move || {
                let resultado = firewall::lanzar_regla_firewall(&regla);
                let _ = tx.send(EventoTarea::Firewall { resultado });
            })
            .ok();
    }

    fn ui_inicio(&mut self, ui: &mut egui::Ui) {
        ui.add_space(28.0);
        ui.vertical_centered(|ui| {
            ui.label(
                egui::RichText::new(textos::TITULO)
                    .size(36.0)
                    .strong(),
            );
            ui.add_space(18.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_min_width(560.0);
                ui.add_space(10.0);
                ui.label(
                    egui::RichText::new(textos::COMPARTIR_ESTE_EQUIPO)
                        .size(23.0)
                        .strong(),
                );
                ui.label(egui::RichText::new(textos::COMPARTIR_EXPLICACION).size(16.5));
                ui.add_space(8.0);
                if boton(ui, textos::COMPARTIR_ESTE_EQUIPO, 380.0).clicked() {
                    self.iniciar_compartir();
                }
                ui.add_space(10.0);
            });
            ui.add_space(16.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_min_width(560.0);
                ui.add_space(10.0);
                ui.label(
                    egui::RichText::new(textos::CONECTAR_A_OTRO_EQUIPO)
                        .size(23.0)
                        .strong(),
                );
                ui.label(egui::RichText::new(textos::CONECTAR_EXPLICACION).size(16.5));
                ui.add_space(8.0);
                if boton(ui, textos::CONECTAR_A_OTRO_EQUIPO, 380.0).clicked() {
                    self.pantalla = Pantalla::Conectar;
                    if matches!(self.estado, EstadoConexion::EnSesion) {
                        self.estado = EstadoConexion::Editando;
                    }
                    self.set_estado("", Tono::Info);
                }
                ui.add_space(10.0);
            });
        });
    }

    fn ui_compartir(&mut self, ui: &mut egui::Ui) {
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if boton(ui, textos::VOLVER, 120.0).clicked() {
                if self.compartir.is_some() {
                    self.dejar_de_compartir();
                }
                self.pantalla = Pantalla::Inicio;
                self.set_estado("", Tono::Info);
            }
            ui.add_space(12.0);
            ui.label(
                egui::RichText::new(textos::COMPARTIR_ESTE_EQUIPO)
                    .size(26.0)
                    .strong(),
            );
        });
        ui.add_space(8.0);
        if let Some(error) = self.compartir_error.clone() {
            ui.colored_label(COLOR_ERROR, format!("No se pudo compartir: {error}"));
            ui.add_space(8.0);
            if boton(ui, "Intentar de nuevo", 240.0).clicked() {
                self.iniciar_compartir();
            }
            return;
        }
        let Some(info) = self.compartir_info.clone() else {
            ui.spinner();
            ui.label(textos::INICIANDO_COMPARTIR);
            return;
        };
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.label(
                egui::RichText::new(textos::COMPARTIENDO)
                    .size(26.0)
                    .strong()
                    .color(COLOR_BIEN),
            );
            ui.add_space(8.0);
            egui::Grid::new("datos_compartir")
                .num_columns(2)
                .spacing([18.0, 10.0])
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(textos::IPS_ETIQUETA).strong());
                    ui.vertical(|ui| {
                        if info.ips.is_empty() {
                            ui.colored_label(COLOR_ATENCION, textos::SIN_IP);
                        }
                        for (i, ip) in info.ips.iter().enumerate() {
                            let etiqueta = if i == 0 {
                                format!("{ip}   (esta red)")
                            } else {
                                format!("{ip}")
                            };
                            ui.label(egui::RichText::new(etiqueta).monospace().size(19.0));
                        }
                    });
                    ui.end_row();
                    ui.label(egui::RichText::new(textos::PUERTO_ETIQUETA).strong());
                    ui.label(egui::RichText::new(info.puerto.to_string()).monospace().size(19.0));
                    ui.end_row();
                    ui.label(egui::RichText::new(textos::NUMERO_EQUIPO_ETIQUETA).strong());
                    ui.label(egui::RichText::new(&info.device_id).monospace().size(19.0));
                    ui.end_row();
                    ui.label(egui::RichText::new(textos::CODIGO_ETIQUETA).strong());
                    match &self.codigo {
                        Some((codigo, caduca_en, desde)) => {
                            let transcurrido = desde.elapsed().as_secs();
                            let restan = caduca_en.saturating_sub(transcurrido);
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(codigo)
                                        .monospace()
                                        .size(26.0)
                                        .strong()
                                        .color(COLOR_BIEN),
                                );
                                ui.label(format!("caduca en {restan} s"));
                            });
                        }
                        None => {
                            ui.label(textos::CODIGO_GENERANDO);
                        }
                    }
                    ui.end_row();
                    ui.label(egui::RichText::new(textos::HUELLA_ETIQUETA).strong());
                    ui.label(
                        egui::RichText::new(rd_net::fingerprint_display(&info.huella))
                            .monospace()
                            .size(14.5),
                    );
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.label(egui::RichText::new(textos::CODIGO_EXPLICACION).size(15.5));
            ui.label(egui::RichText::new(textos::HUELLA_EXPLICACION).size(15.5));

            if let Some((cliente, permisos)) = &self.sesion_compartida {
                ui.add_space(8.0);
                let que = if permisos.control {
                    "está viendo y controlando este equipo"
                } else {
                    "está viendo este equipo"
                };
                ui.colored_label(COLOR_BIEN, format!("«{cliente}» {que}."));
            }
            if let Some(linea) = &self.emparejamiento_linea {
                ui.label(egui::RichText::new(linea).color(COLOR_ATENCION));
            }

            ui.add_space(12.0);
            ui.separator();
            ui.label(
                egui::RichText::new(textos::PERMITIR_FIREWALL)
                    .size(19.0)
                    .strong(),
            );
            ui.label(egui::RichText::new(textos::FIREWALL_EXPLICACION).size(15.5));
            ui.add_space(4.0);
            match &self.firewall_estado {
                FirewallEstado::Pidiendo => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Esperando el permiso de administrador…");
                    });
                }
                FirewallEstado::Aplicada => {
                    ui.colored_label(
                        COLOR_BIEN,
                        format!(
                            "Regla creada para TCP {} en redes privadas. Ya se puede conectar desde la misma red.",
                            info.puerto
                        ),
                    );
                    if boton(ui, "Volver a aplicar la regla", 280.0).clicked() {
                        self.lanzar_firewall();
                    }
                }
                FirewallEstado::Cancelada { instrucciones } => {
                    ui.colored_label(COLOR_ATENCION, "Has cancelado el permiso de administrador.");
                    ui.label(egui::RichText::new(instrucciones).monospace().size(13.5));
                    if boton(ui, textos::PERMITIR_FIREWALL, 280.0).clicked() {
                        self.lanzar_firewall();
                    }
                }
                FirewallEstado::Error {
                    detalle,
                    instrucciones,
                } => {
                    ui.colored_label(COLOR_ERROR, format!("No se pudo aplicar la regla: {detalle}"));
                    ui.label(egui::RichText::new(instrucciones).monospace().size(13.5));
                    if boton(ui, textos::PERMITIR_FIREWALL, 280.0).clicked() {
                        self.lanzar_firewall();
                    }
                }
                FirewallEstado::Inactivo => {
                    if boton(ui, textos::PERMITIR_FIREWALL, 280.0).clicked() {
                        self.lanzar_firewall();
                    }
                }
            }
            ui.add_space(16.0);
            if boton(ui, textos::DEJAR_DE_COMPARTIR, 280.0).clicked() {
                self.dejar_de_compartir();
                self.pantalla = Pantalla::Inicio;
                self.set_estado("Has dejado de compartir. El puerto ha quedado libre.", Tono::Bien);
            }
            ui.add_space(16.0);
        });
    }

    // ---------------------------------------------------------------------
    // Conectar a otro equipo
    // ---------------------------------------------------------------------

    fn lanzar_conexion(&mut self, ctx: &Context) {
        let destino = match Destino::parsear(&self.ip, &self.puerto) {
            Ok(d) => d,
            Err(e) => {
                self.estado = EstadoConexion::Error {
                    mensaje: clasificar_error(&e),
                };
                return;
            }
        };
        let hay_agente = store::agent_for_host(&store::load_agents(&self.data_dir), &destino.host_clave())
            .is_some();
        if self.codigo_cliente.trim().is_empty() && !hay_agente {
            self.estado = EstadoConexion::Error {
                mensaje: clasificar_error(&ErrorConexion::CodigoIncorrectoOCaducado),
            };
            return;
        }
        let nombre = conexion::nombre_visible(&self.nombre);
        self.nombre = nombre.clone();
        self.ultimo_destino = Some(destino.clone());
        if self.usar_tls_clasico {
            self.lanzar_sesion(destino, None, nombre, ctx.clone());
            return;
        }
        self.estado = EstadoConexion::Sondeando;
        self.set_estado(textos::CONECTANDO, Tono::Atencion);
        let tx = self.tareas_tx.clone();
        let data_dir = self.data_dir.clone();
        runtime_cliente().spawn(async move {
            match conexion::preparar_conexion(destino.clone(), &data_dir).await {
                Ok(PasoHuella::Lista { destino, huella }) => {
                    let _ = tx.send(EventoTarea::HuellaLista { destino, huella });
                }
                Ok(PasoHuella::PrimeraVez { destino, huella }) => {
                    let _ = tx.send(EventoTarea::PrimeraVez { destino, huella });
                }
                Err(ErrorConexion::HuellaCambiada { anterior, nueva }) => {
                    let _ = tx.send(EventoTarea::HuellaCambiada {
                        destino,
                        anterior,
                        nueva,
                    });
                }
                Err(error) => {
                    let _ = tx.send(EventoTarea::Error { error });
                }
            }
        });
    }

    fn lanzar_sesion(
        &mut self,
        destino: Destino,
        huella: Option<String>,
        nombre: String,
        ctx: Context,
    ) {
        self.ultimo_destino = Some(destino.clone());
        self.estado = EstadoConexion::PreparandoSesion;
        self.set_estado(textos::EMPAREJANDO, Tono::Atencion);
        let tx = self.tareas_tx.clone();
        let data_dir = self.data_dir.clone();
        let identity = self.identity.clone();
        let codigo = self.codigo_cliente.trim().to_string();
        runtime_cliente().spawn(async move {
            let resultado = match &huella {
                Some(h) => {
                    conexion::obtener_agente(&destino, h, &data_dir, &identity, &nombre, &codigo)
                        .await
                }
                None => {
                    conexion::obtener_agente_clasico(
                        &destino, &data_dir, &identity, &nombre, &codigo,
                    )
                    .await
                }
            };
            let agente = match resultado {
                Ok(a) => a,
                Err(error) => {
                    let _ = tx.send(EventoTarea::Error { error });
                    return;
                }
            };
            let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
            let (net_tx, net_rx) = tokio_mpsc::unbounded_channel();
            if tx
                .send(EventoTarea::SesionLista { cmd_tx, net_rx })
                .is_err()
            {
                return;
            }
            let seguridad = match huella {
                Some(h) => SeguridadTls::Huella(h),
                None => SeguridadTls::DelSistema,
            };
            net::run_session_con(
                destino.url(),
                seguridad,
                identity,
                agente,
                nombre,
                Permissions::view_and_control(),
                net_tx,
                cmd_rx,
                ctx,
            )
            .await;
        });
    }

    fn procesar_tareas(&mut self, ctx: &Context) {
        while let Ok(tarea) = self.tareas_rx.try_recv() {
            match tarea {
                EventoTarea::HuellaLista { destino, huella } => {
                    let nombre = self.nombre.clone();
                    self.lanzar_sesion(destino, Some(huella), nombre, ctx.clone());
                }
                EventoTarea::PrimeraVez { destino, huella } => {
                    self.estado = EstadoConexion::ConfirmarPrimera { destino, huella };
                    self.set_estado(textos::CONFIRMAR_PRIMERA, Tono::Atencion);
                }
                EventoTarea::HuellaCambiada {
                    destino,
                    anterior,
                    nueva,
                } => {
                    self.estado = EstadoConexion::ConfirmarCambio {
                        destino,
                        anterior,
                        nueva,
                    };
                    self.set_estado(textos::CONFIRMAR_CAMBIO_TITULO, Tono::Error);
                }
                EventoTarea::Error { error } => {
                    if matches!(error, ErrorConexion::NoAutorizado) {
                        if let Some(destino) = &self.ultimo_destino {
                            conexion::olvidar_agente_de(&self.data_dir, destino);
                        }
                    }
                    let mensaje = clasificar_error(&error);
                    self.set_estado(
                        format!("{} {}", mensaje.titulo, mensaje.accion),
                        Tono::Error,
                    );
                    self.estado = EstadoConexion::Error { mensaje };
                }
                EventoTarea::SesionLista { cmd_tx, net_rx } => {
                    self.net_cmds = Some(cmd_tx);
                    self.net_rx = Some(net_rx);
                    self.fallo_sesion = None;
                    self.fin_solicitado = false;
                    self.estado = EstadoConexion::PidiendoSesion;
                    self.set_estado(textos::PIDIENDO_SESION, Tono::Atencion);
                }
                EventoTarea::Firewall { resultado } => {
                    self.firewall_estado = match resultado {
                        ResultadoFirewall::Aplicada => FirewallEstado::Aplicada,
                        ResultadoFirewall::Cancelada => {
                            let instrucciones = self
                                .firewall_regla
                                .as_ref()
                                .map(firewall::indicaciones_manuales)
                                .unwrap_or_default();
                            FirewallEstado::Cancelada { instrucciones }
                        }
                        ResultadoFirewall::Error(detalle) => {
                            let instrucciones = self
                                .firewall_regla
                                .as_ref()
                                .map(firewall::indicaciones_manuales)
                                .unwrap_or_default();
                            FirewallEstado::Error {
                                detalle,
                                instrucciones,
                            }
                        }
                    };
                }
            }
        }
    }

    fn ui_conectar(&mut self, ui: &mut egui::Ui, ctx: &Context) {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let ocupado = !matches!(
                self.estado,
                EstadoConexion::Editando | EstadoConexion::Error { .. }
            );
            if ui.add_enabled(!ocupado, egui::Button::new(textos::VOLVER)).clicked() {
                self.limpiar_sesion_local();
                self.estado = EstadoConexion::Editando;
                self.pantalla = Pantalla::Inicio;
                self.set_estado("", Tono::Info);
            }
            ui.add_space(12.0);
            ui.label(
                egui::RichText::new(textos::CONECTAR_A_OTRO_EQUIPO)
                    .size(26.0)
                    .strong(),
            );
        });
        ui.add_space(12.0);
        let editable = matches!(
            self.estado,
            EstadoConexion::Editando | EstadoConexion::Error { .. }
        );
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_enabled_ui(editable, |ui| {
                ui.label(egui::RichText::new(textos::IP_ETIQUETA).strong());
                campo(ui, &mut self.ip, textos::IP_PISTA, 440.0);
                ui.add_space(6.0);
                ui.label(egui::RichText::new(textos::PUERTO_CAMPO_ETIQUETA).strong());
                campo(ui, &mut self.puerto, textos::PUERTO_PISTA, 440.0);
                ui.add_space(6.0);
                ui.label(egui::RichText::new(textos::CODIGO_CAMPO_ETIQUETA).strong());
                campo(ui, &mut self.codigo_cliente, textos::CODIGO_PISTA, 440.0);
                ui.add_space(6.0);
                ui.label(egui::RichText::new(textos::NOMBRE_CAMPO_ETIQUETA).strong());
                campo(ui, &mut self.nombre, "", 440.0);
                ui.add_space(12.0);
                if boton(ui, textos::CONECTAR, 260.0).clicked() {
                    self.lanzar_conexion(ctx);
                }
            });

            // Confirmaciones TOFU (modales en el centro de la ventana).
            match &self.estado {
                EstadoConexion::Sondeando => {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(textos::CONECTANDO);
                    });
                }
                EstadoConexion::PreparandoSesion => {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(textos::EMPAREJANDO);
                    });
                }
                EstadoConexion::PidiendoSesion => {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(textos::PIDIENDO_SESION);
                    });
                }
                _ => {}
            }
            let mensaje_error = match &self.estado {
                EstadoConexion::Error { mensaje } => Some(mensaje.clone()),
                _ => None,
            };
            if let Some(mensaje) = mensaje_error {
                ui.add_space(14.0);
                egui::Frame::group(ui.style())
                    .fill(Color32::from_rgb(48, 22, 22))
                    .show(ui, |ui| {
                        ui.set_max_width(620.0);
                        ui.label(
                            egui::RichText::new(mensaje.titulo)
                                .size(21.0)
                                .strong()
                                .color(COLOR_ERROR),
                        );
                        ui.label(&mensaje.mensaje);
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(mensaje.accion)
                                .strong()
                                .color(COLOR_ATENCION),
                        );
                    });
                if boton(ui, textos::VOLVER_A_INTENTAR, 240.0).clicked() {
                    self.estado = EstadoConexion::Editando;
                    self.set_estado("", Tono::Info);
                }
            }
            ui.add_space(14.0);
            egui::CollapsingHeader::new(textos::OPCIONES_AVANZADAS)
                .default_open(false)
                .show(ui, |ui| {
                    ui.add_enabled_ui(editable, |ui| {
                        ui.checkbox(&mut self.usar_tls_clasico, textos::TLS_CLASICO);
                    });
                    ui.label(egui::RichText::new(textos::TLS_CLASICO_AYUDA).size(15.0));
                    ui.label(
                        egui::RichText::new(format!(
                            "RD_TLS_CA={} · RD_INSECURE_DEV={}",
                            std::env::var("RD_TLS_CA").unwrap_or_else(|_| "(sin definir)".into()),
                            std::env::var("RD_INSECURE_DEV").unwrap_or_else(|_| "(sin definir)".into())
                        ))
                        .monospace()
                        .size(13.5),
                    );
                    ui.label(
                        egui::RichText::new(
                            "Otras variables RD_* técnicas (RD_FPS, RD_JPEG_QUALITY, RD_VIDEO, RD_STUN_SERVER, RD_TURN_*): solo se leen si las defines como técnico.",
                        )
                        .size(13.5),
                    );
                    ui.label(
                        egui::RichText::new(format!("número de este cliente: {}", self.identity.device_id()))
                            .monospace()
                            .size(13.5),
                    );
                });
        });

        // Modal de confirmación de primera huella o de huella cambiada.
        match self.estado.clone() {
            EstadoConexion::ConfirmarPrimera { destino, huella } => {
                self.modal_huella(
                    ctx,
                    textos::CONFIRMAR_PRIMERA,
                    COLOR_ATENCION,
                    &format!(
                        "{} · {}\n\nHuella SHA-256:\n{}",
                        destino.visible(),
                        textos::CONFIRMAR_PRIMERA_TEXTO,
                        rd_net::fingerprint_display(&huella)
                    ),
                    textos::CONFIAR_Y_CONECTAR,
                    true,
                    |app| {
                        match conexion::confirmar_huella(&app.data_dir, &destino, &huella) {
                            Ok(()) => {
                                let nombre = app.nombre.clone();
                                app.lanzar_sesion(destino.clone(), Some(huella.clone()), nombre, ctx.clone());
                            }
                            Err(error) => {
                                app.estado = EstadoConexion::Error {
                                    mensaje: clasificar_error(&error),
                                };
                            }
                        }
                    },
                    |app| {
                        app.estado = EstadoConexion::Editando;
                        app.set_estado(textos::CANCELADO, Tono::Info);
                    },
                );
            }
            EstadoConexion::ConfirmarCambio {
                destino,
                anterior,
                nueva,
            } => {
                let mensaje = clasificar_error(&ErrorConexion::HuellaCambiada {
                    anterior: rd_net::fingerprint_display(&anterior),
                    nueva: rd_net::fingerprint_display(&nueva),
                });
                self.modal_huella(
                    ctx,
                    mensaje.titulo,
                    COLOR_ERROR,
                    &format!("{}\n\n{}", mensaje.mensaje, mensaje.accion),
                    textos::ACEPTAR_NUEVA_HUELLA,
                    false,
                    |app| match conexion::confirmar_huella(&app.data_dir, &destino, &nueva) {
                        Ok(()) => {
                            let nombre = app.nombre.clone();
                            app.lanzar_sesion(destino.clone(), Some(nueva.clone()), nombre, ctx.clone());
                        }
                        Err(error) => {
                            app.estado = EstadoConexion::Error {
                                mensaje: clasificar_error(&error),
                            };
                        }
                    },
                    |app| {
                        app.estado = EstadoConexion::Editando;
                        app.set_estado(
                            "Has cancelado. La huella guardada no cambia y no se ha conectado.",
                            Tono::Atencion,
                        );
                    },
                );
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn modal_huella(
        &mut self,
        ctx: &Context,
        titulo: &str,
        color: Color32,
        cuerpo: &str,
        texto_aceptar: &str,
        es_primera: bool,
        mut aceptar: impl FnMut(&mut Self),
        mut cancelar: impl FnMut(&mut Self),
    ) {
        let mut decision: Option<bool> = None;
        egui::Area::new(egui::Id::new("modal_huella"))
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style())
                    .fill(Color32::from_rgb(30, 30, 34))
                    .show(ui, |ui| {
                        ui.set_max_width(620.0);
                        ui.label(
                            egui::RichText::new(titulo)
                                .size(22.0)
                                .strong()
                                .color(color),
                        );
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new(cuerpo).size(16.0));
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if boton(ui, texto_aceptar, 300.0).clicked() {
                                decision = Some(true);
                            }
                            if boton(ui, textos::CANCELAR, 160.0).clicked() {
                                decision = Some(false);
                            }
                        });
                        if es_primera {
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(
                                    "Solo debes aceptar si esta huella es la misma que muestra la pantalla del otro equipo.",
                                )
                                .size(14.5)
                                .color(COLOR_ATENCION),
                            );
                        }
                    });
            });
        match decision {
            Some(true) => aceptar(self),
            Some(false) => cancelar(self),
            None => {}
        }
    }

    fn limpiar_sesion_local(&mut self) {
        self.net_cmds = None;
        self.net_rx = None;
        self.fallo_sesion = None;
        self.decode = None;
        self.texture = None;
        self.frame_size = (0, 0);
        self.remote_cursor = None;
        self.last_mouse = None;
        self.prev_mods = (false, false, false);
        self.permisos_sesion = None;
        self.control_allowed = false;
        self.direct_path = false;
        self.rtt_ms = None;
        self.stalled_seconds = None;
        self.fin_solicitado = false;
    }

    fn procesar_eventos_sesion(&mut self, ctx: &Context) {
        let mut eventos = Vec::new();
        if let Some(rx) = self.net_rx.as_mut() {
            while let Ok(evento) = rx.try_recv() {
                eventos.push(evento);
            }
        }
        for evento in eventos {
            match evento {
                NetEvent::SessionActive { permissions } => {
                    self.permisos_sesion = Some(permissions);
                    self.control_allowed = permissions.control;
                    self.decode = Some(DecodeWorker::spawn(ctx.clone()));
                    self.texture = None;
                    self.frame_size = (0, 0);
                    self.stalled_seconds = None;
                    self.pantalla = Pantalla::Sesion;
                    self.estado = EstadoConexion::EnSesion;
                    self.set_estado(textos::CONECTADO, Tono::Bien);
                }
                NetEvent::Frame { data, direct } => {
                    if direct == self.direct_path {
                        if self.stalled_seconds.take().is_some() {
                            self.set_estado("La imagen vuelve a llegar.", Tono::Bien);
                        }
                        if let Some(worker) = &self.decode {
                            worker.submit(data);
                        }
                    }
                }
                NetEvent::Transport { direct } => {
                    if matches!(self.pantalla, Pantalla::Sesion) && self.direct_path != direct {
                        self.direct_path = direct;
                        if let Some(worker) = &self.decode {
                            worker.mark_discontinuity();
                        }
                    }
                }
                NetEvent::Rtt { ms } => self.rtt_ms = Some(ms),
                NetEvent::ClipboardText { text } => {
                    if matches!(self.pantalla, Pantalla::Sesion) {
                        ctx.copy_text(text);
                    }
                }
                NetEvent::Cursor { x, y, visible } => {
                    if matches!(self.pantalla, Pantalla::Sesion) {
                        self.remote_cursor = if visible { Some((x, y)) } else { None };
                    }
                }
                NetEvent::Stalled { seconds } => {
                    if matches!(self.pantalla, Pantalla::Sesion) {
                        self.stalled_seconds = Some(seconds);
                        self.set_estado(
                            format!("No llega la imagen desde hace {seconds} s. Esperando…"),
                            Tono::Atencion,
                        );
                    }
                }
                NetEvent::FalloConexion { error } => {
                    self.fallo_sesion = Some(error);
                }
                NetEvent::Closed { reason, .. } => {
                    let fin_por_usuario = self.fin_solicitado;
                    let fallo = self.fallo_sesion.take();
                    let destino = self.ultimo_destino.clone();
                    self.limpiar_sesion_local();
                    self.pantalla = Pantalla::Conectar;
                    if fin_por_usuario {
                        self.estado = EstadoConexion::Editando;
                        self.set_estado(textos::HAS_TERMINADO, Tono::Bien);
                    } else if let Some(error) = fallo {
                        if matches!(error, ErrorConexion::NoAutorizado) {
                            if let Some(destino) = &destino {
                                conexion::olvidar_agente_de(&self.data_dir, destino);
                            }
                        }
                        let mensaje = clasificar_error(&error);
                        self.set_estado(format!("{} {}", mensaje.titulo, mensaje.accion), Tono::Error);
                        self.estado = EstadoConexion::Error { mensaje };
                    } else {
                        let mensaje = MensajeError {
                            categoria: CategoriaError::Otro,
                            titulo: "La conexión se ha cerrado",
                            mensaje: reason.clone(),
                            accion: "Comprueba que los dos equipos sigan abiertos y vuelve a intentarlo.",
                        };
                        self.set_estado(mensaje.titulo, Tono::Error);
                        self.estado = EstadoConexion::Error { mensaje };
                    }
                }
                NetEvent::PairOutcome { .. } | NetEvent::Monitors { .. } => {}
            }
        }
        // La UI sube a textura el último fotograma ya decodificado.
        let (latest, pedir_clave) = if let Some(worker) = &self.decode {
            (worker.take_latest(), worker.take_keyframe_request())
        } else {
            (None, false)
        };
        if let Some(frame) = latest {
            self.mostrar_fotograma(ctx, &frame);
        }
        if pedir_clave {
            if let Some(cmds) = &self.net_cmds {
                let _ = cmds.send(NetCommand::RequestKeyframe);
            }
        }
    }

    fn mostrar_fotograma(&mut self, ctx: &Context, frame: &DecodedFrame) {
        let (w, h) = (frame.width, frame.height);
        if w == 0 || h == 0 || frame.rgba.len() != w as usize * h as usize * 4 {
            return;
        }
        let color = ColorImage::from_rgba_unmultiplied(
            [w as usize, h as usize],
            frame.rgba.as_slice(),
        );
        if let Some(texture) = &mut self.texture {
            texture.set(color, TextureOptions::LINEAR);
        } else {
            self.texture = Some(ctx.load_texture("remote-frame", color, TextureOptions::LINEAR));
        }
        self.frame_size = (w, h);
    }

    fn pedir_fin_sesion(&mut self) {
        self.fin_solicitado = true;
        self.set_estado("Terminando la conexión…", Tono::Atencion);
        if let Some(cmds) = &self.net_cmds {
            let _ = cmds.send(NetCommand::EndSession);
        }
    }

    fn ui_sesion(&mut self, ui: &mut egui::Ui, ctx: &Context) {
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
        if let Some(image_rect) = image_rect {
            if let Some((cx, cy)) = self.remote_cursor {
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
            if self.control_allowed && self.stalled_seconds.is_none() {
                self.handle_remote_input(ctx, image_rect);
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
                                egui::RichText::new("No llega la imagen")
                                    .size(22.0)
                                    .strong()
                                    .color(COLOR_ATENCION),
                            );
                            ui.label(format!("Llevamos {seconds} s sin recibir imagen."));
                            ui.add_space(10.0);
                            if boton(ui, "Reintentar", 200.0).clicked() {
                                reintentar = true;
                            }
                        });
                });
            if reintentar {
                if let Some(cmds) = &self.net_cmds {
                    let _ = cmds.send(NetCommand::RequestKeyframe);
                }
                self.set_estado("Reintentando recibir la imagen…", Tono::Atencion);
            }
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
                    out.push(InputEvent::MouseMove { x: norm.0, y: norm.1 });
                }
            }
        }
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

    fn procesar_red_pendiente(&mut self, ctx: &Context) {
        self.procesar_compartir();
        self.procesar_tareas(ctx);
        self.procesar_eventos_sesion(ctx);
    }
}

impl eframe::App for AppUnica {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.procesar_red_pendiente(ctx);
        let en_sesion = matches!(self.pantalla, Pantalla::Sesion);
        if en_sesion != self.fullscreen_active {
            self.fullscreen_active = en_sesion;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(en_sesion));
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                if en_sesion {
                    ui.label(
                        egui::RichText::new(
                            self.ultimo_destino
                                .as_ref()
                                .map(Destino::visible)
                                .unwrap_or_default(),
                        )
                        .size(20.0)
                        .strong(),
                    );
                    ui.separator();
                    ui.label(
                        egui::RichText::new(textos::CONECTADO)
                            .size(18.0)
                            .strong()
                            .color(COLOR_BIEN),
                    );
                    if !self.control_allowed {
                        ui.separator();
                        ui.label(egui::RichText::new(textos::SOLO_MIRAR).size(17.0));
                    }
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if boton(ui, textos::TERMINAR, 170.0).clicked() {
                                self.pedir_fin_sesion();
                            }
                        },
                    );
                } else {
                    ui.heading(textos::TITULO);
                    ui.separator();
                    let estado = match self.pantalla {
                        Pantalla::Compartir => {
                            if self.compartir_info.is_some() {
                                textos::COMPARTIENDO
                            } else {
                                textos::INICIANDO_COMPARTIR
                            }
                        }
                        Pantalla::Conectar => match self.estado {
                            EstadoConexion::Editando | EstadoConexion::Error { .. } => "Listo",
                            EstadoConexion::EnSesion => textos::CONECTADO,
                            _ => "Conectando",
                        },
                        _ => "",
                    };
                    if !estado.is_empty() {
                        ui.label(egui::RichText::new(estado).size(18.0).strong());
                    }
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if boton(ui, "Cerrar", 120.0).clicked() {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        },
                    );
                }
            });
            ui.add_space(3.0);
        });

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.add_space(2.0);
            ui.label(
                egui::RichText::new(&self.estado_texto)
                    .size(16.5)
                    .color(self.tono.color()),
            );
            if en_sesion {
                let mut partes: Vec<String> = Vec::new();
                if let Some(ms) = self.rtt_ms {
                    partes.push(format!("Latencia: {:.0} ms", ms));
                }
                partes.push(
                    if self.direct_path {
                        "Conexión rápida (en la misma red)"
                    } else {
                        "Conexión por internet"
                    }
                    .to_string(),
                );
                if let Some(p) = self.permisos_sesion {
                    partes.push(if p.control {
                        "Control permitido".into()
                    } else {
                        "Solo mirar".into()
                    });
                }
                ui.label(egui::RichText::new(partes.join(" · ")).size(15.0));
            }
            ui.add_space(2.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.pantalla {
            Pantalla::Inicio => self.ui_inicio(ui),
            Pantalla::Compartir => self.ui_compartir(ui),
            Pantalla::Conectar => self.ui_conectar(ui, ctx),
            Pantalla::Sesion => self.ui_sesion(ui, ctx),
        });

        let ocupado = matches!(
            self.estado,
            EstadoConexion::Sondeando
                | EstadoConexion::PreparandoSesion
                | EstadoConexion::PidiendoSesion
        ) || matches!(self.pantalla, Pantalla::Compartir | Pantalla::Sesion);
        if ocupado {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.compartir = None;
        self.pedir_fin_sesion();
    }
}

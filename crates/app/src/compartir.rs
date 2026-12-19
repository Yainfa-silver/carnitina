//! Modo «Compartir este equipo»: servidor de señalización/relay y agente en un
//! hilo propio con su runtime tokio, coordinados con la interfaz por canales.
//!
//! El hilo crea (si falta) el certificado TLS, elige puerto, abre la auditoría
//! y SQLite del servidor, arranca el servidor TLS y lanza el agente contra
//! `wss://127.0.0.1:puerto/ws` confiando en el certificado recién generado. Al
//! detener se pide el cierre ordenado de ambos, se esperan (con aborto acotado)
//! y el runtime se apaga, liberando el puerto.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
        Arc,
    },
    thread::JoinHandle,
    time::Duration,
};

use rd_agent::consent::ConsentPolicy;
use rd_agent::transport::{AgentContext, AgentEvento};
use rd_audit::AuditLog;
use rd_proto::Permissions;
use rd_server::{store::ServerStore, AppState};
use tokio::sync::{mpsc as tokio_mpsc, oneshot, watch};

use crate::{certificado, red_local};

#[derive(Debug, Clone)]
pub struct InfoCompartir {
    pub puerto: u16,
    pub ips: Vec<IpAddr>,
    pub huella: String,
    pub device_id: String,
    pub ruta_certificado: PathBuf,
}

#[derive(Debug, Clone)]
pub enum EventoCompartir {
    Iniciado { info: InfoCompartir },
    Codigo { codigo: String, caduca_en: u64 },
    EmparejamientoResultado { cliente: String, aceptado: bool },
    SesionIniciada { cliente: String, permisos: Permissions },
    Error { mensaje: String },
    Detenido,
}

/// Directorio de datos de la app (certificado, base y auditoría del servidor).
pub fn dir_datos_app() -> PathBuf {
    if let Ok(dir) = std::env::var("RD_APP_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("RemoteDesktop").join("app")
}

#[derive(Clone)]
pub struct ConfigCompartir {
    pub dir_app: PathBuf,
    pub dir_agente: PathBuf,
    pub ip_escucha: IpAddr,
    pub puerto_preferido: u16,
    pub policy: Arc<dyn ConsentPolicy>,
}

impl ConfigCompartir {
    /// Configuración del usuario normal: sin variables de entorno.
    pub fn para_usuario(policy: Arc<dyn ConsentPolicy>) -> Self {
        Self {
            dir_app: dir_datos_app(),
            dir_agente: rd_agent::store::data_dir(),
            ip_escucha: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            puerto_preferido: 8443,
            policy,
        }
    }
}

/// Liga el primer puerto libre a partir del preferido (hasta 20 intentos); si
/// todos están ocupados, deja que el sistema elija uno efímero.
pub fn elegir_listener(ip: IpAddr, preferido: u16) -> Result<StdTcpListener, String> {
    if preferido != 0 {
        for offset in 0..=20u16 {
            let Some(puerto) = preferido.checked_add(offset) else {
                break;
            };
            match StdTcpListener::bind(SocketAddr::new(ip, puerto)) {
                Ok(listener) => return Ok(listener),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => {
                    return Err(format!(
                        "no se pudo escuchar en {}: {e}",
                        SocketAddr::new(ip, puerto)
                    ))
                }
            }
        }
    }
    StdTcpListener::bind(SocketAddr::new(ip, 0))
        .map_err(|e| format!("no se pudo escuchar en {ip}: {e}"))
}

pub struct Compartir {
    eventos_rx: std_mpsc::Receiver<EventoCompartir>,
    parada: Option<oneshot::Sender<()>>,
    hilo: Option<JoinHandle<()>>,
    activo: Arc<AtomicBool>,
    info: Option<InfoCompartir>,
}

impl Compartir {
    pub fn iniciar(config: ConfigCompartir) -> Self {
        let (tx, eventos_rx) = std_mpsc::channel();
        let (parada_tx, parada_rx) = oneshot::channel();
        let activo = Arc::new(AtomicBool::new(true));
        let activo_hilo = activo.clone();
        let hilo = std::thread::Builder::new()
            .name("rd-compartir".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = tx.send(EventoCompartir::Error {
                            mensaje: format!("no se pudo crear el runtime del servidor: {e}"),
                        });
                        let _ = tx.send(EventoCompartir::Detenido);
                        activo_hilo.store(false, Ordering::SeqCst);
                        return;
                    }
                };
                runtime.block_on(ejecutar(config, tx, parada_rx));
                runtime.shutdown_timeout(Duration::from_secs(2));
                activo_hilo.store(false, Ordering::SeqCst);
            })
            .ok();
        if hilo.is_none() {
            activo.store(false, Ordering::SeqCst);
        }
        Self {
            eventos_rx,
            parada: Some(parada_tx),
            hilo,
            activo,
            info: None,
        }
    }

    pub fn info(&self) -> Option<&InfoCompartir> {
        self.info.as_ref()
    }

    /// `true` mientras el hilo de Compartir sigue vivo (runtime y tareas).
    pub fn en_marcha(&self) -> bool {
        self.activo.load(Ordering::SeqCst)
    }

    /// Lee los eventos pendientes sin bloquear; actualiza la info al iniciar.
    pub fn drenar(&mut self) -> Vec<EventoCompartir> {
        let mut salida = Vec::new();
        while let Ok(evento) = self.eventos_rx.try_recv() {
            if let EventoCompartir::Iniciado { info } = &evento {
                self.info = Some(info.clone());
            }
            salida.push(evento);
        }
        salida
    }

    /// Espera el siguiente evento hasta `limite`.
    pub fn esperar(&mut self, limite: Duration) -> Option<EventoCompartir> {
        match self.eventos_rx.recv_timeout(limite) {
            Ok(evento) => {
                if let EventoCompartir::Iniciado { info } = &evento {
                    self.info = Some(info.clone());
                }
                Some(evento)
            }
            Err(_) => None,
        }
    }

    /// Pide detener servidor y agente y espera a que el hilo termine.
    pub fn detener(&mut self) {
        if let Some(tx) = self.parada.take() {
            let _ = tx.send(());
        }
        if let Some(hilo) = self.hilo.take() {
            let _ = hilo.join();
        }
        self.activo.store(false, Ordering::SeqCst);
        while self.eventos_rx.try_recv().is_ok() {}
    }
}

impl Drop for Compartir {
    fn drop(&mut self) {
        self.detener();
    }
}

async fn ejecutar(
    config: ConfigCompartir,
    tx: std_mpsc::Sender<EventoCompartir>,
    parada_rx: oneshot::Receiver<()>,
) {
    if let Err(mensaje) = correr(config, &tx, parada_rx).await {
        let _ = tx.send(EventoCompartir::Error { mensaje });
        let _ = tx.send(EventoCompartir::Detenido);
    }
}

async fn esperar_o_abortar<T>(mut tarea: tokio::task::JoinHandle<T>, limite: Duration) {
    if tokio::time::timeout(limite, &mut tarea).await.is_err() {
        tarea.abort();
        let _ = tokio::time::timeout(Duration::from_secs(1), tarea).await;
    }
}

async fn correr(
    config: ConfigCompartir,
    tx: &std_mpsc::Sender<EventoCompartir>,
    parada_rx: oneshot::Receiver<()>,
) -> Result<(), String> {
    let mut ips = red_local::ips_locales();
    if config.ip_escucha.is_loopback() && !ips.contains(&config.ip_escucha) {
        ips.insert(0, config.ip_escucha);
    }
    let cert = certificado::asegurar_certificado(&config.dir_app, &ips)?;

    std::fs::create_dir_all(&config.dir_app)
        .map_err(|e| format!("no se pudo crear {}: {e}", config.dir_app.display()))?;
    std::fs::create_dir_all(&config.dir_agente)
        .map_err(|e| format!("no se pudo crear {}: {e}", config.dir_agente.display()))?;

    let listener = elegir_listener(config.ip_escucha, config.puerto_preferido)?;
    let puerto = listener
        .local_addr()
        .map_err(|e| format!("no se pudo leer el puerto: {e}"))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("listener no bloqueante: {e}"))?;
    let listener = tokio::net::TcpListener::from_std(listener)
        .map_err(|e| format!("listener tokio: {e}"))?;

    let audit_servidor = Arc::new(
        AuditLog::open(config.dir_app.join("server-audit.jsonl"))
            .map_err(|e| format!("auditoría del servidor: {e}"))?,
    );
    let store = Arc::new(
        ServerStore::open(config.dir_app.join("server-state.db"))
            .map_err(|e| format!("base de datos del servidor: {e}"))?,
    );
    let acceptor = rd_server::tls::acceptor(&cert.ruta_cert, &cert.ruta_clave)
        .map_err(|e| format!("TLS del servidor: {e}"))?;
    let router = rd_server::app_with_state(
        AppState::with_audit(audit_servidor).with_store(store),
    );

    let (apagado_srv_tx, apagado_srv_rx) = oneshot::channel::<()>();
    let servidor = tokio::spawn(async move {
        let _ = rd_server::tls::serve_with_shutdown(listener, acceptor, router, async move {
            let _ = apagado_srv_rx.await;
        })
        .await;
    });

    let identity = rd_agent::store::load_or_create_identity(&config.dir_agente)
        .map_err(|e| format!("identidad del agente: {e}"))?;
    let audit_agente = Arc::new(
        AuditLog::open(config.dir_agente.join("audit.jsonl"))
            .map_err(|e| format!("auditoría del agente: {e}"))?,
    );
    let mut cfg_agente = rd_agent::config::Config::from_env();
    cfg_agente.server_url = format!("wss://127.0.0.1:{puerto}/ws");
    cfg_agente.tls_ca = Some(cert.ruta_cert.clone());
    cfg_agente.device_name = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Este equipo".to_string());

    let (eventos_ag_tx, mut eventos_ag_rx) = tokio_mpsc::unbounded_channel::<AgentEvento>();
    let (parada_ag_tx, parada_ag_rx) = watch::channel(false);
    let contexto = AgentContext {
        config: cfg_agente,
        identity: identity.clone(),
        policy: config.policy.clone(),
        data_dir: config.dir_agente.clone(),
        audit: audit_agente,
        eventos: Some(eventos_ag_tx),
        parada: Some(parada_ag_rx),
    };
    let agente = tokio::spawn(rd_agent::transport::run_agent(contexto));

    let tx_eventos = tx.clone();
    let reenvio = tokio::spawn(async move {
        while let Some(evento) = eventos_ag_rx.recv().await {
            let traducido = match evento {
                AgentEvento::CodigoEmparejamiento { codigo, caduca_en } => {
                    EventoCompartir::Codigo { codigo, caduca_en }
                }
                AgentEvento::EmparejamientoResultado { cliente, aceptado } => {
                    EventoCompartir::EmparejamientoResultado { cliente, aceptado }
                }
                AgentEvento::SesionIniciada { cliente, permisos } => {
                    EventoCompartir::SesionIniciada { cliente, permisos }
                }
                AgentEvento::SesionTerminada { .. } => continue,
            };
            if tx_eventos.send(traducido).is_err() {
                break;
            }
        }
    });

    let device_id = identity.device_id();
    let _ = tx.send(EventoCompartir::Iniciado {
        info: InfoCompartir {
            puerto,
            ips,
            huella: cert.huella.clone(),
            device_id,
            ruta_certificado: cert.ruta_cert.clone(),
        },
    });

    let _ = parada_rx.await;
    let _ = apagado_srv_tx.send(());
    parada_ag_tx.send_replace(true);
    esperar_o_abortar(servidor, Duration::from_secs(3)).await;
    esperar_o_abortar(agente, Duration::from_secs(4)).await;
    reenvio.abort();
    let _ = tx.send(EventoCompartir::Detenido);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_agent::consent::DenyAll;

    fn temp(nombre: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rd-app-{nombre}-{}", rd_crypto::random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config_prueba(
        base: &std::path::Path,
        ip: IpAddr,
        puerto: u16,
        policy: Arc<dyn ConsentPolicy>,
    ) -> ConfigCompartir {
        ConfigCompartir {
            dir_app: base.join("app"),
            dir_agente: base.join("agent"),
            ip_escucha: ip,
            puerto_preferido: puerto,
            policy,
        }
    }

    #[test]
    fn el_puerto_ocupado_se_salta_y_se_elige_otro() {
        let ocupado = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let puerto = ocupado.local_addr().unwrap().port();
        let libre = elegir_listener(IpAddr::from([127, 0, 0, 1]), puerto).unwrap();
        let elegido = libre.local_addr().unwrap().port();
        assert_ne!(elegido, puerto, "debe elegir otro puerto libre");
        drop(libre);
    }

    #[test]
    fn compartir_abre_puerto_y_al_detener_libera_todo() {
        let base = temp("compartir");
        let mut comp = Compartir::iniciar(config_prueba(
            &base,
            IpAddr::from([127, 0, 0, 1]),
            0,
            Arc::new(DenyAll),
        ));
        let mut info = None;
        let mut codigo = None;
        let limite = std::time::Instant::now() + Duration::from_secs(10);
        while (info.is_none() || codigo.is_none()) && std::time::Instant::now() < limite {
            match comp.esperar(Duration::from_millis(100)) {
                Some(EventoCompartir::Iniciado { info: i }) => info = Some(i),
                Some(EventoCompartir::Codigo { codigo: c, .. }) => codigo = Some(c),
                Some(EventoCompartir::Error { mensaje }) => panic!("error al compartir: {mensaje}"),
                _ => {}
            }
        }
        let info = info.expect("no llegó el evento Iniciado");
        let codigo = codigo.expect("el agente no entregó su código de acceso");
        assert!(info.puerto > 0);
        assert_eq!(info.huella.len(), 64);
        assert_eq!(info.device_id.len(), 16);
        assert_eq!(codigo.len(), 6, "código inesperado: {codigo}");
        assert!(info.ips.contains(&IpAddr::from([127, 0, 0, 1])));
        assert!(info.ruta_certificado.is_file());

        // El puerto escucha y es el servidor TLS de la app (la huella coincide).
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let url = format!("wss://127.0.0.1:{}/ws", info.puerto);
        let huella = runtime
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(5), rd_net::probe_fingerprint(&url)).await
            })
            .expect("tiempo agotado sondeando el servidor")
            .expect("el servidor TLS debe aceptar el handshake");
        assert_eq!(huella, info.huella);
        drop(runtime);

        comp.detener();
        assert!(!comp.en_marcha(), "el hilo de Compartir debe haber terminado");
        // El puerto queda libre inmediatamente.
        let reutilizado = StdTcpListener::bind(("127.0.0.1", info.puerto));
        assert!(reutilizado.is_ok(), "el puerto no se liberó: {reutilizado:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn si_el_puerto_preferido_esta_ocupado_se_usa_otro_y_se_informa() {
        let base = temp("ocupado");
        let ocupado = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let puerto_ocupado = ocupado.local_addr().unwrap().port();
        let mut comp = Compartir::iniciar(config_prueba(
            &base,
            IpAddr::from([127, 0, 0, 1]),
            puerto_ocupado,
            Arc::new(DenyAll),
        ));
        let mut info = None;
        let limite = std::time::Instant::now() + Duration::from_secs(10);
        while info.is_none() && std::time::Instant::now() < limite {
            match comp.esperar(Duration::from_millis(100)) {
                Some(EventoCompartir::Iniciado { info: i }) => info = Some(i),
                Some(EventoCompartir::Error { mensaje }) => panic!("error al compartir: {mensaje}"),
                _ => {}
            }
        }
        let info = info.expect("no llegó Iniciado");
        assert_ne!(info.puerto, puerto_ocupado);
        comp.detener();
        let _ = std::fs::remove_dir_all(&base);
        drop(ocupado);
    }
}

//! Pasos de la conexión de la app: destino (IP y puerto), huella TOFU,
//! emparejamiento y preparación de la sesión.
//!
//! La UI llama a `preparar_conexion`; si devuelve `PrimeraVez` muestra la
//! huella y solo tras la confirmación llama a `confirmar_huella`. Una huella
//! distinta devuelve `HuellaCambiada` (bloqueada) y solo se sustituye si el
//! usuario acepta explícitamente y se vuelve a llamar a `confirmar_huella`.

use std::{net::IpAddr, path::Path, time::Duration};

use rd_client::{
    errores::{self, ErrorConexion},
    net::{emparejar, SeguridadTls},
    store::{self, PairedAgent},
    tofu::{self, DecisionHuella, MotivoConfirmacion},
};
use rd_crypto::Identity;

pub const PUERTO_POR_DEFECTO: u16 = 8443;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destino {
    pub ip: IpAddr,
    pub puerto: u16,
}

impl Destino {
    pub fn parsear(ip: &str, puerto: &str) -> Result<Self, ErrorConexion> {
        let ip_texto = ip.trim();
        let ip = ip_texto
            .parse::<IpAddr>()
            .map_err(|_| ErrorConexion::IpInvalida {
                direccion: ip_texto.to_string(),
            })?;
        let puerto_texto = puerto.trim();
        let puerto = if puerto_texto.is_empty() {
            PUERTO_POR_DEFECTO
        } else {
            match puerto_texto.parse::<u16>() {
                Ok(p) if p != 0 => p,
                _ => {
                    return Err(ErrorConexion::PuertoInvalido {
                        texto: puerto_texto.to_string(),
                    })
                }
            }
        };
        Ok(Self { ip, puerto })
    }

    pub fn url(&self) -> String {
        match self.ip {
            IpAddr::V4(v4) => format!("wss://{v4}:{}/ws", self.puerto),
            IpAddr::V6(v6) => format!("wss://[{v6}]:{}/ws", self.puerto),
        }
    }

    /// Clave local para huellas y equipos guardados (`ip:puerto`).
    pub fn host_clave(&self) -> String {
        format!("{}:{}", self.ip, self.puerto)
    }

    pub fn visible(&self) -> String {
        self.host_clave()
    }
}

/// Consulta la huella del certificado del host (solo handshake TLS, sin datos).
pub async fn consultar_huella(destino: &Destino) -> Result<String, ErrorConexion> {
    let url = destino.url();
    match tokio::time::timeout(Duration::from_secs(8), rd_net::probe_fingerprint(&url)).await {
        Err(_) => Err(ErrorConexion::Inalcanzable {
            direccion: destino.visible(),
        }),
        Ok(Err(e)) => Err(errores::error_de_net(&e, &destino.visible())),
        Ok(Ok(huella)) => Ok(huella),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasoHuella {
    /// Huella ya guardada e idéntica: se puede conectar sin preguntar.
    Lista { destino: Destino, huella: String },
    /// Primer contacto con este host: requiere confirmación explícita.
    PrimeraVez { destino: Destino, huella: String },
}

/// Consulta la huella y aplica la política TOFU. Nunca guarda nada por sí sola.
pub async fn preparar_conexion(
    destino: Destino,
    data_dir: &Path,
) -> Result<PasoHuella, ErrorConexion> {
    let huella = consultar_huella(&destino).await?;
    match tofu::evaluar(data_dir, &destino.host_clave(), &huella) {
        Ok(DecisionHuella::Aceptada { huella }) => Ok(PasoHuella::Lista { destino, huella }),
        Ok(DecisionHuella::RequiereConfirmacion {
            huella,
            motivo: MotivoConfirmacion::PrimeraVez,
        }) => Ok(PasoHuella::PrimeraVez { destino, huella }),
        Ok(DecisionHuella::RequiereConfirmacion {
            huella,
            motivo: MotivoConfirmacion::Cambiada { anterior },
        }) => Err(ErrorConexion::HuellaCambiada {
            anterior,
            nueva: huella,
        }),
        Err(e) => Err(ErrorConexion::Otro(e)),
    }
}

/// Guarda la huella tras la confirmación explícita del usuario.
pub fn confirmar_huella(
    data_dir: &Path,
    destino: &Destino,
    huella: &str,
) -> Result<(), ErrorConexion> {
    tofu::confirmar(data_dir, &destino.host_clave(), huella).map_err(ErrorConexion::Otro)
}

/// Obtiene el agente emparejado para el destino validando el TLS contra la
/// huella confirmada (modo normal TOFU).
pub async fn obtener_agente(
    destino: &Destino,
    huella: &str,
    data_dir: &Path,
    identity: &Identity,
    nombre: &str,
    codigo: &str,
) -> Result<PairedAgent, ErrorConexion> {
    if !tofu::huella_confiada(data_dir, &destino.host_clave(), huella) {
        return Err(ErrorConexion::HuellaInvalida);
    }
    obtener_agente_con_seguridad(
        destino,
        &SeguridadTls::Huella(huella.to_string()),
        data_dir,
        identity,
        nombre,
        codigo,
    )
    .await
}

/// Camino de «Opciones avanzadas»: TLS clásico (raíces públicas / RD_TLS_CA),
/// sin TOFU. Solo debe usarse si el usuario activa esa opción.
pub async fn obtener_agente_clasico(
    destino: &Destino,
    data_dir: &Path,
    identity: &Identity,
    nombre: &str,
    codigo: &str,
) -> Result<PairedAgent, ErrorConexion> {
    obtener_agente_con_seguridad(
        destino,
        &SeguridadTls::DelSistema,
        data_dir,
        identity,
        nombre,
        codigo,
    )
    .await
}

async fn obtener_agente_con_seguridad(
    destino: &Destino,
    seguridad: &SeguridadTls,
    data_dir: &Path,
    identity: &Identity,
    nombre: &str,
    codigo: &str,
) -> Result<PairedAgent, ErrorConexion> {
    let agentes = store::load_agents(data_dir);
    if let Some(agente) = store::agent_for_host(&agentes, &destino.host_clave()) {
        return Ok(agente.clone());
    }
    let codigo = codigo.trim();
    if codigo.is_empty() {
        return Err(ErrorConexion::CodigoIncorrectoOCaducado);
    }
    let resultado = emparejar(&destino.url(), seguridad, identity, codigo, nombre).await?;
    let agente = PairedAgent {
        device_id: resultado.device_id,
        public_key: resultado.agent_public_key,
        name: destino.visible(),
        paired_at_unix: store::now_unix(),
        host: destino.host_clave(),
    };
    store::upsert_agent(data_dir, agente.clone()).map_err(ErrorConexion::Otro)?;
    Ok(agente)
}

/// Olvida el agente guardado para un destino (p. ej. tras `no_autorizado`).
pub fn olvidar_agente_de(data_dir: &Path, destino: &Destino) {
    let agentes = store::load_agents(data_dir);
    if let Some(agente) = store::agent_for_host(&agentes, &destino.host_clave()) {
        let _ = store::remove_agent(data_dir, &agente.device_id);
    }
}

/// Nombre visible saneado (no vacío, máximo 64 caracteres).
pub fn nombre_visible(texto: &str) -> String {
    let limpio: String = texto
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect();
    if limpio.is_empty() {
        rd_client::textos::NOMBRE_POR_DEFECTO.to_string()
    } else {
        limpio
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsea_ip_y_puerto_opcional_y_construye_la_url() {
        let d = Destino::parsear(" 192.168.1.20 ", "").unwrap();
        assert_eq!(d.url(), "wss://192.168.1.20:8443/ws");
        assert_eq!(d.host_clave(), "192.168.1.20:8443");
        let d = Destino::parsear("192.168.1.20", "9000").unwrap();
        assert_eq!(d.url(), "wss://192.168.1.20:9000/ws");
        let d = Destino::parsear("::1", "8443").unwrap();
        assert_eq!(d.url(), "wss://[::1]:8443/ws");
    }

    #[test]
    fn rechaza_ip_y_puerto_invalidos() {
        assert!(matches!(
            Destino::parsear("", ""),
            Err(ErrorConexion::IpInvalida { .. })
        ));
        assert!(matches!(
            Destino::parsear("192.168.1.999", ""),
            Err(ErrorConexion::IpInvalida { .. })
        ));
        assert!(matches!(
            Destino::parsear("192.168.1.20", "70000"),
            Err(ErrorConexion::PuertoInvalido { .. })
        ));
        assert!(matches!(
            Destino::parsear("192.168.1.20", "0"),
            Err(ErrorConexion::PuertoInvalido { .. })
        ));
        assert!(matches!(
            Destino::parsear("192.168.1.20", "abc"),
            Err(ErrorConexion::PuertoInvalido { .. })
        ));
    }

    #[test]
    fn nombre_visible_se_limpia_y_tiene_valor_por_defecto() {
        assert_eq!(nombre_visible("   "), "Cliente");
        assert_eq!(nombre_visible("  Ana\n "), "Ana");
        assert!(nombre_visible(&"x".repeat(100)).chars().count() <= 64);
    }

    use crate::compartir::{Compartir, ConfigCompartir, EventoCompartir, InfoCompartir};
    use std::{
        path::PathBuf,
        sync::Arc,
        time::{Duration, Instant},
    };

    fn dir_prueba(nombre: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rd-conexion-{nombre}-{}",
            rd_crypto::random_hex(4)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn iniciar_compartir(
        base: &Path,
        policy: Arc<dyn rd_agent::consent::ConsentPolicy>,
    ) -> Compartir {
        Compartir::iniciar(ConfigCompartir {
            dir_app: base.join("app"),
            dir_agente: base.join("agent"),
            ip_escucha: IpAddr::from([127, 0, 0, 1]),
            puerto_preferido: 0,
            policy,
        })
    }

    fn esperar_inicio_y_codigo(comp: &mut Compartir) -> (InfoCompartir, String) {
        let mut info = None;
        let mut codigo = None;
        let limite = Instant::now() + Duration::from_secs(15);
        while (info.is_none() || codigo.is_none()) && Instant::now() < limite {
            match comp.esperar(Duration::from_millis(100)) {
                Some(EventoCompartir::Iniciado { info: i }) => info = Some(i),
                Some(EventoCompartir::Codigo { codigo: c, .. }) => codigo = Some(c),
                Some(EventoCompartir::Error { mensaje }) => panic!("error al compartir: {mensaje}"),
                _ => {}
            }
        }
        (
            info.expect("no llegó Iniciado"),
            codigo.expect("no llegó el código de acceso"),
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tofu_primera_vez_igual_y_huella_cambiada_bloqueada() {
        use rd_client::store;

        let base = dir_prueba("tofu");
        let client_dir = base.join("client");
        let mut comp = iniciar_compartir(&base, Arc::new(rd_agent::consent::DenyAll));
        let (info, _codigo) = esperar_inicio_y_codigo(&mut comp);
        let destino = Destino::parsear("127.0.0.1", &info.puerto.to_string()).unwrap();
        let host = destino.host_clave();

        // Primera vez: exige confirmación y no guarda ni conecta nada.
        let primera = preparar_conexion(destino.clone(), &client_dir)
            .await
            .expect("la consulta de huella debe funcionar");
        let huella = match primera {
            PasoHuella::PrimeraVez { huella, .. } => huella,
            otro => panic!("la primera vez debe exigir confirmación: {otro:?}"),
        };
        assert_eq!(huella, info.huella);
        assert_eq!(store::pin_for(&client_dir, &host), None);
        // Sin confirmación, obtener_agente ni siquiera abre conexión.
        let sin_confirmar = obtener_agente(
            &destino,
            &huella,
            &client_dir,
            &Identity::generate(),
            "Prueba",
            "123456",
        )
        .await;
        assert!(matches!(sin_confirmar, Err(ErrorConexion::HuellaInvalida)));

        // Tras confirmar, la segunda conexión se permite sin preguntar.
        confirmar_huella(&client_dir, &destino, &huella).unwrap();
        assert_eq!(
            preparar_conexion(destino.clone(), &client_dir).await.unwrap(),
            PasoHuella::Lista {
                destino: destino.clone(),
                huella: huella.clone()
            }
        );

        // Si la huella guardada no coincide con la del host, se bloquea.
        let otra = "00".repeat(32);
        store::save_pin(&client_dir, &host, &otra).unwrap();
        let bloqueada = preparar_conexion(destino.clone(), &client_dir).await;
        match bloqueada {
            Err(ErrorConexion::HuellaCambiada { anterior, nueva }) => {
                assert_eq!(anterior, otra);
                assert_eq!(nueva, huella);
            }
            otro => panic!("una huella distinta debe bloquearse: {otro:?}"),
        }
        // El bloqueo no pisa la huella guardada por su cuenta.
        assert_eq!(store::pin_for(&client_dir, &host), Some(otra.clone()));

        // Solo con confirmación explícita se sustituye y se vuelve a permitir.
        confirmar_huella(&client_dir, &destino, &huella).unwrap();
        assert!(matches!(
            preparar_conexion(destino, &client_dir).await.unwrap(),
            PasoHuella::Lista { .. }
        ));

        comp.detener();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(all(windows, debug_assertions))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cliente_por_loopback_empareja_y_el_host_aprueba_automatico_en_pruebas() {
        use rd_client::net::{NetCommand, NetEvent};
        use rd_client::store;
        use rd_proto::Permissions;
        use tokio::sync::mpsc as tokio_mpsc;

        let base = dir_prueba("e2e");
        let client_dir = base.join("client");
        let mut comp = iniciar_compartir(
            &base,
            Arc::new(rd_agent::consent::AutoApproveForTests),
        );
        let (info, codigo) = esperar_inicio_y_codigo(&mut comp);
        let destino = Destino::parsear("127.0.0.1", &info.puerto.to_string()).unwrap();
        let host = destino.host_clave();
        let identity = Identity::generate();

        // TOFU: primera vez + confirmación del usuario.
        let huella = match preparar_conexion(destino.clone(), &client_dir)
            .await
            .unwrap()
        {
            PasoHuella::PrimeraVez { huella, .. } => huella,
            otro => panic!("se esperaba PrimeraVez, llegó {otro:?}"),
        };
        confirmar_huella(&client_dir, &destino, &huella).unwrap();
        assert_eq!(store::pin_for(&client_dir, &host).as_deref(), Some(huella.as_str()));

        // Emparejamiento con IP + código (el host aprueba automáticamente solo en pruebas).
        let agente = obtener_agente(
            &destino,
            &huella,
            &client_dir,
            &identity,
            "Cliente de prueba",
            &codigo,
        )
        .await
        .expect("el emparejamiento por loopback debe funcionar");
        assert_eq!(agente.device_id, info.device_id);
        assert_eq!(store::load_agents(&client_dir).len(), 1);

        // Sesión real por wss con la huella fijada; el host concede vista y control.
        let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel::<NetCommand>();
        let (ev_tx, mut ev_rx) = tokio_mpsc::unbounded_channel::<NetEvent>();
        let ctx = eframe::egui::Context::default();
        let tarea = tokio::spawn(rd_client::net::run_session_con(
            destino.url(),
            SeguridadTls::Huella(huella.clone()),
            identity,
            agente,
            "Cliente de prueba".into(),
            Permissions::view_and_control(),
            ev_tx,
            cmd_rx,
            ctx,
        ));
        let limite = tokio::time::Instant::now() + Duration::from_secs(20);
        let permisos = loop {
            match tokio::time::timeout_at(limite, ev_rx.recv()).await {
                Ok(Some(NetEvent::SessionActive { permissions })) => break permissions,
                Ok(Some(NetEvent::FalloConexion { error })) => {
                    panic!("la sesión falló: {error:?}")
                }
                Ok(Some(NetEvent::Closed { reason, .. })) => {
                    panic!("la sesión se cerró antes de tiempo: {reason}")
                }
                Ok(Some(_)) => continue,
                Ok(None) => panic!("canal de eventos cerrado"),
                Err(_) => panic!("tiempo agotado esperando SessionActive"),
            }
        };
        assert!(permisos.view && permisos.control, "permisos: {permisos:?}");

        let _ = cmd_tx.send(NetCommand::EndSession);
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match ev_rx.recv().await {
                    Some(NetEvent::Closed { .. }) | None => break,
                    Some(_) => {}
                }
            }
        })
        .await;
        let _ = tarea.await;

        comp.detener();
        assert!(std::net::TcpListener::bind(("127.0.0.1", info.puerto)).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}

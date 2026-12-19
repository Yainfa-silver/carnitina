//! Clasificación de errores de conexión en mensajes claros para el usuario.
//!
//! Cada categoría tiene un título, una explicación y una acción concreta. Las
//! pruebas unitarias de este módulo comprueban que los cinco casos de producto
//! (IP, puerto/firewall, huella cambiada, código y rechazo del host) no se
//! confunden entre sí.

use crate::textos;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorConexion {
    IpInvalida { direccion: String },
    PuertoInvalido { texto: String },
    Inalcanzable { direccion: String },
    PuertoCerrado { direccion: String },
    HuellaCambiada { anterior: String, nueva: String },
    HuellaInvalida,
    CodigoIncorrectoOCaducado,
    HostRechazo,
    EquipoDesconectado,
    SesionEnCurso,
    NoAutorizado,
    Permisos,
    VersionIncompatible,
    DemasiadosIntentos,
    ServidorNoDisponible { detalle: String },
    RespuestaInesperada,
    Otro(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CategoriaError {
    IpIncorrectaOInalcanzable,
    PuertoCerradoOBloqueado,
    HuellaCambiada,
    CodigoIncorrectoOCaducado,
    HostRechazo,
    EquipoDesconectado,
    Seguridad,
    Servidor,
    Otro,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MensajeError {
    pub categoria: CategoriaError,
    pub titulo: &'static str,
    pub mensaje: String,
    pub accion: &'static str,
}

/// Clasifica un error de conexión en el texto y la acción que ve el usuario.
pub fn clasificar_error(error: &ErrorConexion) -> MensajeError {
    match error {
        ErrorConexion::IpInvalida { direccion } => MensajeError {
            categoria: CategoriaError::IpIncorrectaOInalcanzable,
            titulo: "La dirección IP no es válida",
            mensaje: format!(
                "«{direccion}» no es una dirección IP. Escribe solo números y puntos, por ejemplo 192.168.1.20."
            ),
            accion: "Copia la IP que aparece en la pantalla de «Compartir este equipo» del otro ordenador.",
        },
        ErrorConexion::PuertoInvalido { texto } => MensajeError {
            categoria: CategoriaError::PuertoCerradoOBloqueado,
            titulo: "El puerto no es válido",
            mensaje: format!(
                "«{texto}» no es un puerto entre 1 y 65535. El campo de puerto es opcional: si lo dejas vacío se usa el 8443."
            ),
            accion: "Escribe solo el número de puerto que muestra el otro equipo (por ejemplo 8443) o deja el campo vacío.",
        },
        ErrorConexion::Inalcanzable { direccion } => MensajeError {
            categoria: CategoriaError::IpIncorrectaOInalcanzable,
            titulo: "No se puede llegar a esa dirección IP",
            mensaje: format!(
                "La dirección IP {direccion} no responde. Puede estar mal escrita, ser de otra red o que el otro equipo esté apagado."
            ),
            accion: "Comprueba la IP en la pantalla del otro equipo, que los dos equipos estén en la misma red y que la aplicación esté abierta.",
        },
        ErrorConexion::PuertoCerrado { direccion } => MensajeError {
            categoria: CategoriaError::PuertoCerradoOBloqueado,
            titulo: "El puerto está cerrado o bloqueado",
            mensaje: format!(
                "En {direccion} no está escuchando la aplicación. El otro equipo puede no estar compartiendo, usar otro puerto o tener el firewall bloqueándolo."
            ),
            accion: "Comprueba el puerto que muestra el otro equipo. Si coincide, pulsa «Permitir en el firewall» en ese equipo y vuelve a intentarlo.",
        },
        ErrorConexion::HuellaCambiada { anterior, nueva } => MensajeError {
            categoria: CategoriaError::HuellaCambiada,
            titulo: "La identidad del otro equipo ha cambiado",
            mensaje: format!(
                "La huella de seguridad de ese equipo no coincide con la que se guardó la primera vez. Podría ser otro equipo o un intento de suplantación.\nHuella guardada: {anterior}\nHuella recibida: {nueva}"
            ),
            accion: "No continúes si no esperabas este cambio. Solo acepta la nueva huella si sabes con seguridad que el otro equipo cambió su certificado.",
        },
        ErrorConexion::HuellaInvalida => MensajeError {
            categoria: CategoriaError::Seguridad,
            titulo: "La huella de seguridad no es válida",
            mensaje: "La huella guardada de ese equipo está dañada.".to_string(),
            accion: "Vuelve a conectar y confirma de nuevo la huella que muestra el otro equipo.",
        },
        ErrorConexion::CodigoIncorrectoOCaducado => MensajeError {
            categoria: CategoriaError::CodigoIncorrectoOCaducado,
            titulo: "Código de acceso incorrecto o caducado",
            mensaje: "El código de acceso no es correcto o ya no sirve. Cada código dura 5 minutos y solo se puede usar una vez.".to_string(),
            accion: "Mira el código actual en la pantalla del otro equipo y escríbelo de nuevo.",
        },
        ErrorConexion::HostRechazo => MensajeError {
            categoria: CategoriaError::HostRechazo,
            titulo: "La otra persona rechazó la conexión",
            mensaje: "La otra persona no permitió el emparejamiento o la conexión.".to_string(),
            accion: "Pide a la persona del otro equipo que pulse «Permitir» y vuelve a intentarlo. Si no contesta, espera a que acepte.",
        },
        ErrorConexion::EquipoDesconectado => MensajeError {
            categoria: CategoriaError::EquipoDesconectado,
            titulo: "El otro equipo no está compartiendo",
            mensaje: "La aplicación del otro equipo no está conectada o ha dejado de compartir.".to_string(),
            accion: "Comprueba que el otro equipo tenga la aplicación abierta y mostrando «Compartiendo», y vuelve a intentarlo.",
        },
        ErrorConexion::SesionEnCurso => MensajeError {
            categoria: CategoriaError::Servidor,
            titulo: "El otro equipo ya está en otra conexión",
            mensaje: "El otro equipo está ocupado en otra sesión.".to_string(),
            accion: "Espera a que termine la otra conexión y vuelve a intentarlo.",
        },
        ErrorConexion::NoAutorizado => MensajeError {
            categoria: CategoriaError::HostRechazo,
            titulo: "Este equipo ya no tiene permiso en el otro",
            mensaje: "El otro equipo ya no tiene a este equipo como equipo de confianza.".to_string(),
            accion: "Vuelve a conectar con un código de acceso nuevo del otro equipo.",
        },
        ErrorConexion::Permisos => MensajeError {
            categoria: CategoriaError::HostRechazo,
            titulo: "El otro equipo no concedió los permisos pedidos",
            mensaje: "La otra persona denegó el permiso de ver o controlar.".to_string(),
            accion: "Vuelve a intentarlo y elige cómo quieres conectarte; la otra persona puede permitir solo la vista.",
        },
        ErrorConexion::VersionIncompatible => MensajeError {
            categoria: CategoriaError::Servidor,
            titulo: "Versiones distintas de la aplicación",
            mensaje: "Los dos equipos usan versiones que no se entienden entre sí.".to_string(),
            accion: "Actualiza la aplicación en los dos equipos y vuelve a intentarlo.",
        },
        ErrorConexion::DemasiadosIntentos => MensajeError {
            categoria: CategoriaError::Servidor,
            titulo: "Demasiados intentos seguidos",
            mensaje: "El servidor ha bloqueado temporalmente los intentos desde este equipo.".to_string(),
            accion: "Espera un minuto y vuelve a intentarlo.",
        },
        ErrorConexion::ServidorNoDisponible { detalle } => {
            eprintln!("conexión fallida: {detalle}");
            MensajeError {
                categoria: CategoriaError::Servidor,
                titulo: "No se pudo hablar con el otro equipo",
                mensaje: "La conexión se abrió, pero el otro equipo no respondió como se esperaba. Puede que el puerto sea de otro programa o que el firewall corte la conexión.".to_string(),
                accion: "Comprueba la IP y el puerto que muestra el otro equipo, y vuelve a intentarlo.",
            }
        }
        ErrorConexion::RespuestaInesperada => MensajeError {
            categoria: CategoriaError::Servidor,
            titulo: "Respuesta inesperada del otro equipo",
            mensaje: textos::ERROR_MENSAJE_INESPERADO.to_string(),
            accion: "Comprueba que los dos equipos tengan la misma versión y vuelve a intentarlo.",
        },
        ErrorConexion::Otro(detalle) => {
            eprintln!("conexión fallida: {detalle}");
            MensajeError {
                categoria: CategoriaError::Otro,
                titulo: "No se pudo completar la conexión",
                mensaje: textos::ERROR_SERVIDOR_GENERICO.to_string(),
                accion: "Vuelve a intentarlo. Si sigue fallando, revisa la IP, el puerto y el código que muestra el otro equipo.",
            }
        }
    }
}

/// Traduce un error de E/S al clasificar la conexión TCP con el otro equipo.
pub fn error_de_io(io: &std::io::Error, direccion: &str) -> ErrorConexion {
    use std::io::ErrorKind;
    match io.kind() {
        ErrorKind::ConnectionRefused => ErrorConexion::PuertoCerrado {
            direccion: direccion.to_string(),
        },
        ErrorKind::TimedOut
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkUnreachable
        | ErrorKind::NetworkDown
        | ErrorKind::AddrNotAvailable
        | ErrorKind::WouldBlock => ErrorConexion::Inalcanzable {
            direccion: direccion.to_string(),
        },
        ErrorKind::InvalidInput => ErrorConexion::IpInvalida {
            direccion: direccion.to_string(),
        },
        _ => ErrorConexion::ServidorNoDisponible {
            detalle: format!("{direccion}: {io}"),
        },
    }
}

/// Traduce un error de la capa TLS/WebSocket a la clasificación de producto.
pub fn error_de_net(e: &rd_net::NetError, direccion: &str) -> ErrorConexion {
    match e {
        rd_net::NetError::Io(io) => error_de_io(io, direccion),
        rd_net::NetError::InvalidUrl(_) => ErrorConexion::IpInvalida {
            direccion: direccion.to_string(),
        },
        rd_net::NetError::InsecureNotAllowed => ErrorConexion::Otro(e.to_string()),
        rd_net::NetError::FingerprintMismatch { expected, actual } => {
            ErrorConexion::HuellaCambiada {
                anterior: expected.clone(),
                nueva: actual.clone(),
            }
        }
        rd_net::NetError::InvalidFingerprint(_) => ErrorConexion::HuellaInvalida,
        rd_net::NetError::Tls(_) | rd_net::NetError::WebSocket(_) => {
            ErrorConexion::ServidorNoDisponible {
                detalle: e.to_string(),
            }
        }
    }
}

/// Errores devueltos por el servidor en mensajes `Error { code, message }`.
pub fn error_de_codigo_servidor(code: &str, message: &str) -> ErrorConexion {
    match code {
        "pairing_failed" => ErrorConexion::CodigoIncorrectoOCaducado,
        "agent_offline" => ErrorConexion::EquipoDesconectado,
        "rate_limited" => ErrorConexion::DemasiadosIntentos,
        "version_incompatible" => ErrorConexion::VersionIncompatible,
        other => ErrorConexion::Otro(format!("{other}: {message}")),
    }
}

/// Motivos de `SessionRejected` del servidor.
pub fn error_de_rechazo_sesion(reason: &str) -> ErrorConexion {
    match reason {
        "denegado_por_el_host" | "denegado_por_el_usuario" => ErrorConexion::HostRechazo,
        "agente_desconectado" => ErrorConexion::EquipoDesconectado,
        "sesion_en_curso" => ErrorConexion::SesionEnCurso,
        "no_autorizado" => ErrorConexion::NoAutorizado,
        "permisos_no_validos" | "solicitud_no_valida" => ErrorConexion::Permisos,
        other => ErrorConexion::Otro(format!("motivo de rechazo: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn los_cinco_errores_de_producto_tienen_mensaje_y_accion_distintos() {
        let casos = [
            (
                ErrorConexion::Inalcanzable {
                    direccion: "10.0.0.9".into(),
                },
                CategoriaError::IpIncorrectaOInalcanzable,
            ),
            (
                ErrorConexion::PuertoCerrado {
                    direccion: "10.0.0.9:8443".into(),
                },
                CategoriaError::PuertoCerradoOBloqueado,
            ),
            (
                ErrorConexion::HuellaCambiada {
                    anterior: "aa".repeat(32),
                    nueva: "bb".repeat(32),
                },
                CategoriaError::HuellaCambiada,
            ),
            (
                ErrorConexion::CodigoIncorrectoOCaducado,
                CategoriaError::CodigoIncorrectoOCaducado,
            ),
            (ErrorConexion::HostRechazo, CategoriaError::HostRechazo),
        ];
        let mensajes: Vec<MensajeError> = casos.iter().map(|(e, _)| clasificar_error(e)).collect();
        for ((_, cat), m) in casos.iter().zip(&mensajes) {
            assert_eq!(m.categoria, *cat);
            assert!(!m.titulo.is_empty());
            assert!(!m.mensaje.is_empty());
            assert!(m.accion.len() > 20, "la acción debe indicar qué hacer");
        }
        for i in 0..mensajes.len() {
            for j in (i + 1)..mensajes.len() {
                assert_ne!(mensajes[i].titulo, mensajes[j].titulo);
                assert_ne!(mensajes[i].mensaje, mensajes[j].mensaje);
                assert_ne!(mensajes[i].accion, mensajes[j].accion);
            }
        }
    }

    #[test]
    fn los_errores_de_red_se_clasifican_por_su_causa() {
        let dir = "192.168.1.50:8443";
        let rechazado = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        assert!(matches!(
            error_de_io(&rechazado, dir),
            ErrorConexion::PuertoCerrado { .. }
        ));
        let agotado = std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout");
        assert!(matches!(
            error_de_io(&agotado, dir),
            ErrorConexion::Inalcanzable { .. }
        ));
        let inalcanzable = std::io::Error::new(std::io::ErrorKind::HostUnreachable, "no route");
        assert!(matches!(
            error_de_io(&inalcanzable, dir),
            ErrorConexion::Inalcanzable { .. }
        ));
        assert_eq!(
            clasificar_error(&ErrorConexion::IpInvalida {
                direccion: "no-es-ip".into()
            })
            .categoria,
            CategoriaError::IpIncorrectaOInalcanzable
        );
    }

    #[test]
    fn codigos_del_servidor_y_rechazos_se_traducen() {
        assert_eq!(
            error_de_codigo_servidor("pairing_failed", ""),
            ErrorConexion::CodigoIncorrectoOCaducado
        );
        assert_eq!(
            error_de_codigo_servidor("agent_offline", ""),
            ErrorConexion::EquipoDesconectado
        );
        assert_eq!(
            error_de_codigo_servidor("rate_limited", ""),
            ErrorConexion::DemasiadosIntentos
        );
        assert_eq!(
            error_de_codigo_servidor("version_incompatible", ""),
            ErrorConexion::VersionIncompatible
        );
        assert_eq!(
            error_de_rechazo_sesion("denegado_por_el_usuario"),
            ErrorConexion::HostRechazo
        );
        assert_eq!(
            error_de_rechazo_sesion("no_autorizado"),
            ErrorConexion::NoAutorizado
        );
        let mut fd = rd_net::NetError::FingerprintMismatch {
            expected: "aa".into(),
            actual: "bb".into(),
        };
        assert!(matches!(
            error_de_net(&fd, "192.168.1.50:8443"),
            ErrorConexion::HuellaCambiada { .. }
        ));
        fd = rd_net::NetError::InvalidFingerprint("x".into());
        assert_eq!(
            error_de_net(&fd, "192.168.1.50:8443"),
            ErrorConexion::HuellaInvalida
        );
    }
}

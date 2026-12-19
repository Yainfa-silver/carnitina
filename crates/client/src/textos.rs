//! Textos visibles del cliente, centralizados para poder traducirlos más tarde.

pub const APP_TITLE: &str = "Escritorio remoto";
pub const NOMBRE_POR_DEFECTO: &str = "Cliente";
pub const CERRAR: &str = "Cerrar";
pub const VOLVER: &str = "Volver";
pub const CANCELAR: &str = "Cancelar";
pub const REINTENTAR: &str = "Reintentar";
pub const TERMINAR: &str = "Terminar";
pub const ESTADO: &str = "Estado";
pub const LISTO: &str = "Listo";
pub const CONECTANDO: &str = "Conectando";
pub const CONECTADO: &str = "Conectado";
pub const SIN_CONEXION: &str = "Sin conexión";
pub const SIN_NOVEDAD: &str = "Sin avisos.";
pub const ANUNCIO_INICIAL: &str = "Elige una opción para empezar.";

pub const INICIO_PREGUNTA: &str = "¿Qué quieres hacer?";
pub const INICIO_EXPLICACION: &str = "Elige una opción para empezar.";
pub const CONECTAR_A_OTRO_EQUIPO: &str = "Conectar a otro equipo";
pub const MIS_EQUIPOS: &str = "Mis equipos";
pub const OPCIONES_AVANZADAS: &str = "Opciones avanzadas";
pub const SERVIDOR_ETIQUETA: &str = "Servidor";
pub const CERTIFICADOS_INFO: &str =
    "Certificados: la conexión con el servidor se comprueba automáticamente.";
pub const MI_NUMERO_ETIQUETA: &str = "Número de este equipo (dato técnico)";
pub const OPCIONES_AVANZADAS_AYUDA: &str =
    "Estos datos son técnicos; normalmente no hace falta cambiarlos.";

pub const PRIMERA_VEZ_TITULO: &str =
    "Escribe el número y el código que aparecen en el otro equipo";
pub const PRIMERA_VEZ_EXPLICACION: &str =
    "Los dos datos están a la vista en la pantalla del otro equipo.";
pub const NUMERO_CAMPO: &str = "Número del equipo";
pub const NUMERO_PISTA: &str = "Letras y números que aparecen en el otro equipo";
pub const CODIGO_CAMPO: &str = "Código de acceso";
pub const CODIGO_PISTA: &str = "6 dígitos";
pub const TU_NOMBRE_CAMPO: &str = "Tu nombre (la otra persona lo verá)";
pub const CONECTAR_POR_PRIMERA_VEZ: &str = "Conectar por primera vez";
pub const PRIMERA_VEZ_AYUDA: &str = "Escribe los datos que aparecen en el otro equipo.";

pub const PIDE_QUE_ACEPTE: &str = "Pide a la persona del otro equipo que acepte";
pub const ESPERANDO_PRIMERA_VEZ: &str =
    "Así autorizas este equipo para conectarte por primera vez.";
pub const ESPERANDO_SESION: &str = "En cuanto acepte, verás su pantalla.";
pub const RECONEXION_AVISO: &str =
    "Cuando vuelva a conectar, la otra persona tendrá que aceptar.";
pub fn reconectando_en(segundos: u64, intento: u32, max_intentos: u32) -> String {
    format!(
        "Se perdió la conexión. Volviendo a conectar en {segundos} s… (intento {intento}/{max_intentos})"
    )
}

pub const ELIGE_PERMISO_PREGUNTA: &str = "¿Solo quieres mirar o también controlar?";
pub const SOLO_MIRAR: &str = "Solo mirar";
pub const SOLO_MIRAR_EXPLICACION: &str =
    "Ves la pantalla del otro equipo, sin usar su ratón ni su teclado.";
pub const MIRAR_Y_CONTROLAR: &str = "Mirar y controlar";
pub const MIRAR_Y_CONTROLAR_EXPLICACION: &str =
    "Ves la pantalla y puedes usar su ratón y su teclado.";
pub const COMPARTIR_TEXTO: &str = "También quiero copiar y pegar texto entre los dos equipos";
pub const ELIGE_PERMISO_AYUDA: &str = "Elige cómo quieres conectarte a este equipo.";
pub fn equipo_numero(n: usize) -> String {
    format!("Equipo {n}")
}
pub const EQUIPO_REMOTO: &str = "Equipo remoto";
pub const SIN_EQUIPOS: &str = "Todavía no tienes equipos guardados.";
pub const CONECTAR: &str = "Conectar";
pub const QUITAR: &str = "Quitar";
pub const DETALLES: &str = "Detalles";
pub const NUMERO_EQUIPO_DETALLE: &str = "Número del equipo";
pub const QUITAR_EXPLICACION: &str =
    "Quitar solo borra el equipo de esta lista. En el otro equipo pueden quitar tu acceso cuando quieran.";
pub const ANADIDO_DETALLE: &str = "Guardado en este ordenador.";

pub const CONEXION_RAPIDA: &str = "Conexión rápida (en la misma red)";
pub const CONEXION_POR_INTERNET: &str = "Conexión por internet";
pub const CALIDAD_PREFIJO: &str = "Conexión";
pub const CALIDAD_COMPROBANDO: &str = "comprobando…";
pub const CALIDAD_BUENA: &str = "buena";
pub const CALIDAD_REGULAR: &str = "regular";
pub const CALIDAD_MALA: &str = "mala";
pub fn calidad_etiqueta(calidad: &str) -> String {
    format!("{CALIDAD_PREFIJO}: {calidad}")
}
pub const SOLO_MIRAR_INDICADOR: &str = "Solo mirar";
pub const PORTAPAPELES_AYUDA: &str =
    "Portapapeles: copia texto en tu equipo y pulsa Ctrl+V aquí para enviarlo.";
pub const ESPERANDO_IMAGEN: &str = "Conectando… esperando la imagen del otro equipo.";
pub const NO_LLEGA_IMAGEN: &str = "No llega la imagen. Esperando…";
pub fn sin_imagen_hace(segundos: u64) -> String {
    format!("Llevamos {segundos} s sin recibir imagen.")
}
pub const REINTENTANDO_IMAGEN: &str = "Reintentando recibir la imagen…";
pub const PANTALLA_ETIQUETA: &str = "Pantalla";
pub fn pantalla_numero(n: usize) -> String {
    format!("Pantalla {n}")
}
pub fn pantalla_detalle(n: usize, ancho: u32, alto: u32) -> String {
    format!("Pantalla {n} ({ancho}×{alto})")
}

pub const FALTA_NUMERO_O_CODIGO: &str =
    "Falta el número del equipo o el código de acceso. Escribe los dos datos que aparecen en el otro equipo.";
pub const CONECTANDO_POR_PRIMERA_VEZ: &str = "Conectando por primera vez…";
pub const PIDIENDO_PERMISO: &str = "Pidiendo permiso a la otra persona…";
pub const CANCELADO: &str = "Has cancelado. No se ha hecho ningún cambio.";
pub fn equipo_quitado(nombre: &str) -> String {
    format!(
        "Has quitado «{nombre}» de Mis equipos. En el otro equipo aún tiene tu acceso; allí pueden quitarlo cuando quieran."
    )
}
pub const ERROR_QUITAR_EQUIPO: &str =
    "No se pudo quitar el equipo. Cierra la aplicación, vuelve a abrirla e inténtalo de nuevo.";
pub const IDENTIDAD_NO_COINCIDE: &str =
    "El otro equipo no coincide con el número indicado. Vuelve a escribir el número y el código que aparecen en el otro equipo.";
pub const EQUIPO_ANADIDO: &str =
    "Equipo añadido a Mis equipos. Elige cómo quieres conectarte.";
pub const ERROR_GUARDAR_EQUIPO: &str =
    "No se pudo guardar el equipo en este ordenador. Comprueba que tengas espacio libre y vuelve a intentarlo.";
pub const RECHAZO_POR_DEFECTO: &str =
    "La otra persona no permitió la conexión. Puedes volver a intentarlo.";
pub const CONECTADO_OK: &str = "Conexión establecida.";
pub const IMAGEN_RECUPERADA: &str = "La imagen vuelve a llegar.";
pub const CONEXION_RAPIDA_ACTIVADA: &str = "Conexión rápida (en la misma red) activada.";
pub const CONEXION_INTERNET_ACTIVADA: &str = "Ahora la conexión va por internet.";
pub const CONEXION_LENTA: &str =
    "La conexión va lenta. Puede que la pantalla tarde un poco.";
pub const CONEXION_ESTABLE: &str = "La conexión vuelve a ir bien.";
pub const TEXTO_RECIBIDO: &str = "Texto recibido en tu portapapeles.";
pub const TEXTO_ENVIADO: &str = "Texto enviado al otro equipo.";
pub const TERMINANDO_CONEXION: &str = "Terminando la conexión…";
pub const HAS_TERMINADO: &str = "Has terminado la conexión.";
pub const NO_SE_PUDO_RECONECTAR: &str =
    "Se perdió la conexión y no se pudo volver a conectar. Comprueba que el otro equipo siga encendido y vuelve a intentarlo desde «Mis equipos».";

pub fn con_ayuda(motivo: &str) -> String {
    let texto = motivo.trim();
    if texto.is_empty() {
        return "No se pudo completar la conexión. Comprueba tu conexión y vuelve a intentarlo desde «Mis equipos».".to_string();
    }
    let minusculas = texto.to_lowercase();
    let ya_ayuda = [
        "inténtalo",
        "intentalo",
        "vuelve a",
        "comprueba",
        "revisa",
        "puedes volver",
        "espera a que",
        "actualiza",
        "conéctate",
        "pide a",
    ]
    .iter()
    .any(|clave| minusculas.contains(clave));
    if ya_ayuda {
        texto.to_string()
    } else {
        format!(
            "{texto} Comprueba tu conexión y vuelve a intentarlo desde «Mis equipos»."
        )
    }
}

pub const ERROR_SERVIDOR_INACCESIBLE: &str =
    "No se pudo conectar con el servidor. Comprueba que tengas internet y vuelve a intentarlo.";
pub const ERROR_SIN_RESPUESTA: &str =
    "No hubo respuesta a tiempo. Comprueba tu conexión y vuelve a intentarlo.";
pub const ERROR_SERVIDOR_CERRADO: &str =
    "El servidor cerró la conexión. Vuelve a intentarlo en unos segundos.";
pub const ERROR_VERSION: &str =
    "Los equipos usan versiones distintas de la aplicación. Actualiza la aplicación en los dos equipos y vuelve a intentarlo.";
pub const ERROR_DEMASIADOS_INTENTOS: &str =
    "Demasiados intentos. Espera un minuto y vuelve a intentarlo.";
pub const ERROR_SERVIDOR_GENERICO: &str =
    "El servidor rechazó la solicitud. Vuelve a intentarlo en unos segundos.";
pub const ERROR_PAREJA_DATOS: &str =
    "El número o el código no son correctos, o el código de acceso ha caducado. Revisa los datos que aparecen en el otro equipo y vuelve a intentarlo.";
pub const ERROR_EQUIPO_NO_CONECTADO: &str =
    "El otro equipo no está conectado. Comprueba que tenga la aplicación abierta y vuelve a intentarlo.";
pub const ERROR_RECHAZO_HOST: &str =
    "La otra persona no lo permitió. Puedes volver a intentarlo o pedirle que permita la conexión.";
pub const ERROR_EQUIPO_DESCONECTADO: &str =
    "El otro equipo se ha desconectado. Comprueba que siga encendido y vuelve a intentarlo.";
pub const ERROR_SESION_EN_CURSO: &str =
    "El otro equipo ya está en otra conexión. Espera a que termine e inténtalo de nuevo.";
pub const ERROR_NO_AUTORIZADO: &str =
    "Este equipo ya no tiene permiso en el otro. Tendrás que conectar con él por primera vez otra vez.";
pub const ERROR_PERMISOS: &str =
    "El otro equipo no pudo darte el permiso pedido. Vuelve a intentarlo y elige otra opción.";
pub const ERROR_RECHAZO_SESION: &str =
    "La otra persona rechazó la conexión. Vuelve a intentarlo.";
pub const ERROR_FIN_OTRO: &str =
    "La otra persona terminó la conexión. Puedes volver a conectarte cuando quieras.";
pub const ERROR_CORTE_REMOTO: &str =
    "La otra persona cortó la conexión desde su equipo. Puedes volver a conectarte cuando quieras.";
pub const ERROR_INACTIVIDAD: &str =
    "La conexión se cerró por inactividad. Vuelve a conectarte cuando quieras.";
pub const ERROR_DURACION: &str =
    "La conexión se cerró tras el tiempo máximo permitido. Puedes volver a conectarte.";
pub const ERROR_FIN_GENERICO: &str =
    "La conexión se cerró. Vuelve a intentarlo desde «Mis equipos».";
pub const ERROR_SEGURIDAD_CLAVE: &str =
    "No se pudo comprobar la seguridad de la conexión. Vuelve a intentarlo; si sigue fallando, conecta el equipo por primera vez otra vez.";
pub const ERROR_SEGURIDAD_FIRMA: &str =
    "No se pudo comprobar la seguridad de la conexión. Vuelve a intentarlo; si sigue fallando, conecta el equipo por primera vez otra vez.";
pub const ERROR_MENSAJE_INESPERADO: &str =
    "La conexión recibió una respuesta inesperada. Vuelve a intentarlo.";
pub const ERROR_RED: &str =
    "Se perdió la conexión de red. Comprueba tu conexión y vuelve a intentarlo.";
pub const ERROR_DESCIFRADO: &str =
    "No se pudo comprobar la seguridad de la conexión. Vuelve a intentarlo desde «Mis equipos».";
pub const ERROR_ENVIO: &str =
    "No se pudo hablar con el servidor. Comprueba tu conexión y vuelve a intentarlo.";
pub const ERROR_RESPUESTA_RARA: &str =
    "El servidor envió una respuesta que no se entiende. Vuelve a intentarlo.";

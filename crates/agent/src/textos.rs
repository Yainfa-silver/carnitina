//! Textos visibles del host (diálogos y aviso permanente), centralizados.
pub const TITULO_SOLICITUD: &str = "Solicitud de conexión";
pub fn titulo_quiere(nombre: &str) -> String {
    format!("«{nombre}» quiere conectarse a este equipo")
}
pub const QUIERE_VER: &str = "Ver tu pantalla";
pub const QUIERE_CONTROLAR: &str = "Controlar tu ratón y teclado";
pub const QUIERE_VER_Y_CONTROLAR: &str = "Ver y controlar tu ratón y teclado";
pub const QUIERE_PORTAPAPELES: &str = "Copiar y pegar texto entre los dos equipos";
pub const PORTAPAPELES_DETALLE: &str =
    "También quiere copiar y pegar texto entre los dos equipos.";
pub const DETALLE_VER: &str =
    "Si lo permites, verá tu pantalla mientras dure la conexión. No podrá usar tu ratón ni tu teclado salvo que lo permitas en el siguiente paso.";
pub const DETALLE_CONTROL: &str =
    "Si lo permites, podrá mover tu ratón y usar tu teclado mientras dure la conexión. Puedes cortar cuando quieras con el botón rojo o Ctrl+Alt+F12.";
pub const AVISO_LLAMADAS: &str =
    "Si alguien te llama pidiéndote que aceptes, no lo hagas";
pub const PERMITIR: &str = "Permitir";
pub const NO_PERMITIR: &str = "No permitir";
pub const AYUDA_TECLADO: &str =
    "Tab: cambiar opción · Enter: elegir · Esc: no permitir";
pub const TITULO_PRIMERA_VEZ: &str = "Conectar por primera vez";
pub fn primera_vez_titulo(nombre: &str) -> String {
    format!("«{nombre}» quiere conectarse a este equipo por primera vez")
}
pub const PRIMERA_VEZ_DETALLE: &str =
    "Si lo permites, podrá pedirte conectarte más adelante. Siempre te pedirá permiso antes de ver tu pantalla.";
pub fn aviso_ver(nombre: &str) -> String {
    format!("{nombre} está viendo tu pantalla")
}
pub fn aviso_control(nombre: &str) -> String {
    format!("{nombre} está viendo tu pantalla y controlando tu ratón y teclado")
}
pub const TERMINAR_AHORA: &str = "Terminar ahora";
pub const ATAJO: &str = "Atajo: Ctrl+Alt+F12";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn textos_fijos_del_host() {
        assert_eq!(AVISO_LLAMADAS, "Si alguien te llama pidiéndote que aceptes, no lo hagas");
        assert_eq!(PERMITIR, "Permitir");
        assert_eq!(NO_PERMITIR, "No permitir");
        assert_eq!(QUIERE_VER, "Ver tu pantalla");
        assert_eq!(QUIERE_VER_Y_CONTROLAR, "Ver y controlar tu ratón y teclado");
        assert!(aviso_ver("Ana").contains("Ana está viendo tu pantalla"));
        assert!(aviso_control("Ana").contains("Ana está viendo tu pantalla"));
        assert_eq!(TERMINAR_AHORA, "Terminar ahora");
    }
}

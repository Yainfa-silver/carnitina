//! Agente host: se ejecuta en el equipo que será controlado.

pub mod capture;
pub mod config;
pub mod consent;
pub mod encode;
pub mod input;
pub mod session;
pub mod store;
pub mod transport;

#[cfg(windows)]
pub mod win;

/// En plataformas sin integración nativa el indicador no existe y el atajo de
/// emergencia no se registra; el resto del flujo funciona con inyector nulo.
#[cfg(not(windows))]
pub mod win {
    use tokio::sync::mpsc::UnboundedSender;

    pub fn spawn_kill_hotkey(_tx: UnboundedSender<()>) {}

    pub struct ControlIndicator;

    impl ControlIndicator {
        pub fn show(_control: bool) -> Option<Self> {
            None
        }
    }
}

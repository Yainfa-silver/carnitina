//! Agente host: se ejecuta en el equipo que será controlado.

pub mod audio;
pub mod capture;
pub mod clipboard;
pub mod config;
pub mod consent;
pub mod encode;
pub mod files;
pub mod input;
pub mod service;
pub mod session;
pub mod store;
pub mod textos;
pub mod transport;

#[cfg(windows)]
pub mod win;

/// En plataformas sin integración nativa el indicador no existe y el atajo de
/// emergencia no se registra; el resto del flujo funciona con inyector nulo.
#[cfg(not(windows))]
pub mod win {
    use tokio::sync::mpsc::UnboundedSender;

    pub fn spawn_kill_hotkey(_tx: UnboundedSender<()>) {}

    pub fn spawn_kill_hotkey_cancelable(
        _tx: UnboundedSender<()>,
        _stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Option<std::thread::JoinHandle<()>> {
        None
    }

    pub fn cursor_position() -> Option<(u16, u16, bool)> {
        None
    }

    pub struct ControlIndicator;

    impl ControlIndicator {
        pub fn show(
            _control: bool,
            _client_name: &str,
            _terminate: UnboundedSender<()>,
        ) -> Option<Self> {
            None
        }
    }
}

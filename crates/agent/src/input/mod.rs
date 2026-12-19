//! Inyección de entrada en el host. Implementación Windows: SendInput.

use rd_proto::{InputEvent, Permissions};

pub use rd_proto::MouseButton;

#[derive(Debug, thiserror::Error)]
pub enum InputError {
    #[error("permiso de control denegado")]
    Denied,
    #[error("inyección de entrada fallida: {0}")]
    Failed(String),
}

pub trait InputInjector: Send {
    fn inject(&mut self, event: &InputEvent) -> Result<(), InputError>;
}

/// Descarta todos los eventos.
pub struct NullInjector;

impl NullInjector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for NullInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl InputInjector for NullInjector {
    fn inject(&mut self, _event: &InputEvent) -> Result<(), InputError> {
        Ok(())
    }
}

/// Envoltorio que bloquea cualquier inyección si la sesión no tiene permiso de control.
pub struct PermissionGuard<I> {
    inner: I,
    permissions: Permissions,
}

impl<I: InputInjector> PermissionGuard<I> {
    pub fn new(inner: I, permissions: Permissions) -> Self {
        Self { inner, permissions }
    }
}

impl<I: InputInjector> InputInjector for PermissionGuard<I> {
    fn inject(&mut self, event: &InputEvent) -> Result<(), InputError> {
        if !self.permissions.control {
            return Err(InputError::Denied);
        }
        self.inner.inject(event)
    }
}

pub type DefaultInjector = PermissionGuard<PlatformInjector>;

/// Crea el inyector de entrada real de la plataforma, envuelto en `PermissionGuard`.
pub fn platform_injector(permissions: Permissions) -> DefaultInjector {
    PermissionGuard::new(PlatformInjector::new(), permissions)
}

#[cfg(windows)]
pub type PlatformInjector = win::WindowsInjector;

#[cfg(not(windows))]
pub type PlatformInjector = NullInjector;

// Este módulo es la única parte del agente que llama a SendInput. El permiso
// `allow(unsafe_code)` se concede a la función que llama y a la prueba que lee
// la unión de `INPUT`, no al módulo entero.
#[cfg(windows)]
pub mod win {
    use super::*;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEINPUT, MOUSE_EVENT_FLAGS,
        MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
        MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
        MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN,
        MOUSEEVENTF_XUP, VIRTUAL_KEY,
    };

    const XBUTTON1: u32 = 1;
    const XBUTTON2: u32 = 2;

    /// Inyector basado en `SendInput`. No puede actuar sobre ventanas elevadas (UIPI)
    /// salvo que el agente se ejecute con más privilegios.
    pub struct WindowsInjector;

    impl WindowsInjector {
        pub fn new() -> Self {
            Self
        }
    }

    impl Default for WindowsInjector {
        fn default() -> Self {
            Self::new()
        }
    }

    fn mouse_input(flags: MOUSE_EVENT_FLAGS, dx: i32, dy: i32, data: u32) -> INPUT {
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn key_input(scan_code: u16, extended: bool, pressed: bool) -> INPUT {
        let mut flags: KEYBD_EVENT_FLAGS = KEYEVENTF_SCANCODE;
        if extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if !pressed {
            flags |= KEYEVENTF_KEYUP;
        }
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: scan_code,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    /// Convierte el evento en una o varias entradas de SendInput.
    fn to_inputs(event: &InputEvent) -> Vec<INPUT> {
        match *event {
            InputEvent::MouseMove { x, y } => vec![mouse_input(
                MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                x as i32,
                y as i32,
                0,
            )],
            InputEvent::MouseButton { button, pressed } => {
                let (flag, data) = match (button, pressed) {
                    (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                    (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                    (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                    (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                    (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                    (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                    (MouseButton::X1, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
                    (MouseButton::X1, false) => (MOUSEEVENTF_XUP, XBUTTON1),
                    (MouseButton::X2, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
                    (MouseButton::X2, false) => (MOUSEEVENTF_XUP, XBUTTON2),
                };
                vec![mouse_input(flag, 0, 0, data)]
            }
            InputEvent::Wheel { delta_x, delta_y } => {
                let mut inputs = Vec::new();
                if delta_y != 0 {
                    inputs.push(mouse_input(MOUSEEVENTF_WHEEL, 0, 0, delta_y as i32 as u32));
                }
                if delta_x != 0 {
                    inputs.push(mouse_input(
                        MOUSEEVENTF_HWHEEL,
                        0,
                        0,
                        delta_x as i32 as u32,
                    ));
                }
                inputs
            }
            InputEvent::Key {
                scan_code,
                extended,
                pressed,
            } => vec![key_input(scan_code, extended, pressed)],
        }
    }

    impl InputInjector for WindowsInjector {
        #[allow(unsafe_code)]
        fn inject(&mut self, event: &InputEvent) -> Result<(), InputError> {
            let inputs = to_inputs(event);
            if inputs.is_empty() {
                return Ok(());
            }
            // SAFETY: `inputs` es un buffer válido de estructuras INPUT correctamente
            // inicializadas; SendInput solo lo lee.
            let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
            if sent as usize != inputs.len() {
                return Err(InputError::Failed(format!(
                    "SendInput inyectó {sent} de {} eventos: {}",
                    inputs.len(),
                    std::io::Error::last_os_error()
                )));
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn rueda_cero_no_genera_entradas() {
            assert!(to_inputs(&InputEvent::Wheel { delta_x: 0, delta_y: 0 }).is_empty());
        }

        #[test]
        #[allow(unsafe_code)]
        fn tecla_usa_scan_code_y_keyup() {
            let inputs = to_inputs(&InputEvent::Key {
                scan_code: 30,
                extended: false,
                pressed: false,
            });
            assert_eq!(inputs.len(), 1);
            // SAFETY: `to_inputs` para `Key` rellena la variante `ki` de la unión
            // `INPUT_0`; leer esa variante es válida y la estructura es local.
            let ki = unsafe { inputs[0].Anonymous.ki };
            assert_eq!(ki.wScan, 30);
            assert!(ki.dwFlags.contains(KEYEVENTF_KEYUP));
            assert!(ki.dwFlags.contains(KEYEVENTF_SCANCODE));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sin_permiso_de_control_se_bloquea() {
        let mut guard = PermissionGuard::new(NullInjector, Permissions::default());
        let ev = InputEvent::Wheel { delta_x: 0, delta_y: 120 };
        assert!(matches!(guard.inject(&ev), Err(InputError::Denied)));
    }

    #[test]
    fn con_permiso_de_control_pasa() {
        let mut guard = PermissionGuard::new(NullInjector, Permissions::view_and_control());
        let ev = InputEvent::Wheel { delta_x: 0, delta_y: 120 };
        assert!(guard.inject(&ev).is_ok());
    }
}

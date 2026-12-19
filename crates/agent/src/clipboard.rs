//! Portapapeles de texto con permiso propio y detección de cambios del host.
//!
//! Solo se transporta texto UTF-8 (`CF_UNICODETEXT` en Windows), con un límite
//! de tamaño; los formatos binarios, imágenes o archivos no se tocan.

use rd_proto::{Permissions, MAX_CLIPBOARD_BYTES};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ClipboardError {
    #[error("permiso de portapapeles denegado")]
    Denied,
    #[error("texto demasiado grande para el portapapeles")]
    TooLarge,
    #[error("portapapeles no disponible: {0}")]
    Unavailable(String),
}

pub trait ClipboardBackend: Send {
    fn set_text(&mut self, text: &str) -> Result<(), ClipboardError>;
    fn get_text(&mut self) -> Result<Option<String>, ClipboardError>;
    /// Número de secuencia del portapapeles (cambia con cada escritura).
    fn sequence(&mut self) -> Result<u32, ClipboardError>;
}

/// Implementación nula (plataformas sin portapapeles integrado o pruebas).
pub struct NullClipboard;

impl NullClipboard {
    pub fn new() -> Self {
        Self
    }
}

impl Default for NullClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardBackend for NullClipboard {
    fn set_text(&mut self, _text: &str) -> Result<(), ClipboardError> {
        Err(ClipboardError::Unavailable("solo Windows".into()))
    }

    fn get_text(&mut self) -> Result<Option<String>, ClipboardError> {
        Ok(None)
    }

    fn sequence(&mut self) -> Result<u32, ClipboardError> {
        Ok(0)
    }
}

#[cfg(windows)]
pub type PlatformClipboard = windows_clip::WindowsClipboard;

#[cfg(not(windows))]
pub type PlatformClipboard = NullClipboard;

/// Envoltorio que bloquea cualquier lectura/escritura si la sesión no tiene
/// permiso explícito de portapapeles. También aplica el límite de tamaño.
pub struct ClipboardGuard<C: ClipboardBackend> {
    inner: C,
    permissions: Permissions,
}

impl<C: ClipboardBackend> ClipboardGuard<C> {
    pub fn new(inner: C, permissions: Permissions) -> Self {
        Self { inner, permissions }
    }

    pub fn is_allowed(&self) -> bool {
        self.permissions.clipboard
    }

    pub fn set_text(&mut self, text: &str) -> Result<(), ClipboardError> {
        if !self.is_allowed() {
            return Err(ClipboardError::Denied);
        }
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err(ClipboardError::TooLarge);
        }
        self.inner.set_text(text)
    }

    pub fn get_text(&mut self) -> Result<Option<String>, ClipboardError> {
        if !self.is_allowed() {
            return Err(ClipboardError::Denied);
        }
        match self.inner.get_text()? {
            Some(text) if text.len() > MAX_CLIPBOARD_BYTES => Err(ClipboardError::TooLarge),
            other => Ok(other),
        }
    }

    pub fn sequence(&mut self) -> Result<u32, ClipboardError> {
        if !self.is_allowed() {
            return Err(ClipboardError::Denied);
        }
        self.inner.sequence()
    }
}

pub fn platform_clipboard(permissions: Permissions) -> ClipboardGuard<PlatformClipboard> {
    ClipboardGuard::new(PlatformClipboard::new(), permissions)
}

/// Detecta cambios del portapapeles del host comparando números de secuencia.
/// El primer valor observado no se envía (evita filtrar el portapapeles previo
/// al inicio de la sesión) y `mark_seen` evita reenviar lo escrito desde el par.
#[derive(Debug, Default)]
pub struct ClipboardMonitor {
    last_seq: Option<u32>,
}

impl ClipboardMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_seen(&mut self, seq: u32) {
        self.last_seq = Some(seq);
    }

    pub fn is_new(&mut self, seq: u32) -> bool {
        match self.last_seq {
            None => {
                self.last_seq = Some(seq);
                false
            }
            Some(prev) if prev == seq => false,
            Some(_) => {
                self.last_seq = Some(seq);
                true
            }
        }
    }
}

#[cfg(windows)]
mod windows_clip {
    use super::*;
    use std::time::Duration;

    use windows::Win32::Foundation::{HANDLE, HGLOBAL, HWND};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
        IsClipboardFormatAvailable, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
    };

    const CF_UNICODETEXT_FORMAT: u32 = 13;

    pub struct WindowsClipboard;

    impl WindowsClipboard {
        pub fn new() -> Self {
            Self
        }
    }

    struct OpenClipboardGuard;

    impl Drop for OpenClipboardGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: el guard solo existe tras un OpenClipboard correcto en el
            // hilo actual; CloseClipboard libera ese acceso.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    #[allow(unsafe_code)]
    fn open_clipboard() -> Result<OpenClipboardGuard, ClipboardError> {
        for attempt in 0..5 {
            // SAFETY: HWND nulo asocia el portapapeles al hilo actual; si la
            // llamada tiene éxito el guard garantiza CloseClipboard al salir.
            if unsafe { OpenClipboard(HWND::default()) }.is_ok() {
                return Ok(OpenClipboardGuard);
            }
            if attempt < 4 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Err(ClipboardError::Unavailable(
            "OpenClipboard falló (otra aplicación retiene el portapapeles)".into(),
        ))
    }

    impl ClipboardBackend for WindowsClipboard {
        #[allow(unsafe_code)]
        fn set_text(&mut self, text: &str) -> Result<(), ClipboardError> {
            let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
            let bytes = wide.len() * 2;
            let _guard = open_clipboard()?;
            // SAFETY: el guard mantiene el portapapeles abierto en este hilo.
            unsafe { EmptyClipboard() }
                .map_err(|e| ClipboardError::Unavailable(format!("EmptyClipboard: {e}")))?;
            // SAFETY: GlobalAlloc reserva memoria global móvil del tamaño pedido.
            let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) }
                .map_err(|e| ClipboardError::Unavailable(format!("GlobalAlloc: {e}")))?;
            // SAFETY: el bloque pertenece a este hilo hasta SetClipboardData.
            let ptr = unsafe { GlobalLock(handle) };
            if ptr.is_null() {
                return Err(ClipboardError::Unavailable("GlobalLock devolvió nulo".into()));
            }
            // SAFETY: `ptr` apunta a `bytes` bytes reservados y `wide` tiene
            // exactamente `bytes` bytes válidos; las regiones no se solapan.
            unsafe {
                std::ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, ptr as *mut u8, bytes);
                let _ = GlobalUnlock(handle);
            }
            // SAFETY: `handle` es un HGLOBAL móvil válido; en caso de éxito el
            // portapapeles toma su propiedad.
            unsafe { SetClipboardData(CF_UNICODETEXT_FORMAT, HANDLE(handle.0)) }.map_err(
                |e| ClipboardError::Unavailable(format!("SetClipboardData: {e}")),
            )?;
            Ok(())
        }

        #[allow(unsafe_code)]
        fn get_text(&mut self) -> Result<Option<String>, ClipboardError> {
            let _guard = open_clipboard()?;
            // SAFETY: consulta el formato disponible en el portapapeles abierto.
            if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT_FORMAT) }.is_err() {
                return Ok(None);
            }
            // SAFETY: pide el handle del texto Unicode del portapapeles abierto.
            let raw = unsafe { GetClipboardData(CF_UNICODETEXT_FORMAT) }.map_err(|e| {
                ClipboardError::Unavailable(format!("GetClipboardData: {e}"))
            })?;
            let handle = HGLOBAL(raw.0);
            // SAFETY: `handle` es un HGLOBAL válido devuelto por el portapapeles.
            let size = unsafe { GlobalSize(handle) };
            if size < 2 {
                return Ok(None);
            }
            // SAFETY: el bloque pertenece al portapapeles abierto; se lee hasta
            // el terminador nulo o el tamaño real del bloque.
            let ptr = unsafe { GlobalLock(handle) } as *const u16;
            if ptr.is_null() {
                return Err(ClipboardError::Unavailable("GlobalLock devolvió nulo".into()));
            }
            let max_units = (size / 2).min(MAX_CLIPBOARD_BYTES / 2 + 2);
            // SAFETY: `ptr` tiene al menos `max_units` elementos u16 (size/2) y
            // el bloque sigue bloqueado hasta GlobalUnlock.
            let slice = unsafe { std::slice::from_raw_parts(ptr, max_units) };
            let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let text = String::from_utf16_lossy(&slice[..len]);
            // SAFETY: se desbloquea el mismo HGLOBAL que se bloqueó arriba.
            unsafe {
                let _ = GlobalUnlock(handle);
            }
            if text.len() > MAX_CLIPBOARD_BYTES {
                return Err(ClipboardError::TooLarge);
            }
            Ok(Some(text))
        }

        #[allow(unsafe_code)]
        fn sequence(&mut self) -> Result<u32, ClipboardError> {
            // SAFETY: función sin punteros ni estado que devuelve la secuencia global.
            Ok(unsafe { GetClipboardSequenceNumber() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct FakeState {
        text: Option<String>,
        seq: u32,
        calls: u32,
        blindado: bool,
    }

    struct FakeClipboard(Arc<Mutex<FakeState>>);

    impl ClipboardBackend for FakeClipboard {
        fn set_text(&mut self, text: &str) -> Result<(), ClipboardError> {
            let mut s = self.0.lock().unwrap();
            s.calls += 1;
            s.text = Some(text.to_string());
            s.seq += 1;
            Ok(())
        }

        fn get_text(&mut self) -> Result<Option<String>, ClipboardError> {
            let mut s = self.0.lock().unwrap();
            s.calls += 1;
            Ok(s.text.clone())
        }

        fn sequence(&mut self) -> Result<u32, ClipboardError> {
            let mut s = self.0.lock().unwrap();
            s.calls += 1;
            s.blindado = true;
            Ok(s.seq)
        }
    }

    #[test]
    fn sin_permiso_de_portapapeles_se_deniega_todo() {
        let state = Arc::new(Mutex::new(FakeState::default()));
        let mut guard = ClipboardGuard::new(
            FakeClipboard(state.clone()),
            Permissions::view_and_control(),
        );
        assert!(!guard.is_allowed());
        assert_eq!(guard.set_text("hola"), Err(ClipboardError::Denied));
        assert_eq!(guard.get_text(), Err(ClipboardError::Denied));
        assert_eq!(guard.sequence(), Err(ClipboardError::Denied));
        assert_eq!(state.lock().unwrap().calls, 0);
    }

    #[test]
    fn con_permiso_de_portapapeles_solo_texto_y_tamano_limitado() {
        let state = Arc::new(Mutex::new(FakeState::default()));
        let perms = Permissions {
            clipboard: true,
            ..Permissions::view_only()
        };
        let mut guard = ClipboardGuard::new(FakeClipboard(state.clone()), perms);
        assert!(guard.is_allowed());
        guard.set_text("hola").unwrap();
        assert_eq!(guard.get_text().unwrap().as_deref(), Some("hola"));
        assert_eq!(guard.sequence().unwrap(), 1);
        let grande = "a".repeat(MAX_CLIPBOARD_BYTES + 1);
        assert_eq!(guard.set_text(&grande), Err(ClipboardError::TooLarge));
    }

    #[test]
    fn monitor_ignora_el_valor_inicial_y_el_eco_propio() {
        let mut m = ClipboardMonitor::new();
        assert!(!m.is_new(10), "el primer valor no se envía");
        assert!(!m.is_new(10));
        assert!(m.is_new(11));
        m.mark_seen(12);
        assert!(!m.is_new(12), "lo escrito por el par no se reenvía");
        assert!(m.is_new(13));
    }
}

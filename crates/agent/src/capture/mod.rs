//! Captura de pantalla. En Windows usa `xcap` (GDI BitBlt); la migración a
//! DXGI Desktop Duplication está planificada para reducir latencia.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Un fotograma capturado. `pixels` está en formato RGBA, 4 bytes por píxel.
/// `Arc` permite compartir el último fotograma sin copiarlo al reenviarlo.
#[derive(Debug, Clone)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub timestamp_us: u64,
    pub dirty_rects: Vec<Rect>,
    pub pixels: std::sync::Arc<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("captura no disponible: {0}")]
    Unavailable(String),
    /// La sesión de captura se invalidó (p. ej. DXGI_ACCESS_LOST): hay que recrearla.
    #[error("captura perdida: {0}")]
    Lost(String),
}

pub trait FrameSource {
    /// Devuelve `Ok(None)` si no hay cambios desde el último fotograma.
    fn next_frame(&mut self) -> Result<Option<Frame>, CaptureError>;

    /// El fotograma devuelto por `next_frame` no se pudo entregar (cola llena).
    /// La fuente debe reprogramar la entrega de esos cambios.
    fn recover_delivery(&mut self, _dirty_rects: &[Rect]) {}
}

/// Backend de captura seleccionable con `RD_CAPTURE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureBackend {
    /// DXGI Desktop Duplication y, si no está disponible, GDI (xcap).
    Auto,
    Dxgi,
    /// GDI (xcap): compatible con cualquier escritorio, más lento y sin detección de cambios.
    Xcap,
}

impl CaptureBackend {
    pub fn from_env() -> Self {
        match std::env::var("RD_CAPTURE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "dxgi" => Self::Dxgi,
            "xcap" | "gdi" => Self::Xcap,
            _ => Self::Auto,
        }
    }
}

/// Abre una fuente de captura según el backend elegido.
pub fn open_source(backend: CaptureBackend) -> Result<Box<dyn FrameSource>, CaptureError> {
    #[cfg(windows)]
    {
        match backend {
            CaptureBackend::Dxgi => Ok(Box::new(dxgi::DxgiCapturer::new()?)),
            CaptureBackend::Xcap => Ok(Box::new(desktop::DesktopCapturer::primary()?)),
            CaptureBackend::Auto => match dxgi::DxgiCapturer::new() {
                Ok(capturer) => {
                    tracing::info!("captura: DXGI Desktop Duplication");
                    Ok(Box::new(capturer))
                }
                Err(e) => {
                    tracing::warn!("DXGI no disponible ({e}); se usa captura GDI (xcap)");
                    Ok(Box::new(desktop::DesktopCapturer::primary()?))
                }
            },
        }
    }
    #[cfg(not(windows))]
    {
        let _ = backend;
        Ok(Box::new(desktop::DesktopCapturer::primary()?))
    }
}

#[cfg(windows)]
pub mod dxgi;

#[cfg(windows)]
pub mod desktop {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use xcap::Monitor;

    pub struct DesktopCapturer {
        monitor: Monitor,
    }

    impl DesktopCapturer {
        pub fn primary() -> Result<Self, CaptureError> {
            let monitors = Monitor::all().map_err(|e| CaptureError::Unavailable(e.to_string()))?;
            let monitor = monitors
                .into_iter()
                .find(|m| m.is_primary().unwrap_or(false))
                .or_else(monitors_first)
                .ok_or_else(|| CaptureError::Unavailable("no se encontró ningún monitor".into()))?;
            Ok(Self { monitor })
        }
    }

    fn monitors_first() -> Option<Monitor> {
        Monitor::all().ok().and_then(|mut v| {
            if v.is_empty() {
                None
            } else {
                Some(v.remove(0))
            }
        })
    }

    impl FrameSource for DesktopCapturer {
        fn next_frame(&mut self) -> Result<Option<Frame>, CaptureError> {
            let image = self
                .monitor
                .capture_image()
                .map_err(|e| CaptureError::Unavailable(e.to_string()))?;
            let (width, height) = image.dimensions();
            let timestamp_us = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_micros() as u64)
                .unwrap_or(0);
            Ok(Some(Frame {
                width,
                height,
                timestamp_us,
                dirty_rects: Vec::new(),
                pixels: std::sync::Arc::new(image.into_raw()),
            }))
        }
    }
}

#[cfg(not(windows))]
pub mod desktop {
    use super::*;

    pub struct DesktopCapturer;

    impl DesktopCapturer {
        pub fn primary() -> Result<Self, CaptureError> {
            Err(CaptureError::Unavailable(
                "la captura de escritorio solo está implementada en Windows".into(),
            ))
        }
    }

    impl FrameSource for DesktopCapturer {
        fn next_frame(&mut self) -> Result<Option<Frame>, CaptureError> {
            Err(CaptureError::Unavailable("no disponible".into()))
        }
    }
}

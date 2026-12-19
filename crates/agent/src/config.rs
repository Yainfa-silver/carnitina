use std::{env, path::PathBuf};

/// Códec de vídeo deseado para la sesión.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoMode {
    /// H.264 solo si hay un codificador por hardware funcional; si no, JPEG.
    Auto,
    Jpeg,
    /// Fuerza H.264 (hardware o software de Microsoft).
    H264,
}

impl VideoMode {
    pub fn from_env() -> Self {
        match env::var("RD_VIDEO")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "jpeg" => Self::Jpeg,
            "h264" | "h.264" => Self::H264,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub server_url: String,
    pub device_name: String,
    /// Fotogramas por segundo objetivo de la captura.
    pub fps: u32,
    /// Calidad JPEG (10..=95).
    pub jpeg_quality: u8,
    /// Códec de vídeo (`RD_VIDEO`).
    pub video_mode: VideoMode,
    /// Bitrate objetivo para H.264 en kbps (`RD_VIDEO_BITRATE_KBPS`).
    pub video_bitrate_kbps: u32,
    /// Duración máxima de una sesión, en segundos.
    pub max_session_secs: u64,
    /// Sesión cerrada tras este tiempo sin entrada del cliente, en segundos.
    pub idle_timeout_secs: u64,
    /// Certificado PEM propio del servidor (RD_TLS_CA o el certificado del
    /// servidor embebido de la app). `None` valida solo con raíces públicas.
    pub tls_ca: Option<PathBuf>,
}

fn env_parse<T: std::str::FromStr>(name: &str, default: T) -> T {
    env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

impl Config {
    pub fn from_env() -> Self {
        let device_name = env::var("RD_DEVICE_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env::var("COMPUTERNAME").ok())
            .unwrap_or_else(|| "equipo-sin-nombre".to_string());
        Self {
            server_url: env::var("RD_SERVER_URL")
                .unwrap_or_else(|_| "wss://localhost:8443/ws".to_string()),
            device_name,
            fps: env_parse("RD_FPS", 20),
            jpeg_quality: env_parse("RD_JPEG_QUALITY", 65),
            video_mode: VideoMode::from_env(),
            video_bitrate_kbps: env_parse("RD_VIDEO_BITRATE_KBPS", 8000),
            max_session_secs: env_parse("RD_MAX_SESSION_SECS", 3600),
            idle_timeout_secs: env_parse("RD_IDLE_TIMEOUT_SECS", 900),
            tls_ca: env::var("RD_TLS_CA")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from),
        }
    }
}

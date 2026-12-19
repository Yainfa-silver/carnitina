//! Códecs y conversión de color para el transporte de vídeo.
//!
//! - `color`: RGBA ↔ NV12 (BT.709 rango limitado).
//! - `h264`: codificador/decodificador H.264 sobre Media Foundation (Windows).
//!   El codificador prefiere un MFT por hardware (NVENC, Quick Sync, AMF…) y si no
//!   hay ninguno disponible cae al codificador por software de Microsoft.

pub mod color;
pub mod h264_parse;

#[cfg(windows)]
pub mod h264;

#[cfg(not(windows))]
pub mod h264 {
    use thiserror::Error;

    #[derive(Debug, Error)]
    pub enum MediaError {
        #[error("H.264 solo está implementado en Windows: {0}")]
        Unsupported(String),
    }

    #[derive(Debug, Clone)]
    pub struct Packet {
        pub timestamp_us: u64,
        pub keyframe: bool,
        pub data: Vec<u8>,
    }

    #[derive(Debug, Clone)]
    pub struct DecodedFrame {
        pub width: u32,
        pub height: u32,
        pub timestamp_us: u64,
        pub rgba: Vec<u8>,
    }

    pub struct Encoder;
    impl Encoder {
        pub fn new(_w: u32, _h: u32, _fps: u32, _bitrate: u32) -> Result<Self, MediaError> {
            Err(MediaError::Unsupported("no disponible".into()))
        }
        pub fn new_software(_w: u32, _h: u32, _fps: u32, _bitrate: u32) -> Result<Self, MediaError> {
            Err(MediaError::Unsupported("no disponible".into()))
        }
        pub fn is_hardware(&self) -> bool {
            false
        }
        pub fn codec_name(&self) -> &str {
            "no disponible"
        }
        pub fn encode(&mut self, _rgba: &[u8], _ts: u64) -> Result<Vec<Packet>, MediaError> {
            Err(MediaError::Unsupported("no disponible".into()))
        }
        pub fn request_keyframe(&mut self) {}
    }

    pub struct Decoder;
    impl Decoder {
        pub fn new() -> Result<Self, MediaError> {
            Err(MediaError::Unsupported("no disponible".into()))
        }
        pub fn decode(
            &mut self,
            _data: &[u8],
            _visible_width: u32,
            _visible_height: u32,
            _ts: u64,
        ) -> Result<Vec<DecodedFrame>, MediaError> {
            Err(MediaError::Unsupported("no disponible".into()))
        }
        pub fn reset(&mut self) {}
    }
}

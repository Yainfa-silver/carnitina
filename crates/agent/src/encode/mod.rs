//! Codificación de vídeo.
//!
//! - JPEG por software (`SoftwareJpegEncoder`): reserva universal y modo por defecto
//!   cuando no hay un codificador H.264 por hardware que funcione. Si el fotograma
//!   trae rectángulos sucios se codifica solo esa región como **parche**.
//! - H.264 (`H264EncoderAdapter` sobre `rd-media`, Media Foundation).
//! - `EncodePipeline`: hilo propio de codificación, separado del de captura.

mod gate;
mod pipeline;
pub use gate::{GateDecision, VideoGate};
pub(crate) use pipeline::EncodePipeline;

use crate::capture::{Frame, Rect};

/// Porcentaje de pantalla a partir del cual el rectángulo sucio se codifica como
/// fotograma completo en lugar de parche.
const FULL_FRAME_PERCENT: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderConfig {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoCodec {
    Jpeg,
    H264,
}

#[derive(Debug, Clone)]
pub struct EncodedPacket {
    /// Dimensiones de la pantalla.
    pub width: u32,
    pub height: u32,
    pub timestamp_us: u64,
    /// Paquete autocontenido: fotograma clave H.264 o JPEG completo.
    pub keyframe: bool,
    pub codec: VideoCodec,
    /// JPEG: si es `Some`, solo se codificó ese rectángulo de la pantalla (parche).
    pub region: Option<Rect>,
    pub data: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum EncodeError {
    #[error("codificador no disponible: {0}")]
    Unavailable(String),
}

/// Codificador de un fotograma. Vive en el hilo de codificación (los MFT de
/// Media Foundation no son `Send` y no deben usarse en el hilo de captura).
pub trait VideoEncoder {
    /// `force_full`: el siguiente paquete debe ser autocontenido (JPEG completo o
    /// fotograma clave H.264), p. ej. porque el cliente pidió resincronizar o se
    /// cambió de ruta.
    fn encode(&mut self, frame: &Frame, force_full: bool) -> Result<Vec<EncodedPacket>, EncodeError>;
    fn request_keyframe(&mut self);
    fn set_bitrate_kbps(&mut self, kbps: u32);
}

/// Calcula la región a codificar como parche a partir de `dirty_rects`.
/// `None` significa fotograma completo: sin información de cambios, cambios muy
/// extensos (≥ 60 % de la pantalla) o rectángulos vacíos.
pub(crate) fn patch_region(frame: &Frame) -> Option<Rect> {
    if frame.width == 0 || frame.height == 0 || frame.dirty_rects.is_empty() {
        return None;
    }
    let mut x0 = frame.width;
    let mut y0 = frame.height;
    let mut x1 = 0u32;
    let mut y1 = 0u32;
    for r in &frame.dirty_rects {
        let rx0 = r.x.min(frame.width);
        let ry0 = r.y.min(frame.height);
        let rx1 = r.x.saturating_add(r.width).min(frame.width);
        let ry1 = r.y.saturating_add(r.height).min(frame.height);
        if rx1 <= rx0 || ry1 <= ry0 {
            continue;
        }
        x0 = x0.min(rx0);
        y0 = y0.min(ry0);
        x1 = x1.max(rx1);
        y1 = y1.max(ry1);
    }
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    let width = x1 - x0;
    let height = y1 - y0;
    if u64::from(width) * u64::from(height) * 100
        >= u64::from(frame.width) * u64::from(frame.height) * FULL_FRAME_PERCENT
    {
        return None;
    }
    Some(Rect {
        x: x0,
        y: y0,
        width,
        height,
    })
}

/// Codificador JPEG por software. Codifica el fotograma completo o, si trae
/// rectángulos sucios pequeños, solo esa región (parche).
pub struct SoftwareJpegEncoder {
    quality: u8,
    /// Búfer RGB reutilizado entre fotogramas para evitar reservas repetidas.
    rgb_scratch: Vec<u8>,
}

impl SoftwareJpegEncoder {
    pub fn new(quality: u8) -> Self {
        Self {
            quality: quality.clamp(10, 95),
            rgb_scratch: Vec::new(),
        }
    }

    #[cfg(windows)]
    fn fill_rgb(&mut self, frame: &Frame, region: Rect) {
        let stride = frame.width as usize;
        self.rgb_scratch.clear();
        self.rgb_scratch
            .reserve(region.width as usize * region.height as usize * 3);
        for y in region.y..region.y + region.height {
            let start = (y as usize * stride + region.x as usize) * 4;
            let end = start + region.width as usize * 4;
            for px in frame.pixels[start..end].as_chunks::<4>().0 {
                self.rgb_scratch.extend_from_slice(&px[..3]);
            }
        }
    }
}

#[cfg(windows)]
impl VideoEncoder for SoftwareJpegEncoder {
    fn encode(&mut self, frame: &Frame, force_full: bool) -> Result<Vec<EncodedPacket>, EncodeError> {
        use image::{codecs::jpeg::JpegEncoder, ExtendedColorType};

        let expected = (frame.width as usize)
            .checked_mul(frame.height as usize)
            .and_then(|n| n.checked_mul(4))
            .unwrap_or(0);
        if frame.width == 0 || frame.height == 0 || frame.pixels.len() != expected {
            return Err(EncodeError::Unavailable("fotograma malformado".into()));
        }
        let region = if force_full { None } else { patch_region(frame) };
        let area = region.unwrap_or(Rect {
            x: 0,
            y: 0,
            width: frame.width,
            height: frame.height,
        });
        self.fill_rgb(frame, area);
        let mut buf = Vec::new();
        let mut encoder = JpegEncoder::new_with_quality(&mut buf, self.quality);
        encoder
            .encode(
                &self.rgb_scratch,
                area.width,
                area.height,
                ExtendedColorType::Rgb8,
            )
            .map_err(|e| EncodeError::Unavailable(e.to_string()))?;
        Ok(vec![EncodedPacket {
            width: frame.width,
            height: frame.height,
            timestamp_us: frame.timestamp_us,
            keyframe: region.is_none(),
            codec: VideoCodec::Jpeg,
            region,
            data: buf,
        }])
    }

    fn request_keyframe(&mut self) {}

    fn set_bitrate_kbps(&mut self, _kbps: u32) {}
}

#[cfg(not(windows))]
impl VideoEncoder for SoftwareJpegEncoder {
    fn encode(
        &mut self,
        _frame: &Frame,
        _force_full: bool,
    ) -> Result<Vec<EncodedPacket>, EncodeError> {
        Err(EncodeError::Unavailable(
            "codificador JPEG no disponible en esta plataforma".into(),
        ))
    }

    fn request_keyframe(&mut self) {}

    fn set_bitrate_kbps(&mut self, _kbps: u32) {}
}

/// Codificador H.264 sobre Media Foundation (`rd-media`).
pub struct H264EncoderAdapter {
    inner: rd_media::h264::Encoder,
}

impl H264EncoderAdapter {
    pub fn new(
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
    ) -> Result<Self, EncodeError> {
        let inner = rd_media::h264::Encoder::new(width, height, fps, bitrate_bps)
            .map_err(|e| EncodeError::Unavailable(e.to_string()))?;
        Ok(Self { inner })
    }

    pub fn is_hardware(&self) -> bool {
        self.inner.is_hardware()
    }

    pub fn codec_name(&self) -> &str {
        self.inner.codec_name()
    }
}

impl VideoEncoder for H264EncoderAdapter {
    fn encode(&mut self, frame: &Frame, _force_full: bool) -> Result<Vec<EncodedPacket>, EncodeError> {
        let packets = self
            .inner
            .encode(&frame.pixels, frame.timestamp_us)
            .map_err(|e| EncodeError::Unavailable(e.to_string()))?;
        Ok(packets
            .into_iter()
            .map(|p| EncodedPacket {
                width: frame.width,
                height: frame.height,
                timestamp_us: p.timestamp_us,
                keyframe: p.keyframe,
                codec: VideoCodec::H264,
                region: None,
                data: p.data,
            })
            .collect())
    }

    fn request_keyframe(&mut self) {
        self.inner.request_keyframe();
    }

    fn set_bitrate_kbps(&mut self, _kbps: u32) {}
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn solid_frame(w: u32, h: u32, rgb: [u8; 3], dirty: Vec<Rect>) -> Frame {
        let mut pixels = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w as usize * h as usize) {
            pixels.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
        }
        Frame {
            width: w,
            height: h,
            timestamp_us: 42,
            dirty_rects: dirty,
            pixels: Arc::new(pixels),
        }
    }

    #[test]
    fn jpeg_parche_codifica_solo_la_region_sucia() {
        let region = Rect {
            x: 8,
            y: 4,
            width: 16,
            height: 12,
        };
        let frame = solid_frame(64, 48, [200, 30, 40], vec![region]);
        let mut encoder = SoftwareJpegEncoder::new(80);
        let packets = encoder.encode(&frame, false).unwrap();
        assert_eq!(packets.len(), 1);
        let pkt = &packets[0];
        assert!(!pkt.keyframe, "un parche no es autocontenido");
        assert_eq!(pkt.region, Some(region));
        assert_eq!((pkt.width, pkt.height), (64, 48));
        let img = image::load_from_memory(&pkt.data).unwrap().to_rgba8();
        assert_eq!(img.dimensions(), (16, 12));
        let px = img.get_pixel(4, 4);
        assert!((i32::from(px[0]) - 200).abs() < 20 && px[1] < 80);

        // Forzado a completo: la región se ignora.
        let frame = solid_frame(64, 48, [200, 30, 40], vec![region]);
        let full = encoder.encode(&frame, true).unwrap();
        assert!(full[0].keyframe);
        assert_eq!(full[0].region, None);
        let img = image::load_from_memory(&full[0].data).unwrap().to_rgba8();
        assert_eq!(img.dimensions(), (64, 48));
    }

    /// B.5: un cambio local tipo reloj (120×40) codificado como parche pesa al menos
    /// un 80 % menos que el fotograma completo a 2560×1440.
    #[test]
    fn parche_de_reloj_reduce_el_peso_mas_de_un_80_por_ciento() {
        let (w, h) = (2560u32, 1440u32);
        // Contenido tipo escritorio: gradientes + variación determinista (no ruido puro,
        // que sería el peor caso para JPEG).
        let mut pixels = vec![0u8; (w * h * 4) as usize];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let o = (y * w as usize + x) * 4;
                let v = ((x / 7 + y / 5) % 256) as u8;
                pixels[o] = v;
                pixels[o + 1] = (v / 2).wrapping_add((x % 31) as u8);
                pixels[o + 2] = (v / 3).wrapping_add((y % 17) as u8);
                pixels[o + 3] = 255;
            }
        }
        let pixels = Arc::new(pixels);
        let clock = Rect {
            x: 2300,
            y: 40,
            width: 120,
            height: 40,
        };
        let full_frame = Frame {
            width: w,
            height: h,
            timestamp_us: 1,
            dirty_rects: Vec::new(),
            pixels: pixels.clone(),
        };
        let patch_frame = Frame {
            width: w,
            height: h,
            timestamp_us: 2,
            dirty_rects: vec![clock],
            pixels,
        };
        let mut encoder = SoftwareJpegEncoder::new(65);
        let full = encoder.encode(&full_frame, false).unwrap();
        let patch = encoder.encode(&patch_frame, false).unwrap();
        assert!(full[0].keyframe && full[0].region.is_none());
        assert!(!patch[0].keyframe);
        assert_eq!(patch[0].region, Some(clock));
        let full_len = full[0].data.len();
        let patch_len = patch[0].data.len();
        let reduction = 100.0 - (patch_len as f64 / full_len as f64 * 100.0);
        println!(
            "banda: fotograma completo {full_len} B, parche de reloj {patch_len} B, reducción {reduction:.1} %"
        );
        assert!(
            patch_len * 5 <= full_len,
            "el parche debe pesar ≤ 20 % del completo: {patch_len} vs {full_len}"
        );
    }

    #[test]
    fn region_parche_se_descarta_si_es_casi_toda_la_pantalla() {
        let frame = solid_frame(
            100,
            100,
            [0, 0, 0],
            vec![Rect {
                x: 0,
                y: 0,
                width: 100,
                height: 60,
            }],
        );
        assert_eq!(patch_region(&frame), None);
        let frame = solid_frame(
            100,
            100,
            [0, 0, 0],
            vec![Rect {
                x: 10,
                y: 10,
                width: 20,
                height: 20,
            }],
        );
        assert_eq!(
            patch_region(&frame),
            Some(Rect {
                x: 10,
                y: 10,
                width: 20,
                height: 20
            })
        );
        // Sin rectángulos → fotograma completo.
        let frame = solid_frame(100, 100, [0, 0, 0], Vec::new());
        assert_eq!(patch_region(&frame), None);
    }
}

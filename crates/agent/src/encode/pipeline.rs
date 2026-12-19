//! Hilo de codificación independiente del hilo de captura.
//!
//! El hilo de captura solo captura y entrega el fotograma a una cola acotada
//! (capacidad 1) sin bloquearse: si el codificador va ocupado, el fotograma se
//! descarta y la fuente de captura reprograma sus cambios. El hilo codificador
//! elige el códec **una sola vez por sesión** (un cambio de resolución reconfigura
//! el mismo códec) y entrega los paquetes a otra cola acotada hacia la red.
//!
//! Los MFT de Media Foundation no son `Send`: viven y se usan solo dentro de este
//! hilo. Las esperas activas de la codificación asíncrona (eventos `NeedInput` /
//! `HaveOutput`) ya no bloquean a la captura.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc, Arc,
    },
    thread,
};

use tokio::sync::mpsc;

use super::{
    EncodedPacket, H264EncoderAdapter, SoftwareJpegEncoder, VideoCodec, VideoEncoder,
};
use crate::capture::Frame;
use crate::config::VideoMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectedCodec {
    Jpeg,
    H264,
}

enum ActiveEncoder {
    Jpeg(SoftwareJpegEncoder),
    H264(H264EncoderAdapter),
}

impl ActiveEncoder {
    fn codec(&self) -> VideoCodec {
        match self {
            Self::Jpeg(_) => VideoCodec::Jpeg,
            Self::H264(_) => VideoCodec::H264,
        }
    }

    fn encode(&mut self, frame: &Frame, force_full: bool) -> Result<Vec<EncodedPacket>, String> {
        match self {
            Self::Jpeg(encoder) => encoder.encode(frame, force_full).map_err(|e| e.to_string()),
            Self::H264(encoder) => encoder.encode(frame, force_full).map_err(|e| e.to_string()),
        }
    }
}

/// Elige el códec una sola vez por sesión.
/// En `Auto` solo se usa H.264 si el MFT es por hardware: el codificador software
/// de Microsoft añade ~16 fotogramas de latencia, inaceptable para escritorio remoto.
fn choose_codec(frame: &Frame, mode: VideoMode, fps: u32, bitrate_bps: u32) -> SelectedCodec {
    if mode == VideoMode::Jpeg {
        tracing::info!("vídeo: JPEG");
        return SelectedCodec::Jpeg;
    }
    match H264EncoderAdapter::new(frame.width, frame.height, fps, bitrate_bps) {
        Ok(adapter) => {
            let hardware = adapter.is_hardware();
            let name = adapter.codec_name().to_string();
            if mode == VideoMode::H264 || hardware {
                tracing::info!(codec = %name, hardware, "vídeo: H.264");
                return SelectedCodec::H264;
            }
            tracing::info!(
                codec = %name,
                "vídeo: H.264 por hardware no disponible; se usa JPEG"
            );
        }
        Err(e) => tracing::warn!("H.264 no disponible ({e}); se usa JPEG"),
    }
    SelectedCodec::Jpeg
}

fn build_encoder(
    codec: SelectedCodec,
    frame: &Frame,
    fps: u32,
    jpeg_quality: u8,
    bitrate_bps: u32,
) -> Option<ActiveEncoder> {
    match codec {
        SelectedCodec::Jpeg => Some(ActiveEncoder::Jpeg(SoftwareJpegEncoder::new(jpeg_quality))),
        SelectedCodec::H264 => {
            H264EncoderAdapter::new(frame.width, frame.height, fps, bitrate_bps)
                .ok()
                .map(ActiveEncoder::H264)
        }
    }
}

/// Enlace de salida del pipeline con el bucle de red.
pub(crate) struct EncodePipeline {
    /// Captura → codificador (capacidad 1; si está llena el capturado se descarta).
    pub(crate) frames_tx: std_mpsc::SyncSender<Frame>,
    /// Codificador → red (capacidad 2; si está llena se marca `dropped`).
    pub(crate) packets_rx: mpsc::Receiver<EncodedPacket>,
    /// El codificador descartó algún paquete porque la cola de salida estaba llena.
    pub(crate) dropped: Arc<AtomicBool>,
    /// El bucle de red pide un fotograma autocontenido (clave / completo).
    pub(crate) keyframe_request: Arc<AtomicBool>,
}

impl EncodePipeline {
    pub(crate) fn spawn(
        fps: u32,
        jpeg_quality: u8,
        video_mode: VideoMode,
        bitrate_kbps: u32,
    ) -> Self {
        let (frames_tx, frames_rx) = std_mpsc::sync_channel::<Frame>(1);
        let (packets_tx, packets_rx) = mpsc::channel::<EncodedPacket>(2);
        let dropped = Arc::new(AtomicBool::new(false));
        let keyframe_request = Arc::new(AtomicBool::new(false));
        let thread_dropped = dropped.clone();
        let thread_keyframe = keyframe_request.clone();
        let fps = fps.clamp(1, 60);
        let bitrate_bps = bitrate_kbps.max(500).saturating_mul(1000);

        let spawned = thread::Builder::new()
            .name("rd-encode".into())
            .spawn(move || {
                let mut encoder: Option<ActiveEncoder> = None;
                let mut dims = (0u32, 0u32);
                // El códec se decide una sola vez; se guarda en `selected`.
                let mut selected: Option<SelectedCodec> = None;

                // Envía los paquetes sin bloquear. Devuelve false si el receptor cerró.
                let send_packets = |packets: Vec<EncodedPacket>| -> bool {
                    for pkt in packets {
                        match packets_tx.try_send(pkt) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                // Se perdió un paquete; el bucle de red descartará
                                // lo dependiente hasta el siguiente autocontenido.
                                thread_dropped.store(true, Ordering::SeqCst);
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return false,
                        }
                    }
                    true
                };

                while let Ok(frame) = frames_rx.recv() {
                    let frame_dims = (frame.width, frame.height);
                    let mut force_full = thread_keyframe.swap(false, Ordering::SeqCst);
                    let rebuild = encoder.is_none() || dims != frame_dims;
                    if rebuild {
                        let codec = *selected.get_or_insert_with(|| {
                            choose_codec(&frame, video_mode, fps, bitrate_bps)
                        });
                        match build_encoder(codec, &frame, fps, jpeg_quality, bitrate_bps) {
                            Some(enc) => {
                                encoder = Some(enc);
                                dims = frame_dims;
                                // Un codificador nuevo arranca con un paquete autocontenido.
                                force_full = true;
                            }
                            None => {
                                tracing::warn!(
                                    "no se pudo configurar el códec {codec:?}; se usa JPEG"
                                );
                                selected = Some(SelectedCodec::Jpeg);
                                encoder = Some(ActiveEncoder::Jpeg(SoftwareJpegEncoder::new(
                                    jpeg_quality,
                                )));
                                dims = frame_dims;
                                force_full = true;
                            }
                        }
                    }
                    let enc = encoder.as_mut().expect("codificador configurado");
                    let was_h264 = enc.codec() == VideoCodec::H264;
                    match enc.encode(&frame, force_full) {
                        Ok(packets) => {
                            if !send_packets(packets) {
                                return;
                            }
                        }
                        Err(e) if was_h264 => {
                            // El H.264 (p. ej. hardware que no acepta memoria del sistema)
                            // falló: se continúa en JPEG sin cortar la sesión.
                            tracing::warn!("H.264 falló al codificar ({e}); se cambia a JPEG");
                            selected = Some(SelectedCodec::Jpeg);
                            encoder = Some(ActiveEncoder::Jpeg(SoftwareJpegEncoder::new(
                                jpeg_quality,
                            )));
                            dims = frame_dims;
                            if let Ok(packets) = encoder
                                .as_mut()
                                .expect("JPEG listo")
                                .encode(&frame, true)
                            {
                                if !send_packets(packets) {
                                    return;
                                }
                            }
                        }
                        Err(e) => tracing::warn!("error de codificación: {e}"),
                    }
                }
            });
        if let Err(e) = spawned {
            // Sin hilo no hay vídeo; el bucle de red verá el canal cerrado.
            tracing::error!("no se pudo lanzar el hilo de codificación: {e}");
        }
        Self {
            frames_tx,
            packets_rx,
            dropped,
            keyframe_request,
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::capture::Rect;
    use std::time::{Duration, Instant};

    fn frame(w: u32, h: u32, ts: u64) -> Frame {
        Frame {
            width: w,
            height: h,
            timestamp_us: ts,
            dirty_rects: Vec::new(),
            pixels: Arc::new(vec![128u8; (w * h * 4) as usize]),
        }
    }

    #[test]
    fn codificador_jpeg_produce_paquetes_en_su_hilo() {
        let mut pipeline = EncodePipeline::spawn(30, 60, VideoMode::Jpeg, 1000);
        pipeline.frames_tx.try_send(frame(64, 48, 7)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let pkt = loop {
            if let Ok(p) = pipeline.packets_rx.try_recv() {
                break p;
            }
            assert!(Instant::now() < deadline, "el codificador no produjo paquete");
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(pkt.codec, VideoCodec::Jpeg);
        assert!(pkt.keyframe);
        assert_eq!((pkt.width, pkt.height), (64, 48));
        assert_eq!(&pkt.data[..2], &[0xFF, 0xD8]);
    }

    #[test]
    fn pedir_clave_fuerza_fotograma_completo() {
        let mut pipeline = EncodePipeline::spawn(30, 60, VideoMode::Jpeg, 1000);
        // Encola un parche: el pipeline debe convertir la petición en completo.
        let mut patch_frame = frame(64, 48, 9);
        patch_frame.dirty_rects = vec![Rect {
            x: 4,
            y: 4,
            width: 8,
            height: 8,
        }];
        pipeline.keyframe_request.store(true, Ordering::SeqCst);
        pipeline.frames_tx.try_send(patch_frame).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let pkt = loop {
            if let Ok(p) = pipeline.packets_rx.try_recv() {
                break p;
            }
            assert!(Instant::now() < deadline, "el codificador no produjo paquete");
            thread::sleep(Duration::from_millis(5));
        };
        assert!(pkt.keyframe, "con petición de clave debe salir completo");
        assert_eq!(pkt.region, None);
    }

    /// B.3: entregar un fotograma a la cola del codificador nunca bloquea al hilo
    /// de captura, aunque el codificador esté ocupado o la cola esté llena.
    #[test]
    fn encolar_fotograma_no_bloquea_aunque_el_codificador_este_ocupado() {
        let pipeline = EncodePipeline::spawn(30, 90, VideoMode::Jpeg, 1000);
        // 1280×720 a calidad 90 tarda bastante más que unos pocos ms en codificar,
        // así que el hilo codificador estará ocupado mientras se encolan más.
        let large = frame(1280, 720, 1);
        let _ = pipeline.frames_tx.try_send(large.clone());
        let _ = pipeline.frames_tx.try_send(large.clone());
        thread::sleep(Duration::from_millis(2));
        let start = Instant::now();
        for _ in 0..50 {
            match pipeline.frames_tx.try_send(large.clone()) {
                Ok(()) => {}
                Err(std_mpsc::TrySendError::Full(_)) => {}
                Err(std_mpsc::TrySendError::Disconnected(_)) => {}
            }
        }
        let elapsed = start.elapsed();
        println!("50 envíos a la cola del codificador: {elapsed:?}");
        assert!(
            elapsed < Duration::from_millis(2),
            "el envío a la cola tardó {elapsed:?} (> 2 ms): bloquearía al hilo de captura"
        );
    }
}

//! Hilo de decodificación de vídeo del cliente, separado del hilo de la interfaz.
//!
//! - La UI solo entrega fotogramas codificados a una cola acotada (sin bloquearse)
//!   y sube a textura el último RGBA decodificado.
//! - El hilo decodifica JPEG (completo o parche), aplica parches sobre su lienzo y
//!   decodifica H.264 con un decodificador persistente.
//! - Si la cola se llena o la ruta cambia, se descarta lo pendiente y se pide al
//!   agente un fotograma autocontenido (`RequestKeyframe`).

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread,
};

use eframe::egui::Context;

use crate::net::FrameData;

/// Fotograma RGBA listo para subir a una textura.
#[derive(Debug, Clone)]
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    /// Marca de tiempo del agente que produjo el fotograma (no se usa para pintar
    /// porque los relojes de ambos equipos no están sincronizados).
    #[allow(dead_code)]
    pub timestamp_us: u64,
    pub rgba: Arc<Vec<u8>>,
}

/// Estado interno del hilo decodificador.
#[derive(Default)]
struct DecoderState {
    /// Lienzo del último fotograma JPEG completo (para aplicar parches).
    canvas: Option<(u32, u32, Arc<Vec<u8>>)>,
    h264: Option<rd_media::h264::Decoder>,
    /// El siguiente fotograma debe ser autocontenido (clave H.264 o JPEG completo).
    wait_keyframe: bool,
}

fn decode_jpeg(jpeg: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let image = image::load_from_memory(jpeg).ok()?;
    let rgba = image.to_rgba8();
    let (w, h) = rgba.dimensions();
    if w == 0 || h == 0 {
        return None;
    }
    Some((w, h, rgba.into_raw()))
}

impl DecoderState {
    /// Se perdió la continuidad: se descarta el estado H.264, se deja de aceptar
    /// parches hasta el próximo completo y se pide resincronizar al agente.
    fn discontinuity(&mut self, request: &AtomicBool) {
        self.h264 = None;
        self.wait_keyframe = true;
        request.store(true, Ordering::SeqCst);
    }

    fn corrupt(&mut self, request: &AtomicBool) {
        self.h264 = None;
        self.wait_keyframe = true;
        request.store(true, Ordering::SeqCst);
    }

    /// Decodifica un fotograma de entrada. Devuelve `Some` si hay imagen nueva.
    fn decode(&mut self, frame: FrameData, request: &AtomicBool) -> Option<DecodedFrame> {
        match frame {
            FrameData::Jpeg { timestamp_us, jpeg } => {
                self.h264 = None;
                let Some((w, h, rgba)) = decode_jpeg(&jpeg) else {
                    self.corrupt(request);
                    return None;
                };
                self.wait_keyframe = false;
                let rgba = Arc::new(rgba);
                self.canvas = Some((w, h, rgba.clone()));
                Some(DecodedFrame {
                    width: w,
                    height: h,
                    timestamp_us,
                    rgba,
                })
            }
            FrameData::JpegPatch {
                x,
                y,
                width,
                height,
                timestamp_us,
                jpeg,
            } => {
                if self.wait_keyframe {
                    return None;
                }
                let Some((cw, ch, canvas)) = self.canvas.as_mut() else {
                    // Parche sin fotograma completo previo: no se puede aplicar.
                    request.store(true, Ordering::SeqCst);
                    self.wait_keyframe = true;
                    return None;
                };
                let Some((pw, ph, patch)) = decode_jpeg(&jpeg) else {
                    self.corrupt(request);
                    return None;
                };
                let in_bounds = (pw, ph) == (width, height)
                    && x.checked_add(pw).map(|v| v <= *cw).unwrap_or(false)
                    && y.checked_add(ph).map(|v| v <= *ch).unwrap_or(false);
                if !in_bounds {
                    self.corrupt(request);
                    return None;
                }
                // Copia solo la región del parche sobre el lienzo (con `make_mut`,
                // sin copiar el lienzo entero si la UI ya soltó el fotograma anterior).
                let dst = Arc::make_mut(canvas);
                let cw_usize = *cw as usize;
                let pw_usize = pw as usize;
                for row in 0..ph as usize {
                    let src_start = row * pw_usize * 4;
                    let dst_start = ((y as usize + row) * cw_usize + x as usize) * 4;
                    dst[dst_start..dst_start + pw_usize * 4]
                        .copy_from_slice(&patch[src_start..src_start + pw_usize * 4]);
                }
                Some(DecodedFrame {
                    width: *cw,
                    height: *ch,
                    timestamp_us,
                    rgba: canvas.clone(),
                })
            }
            FrameData::H264 {
                width,
                height,
                keyframe,
                timestamp_us,
                data,
            } => {
                // El lienzo JPEG ya no representa lo que se ve.
                self.canvas = None;
                if self.wait_keyframe && !keyframe {
                    return None;
                }
                if self.h264.is_none() {
                    match rd_media::h264::Decoder::new() {
                        Ok(decoder) => self.h264 = Some(decoder),
                        Err(_) => {
                            self.corrupt(request);
                            return None;
                        }
                    }
                }
                let decoded = self
                    .h264
                    .as_mut()
                    .map(|d| d.decode(&data, width, height, timestamp_us));
                match decoded {
                    Some(Ok(frames)) => {
                        self.wait_keyframe = false;
                        // Si el decodificador entrega varios de golpe solo interesa el último.
                        frames.into_iter().last().map(|f| DecodedFrame {
                            width: f.width,
                            height: f.height,
                            timestamp_us: f.timestamp_us,
                            rgba: Arc::new(f.rgba),
                        })
                    }
                    Some(Err(_)) => {
                        self.corrupt(request);
                        None
                    }
                    None => None,
                }
            }
        }
    }
}

/// Trabajador de decodificación. Al soltarlo, su hilo termina.
pub struct DecodeWorker {
    tx: SyncSender<FrameData>,
    output: Arc<Mutex<Option<DecodedFrame>>>,
    skip: Arc<AtomicBool>,
    request_keyframe: Arc<AtomicBool>,
}

impl DecodeWorker {
    pub fn spawn(ctx: Context) -> Self {
        let (tx, rx) = mpsc::sync_channel::<FrameData>(2);
        let output = Arc::new(Mutex::new(None::<DecodedFrame>));
        let skip = Arc::new(AtomicBool::new(false));
        let request_keyframe = Arc::new(AtomicBool::new(false));
        let worker_output = output.clone();
        let worker_skip = skip.clone();
        let worker_request = request_keyframe.clone();
        let spawned = thread::Builder::new()
            .name("rd-decode".into())
            .spawn(move || {
                let mut state = DecoderState::default();
                while let Ok(frame) = rx.recv() {
                    if worker_skip.swap(false, Ordering::SeqCst) {
                        state.discontinuity(&worker_request);
                    }
                    if let Some(decoded) = state.decode(frame, &worker_request) {
                        let mut slot = worker_output.lock().unwrap_or_else(|e| e.into_inner());
                        *slot = Some(decoded);
                        drop(slot);
                        ctx.request_repaint();
                    }
                }
            });
        if let Err(e) = spawned {
            eprintln!("no se pudo lanzar el hilo de decodificación: {e}");
        }
        Self {
            tx,
            output,
            skip,
            request_keyframe,
        }
    }

    /// Encola un fotograma sin bloquear. Si el decodificador va ocupado se
    /// descarta y se pide resincronizar en cuanto termine el actual.
    pub fn submit(&self, frame: FrameData) {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(frame) {
            self.skip.store(true, Ordering::SeqCst);
        }
    }

    /// Cambió la ruta (relay ↔ directo): se invalida lo pendiente y se pide un
    /// fotograma autocontenido al agente.
    pub fn mark_discontinuity(&self) {
        self.skip.store(true, Ordering::SeqCst);
        self.request_keyframe.store(true, Ordering::SeqCst);
        let mut slot = self.output.lock().unwrap_or_else(|e| e.into_inner());
        *slot = None;
    }

    /// Último fotograma decodificado aún no consumido por la UI.
    pub fn take_latest(&self) -> Option<DecodedFrame> {
        self.output
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// `true` una sola vez por cada petición de fotograma autocontenido.
    pub fn take_keyframe_request(&self) -> bool {
        self.request_keyframe.swap(false, Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn jpeg_solid(w: u32, h: u32, rgb: [u8; 3]) -> Vec<u8> {
        let mut pixels = Vec::with_capacity((w * h * 3) as usize);
        for _ in 0..w * h {
            pixels.extend_from_slice(&rgb);
        }
        let mut out = Vec::new();
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 95);
        enc.encode(&pixels, w, h, image::ExtendedColorType::Rgb8)
            .expect("jpeg de prueba");
        out
    }

    fn wait_latest(worker: &DecodeWorker, timeout: Duration) -> Option<DecodedFrame> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(f) = worker.take_latest() {
                return Some(f);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn near(a: u8, b: u8) -> bool {
        (i32::from(a) - i32::from(b)).abs() <= 18
    }

    #[test]
    fn jpeg_completo_y_parche_se_aplican_sobre_el_lienzo() {
        let worker = DecodeWorker::spawn(Context::default());
        worker.submit(FrameData::Jpeg {
            timestamp_us: 1,
            jpeg: jpeg_solid(64, 48, [200, 30, 30]),
        });
        let first = wait_latest(&worker, Duration::from_secs(3)).expect("JPEG completo");
        assert_eq!((first.width, first.height), (64, 48));
        assert_eq!(first.timestamp_us, 1);
        let px = |f: &DecodedFrame, x: usize, y: usize| {
            let o = (y * f.width as usize + x) * 4;
            [f.rgba[o], f.rgba[o + 1], f.rgba[o + 2]]
        };
        assert!(near(px(&first, 0, 0)[0], 200) && px(&first, 0, 0)[1] < 80);

        // Parche azul de 16x8 en (20, 10).
        worker.submit(FrameData::JpegPatch {
            x: 20,
            y: 10,
            width: 16,
            height: 8,
            timestamp_us: 2,
            jpeg: jpeg_solid(16, 8, [20, 40, 220]),
        });
        let second = wait_latest(&worker, Duration::from_secs(3)).expect("parche aplicado");
        assert_eq!((second.width, second.height), (64, 48));
        assert_eq!(second.timestamp_us, 2);
        let inside = px(&second, 24, 12);
        assert!(
            near(inside[2], 220) && inside[0] < 80,
            "el parche no se aplicó: {inside:?}"
        );
        let outside = px(&second, 2, 2);
        assert!(
            near(outside[0], 200) && outside[2] < 80,
            "fuera del parche debería seguir el rojo original: {outside:?}"
        );
    }

    /// B.2: con un JPEG 1080p, `submit` (lo que hace el hilo de UI) vuelve en < 2 ms;
    /// la decodificación ocurre en el hilo trabajador.
    #[test]
    fn submit_es_no_bloqueante_con_un_jpeg_grande() {
        let worker = DecodeWorker::spawn(Context::default());
        let (w, h) = (1920u32, 1080u32);
        let mut pixels = vec![0u8; (w * h * 3) as usize];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let o = (y * w as usize + x) * 3;
                pixels[o] = (x % 256) as u8;
                pixels[o + 1] = (y % 256) as u8;
                pixels[o + 2] = ((x + y) % 256) as u8;
            }
        }
        let mut jpeg = Vec::new();
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 75);
        enc.encode(&pixels, w, h, image::ExtendedColorType::Rgb8)
            .expect("jpeg de prueba");
        let start = Instant::now();
        worker.submit(FrameData::Jpeg {
            timestamp_us: 5,
            jpeg,
        });
        let submitted = start.elapsed();
        assert!(
            submitted < Duration::from_millis(2),
            "submit tardó {submitted:?}: la UI no debe decodificar"
        );
        let frame = wait_latest(&worker, Duration::from_secs(10))
            .expect("el hilo trabajador debe decodificar el JPEG");
        assert_eq!((frame.width, frame.height), (w, h));
        assert_eq!(frame.timestamp_us, 5);
    }

    #[test]
    fn discontinuidad_descarta_parche_y_pide_fotograma_completo() {
        let worker = DecodeWorker::spawn(Context::default());
        worker.submit(FrameData::Jpeg {
            timestamp_us: 1,
            jpeg: jpeg_solid(64, 48, [200, 30, 30]),
        });
        assert!(wait_latest(&worker, Duration::from_secs(3)).is_some());

        worker.mark_discontinuity();
        assert!(worker.take_keyframe_request(), "debe pedir resincronizar");
        assert!(!worker.take_keyframe_request(), "la petición se consume una vez");

        // Un parche tras la discontinuidad se descarta hasta el completo.
        worker.submit(FrameData::JpegPatch {
            x: 0,
            y: 0,
            width: 8,
            height: 8,
            timestamp_us: 2,
            jpeg: jpeg_solid(8, 8, [20, 40, 220]),
        });
        assert!(
            wait_latest(&worker, Duration::from_millis(150)).is_none(),
            "el parche no debe aplicarse sin fotograma completo previo"
        );
        // El completo sí pasa y limpia la espera.
        worker.submit(FrameData::Jpeg {
            timestamp_us: 3,
            jpeg: jpeg_solid(64, 48, [20, 200, 40]),
        });
        let f = wait_latest(&worker, Duration::from_secs(3)).expect("completo tras resync");
        assert_eq!(f.timestamp_us, 3);
        assert!(near(f.rgba[0], 20) || near(f.rgba[1], 200));
    }
}

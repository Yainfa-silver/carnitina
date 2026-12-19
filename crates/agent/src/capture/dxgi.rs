//! Captura de pantalla con DXGI Desktop Duplication (Windows 8+).
//!
//! - Solo entrega fotograma cuando el escritorio cambia (las actualizaciones que
//!   solo mueven el puntero se ignoran), lo que ahorra captura, codificación y ancho
//!   de banda con la pantalla estática.
//! - Si el escritorio no cambia, reenvía un fotograma completo cada 2 s como
//!   refresco (recuperación de decodificadores y resincronización).
//! - Un único búfer RGBA (`canvas`) se reutiliza entre fotogramas y se comparte con
//!   `Arc` sin copiarlo. Si el consumidor aún lo retiene, no se adquiere otro
//!   fotograma (DXGI acumula los cambios y el siguiente acquire los incluye).
//! - Conversión BGRA → RGBA **en el mismo búfer** y solo sobre la región sucia
//!   (`GetFrameDirtyRects` / `GetFrameMoveRects`); el fotograma lleva un rectángulo
//!   sucio si el cambio es local, u `dirty_rects` vacío si es completo.
//! - `DXGI_ERROR_ACCESS_LOST` / dispositivo perdido se notifican como
//!   `CaptureError::Lost` para que el hilo de captura recree la sesión.
//!
//! `unsafe` (módulo completo): todas las llamadas son a DXGI/D3D11/Win32 con
//! objetos COM e handles creados y comprobados en este módulo, usados solo desde el
//! hilo de captura; cada `unsafe` concreto lleva su comentario `SAFETY`.
#![allow(unsafe_code)]

use std::{
    mem::size_of,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use windows::core::Interface;
use windows::Win32::Foundation::{HMODULE, RECT};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_CPU_ACCESS_READ, D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_ROTATION_IDENTITY, DXGI_MODE_ROTATION_UNSPECIFIED,
    DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput, IDXGIOutput1,
    IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_DEVICE_REMOVED,
    DXGI_ERROR_DEVICE_RESET, DXGI_ERROR_MORE_DATA, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_DESC,
    DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_MOVE_RECT,
};

use super::{CaptureError, Frame, FrameSource, Rect};

/// Tiempo máximo de espera de un fotograma nuevo antes de volver a comprobar
/// (mantiene receptivo el bucle y permite reenviar el refresco).
const ACQUIRE_TIMEOUT_MS: u32 = 50;
/// Reenvío del último fotograma si el escritorio lleva este tiempo sin cambiar.
const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
/// Si el cambio acumulado cubre al menos este porcentaje de la pantalla, se
/// entrega como fotograma completo en lugar de parche.
const FULL_FRAME_PERCENT: u64 = 60;

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// Actualización que solo mueve el puntero, sin cambio en la imagen del escritorio.
/// DXGI la marca con `LastPresentTime == 0` y `AccumulatedFrames == 0`.
fn is_pointer_only(info: &DXGI_OUTDUPL_FRAME_INFO) -> bool {
    info.LastPresentTime == 0 && info.AccumulatedFrames == 0
}

fn full_rect(width: u32, height: u32) -> Rect {
    Rect {
        x: 0,
        y: 0,
        width,
        height,
    }
}

/// Une dos rectángulos en su caja envolvente.
fn union_rect(a: Rect, b: Rect) -> Rect {
    let x0 = a.x.min(b.x);
    let y0 = a.y.min(b.y);
    let x1 = (a.x + a.width).max(b.x + b.width);
    let y1 = (a.y + a.height).max(b.y + b.height);
    Rect {
        x: x0,
        y: y0,
        width: x1 - x0,
        height: y1 - y0,
    }
}

/// Recorta un rectángulo de escritorio a la pantalla; `None` si queda vacío.
fn clamp_rect(left: i32, top: i32, right: i32, bottom: i32, width: u32, height: u32) -> Option<Rect> {
    let x0 = left.max(0).min(width as i32);
    let y0 = top.max(0).min(height as i32);
    let x1 = right.max(0).min(width as i32);
    let y1 = bottom.max(0).min(height as i32);
    if x1 <= x0 || y1 <= y0 {
        None
    } else {
        Some(Rect {
            x: x0 as u32,
            y: y0 as u32,
            width: (x1 - x0) as u32,
            height: (y1 - y0) as u32,
        })
    }
}

fn covers_most(r: Rect, width: u32, height: u32) -> bool {
    u64::from(r.width) * u64::from(r.height) * 100
        >= u64::from(width) * u64::from(height) * FULL_FRAME_PERCENT
}

/// Convierte un tramo contiguo de píxeles BGRA (DXGI, sin alfa fiable) a RGBA.
/// No requiere búfer extra: se llama con `src` y `dst` disjuntos (origen mapeado,
/// destino el canvas) o sobre el mismo búfer si se copia antes.
#[inline]
pub(crate) fn bgra_to_rgba(src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    #[cfg(target_endian = "little")]
    {
        // 32 bits por píxel (x86/ARM little-endian): el compilador lo vectoriza y
        // evita el bucle byte a byte con comprobaciones de índice.
        let (s, _) = src.as_chunks::<4>();
        let (d, _) = dst.as_chunks_mut::<4>();
        for (s, d) in s.iter().zip(d.iter_mut()) {
            let px = u32::from_ne_bytes(*s); // [B, G, R, A]
            // -> [R, G, B, 255]
            let out = (px & 0x0000_FF00)
                | ((px & 0x0000_00FF) << 16)
                | ((px & 0x00FF_0000) >> 16)
                | 0xFF00_0000;
            *d = out.to_ne_bytes();
        }
    }
    #[cfg(not(target_endian = "little"))]
    {
        for (s, d) in src
            .as_chunks::<4>()
            .0
            .iter()
            .zip(dst.as_chunks_mut::<4>().0.iter_mut())
        {
            *d = [s[2], s[1], s[0], 255];
        }
    }
}

/// Convierte el rectángulo `region` de la textura mapeada (BGRA, con zancada
/// `pitch`) al canvas RGBA de dimensiones `width`×`height`.
unsafe fn convert_region(
    canvas: &mut [u8],
    src: *const u8,
    pitch: usize,
    width: u32,
    region: Rect,
) {
    let dst_w = width as usize;
    let x0 = region.x as usize;
    let x1 = (region.x + region.width) as usize;
    for y in region.y..region.y + region.height {
        let row = std::slice::from_raw_parts(src.add(y as usize * pitch), x1 * 4);
        let out_start = (y as usize * dst_w + x0) * 4;
        let out_end = (y as usize * dst_w + x1) * 4;
        bgra_to_rgba(&row[x0 * 4..x1 * 4], &mut canvas[out_start..out_end]);
    }
}

pub struct DxgiCapturer {
    /// Debe vivir mientras exista la duplicación (se mantiene por RAII).
    _device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    staging: ID3D11Texture2D,
    width: u32,
    height: u32,
    /// Único búfer RGBA de la captura. Se comparte con el fotograma entregado sin
    /// copiar; si el consumidor lo retiene no se adquiere otro hasta que lo suelte.
    canvas: Arc<Vec<u8>>,
    /// Cambios convertidos al canvas que aún no se han entregado en un fotograma.
    pending_deliver: Option<Rect>,
    last_emit: Instant,
    /// El primer fotograma se entrega siempre completo, aunque DXGI lo marque
    /// como «solo puntero».
    first_pending: bool,
    /// Búferes reutilizados para consultar rectángulos a DXGI.
    rect_buf: Vec<RECT>,
    move_buf: Vec<DXGI_OUTDUPL_MOVE_RECT>,
}

impl DxgiCapturer {
    pub fn new() -> Result<Self, CaptureError> {
        Self::new_on(0)
    }

    /// Abre la duplicación del monitor `monitor_index` (primario primero).
    pub fn new_on(monitor_index: usize) -> Result<Self, CaptureError> {
        // SAFETY: creación de dispositivos y duplicación; los errores de la API se
        // propagan como CaptureError.
        unsafe { Self::create_on(monitor_index) }
    }

    unsafe fn create_on(monitor_index: usize) -> Result<Self, CaptureError> {
        let factory: IDXGIFactory1 = CreateDXGIFactory1()
            .map_err(|e| CaptureError::Unavailable(format!("CreateDXGIFactory1: {e}")))?;
        // Salidas adjuntas al escritorio, con el primario (origen 0,0) primero.
        let mut outputs: Vec<(IDXGIAdapter1, IDXGIOutput, bool)> = Vec::new();
        for adapter_index in 0..8u32 {
            let Ok(adapter) = factory.EnumAdapters1(adapter_index) else {
                break;
            };
            for output_index in 0..8u32 {
                let Ok(output) = adapter.EnumOutputs(output_index) else {
                    break;
                };
                if let Ok(desc) = output.GetDesc() {
                    if desc.AttachedToDesktop.as_bool() {
                        let primary = desc.DesktopCoordinates.left == 0
                            && desc.DesktopCoordinates.top == 0;
                        outputs.push((adapter.clone(), output, primary));
                    }
                }
            }
        }
        if let Some(pos) = outputs.iter().position(|(_, _, primary)| *primary) {
            if pos != 0 {
                let item = outputs.remove(pos);
                outputs.insert(0, item);
            }
        }
        let (adapter, output, _) = outputs.into_iter().nth(monitor_index).ok_or_else(|| {
            CaptureError::Unavailable(format!(
                "DXGI: no hay salida adjunta {monitor_index} al escritorio"
            ))
        })?;

        let d3d_adapter: IDXGIAdapter = adapter
            .cast()
            .map_err(|e| CaptureError::Unavailable(format!("IDXGIAdapter: {e}")))?;
        let mut device_out: Option<ID3D11Device> = None;
        let mut context_out: Option<ID3D11DeviceContext> = None;
        D3D11CreateDevice(
            Some(&d3d_adapter),
            D3D_DRIVER_TYPE_UNKNOWN,
            HMODULE::default(),
            Default::default(),
            None::<&[D3D_FEATURE_LEVEL]>,
            D3D11_SDK_VERSION,
            Some(&mut device_out),
            None,
            Some(&mut context_out),
        )
        .map_err(|e| CaptureError::Unavailable(format!("D3D11CreateDevice: {e}")))?;
        let device = device_out
            .ok_or_else(|| CaptureError::Unavailable("DXGI: sin dispositivo D3D11".into()))?;
        let context = context_out
            .ok_or_else(|| CaptureError::Unavailable("DXGI: sin contexto D3D11".into()))?;

        let output1: IDXGIOutput1 = output
            .cast()
            .map_err(|e| CaptureError::Unavailable(format!("IDXGIOutput1: {e}")))?;
        let duplication = output1
            .DuplicateOutput(&device)
            .map_err(|e| CaptureError::Unavailable(format!("DuplicateOutput: {e}")))?;
        let desc: DXGI_OUTDUPL_DESC = duplication.GetDesc();
        if desc.Rotation != DXGI_MODE_ROTATION_IDENTITY
            && desc.Rotation != DXGI_MODE_ROTATION_UNSPECIFIED
        {
            return Err(CaptureError::Unavailable(
                "DXGI: monitor rotado (se usa captura GDI como alternativa)".into(),
            ));
        }
        let width = desc.ModeDesc.Width;
        let height = desc.ModeDesc.Height;
        if width == 0 || height == 0 {
            return Err(CaptureError::Unavailable("DXGI: modo de salida vacío".into()));
        }

        let tex_desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut staging_out: Option<ID3D11Texture2D> = None;
        device
            .CreateTexture2D(&tex_desc, None, Some(&mut staging_out))
            .map_err(|e| CaptureError::Unavailable(format!("CreateTexture2D: {e}")))?;
        let staging = staging_out
            .ok_or_else(|| CaptureError::Unavailable("DXGI: sin textura de staging".into()))?;

        Ok(Self {
            _device: device,
            context,
            duplication,
            staging,
            width,
            height,
            canvas: Arc::new(vec![0u8; width as usize * height as usize * 4]),
            pending_deliver: None,
            last_emit: Instant::now(),
            first_pending: true,
            rect_buf: Vec::new(),
            move_buf: Vec::new(),
        })
    }

    fn full_rect(&self) -> Rect {
        full_rect(self.width, self.height)
    }

    fn add_delivery(&mut self, region: Rect) {
        self.pending_deliver = Some(match self.pending_deliver {
            Some(b) => union_rect(b, region),
            None => region,
        });
    }

    /// Empaqueta el canvas en un `Frame` con los cambios pendientes de entregar.
    /// Si cubren la mayor parte de la pantalla se marca como fotograma completo
    /// (`dirty_rects` vacío); si no, como parche con su rectángulo.
    fn emit_from_canvas(&mut self) -> Option<Frame> {
        let pending = self.pending_deliver.take()?;
        let dirty_rects = if covers_most(pending, self.width, self.height) {
            Vec::new()
        } else {
            vec![pending]
        };
        self.last_emit = Instant::now();
        Some(Frame {
            width: self.width,
            height: self.height,
            timestamp_us: now_us(),
            dirty_rects,
            pixels: self.canvas.clone(),
        })
    }

    /// Reenvía un fotograma completo si toca refresco o si se debe uno pendiente.
    fn maybe_refresh(&mut self) -> Option<Frame> {
        if Arc::strong_count(&self.canvas) > 1 {
            // El consumidor aún tiene el fotograma anterior; se intentará después.
            return None;
        }
        let owe_full = self
            .pending_deliver
            .map(|r| covers_most(r, self.width, self.height))
            .unwrap_or(false);
        if !owe_full && self.last_emit.elapsed() < REFRESH_INTERVAL {
            return None;
        }
        // El completo incluye cualquier cambio pendiente y resincroniza al cliente.
        self.pending_deliver = None;
        self.last_emit = Instant::now();
        Some(Frame {
            width: self.width,
            height: self.height,
            timestamp_us: now_us(),
            dirty_rects: Vec::new(),
            pixels: self.canvas.clone(),
        })
    }

    /// Caja envolvente de los rectángulos sucios y de movimiento del fotograma.
    /// Devuelve el rectángulo completo si DXGI no da metadatos utilizables.
    unsafe fn dirty_bbox(&mut self, info: &DXGI_OUTDUPL_FRAME_INFO) -> Option<Rect> {
        let full = self.full_rect();
        if info.TotalMetadataBufferSize == 0 {
            return None;
        }
        let mut bbox: Option<Rect> = None;
        let mut add = |r: Option<Rect>| {
            if let Some(r) = r {
                bbox = Some(match bbox {
                    Some(b) => union_rect(b, r),
                    None => r,
                });
            }
        };

        // --- Rectángulos sucios ---
        // El primer parámetro de tamaño no admite búfer nulo (devuelve E_INVALIDARG):
        // se dimensiona con `TotalMetadataBufferSize`, que acota todos los metadatos
        // del fotograma (rectángulos sucios, movimientos y forma del puntero).
        let cap = info.TotalMetadataBufferSize as usize;
        {
            let need = cap / size_of::<RECT>() + 8;
            if self.rect_buf.len() < need {
                self.rect_buf.resize(need, RECT::default());
            }
            let bytes = (self.rect_buf.len() * size_of::<RECT>()) as u32;
            let mut got = 0u32;
            match self
                .duplication
                .GetFrameDirtyRects(bytes, self.rect_buf.as_mut_ptr(), &mut got)
            {
                Ok(()) => {
                    let n = (got as usize / size_of::<RECT>()).min(self.rect_buf.len());
                    for r in &self.rect_buf[..n] {
                        add(clamp_rect(
                            r.left, r.top, r.right, r.bottom, self.width, self.height,
                        ));
                    }
                }
                Err(e) if e.code() == DXGI_ERROR_MORE_DATA => {
                    // El búfer de metadatos no bastó: se amplía y se reintenta una vez.
                    let need = (got as usize / size_of::<RECT>()) + 16;
                    self.rect_buf.resize(need, RECT::default());
                    let bytes = (self.rect_buf.len() * size_of::<RECT>()) as u32;
                    let mut got2 = 0u32;
                    if self
                        .duplication
                        .GetFrameDirtyRects(bytes, self.rect_buf.as_mut_ptr(), &mut got2)
                        .is_err()
                    {
                        return Some(full);
                    }
                    let n = (got2 as usize / size_of::<RECT>()).min(self.rect_buf.len());
                    for r in &self.rect_buf[..n] {
                        add(clamp_rect(
                            r.left, r.top, r.right, r.bottom, self.width, self.height,
                        ));
                    }
                }
                Err(_) => return Some(full),
            }
        }

        // --- Rectángulos movidos (p. ej. arrastrar una ventana) ---
        {
            let need = cap / size_of::<DXGI_OUTDUPL_MOVE_RECT>() + 8;
            if self.move_buf.len() < need {
                self.move_buf.resize(need, DXGI_OUTDUPL_MOVE_RECT::default());
            }
            let bytes = (self.move_buf.len() * size_of::<DXGI_OUTDUPL_MOVE_RECT>()) as u32;
            let mut got = 0u32;
            match self
                .duplication
                .GetFrameMoveRects(bytes, self.move_buf.as_mut_ptr(), &mut got)
            {
                Ok(()) => {
                    let n =
                        (got as usize / size_of::<DXGI_OUTDUPL_MOVE_RECT>()).min(self.move_buf.len());
                    for m in &self.move_buf[..n] {
                        let d = m.DestinationRect;
                        add(clamp_rect(
                            d.left, d.top, d.right, d.bottom, self.width, self.height,
                        ));
                        // El origen también queda modificado: mismo tamaño en SourcePoint.
                        let dw = d.right.saturating_sub(d.left);
                        let dh = d.bottom.saturating_sub(d.top);
                        add(clamp_rect(
                            m.SourcePoint.x,
                            m.SourcePoint.y,
                            m.SourcePoint.x + dw,
                            m.SourcePoint.y + dh,
                            self.width,
                            self.height,
                        ));
                    }
                }
                Err(e) if e.code() == DXGI_ERROR_MORE_DATA => return Some(full),
                Err(_) => return Some(full),
            }
        }

        bbox
    }

    unsafe fn capture_once(&mut self) -> Result<Option<Frame>, CaptureError> {
        // Si el consumidor aún retiene el fotograma anterior, no se adquiere otro:
        // DXGI acumula los cambios y el siguiente acquire los incluirá todos.
        if Arc::strong_count(&self.canvas) != 1 {
            return Ok(self.maybe_refresh());
        }
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        match self
            .duplication
            .AcquireNextFrame(ACQUIRE_TIMEOUT_MS, &mut info, &mut resource)
        {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(self.maybe_refresh()),
            Err(e)
                if e.code() == DXGI_ERROR_ACCESS_LOST
                    || e.code() == DXGI_ERROR_DEVICE_REMOVED
                    || e.code() == DXGI_ERROR_DEVICE_RESET =>
            {
                return Err(CaptureError::Lost(format!("DXGI: {e}")));
            }
            Err(e) => return Err(CaptureError::Unavailable(format!("AcquireNextFrame: {e}"))),
        }

        let result = self.process_acquired(&info, resource);
        let _ = self.duplication.ReleaseFrame();
        match result? {
            Some(frame) => Ok(Some(frame)),
            None => Ok(self.maybe_refresh()),
        }
    }

    unsafe fn process_acquired(
        &mut self,
        info: &DXGI_OUTDUPL_FRAME_INFO,
        resource: Option<IDXGIResource>,
    ) -> Result<Option<Frame>, CaptureError> {
        // Actualización que solo mueve el puntero: no hay imagen nueva.
        let pointer_only = is_pointer_only(info);
        let first = self.first_pending;
        if pointer_only && !first {
            return Ok(None);
        }
        let dirty = if first {
            Some(self.full_rect())
        } else {
            match self.dirty_bbox(info) {
                Some(r) => Some(r),
                // Imagen nueva sin rectángulos: se entrega completa por seguridad.
                None if info.LastPresentTime != 0 => Some(self.full_rect()),
                None => None,
            }
        };
        let Some(dirty) = dirty else {
            return Ok(None);
        };
        let resource =
            resource.ok_or_else(|| CaptureError::Unavailable("DXGI: fotograma sin recurso".into()))?;
        let texture: ID3D11Texture2D = resource
            .cast()
            .map_err(|e| CaptureError::Unavailable(format!("ID3D11Texture2D: {e}")))?;

        // `capture_once` garantiza acceso exclusivo al canvas; si por alguna razón
        // no lo hay, se deja pendiente para el siguiente fotograma.
        let Some(canvas) = Arc::get_mut(&mut self.canvas) else {
            self.add_delivery(dirty);
            return Ok(None);
        };

        self.context.CopyResource(&self.staging, &texture);
        let mut mapped = windows::Win32::Graphics::Direct3D11::D3D11_MAPPED_SUBRESOURCE::default();
        self.context
            .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
            .map_err(|e| CaptureError::Unavailable(format!("Map: {e}")))?;
        convert_region(
            canvas,
            mapped.pData as *const u8,
            mapped.RowPitch as usize,
            self.width,
            dirty,
        );
        self.context.Unmap(&self.staging, 0);

        self.first_pending = false;
        self.add_delivery(dirty);
        Ok(self.emit_from_canvas())
    }
}

impl FrameSource for DxgiCapturer {
    fn next_frame(&mut self) -> Result<Option<Frame>, CaptureError> {
        // SAFETY: el estado de DXGI/D3D11 solo se usa desde el hilo de captura.
        unsafe { self.capture_once() }
    }

    fn recover_delivery(&mut self, dirty_rects: &[Rect]) {
        // El fotograma no llegó a la cola del codificador: sus cambios siguen
        // pendientes de entrega. Un fotograma completo se marca como pantalla entera.
        if dirty_rects.is_empty() {
            let full = self.full_rect();
            self.add_delivery(full);
        } else {
            for r in dirty_rects {
                self.add_delivery(*r);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversion_bgra_a_rgba_preserva_colores_y_pone_alfa() {
        // Dos píxeles BGRA: (B=10,G=20,R=30,A=0) y (B=200,G=100,R=50,A=0).
        let src = [10u8, 20, 30, 0, 200, 100, 50, 0];
        let mut dst = [0u8; 8];
        bgra_to_rgba(&src, &mut dst);
        assert_eq!(dst, [30, 20, 10, 255, 50, 100, 200, 255]);
    }

    #[test]
    fn rectangulos_se_unen_y_recortan() {
        let a = Rect {
            x: 10,
            y: 10,
            width: 5,
            height: 5,
        };
        let b = Rect {
            x: 20,
            y: 0,
            width: 10,
            height: 4,
        };
        let u = union_rect(a, b);
        assert_eq!(
            u,
            Rect {
                x: 10,
                y: 0,
                width: 20,
                height: 15
            }
        );
        assert_eq!(clamp_rect(-5, -5, 10, 10, 100, 100), Some(Rect { x: 0, y: 0, width: 10, height: 10 }));
        assert_eq!(clamp_rect(50, 50, 200, 300, 100, 100), Some(Rect { x: 50, y: 50, width: 50, height: 50 }));
        assert_eq!(clamp_rect(10, 10, 10, 20, 100, 100), None);
        assert_eq!(clamp_rect(101, 0, 200, 10, 100, 100), None);
    }

    #[test]
    fn umbral_de_fotograma_completo() {
        assert!(!covers_most(
            Rect {
                x: 0,
                y: 0,
                width: 100,
                height: 100
            },
            2560,
            1440
        ));
        assert!(covers_most(
            Rect {
                x: 0,
                y: 0,
                width: 2560,
                height: 1440
            },
            2560,
            1440
        ));
        // 60 % exacto cuenta como completo.
        assert!(covers_most(
            Rect {
                x: 0,
                y: 0,
                width: 100,
                height: 60
            },
            100,
            100
        ));
        assert!(!covers_most(
            Rect {
                x: 0,
                y: 0,
                width: 100,
                height: 59
            },
            100,
            100
        ));
    }

    /// Referencia escalar (equivalente al bucle anterior) para medir la mejora.
    fn bgra_to_rgba_escalar(src: &[u8], dst: &mut [u8]) {
        for x in 0..src.len() / 4 {
            let s = x * 4;
            dst[s] = src[s + 2];
            dst[s + 1] = src[s + 1];
            dst[s + 2] = src[s];
            dst[s + 3] = 255;
        }
    }

    /// Medición real de la conversión a 2560×1440 en release:
    ///   cargo test --release -p rd-agent --lib capture::dxgi -- --ignored --nocapture
    #[test]
    #[ignore = "benchmark manual"]
    fn bench_conversion_1440p() {
        const RONDAS: u32 = 5;
        let (w, h) = (2560usize, 1440usize);
        let bytes = w * h * 4;
        let src: Vec<u8> = (0..bytes).map(|i| (i % 251) as u8).collect();
        let mut pixels = vec![0u8; bytes];
        let mut canvas = vec![0u8; bytes];
        // Calentamiento: toca las páginas de los búferes antes de medir.
        bgra_to_rgba_escalar(&src, &mut pixels);
        bgra_to_rgba(&src, &mut canvas);

        // Antiguo: conversión escalar al búfer persistente y clon completo a un Arc
        // nuevo en cada fotograma (lo que había antes de Bloque B).
        let mut old_total = Instant::now().elapsed();
        for _ in 0..RONDAS {
            let start = Instant::now();
            bgra_to_rgba_escalar(&src, &mut pixels);
            let shared = Arc::new(pixels.clone());
            old_total += start.elapsed();
            drop(shared);
        }
        // Nuevo: conversión directa al búfer reutilizado, sin clonar.
        let mut new_total = Instant::now().elapsed();
        for _ in 0..RONDAS {
            let start = Instant::now();
            bgra_to_rgba(&src, &mut canvas);
            new_total += start.elapsed();
        }
        assert_eq!(canvas[0..4], [src[2], src[1], src[0], 255]);

        let old_us = old_total.as_micros() / u128::from(RONDAS);
        let new_us = new_total.as_micros() / u128::from(RONDAS);
        let reduction = 100.0 - (new_us as f64 / old_us as f64 * 100.0);
        println!(
            "2560x1440: antiguo {} µs (conversión + copia), nuevo {} µs (conversión en búfer reutilizado), reducción {:.1} %",
            old_us, new_us, reduction
        );
        assert!(
            new_us * 2 <= old_us,
            "se esperaba al menos un 50 % menos de tiempo: {old_us} µs -> {new_us} µs"
        );
    }

    /// Requiere escritorio interactivo; ejecutar con `--ignored`.
    #[test]
    #[ignore = "requiere escritorio interactivo"]
    fn captura_dxgi_obtiene_fotograma() {
        let mut capturer = match DxgiCapturer::new() {
            Ok(c) => c,
            Err(e) => panic!("DXGI no disponible: {e}"),
        };
        let frame = capturer
            .next_frame()
            .expect("sin error de captura")
            .expect("debe entregar el fotograma inicial");
        assert!(frame.width > 0 && frame.height > 0);
        assert_eq!(
            frame.pixels.len(),
            frame.width as usize * frame.height as usize * 4
        );
        // El canal alfa queda a 255.
        assert!(frame
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .take(1000)
            .all(|p| p[3] == 255));
        println!(
            "DXGI: fotograma inicial {}x{} dirty_rects={}",
            frame.width,
            frame.height,
            frame.dirty_rects.len()
        );
        drop(frame);
        // Unas cuantas llamadas más no deben fallar (con o sin cambios en pantalla).
        for _ in 0..5 {
            match capturer.next_frame() {
                Ok(Some(f)) => {
                    println!("DXGI: actualización, dirty_rects={:?}", f.dirty_rects);
                }
                Ok(None) => {}
                Err(CaptureError::Lost(r)) => println!("DXGI: acceso perdido esperado o no: {r}"),
                Err(e) => panic!("error inesperado: {e}"),
            }
            std::thread::sleep(Duration::from_millis(60));
        }
    }

    #[test]
    fn predicado_de_solo_puntero() {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        // Movimiento de puntero: sin presentación ni fotogramas acumulados.
        assert!(is_pointer_only(&info));
        info.AccumulatedFrames = 1;
        assert!(!is_pointer_only(&info));
        info.AccumulatedFrames = 0;
        info.LastPresentTime = 42;
        assert!(!is_pointer_only(&info));
    }

    /// B.6: mover el cursor no debe añadir fotogramas de imagen. Se compara con
    /// una línea base sin entrada durante la misma ventana (en un escritorio
    /// totalmente quieto la línea base es 0 y la exigencia es 0 fotogramas;
    /// si hay otras ventanas animándose, se exige que el cursor no sume).
    /// Requiere escritorio interactivo con permiso para mover el cursor.
    #[test]
    #[ignore = "requiere escritorio interactivo"]
    fn mover_el_cursor_no_anade_fotogramas() {
        use windows::Win32::Foundation::POINT;
        use windows::Win32::UI::WindowsAndMessaging::{GetCursorPos, SetCursorPos};

        let mut capturer = match DxgiCapturer::new() {
            Ok(c) => c,
            Err(e) => panic!("DXGI no disponible: {e}"),
        };
        // Consumir el fotograma inicial completo.
        let first = capturer
            .next_frame()
            .expect("sin error de captura")
            .expect("fotograma inicial");
        drop(first);

        let count_for = |capturer: &mut DxgiCapturer, move_cursor: bool, origin: POINT| -> u32 {
            let mut frames = 0u32;
            let start = Instant::now();
            let mut i = 0i32;
            // 0,75 s por ventana para no alcanzar el refresco completo de 2 s.
            while start.elapsed() < Duration::from_millis(750) {
                if move_cursor {
                    // SAFETY: mueve el cursor a coordenadas de escritorio válidas;
                    // la prueba restaura la posición original al terminar.
                    unsafe {
                        let _ = SetCursorPos(origin.x + (i % 40), origin.y + ((i / 40) % 20));
                    }
                    i += 1;
                }
                if let Some(frame) = capturer.next_frame().expect("captura sin error") {
                    frames += 1;
                    drop(frame);
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            frames
        };

        let mut origin = POINT::default();
        // SAFETY: `origin` es un POINT local válido que GetCursorPos escribe.
        unsafe {
            let _ = GetCursorPos(&mut origin);
        }
        let baseline = count_for(&mut capturer, false, origin);
        let moving = count_for(&mut capturer, true, origin);
        // SAFETY: restaura el cursor a la posición leída antes de moverlo.
        unsafe {
            let _ = SetCursorPos(origin.x, origin.y);
        }
        let allowed = if baseline == 0 {
            0
        } else {
            baseline + baseline / 2 + 2
        };
        println!(
            "DXGI: fotogramas en 0,75 s — sin entrada: {baseline}, moviendo el cursor: {moving} (permitido {allowed})"
        );
        assert!(
            moving <= allowed,
            "mover el cursor añadió fotogramas: base {baseline}, moviendo {moving}"
        );
    }
}

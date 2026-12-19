//! H.264 sobre Media Foundation (Windows).
//!
//! - Codificador: enumera los MFT de codificación de vídeo por hardware con
//!   entrada NV12 y salida H.264 (p. ej. NVENC). Esos MFT suelen ser asíncronos:
//!   se desbloquean con `MF_TRANSFORM_ASYNC_UNLOCK` y se conducen con sus eventos
//!   `METransformNeedInput` / `METransformHaveOutput`. Si ningún MFT hardware
//!   sirve, se cae al codificador software de Microsoft (síncrono, con más latencia).
//! - Decodificador: MFT de decodificación H.264 → NV12 con `CODECAPI_AVLowLatencyMode`.
//! - La salida H.264 es un flujo Annex B autocontenido: a cada fotograma clave se le
//!   antepone el `MF_MT_MPEG_SEQUENCE_HEADER` (SPS/PPS) si no venía ya en banda.
#![allow(unsafe_code)]

use std::{
    mem::ManuallyDrop,
    ptr::null_mut,
    sync::OnceLock,
    time::{Duration, Instant},
};

use windows::core::{GUID, Interface, VARIANT};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION,
};
use windows::Win32::Media::MediaFoundation::{
    eAVEncCommonRateControlMode_CBR, IMFActivate, IMFDXGIDeviceManager, IMFMediaEventGenerator,
    IMFTransform, ICodecAPI, MFCreateDXGIDeviceManager, MFCreateMemoryBuffer, MFCreateSample,
    MFStartup, MFTEnumEx, MFT_MESSAGE_SET_D3D_MANAGER, MFT_CATEGORY_VIDEO_DECODER,
    MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG, MFT_ENUM_FLAG_HARDWARE,
    MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SORTANDFILTER_APPROVED_ONLY,
    MFT_ENUM_FLAG_SYNCMFT, MFT_FRIENDLY_NAME_Attribute, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MFT_REGISTER_TYPE_INFO, MFSTARTUP_FULL, MFVideoFormat_H264, MFVideoFormat_NV12, MF_SA_D3D11_AWARE,
    MFMediaType_Video, MF_EVENT_FLAG_NO_WAIT, MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT,
    MF_E_TRANSFORM_STREAM_CHANGE, MF_MT_AVG_BITRATE, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE,
    MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MPEG2_PROFILE, MF_MT_MPEG_SEQUENCE_HEADER,
    MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE, MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK,
    MF_VERSION, METransformDrainComplete, METransformHaveOutput, METransformNeedInput,
    CODECAPI_AVEncCommonLowLatency, CODECAPI_AVEncCommonMeanBitRate,
    CODECAPI_AVEncCommonRateControlMode, CODECAPI_AVEncMPVDefaultBPictureCount,
    CODECAPI_AVEncMPVGOPSize, CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVLowLatencyMode,
    eAVEncH264VProfile_Main,
};
use windows::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_MULTITHREADED};

use crate::color::{nv12_to_rgba, rgba_to_nv12};

#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    #[error("Media Foundation no disponible: {0}")]
    Unavailable(String),
    #[error("codificador H.264: {0}")]
    Encoder(String),
    #[error("decodificador H.264: {0}")]
    Decoder(String),
    #[error("fotograma no válido: {0}")]
    Frame(String),
}

/// Paquete H.264 (Annex B) producido por el codificador para un fotograma.
#[derive(Debug, Clone)]
pub struct Packet {
    pub timestamp_us: u64,
    pub keyframe: bool,
    pub data: Vec<u8>,
}

/// Fotograma RGBA decodificado.
#[derive(Debug, Clone)]
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub timestamp_us: u64,
    pub rgba: Vec<u8>,
}

fn ensure_mf() -> Result<(), MediaError> {
    static INIT: OnceLock<Result<(), String>> = OnceLock::new();
    let result = INIT.get_or_init(|| {
        // SAFETY: inicialización de COM por hilo y de Media Foundation una sola vez;
        // los fallos se propagan como error, no como pánico.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            MFStartup(MF_VERSION, MFSTARTUP_FULL).map_err(|e| e.to_string())
        }
    });
    result.clone().map_err(MediaError::Unavailable)
}

fn hardware_flags() -> MFT_ENUM_FLAG {
    MFT_ENUM_FLAG(
        MFT_ENUM_FLAG_HARDWARE.0 | MFT_ENUM_FLAG_SYNCMFT.0 | MFT_ENUM_FLAG_SORTANDFILTER.0,
    )
}

fn software_flags() -> MFT_ENUM_FLAG {
    MFT_ENUM_FLAG(MFT_ENUM_FLAG_SYNCMFT.0 | MFT_ENUM_FLAG_SORTANDFILTER_APPROVED_ONLY.0)
}

/// Busca y activa un MFT de la categoría con los subtipos indicados.
/// Si el MFT es asíncrono (habitual en hardware), lo desbloquea para poder usarlo
/// directamente. Devuelve también su nombre descriptivo.
unsafe fn find_mft(
    category: GUID,
    flags: MFT_ENUM_FLAG,
    input_subtype: GUID,
    output_subtype: GUID,
) -> Result<(IMFTransform, String), MediaError> {
    let input_info = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: input_subtype,
    };
    let output_info = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: output_subtype,
    };
    let mut activates: *mut Option<IMFActivate> = null_mut();
    let mut count: u32 = 0;
    MFTEnumEx(
        category,
        flags,
        Some(&input_info),
        Some(&output_info),
        &mut activates,
        &mut count,
    )
    .map_err(|e| MediaError::Unavailable(format!("MFTEnumEx: {e}")))?;
    if activates.is_null() || count == 0 {
        return Err(MediaError::Unavailable("no hay MFT registrados".into()));
    }
    let list = std::slice::from_raw_parts(activates, count as usize);
    let mut result: Result<(IMFTransform, String), MediaError> =
        Err(MediaError::Unavailable("ningún MFT se pudo activar".into()));
    for activate in list.iter().flatten() {
        let name = friendly_name(activate).unwrap_or_else(|| "MFT sin nombre".into());
        match activate.ActivateObject::<IMFTransform>() {
            Ok(transform) => {
                if let Ok(attrs) = transform.GetAttributes() {
                    if attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 {
                        let _ = attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1);
                    }
                }
                result = Ok((transform, name));
                break;
            }
            Err(e) => result = Err(MediaError::Unavailable(e.to_string())),
        }
    }
    CoTaskMemFree(Some(activates as *const core::ffi::c_void));
    result
}

unsafe fn friendly_name(activate: &IMFActivate) -> Option<String> {
    let len = activate.GetStringLength(&MFT_FRIENDLY_NAME_Attribute).ok()?;
    let mut buf = vec![0u16; len as usize + 1];
    let mut out_len = 0u32;
    activate
        .GetString(&MFT_FRIENDLY_NAME_Attribute, &mut buf, Some(&mut out_len))
        .ok()?;
    Some(String::from_utf16_lossy(&buf[..out_len as usize]))
}

fn is_async_mft(transform: &IMFTransform) -> bool {
    // SAFETY: lectura de atributos del MFT.
    unsafe {
        transform
            .GetAttributes()
            .ok()
            .and_then(|a| a.GetUINT32(&MF_TRANSFORM_ASYNC).ok())
            .unwrap_or(0)
            != 0
    }
}

/// Copia bytes a un IMFMediaBuffer nuevo y devuelve el buffer con su longitud fijada.
unsafe fn buffer_from_bytes(data: &[u8]) -> Result<windows::Win32::Media::MediaFoundation::IMFMediaBuffer, MediaError> {
    let buffer =
        MFCreateMemoryBuffer(data.len().max(1) as u32).map_err(|e| MediaError::Frame(e.to_string()))?;
    let mut ptr: *mut u8 = null_mut();
    buffer
        .Lock(&mut ptr, None, None)
        .map_err(|e| MediaError::Frame(e.to_string()))?;
    if !ptr.is_null() && !data.is_empty() {
        std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
    }
    let _ = buffer.Unlock();
    buffer
        .SetCurrentLength(data.len() as u32)
        .map_err(|e| MediaError::Frame(e.to_string()))?;
    Ok(buffer)
}

/// Crea una muestra de Media Foundation con estos bytes y marca temporal.
unsafe fn make_sample(
    data: &[u8],
    timestamp_us: u64,
    duration_100ns: i64,
) -> Result<windows::Win32::Media::MediaFoundation::IMFSample, MediaError> {
    let buffer = buffer_from_bytes(data).map_err(|e| MediaError::Encoder(e.to_string()))?;
    let sample = MFCreateSample().map_err(|e| MediaError::Encoder(e.to_string()))?;
    sample
        .AddBuffer(&buffer)
        .map_err(|e| MediaError::Encoder(e.to_string()))?;
    let _ = sample.SetSampleTime((timestamp_us.saturating_mul(10)) as i64);
    let _ = sample.SetSampleDuration(duration_100ns);
    Ok(sample)
}

/// Extrae el contenido de un IMFSample como Vec<u8>.
unsafe fn sample_bytes(sample: &windows::Win32::Media::MediaFoundation::IMFSample) -> Result<Vec<u8>, MediaError> {
    let buffer = sample
        .ConvertToContiguousBuffer()
        .map_err(|e| MediaError::Frame(e.to_string()))?;
    let mut ptr: *mut u8 = null_mut();
    let mut len: u32 = 0;
    buffer
        .Lock(&mut ptr, None, Some(&mut len))
        .map_err(|e| MediaError::Frame(e.to_string()))?;
    let bytes = if !ptr.is_null() && len > 0 {
        std::slice::from_raw_parts(ptr, len as usize).to_vec()
    } else {
        Vec::new()
    };
    let _ = buffer.Unlock();
    Ok(bytes)
}

/// Tipos de NAL presentes en un flujo Annex B (bits bajos del primer byte de cada NAL).
fn nal_types(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            let start = i + 3;
            if start < data.len() {
                out.push(data[start] & 0x1f);
                i = start;
            } else {
                break;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Recoge los NAL de parámetros (SPS=7, PPS=8) como flujo Annex B con inicio de 4 bytes.
fn extract_param_sets(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < data.len() {
        let start = if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            Some(i + 3)
        } else if i + 4 < data.len()
            && data[i] == 0
            && data[i + 1] == 0
            && data[i + 2] == 0
            && data[i + 3] == 1
        {
            Some(i + 4)
        } else {
            None
        };
        if let Some(start) = start {
            if start < data.len() {
                let nal_type = data[start] & 0x1f;
                let mut end = start + 1;
                while end + 3 <= data.len() {
                    if data[end] == 0
                        && data[end + 1] == 0
                        && (data[end + 2] == 1
                            || (end + 3 < data.len() && data[end + 2] == 0 && data[end + 3] == 1))
                    {
                        break;
                    }
                    end += 1;
                }
                if nal_type == 7 || nal_type == 8 {
                    out.extend_from_slice(&[0, 0, 0, 1]);
                    out.extend_from_slice(&data[start..end]);
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

unsafe fn read_seq_header(transform: &IMFTransform) -> Option<Vec<u8>> {
    let out_type = transform.GetOutputCurrentType(0).ok()?;
    let size = out_type.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER).ok()?;
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    out_type
        .GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut buf, None)
        .ok()?;
    Some(buf)
}

/// Lector de bits con códigos exp-Golomb sin signo y con signo (sintaxis H.264).
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte = self.pos / 8;
        if byte >= self.data.len() {
            return None;
        }
        let bit = (self.data[byte] >> (7 - (self.pos % 8))) & 1;
        self.pos += 1;
        Some(u32::from(bit))
    }

    fn read_bits(&mut self, n: u32) -> Option<u32> {
        if n > 32 {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.read_bit()?;
        }
        Some(v)
    }

    fn skip_bits(&mut self, n: u32) -> Option<()> {
        for _ in 0..n {
            self.read_bit()?;
        }
        Some(())
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut zeros = 0u32;
        while self.read_bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        let prefix = 1u32.checked_shl(zeros)?;
        let suffix = self.read_bits(zeros)?;
        Some(prefix - 1 + suffix)
    }

    fn read_se(&mut self) -> Option<i32> {
        let u = self.read_ue()?;
        let mag = u.div_ceil(2) as i32;
        Some(if u % 2 == 1 { mag } else { -mag })
    }
}

/// Quita los bytes de prevención de emulación (`00 00 03` → `00 00`) de un NAL.
fn rbsp_from_nal(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0u8;
    for &b in nal {
        if zeros >= 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        out.push(b);
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    out
}

/// Busca el primer NAL del tipo indicado (`data[start] & 0x1f`) en un flujo Annex B.
fn find_nal(data: &[u8], wanted: u8) -> Option<&[u8]> {
    let mut i = 0;
    while i + 3 < data.len() {
        let start = if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            i + 3
        } else if data[i] == 0
            && data[i + 1] == 0
            && data[i + 2] == 0
            && data[i + 3] == 1
        {
            i + 4
        } else {
            i += 1;
            continue;
        };
        if start >= data.len() {
            break;
        }
        let mut end = start + 1;
        while end + 2 < data.len() {
            let next_start = data[end] == 0
                && data[end + 1] == 0
                && (data[end + 2] == 1
                    || (end + 3 < data.len() && data[end + 2] == 0 && data[end + 3] == 1));
            if next_start {
                break;
            }
            end += 1;
        }
        let end = if end + 2 >= data.len() { data.len() } else { end };
        if data[start] & 0x1f == wanted {
            return Some(&data[start..end]);
        }
        i = end;
    }
    None
}

/// Extrae del SPS (NAL tipo 7) las dimensiones visibles ya recortadas.
/// `None` si el flujo no trae SPS o el SPS no es válido.
pub fn sps_dimensions(annexb: &[u8]) -> Option<(u32, u32)> {
    let nal = find_nal(annexb, 7)?;
    if nal.len() < 4 {
        return None;
    }
    let rbsp = rbsp_from_nal(&nal[1..]);
    let mut br = BitReader::new(&rbsp);
    let profile_idc = br.read_bits(8)?;
    br.skip_bits(8)?; // constraint flags + reserved
    br.skip_bits(8)?; // level_idc
    let _seq_parameter_set_id = br.read_ue()?;

    let mut chroma_format_idc = 1u32;
    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        chroma_format_idc = br.read_ue()?;
        if chroma_format_idc == 3 {
            br.skip_bits(1)?; // separate_colour_plane_flag
        }
        let _bit_depth_luma_minus8 = br.read_ue()?;
        let _bit_depth_chroma_minus8 = br.read_ue()?;
        br.skip_bits(1)?; // qpprime_y_zero_transform_bypass_flag
        let seq_scaling_matrix_present = br.read_bit()?;
        if seq_scaling_matrix_present == 1 {
            let count = if chroma_format_idc != 3 { 8 } else { 12 };
            for i in 0..count {
                if br.read_bit()? == 1 {
                    let size = if i < 6 { 16 } else { 64 };
                    let mut last_scale = 8i32;
                    let mut next_scale = 8i32;
                    for _ in 0..size {
                        if next_scale != 0 {
                            let delta = br.read_se()?;
                            next_scale = (last_scale + delta + 256) % 256;
                        }
                        last_scale = if next_scale == 0 {
                            last_scale
                        } else {
                            next_scale
                        };
                    }
                }
            }
        }
    }

    let _log2_max_frame_num_minus4 = br.read_ue()?;
    let poc_type = br.read_ue()?;
    match poc_type {
        0 => {
            let _log2_max_poc_lsb_minus4 = br.read_ue()?;
        }
        1 => {
            br.skip_bits(1)?; // delta_pic_order_always_zero_flag
            let _offset_for_non_ref_pic = br.read_se()?;
            let _offset_for_top_to_bottom_field = br.read_se()?;
            let cycle_len = br.read_ue()?;
            if cycle_len > 255 {
                return None;
            }
            for _ in 0..cycle_len {
                let _offset_for_ref_frame = br.read_se()?;
            }
        }
        _ => {}
    }
    let _max_num_ref_frames = br.read_ue()?;
    br.skip_bits(1)?; // gaps_in_frame_num_value_allowed_flag
    let width_mbs_minus1 = br.read_ue()?;
    let height_map_units_minus1 = br.read_ue()?;
    let frame_mbs_only = br.read_bit()?; // 0 o 1
    if frame_mbs_only == 0 {
        br.skip_bits(1)?; // mb_adaptive_frame_field_flag
    }
    br.skip_bits(1)?; // direct_8x8_inference_flag
    let cropping = br.read_bit()?;
    let (mut crop_left, mut crop_right, mut crop_top, mut crop_bottom) = (0u32, 0u32, 0u32, 0u32);
    if cropping == 1 {
        crop_left = br.read_ue()?;
        crop_right = br.read_ue()?;
        crop_top = br.read_ue()?;
        crop_bottom = br.read_ue()?;
    }

    let width = (width_mbs_minus1 + 1).checked_mul(16)?;
    let height = (2 - frame_mbs_only)
        .checked_mul(height_map_units_minus1 + 1)?
        .checked_mul(16)?;
    let (crop_unit_x, crop_unit_y) = if chroma_format_idc == 0 {
        (1u32, 2 - frame_mbs_only)
    } else {
        let sub_w = if chroma_format_idc == 3 { 1 } else { 2 };
        let sub_h = if chroma_format_idc == 1 { 2 } else { 1 };
        (sub_w, sub_h * (2 - frame_mbs_only))
    };
    let crop_x = crop_left.checked_add(crop_right)?.checked_mul(crop_unit_x)?;
    let crop_y = crop_top.checked_add(crop_bottom)?.checked_mul(crop_unit_y)?;
    let visible_w = width.checked_sub(crop_x)?;
    let visible_h = height.checked_sub(crop_y)?;
    if visible_w == 0 || visible_h == 0 {
        None
    } else {
        Some((visible_w, visible_h))
    }
}

fn frame_size_u64(width: u32, height: u32) -> u64 {
    (u64::from(width) << 32) | u64::from(height)
}

fn frame_rate_u64(fps: u32) -> u64 {
    (u64::from(fps.max(1)) << 32) | 1
}

/// Codificador H.264 de baja latencia.
pub struct Encoder {
    transform: IMFTransform,
    width: u32,
    height: u32,
    fps: u32,
    bitrate: u32,
    hardware: bool,
    name: String,
    is_async: bool,
    events: Option<IMFMediaEventGenerator>,
    input_requested: bool,
    provides_samples: bool,
    out_cb_size: u32,
    seq_header: Vec<u8>,
    force_keyframe: bool,
    /// Dispositivo D3D11 y gestor asociados al MFT hardware (deben vivir con él).
    _d3d: Option<(ID3D11Device, IMFDXGIDeviceManager)>,
}

/// Si el MFT se declara D3D11-aware, crea un dispositivo D3D11 y le entrega el
/// gestor con `MFT_MESSAGE_SET_D3D_MANAGER` (necesario para NVENC y similares).
unsafe fn setup_d3d_manager(
    transform: &IMFTransform,
) -> Result<Option<(ID3D11Device, IMFDXGIDeviceManager)>, MediaError> {
    let aware = transform
        .GetAttributes()
        .ok()
        .and_then(|a| a.GetUINT32(&MF_SA_D3D11_AWARE).ok())
        .unwrap_or(0)
        != 0;
    if !aware {
        return Ok(None);
    }
    let mut device: Option<ID3D11Device> = None;
    D3D11CreateDevice(
        None,
        D3D_DRIVER_TYPE_HARDWARE,
        HMODULE::default(),
        D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        None::<&[D3D_FEATURE_LEVEL]>,
        D3D11_SDK_VERSION,
        Some(&mut device),
        None,
        None,
    )
    .map_err(|e| MediaError::Encoder(format!("D3D11CreateDevice: {e}")))?;
    let device = device.ok_or_else(|| MediaError::Encoder("D3D11CreateDevice sin dispositivo".into()))?;
    let mut reset_token = 0u32;
    let mut manager: Option<IMFDXGIDeviceManager> = None;
    MFCreateDXGIDeviceManager(&mut reset_token, &mut manager)
        .map_err(|e| MediaError::Encoder(format!("MFCreateDXGIDeviceManager: {e}")))?;
    let manager = manager.ok_or_else(|| MediaError::Encoder("sin gestor DXGI".into()))?;
    manager
        .ResetDevice(&device, reset_token)
        .map_err(|e| MediaError::Encoder(format!("ResetDevice: {e}")))?;
    // `ulParam` es la interfaz del gestor, no el token que devuelve ResetDevice.
    transform
        .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize)
        .map_err(|e| MediaError::Encoder(format!("SET_D3D_MANAGER: {e}")))?;
    Ok(Some((device, manager)))
}

impl Encoder {
    /// Crea el codificador para `width` × `height` (pares) a `fps` y `bitrate_bps`.
    /// Prefiere un MFT por hardware; si ninguno sirve, usa el de software.
    ///
    /// Nota: algunos MFT hardware (p. ej. NVENC) se configuran pero exigen muestras
    /// sobre superficies D3D11 y fallan al codificar desde memoria del sistema; el
    /// llamante debe probar el primer `encode` y caer a otro codificador si falla.
    pub fn new(width: u32, height: u32, fps: u32, bitrate_bps: u32) -> Result<Self, MediaError> {
        Self::create(width, height, fps, bitrate_bps, true)
    }

    /// Fuerza el codificador por software de Microsoft (síncrono; mayúscula latencia
    /// de varios fotogramas, útil como reserva o en pruebas).
    pub fn new_software(width: u32, height: u32, fps: u32, bitrate_bps: u32) -> Result<Self, MediaError> {
        Self::create(width, height, fps, bitrate_bps, false)
    }

    fn create(
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
        prefer_hardware: bool,
    ) -> Result<Self, MediaError> {
        if width < 16 || height < 16 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(MediaError::Encoder(
                "dimensiones no válidas para H.264 NV12 (pares y >= 16)".into(),
            ));
        }
        ensure_mf()?;
        let fps = fps.max(1);
        let mut errors = Vec::new();
        let candidates: Vec<(MFT_ENUM_FLAG, bool)> = if prefer_hardware {
            vec![(hardware_flags(), true), (software_flags(), false)]
        } else {
            vec![(software_flags(), false)]
        };
        for (flags, hardware) in candidates {
            // SAFETY: activación y configuración de MFT con parámetros válidos;
            // los errores de la API se convierten en MediaError.
            let attempt = unsafe {
                find_mft(
                    MFT_CATEGORY_VIDEO_ENCODER,
                    flags,
                    MFVideoFormat_NV12,
                    MFVideoFormat_H264,
                )
                .and_then(|(transform, name)| {
                    Self::configure(transform, name, width, height, fps, bitrate_bps, hardware)
                })
            };
            match attempt {
                Ok(encoder) => return Ok(encoder),
                Err(e) => errors.push(format!("{}: {e}", if hardware { "hardware" } else { "software" })),
            }
        }
        Err(MediaError::Encoder(errors.join("; ")))
    }

    pub fn is_hardware(&self) -> bool {
        self.hardware
    }

    /// Nombre del MFT en uso (p. ej. «NVIDIA H.264 Encoder MFT»).
    pub fn codec_name(&self) -> &str {
        &self.name
    }

    pub fn request_keyframe(&mut self) {
        self.force_keyframe = true;
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn configure(
        transform: IMFTransform,
        name: String,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
        hardware: bool,
    ) -> Result<Self, MediaError> {
        let d3d = setup_d3d_manager(&transform)?;
        let mut configured = false;
        let mut notes: Vec<String> = Vec::new();
        let mut out_candidates = Vec::new();
        for index in 0..16u32 {
            let Ok(out_type) = transform.GetOutputAvailableType(0, index) else {
                break;
            };
            let subtype = out_type.GetGUID(&MF_MT_SUBTYPE).unwrap_or_default();
            out_candidates.push((index, subtype, out_type));
        }
        if out_candidates.is_empty() {
            notes.push("sin tipos de salida disponibles".into());
        }
        // Orden 1: salida primero, luego entrada. Orden 2: entrada y después salida.
        for input_first in [false, true] {
            for (index, subtype, out_type) in &out_candidates {
                if *subtype != MFVideoFormat_H264 {
                    notes.push(format!("out#{index}: subtipo no H264"));
                    continue;
                }
                let _ = out_type.SetUINT32(&MF_MT_AVG_BITRATE, bitrate_bps);
                let _ = out_type.SetUINT64(&MF_MT_FRAME_SIZE, frame_size_u64(width, height));
                let _ = out_type.SetUINT64(&MF_MT_FRAME_RATE, frame_rate_u64(fps));
                let _ = out_type.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, (1u64 << 32) | 1);
                let _ = out_type.SetUINT32(&MF_MT_INTERLACE_MODE, 2);
                let _ = out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Main.0 as u32);
                if input_first {
                    if let Err(e) = set_nv12_input(&transform, width, height, fps) {
                        notes.push(format!("out#{index} input-first: {e}"));
                        continue;
                    }
                    match transform.SetOutputType(0, out_type, 0) {
                        Ok(()) => {
                            configured = true;
                            break;
                        }
                        Err(e) => notes.push(format!("out#{index} SetOutput(err): {e}")),
                    }
                } else {
                    match transform.SetOutputType(0, out_type, 0) {
                        Ok(()) => match set_nv12_input(&transform, width, height, fps) {
                            Ok(()) => {
                                configured = true;
                                break;
                            }
                            Err(e) => notes.push(format!("out#{index} input: {e}")),
                        },
                        Err(e) => notes.push(format!("out#{index} SetOutput(err): {e}")),
                    }
                }
            }
            if configured {
                break;
            }
        }
        if !configured {
            notes.truncate(4);
            return Err(MediaError::Encoder(format!(
                "no se pudo negociar salida H.264 + entrada NV12 ({})",
                notes.join(" | ")
            )));
        }

        if let Ok(codec) = transform.cast::<ICodecAPI>() {
            set_codec(&codec, &CODECAPI_AVEncCommonRateControlMode, VARIANT::from(eAVEncCommonRateControlMode_CBR.0 as u32));
            set_codec(&codec, &CODECAPI_AVEncCommonMeanBitRate, VARIANT::from(bitrate_bps));
            set_codec(&codec, &CODECAPI_AVEncCommonLowLatency, VARIANT::from(true));
            set_codec(&codec, &CODECAPI_AVEncMPVGOPSize, VARIANT::from(fps.saturating_mul(2).max(1)));
            set_codec(&codec, &CODECAPI_AVEncMPVDefaultBPictureCount, VARIANT::from(0u32));
            set_codec(&codec, &CODECAPI_AVEncVideoForceKeyFrame, VARIANT::from(false));
        }

        let is_async = is_async_mft(&transform);
        let events = if is_async {
            Some(
                transform
                    .cast::<IMFMediaEventGenerator>()
                    .map_err(|e| MediaError::Encoder(format!("el MFT asíncrono no expone eventos: {e}")))?,
            )
        } else {
            None
        };

        let info = transform
            .GetOutputStreamInfo(0)
            .map_err(|e| MediaError::Encoder(e.to_string()))?;
        let provides_samples = (info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32) != 0;
        let out_cb_size = info.cbSize.max(2 * 1024 * 1024);

        transform
            .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
            .map_err(|e| MediaError::Encoder(format!("begin streaming: {e}")))?;
        let _ = transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

        let seq_header = read_seq_header(&transform).unwrap_or_default();
        Ok(Self {
            transform,
            width,
            height,
            fps,
            bitrate: bitrate_bps,
            hardware,
            name,
            is_async,
            events,
            input_requested: false,
            provides_samples,
            out_cb_size,
            seq_header,
            force_keyframe: true,
            _d3d: d3d,
        })
    }

    /// Codifica un fotograma RGBA. Devuelve 0 o más paquetes Annex B.
    pub fn encode(&mut self, rgba: &[u8], timestamp_us: u64) -> Result<Vec<Packet>, MediaError> {
        let (w, h) = (self.width as usize, self.height as usize);
        if rgba.len() != w * h * 4 {
            return Err(MediaError::Frame("tamaño RGBA inesperado".into()));
        }
        let nv12 = rgba_to_nv12(rgba, w, h);
        let duration_100ns = 10_000_000 / i64::from(self.fps.max(1));
        let mut packets: Vec<Packet> = Vec::new();
        // SAFETY: búferes y muestras se crean y liberan en el mismo ámbito; los datos
        // se copian a memoria propiedad de Media Foundation.
        unsafe {
            if self.is_async {
                // 1. Bombear eventos hasta que el MFT pida entrada.
                let wait_start = Instant::now();
                loop {
                    self.pump_events(&mut packets, timestamp_us)?;
                    if self.input_requested {
                        break;
                    }
                    if wait_start.elapsed() > Duration::from_millis(200) {
                        return Err(MediaError::Encoder(
                            "el codificador no pidió entrada (tiempo agotado)".into(),
                        ));
                    }
                    // Espera pasiva: la codificación vive en su propio hilo (no bloquea
                    // captura ni red) y así no se quema CPU girando en `yield_now`.
                    std::thread::sleep(Duration::from_micros(200));
                }
                self.input_requested = false;
                if self.force_keyframe {
                    if let Ok(codec) = self.transform.cast::<ICodecAPI>() {
                        let _ = codec.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &VARIANT::from(true));
                    }
                    self.force_keyframe = false;
                }
                let sample = make_sample(&nv12, timestamp_us, duration_100ns)?;
                if let Err(e) = self.transform.ProcessInput(0, &sample, 0) {
                    self.pump_events(&mut packets, timestamp_us)?;
                    self.transform
                        .ProcessInput(0, &sample, 0)
                        .map_err(|e2| MediaError::Encoder(format!("ProcessInput: {e} / {e2}")))?;
                }
                // 2. Esperar la salida (NVENC suele responder en pocos milisegundos).
                let out_start = Instant::now();
                loop {
                    self.pump_events(&mut packets, timestamp_us)?;
                    if !packets.is_empty() || out_start.elapsed() > Duration::from_millis(30) {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(200));
                }
            } else {
                if self.force_keyframe {
                    if let Ok(codec) = self.transform.cast::<ICodecAPI>() {
                        let _ = codec.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &VARIANT::from(true));
                    }
                    self.force_keyframe = false;
                }
                let sample = make_sample(&nv12, timestamp_us, duration_100ns)?;
                if let Err(e) = self.transform.ProcessInput(0, &sample, 0) {
                    let outputs = self.read_outputs()?;
                    self.push_packets(&mut packets, outputs, timestamp_us);
                    self.transform
                        .ProcessInput(0, &sample, 0)
                        .map_err(|e2| MediaError::Encoder(format!("ProcessInput: {e} / {e2}")))?;
                }
                let outputs = self.read_outputs()?;
                self.push_packets(&mut packets, outputs, timestamp_us);
            }
        }
        Ok(packets)
    }

    /// Vacía la cola de eventos del MFT asíncrono y recoge la salida disponible.
    unsafe fn pump_events(
        &mut self,
        packets: &mut Vec<Packet>,
        fallback_ts: u64,
    ) -> Result<(), MediaError> {
        // Clon superficial de la interfaz COM para no mantener prestado `self`
        // mientras se llama a métodos mutables (read_outputs/push_packets).
        let Some(events) = self.events.clone() else {
            return Ok(());
        };
        loop {
            match events.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                Ok(event) => {
                    let ty = event
                        .GetType()
                        .map_err(|e| MediaError::Encoder(e.to_string()))?;
                    if ty == METransformNeedInput.0 as u32 {
                        self.input_requested = true;
                    } else if ty == METransformHaveOutput.0 as u32 {
                        let outputs = self.read_outputs()?;
                        self.push_packets(packets, outputs, fallback_ts);
                    } else if ty == METransformDrainComplete.0 as u32 {
                        // Fin de drenaje; nada que hacer en flujo continuo.
                    }
                }
                Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => break,
                Err(e) => return Err(MediaError::Encoder(format!("GetEvent: {e}"))),
            }
        }
        Ok(())
    }

    /// Recoge todas las muestras de salida disponibles: (tiempo en 100 ns, bytes).
    unsafe fn read_outputs(&mut self) -> Result<Vec<(i64, Vec<u8>)>, MediaError> {
        let mut outputs = Vec::new();
        for _ in 0..16 {
            let mut buffer = MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: ManuallyDrop::new(None),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            };
            if !self.provides_samples {
                let mem = MFCreateMemoryBuffer(self.out_cb_size)
                    .map_err(|e| MediaError::Encoder(e.to_string()))?;
                let sample = MFCreateSample().map_err(|e| MediaError::Encoder(e.to_string()))?;
                sample
                    .AddBuffer(&mem)
                    .map_err(|e| MediaError::Encoder(e.to_string()))?;
                buffer.pSample = ManuallyDrop::new(Some(sample));
            }
            let mut status: u32 = 0;
            let result = self
                .transform
                .ProcessOutput(0, std::slice::from_mut(&mut buffer), &mut status);
            let sample = ManuallyDrop::take(&mut buffer.pSample);
            ManuallyDrop::drop(&mut buffer.pEvents);
            match result {
                Ok(()) => {
                    if let Some(sample) = sample {
                        let ts = sample.GetSampleTime().unwrap_or(-1);
                        let bytes =
                            sample_bytes(&sample).map_err(|e| MediaError::Encoder(e.to_string()))?;
                        if !bytes.is_empty() {
                            outputs.push((ts, bytes));
                        }
                    }
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => break,
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    self.renegotiate_output()?;
                }
                Err(e) => return Err(MediaError::Encoder(format!("ProcessOutput: {e}"))),
            }
        }
        Ok(outputs)
    }

    fn push_packets(
        &mut self,
        packets: &mut Vec<Packet>,
        outputs: Vec<(i64, Vec<u8>)>,
        fallback_ts: u64,
    ) {
        if outputs.is_empty() {
            return;
        }
        if self.seq_header.is_empty() {
            // SAFETY: lectura de atributos del MFT configurado.
            if let Some(header) = unsafe { read_seq_header(&self.transform) } {
                self.seq_header = header;
            }
        }
        for (ts_hns, mut data) in outputs {
            let types = nal_types(&data);
            let keyframe = types.contains(&5);
            if keyframe && !self.seq_header.is_empty() && !types.contains(&7) {
                let mut with_header = Vec::with_capacity(self.seq_header.len() + data.len());
                with_header.extend_from_slice(&self.seq_header);
                with_header.extend_from_slice(&data);
                data = with_header;
            }
            let ts_us = if ts_hns >= 0 {
                (ts_hns / 10) as u64
            } else {
                fallback_ts
            };
            packets.push(Packet {
                timestamp_us: ts_us,
                keyframe,
                data,
            });
        }
    }

    unsafe fn renegotiate_output(&mut self) -> Result<(), MediaError> {
        for index in 0..16u32 {
            let Ok(out_type) = self.transform.GetOutputAvailableType(0, index) else {
                break;
            };
            let subtype = out_type.GetGUID(&MF_MT_SUBTYPE).unwrap_or_default();
            if subtype != MFVideoFormat_H264 {
                continue;
            }
            let _ = out_type.SetUINT32(&MF_MT_AVG_BITRATE, self.bitrate);
            let _ = out_type.SetUINT64(&MF_MT_FRAME_SIZE, frame_size_u64(self.width, self.height));
            let _ = out_type.SetUINT64(&MF_MT_FRAME_RATE, frame_rate_u64(self.fps));
            let _ = out_type.SetUINT32(&MF_MT_INTERLACE_MODE, 2);
            let _ = out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Main.0 as u32);
            if self.transform.SetOutputType(0, &out_type, 0).is_ok() {
                if let Some(header) = read_seq_header(&self.transform) {
                    self.seq_header = header;
                }
                return Ok(());
            }
        }
        Err(MediaError::Encoder("no se pudo renegociar la salida H.264".into()))
    }
}

unsafe fn set_nv12_input(
    transform: &IMFTransform,
    width: u32,
    height: u32,
    fps: u32,
) -> Result<(), MediaError> {
    let mut seen = 0;
    let mut last_err = String::new();
    for index in 0..16u32 {
        let Ok(in_type) = transform.GetInputAvailableType(0, index) else {
            break;
        };
        let subtype = in_type.GetGUID(&MF_MT_SUBTYPE).unwrap_or_default();
        if subtype != MFVideoFormat_NV12 {
            continue;
        }
        seen += 1;
        let _ = in_type.SetUINT64(&MF_MT_FRAME_SIZE, frame_size_u64(width, height));
        let _ = in_type.SetUINT64(&MF_MT_FRAME_RATE, frame_rate_u64(fps));
        let _ = in_type.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, (1u64 << 32) | 1);
        let _ = in_type.SetUINT32(&MF_MT_INTERLACE_MODE, 2);
        match transform.SetInputType(0, &in_type, 0) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e.to_string(),
        }
    }
    if seen == 0 {
        Err(MediaError::Encoder("no hay tipo de entrada NV12 entre los disponibles".into()))
    } else {
        Err(MediaError::Encoder(format!("SetInputType NV12 rechazado: {last_err}")))
    }
}

unsafe fn set_codec(codec: &ICodecAPI, key: &GUID, value: VARIANT) {
    let _ = codec.SetValue(key, &value);
}

/// Decodificador H.264 → RGBA.
pub struct Decoder {
    transform: IMFTransform,
    configured: bool,
    width: u32,
    height: u32,
    y_stride: usize,
    uv_stride: usize,
    out_cb_size: u32,
    provides_samples: bool,
    /// Dimensiones visibles del SPS activo (recortadas); (0, 0) = desconocidas.
    visible: (u32, u32),
}

impl Decoder {
    pub fn new() -> Result<Self, MediaError> {
        ensure_mf()?;
        let mut errors = Vec::new();
        // Primero el decodificador software de Microsoft (no necesita dispositivo
        // D3D11 asociado y admite modo de baja latencia); si faltara, el de hardware.
        for (flags, label) in [(software_flags(), "software"), (hardware_flags(), "hardware")] {
            // SAFETY: activación de MFT con subtipos H.264 → NV12.
            match unsafe {
                find_mft(
                    MFT_CATEGORY_VIDEO_DECODER,
                    flags,
                    MFVideoFormat_H264,
                    MFVideoFormat_NV12,
                )
            } {
                Ok((transform, _name)) => {
                    return Ok(Self {
                        transform,
                        configured: false,
                        width: 0,
                        height: 0,
                        y_stride: 0,
                        uv_stride: 0,
                        out_cb_size: 0,
                        provides_samples: false,
                        visible: (0, 0),
                    });
                }
                Err(e) => errors.push(format!("{label}: {e}")),
            }
        }
        Err(MediaError::Decoder(errors.join("; ")))
    }

    /// Descarta el estado del decodificador (p. ej. tras un error) y lo deja listo
    /// para reconfigurarse con el siguiente fotograma clave.
    pub fn reset(&mut self) {
        if let Ok(fresh) = Self::new() {
            *self = fresh;
        } else {
            self.configured = false;
        }
    }

    /// Dimensiones visibles del último SPS procesado (0, 0 si aún no se conoce).
    pub fn visible_dimensions(&self) -> (u32, u32) {
        self.visible
    }

    /// Decodifica un paquete Annex B. Puede devolver 0 o más fotogramas.
    /// El tamaño visible se toma del SPS cuando el paquete lo trae (los fotogramas
    /// clave); `visible_width`/`visible_height` son solo la reserva por si el
    /// flujo no incluye SPS. `timestamp_us` se propaga a los fotogramas decodificados.
    /// Un SPS con dimensiones distintas reinicia el decodificador (cambio de
    /// resolución a mitad de flujo).
    pub fn decode(
        &mut self,
        data: &[u8],
        visible_width: u32,
        visible_height: u32,
        timestamp_us: u64,
    ) -> Result<Vec<DecodedFrame>, MediaError> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        if let Some((w, h)) = sps_dimensions(data) {
            if self.configured && self.visible != (0, 0) && self.visible != (w, h) {
                // Cambio de resolución: el estado anterior del MFT ya no sirve.
                self.reset();
            }
            self.visible = (w, h);
        }
        // SAFETY: datos y muestras se copian a memoria de Media Foundation; el
        // transform solo se usa desde este hilo.
        unsafe {
            if !self.configured {
                self.configure(data)?;
            }
            let buffer = buffer_from_bytes(data).map_err(|e| MediaError::Decoder(e.to_string()))?;
            let sample = MFCreateSample().map_err(|e| MediaError::Decoder(e.to_string()))?;
            sample
                .AddBuffer(&buffer)
                .map_err(|e| MediaError::Decoder(e.to_string()))?;
            let _ = sample.SetSampleTime((timestamp_us.saturating_mul(10)) as i64);
            let _ = sample.SetSampleDuration(333_333);
            self.transform
                .ProcessInput(0, &sample, 0)
                .map_err(|e| MediaError::Decoder(format!("ProcessInput: {e}")))?;

            let mut frames = Vec::new();
            for _ in 0..16 {
                let mut buffer = MFT_OUTPUT_DATA_BUFFER {
                    dwStreamID: 0,
                    pSample: ManuallyDrop::new(None),
                    dwStatus: 0,
                    pEvents: ManuallyDrop::new(None),
                };
                if !self.provides_samples {
                    let mem = MFCreateMemoryBuffer(self.out_cb_size)
                        .map_err(|e| MediaError::Decoder(e.to_string()))?;
                    let out_sample =
                        MFCreateSample().map_err(|e| MediaError::Decoder(e.to_string()))?;
                    out_sample
                        .AddBuffer(&mem)
                        .map_err(|e| MediaError::Decoder(e.to_string()))?;
                    buffer.pSample = ManuallyDrop::new(Some(out_sample));
                }
                let mut status: u32 = 0;
                let result = self
                    .transform
                    .ProcessOutput(0, std::slice::from_mut(&mut buffer), &mut status);
                let sample = ManuallyDrop::take(&mut buffer.pSample);
                ManuallyDrop::drop(&mut buffer.pEvents);
                match result {
                    Ok(()) => {
                        let Some(sample) = sample else { continue };
                        let bytes =
                            sample_bytes(&sample).map_err(|e| MediaError::Decoder(e.to_string()))?;
                        let w = self.width as usize;
                        let h = self.height as usize;
                        let y_stride = self.y_stride.max(w);
                        let uv_stride = self.uv_stride.max(w);
                        let needed = y_stride * h + uv_stride * (h / 2);
                        if w == 0 || h == 0 || bytes.len() < needed {
                            return Err(MediaError::Frame(format!(
                                "búfer NV12 demasiado pequeño: {} < {} para {w}x{h}",
                                bytes.len(),
                                needed
                            )));
                        }
                        let (y_plane, uv_plane) = bytes.split_at(y_stride * h);
                        // Se prefiere el tamaño visible del SPS; si no lo hay, la pista.
                        let (want_w, want_h) = if self.visible != (0, 0) {
                            self.visible
                        } else {
                            (visible_width, visible_height)
                        };
                        let vw = if want_w == 0 {
                            self.width
                        } else {
                            want_w.min(self.width)
                        };
                        let vh = if want_h == 0 {
                            self.height
                        } else {
                            want_h.min(self.height)
                        };
                        let rgba = nv12_to_rgba(
                            y_plane,
                            uv_plane,
                            vw as usize,
                            vh as usize,
                            y_stride,
                            uv_stride,
                        );
                        frames.push(DecodedFrame {
                            width: vw,
                            height: vh,
                            timestamp_us,
                            rgba,
                        });
                    }
                    Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => break,
                    Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                        self.set_output_type()?;
                        self.out_cb_size = self
                            .out_cb_size
                            .max(self.width * self.height * 3 / 2 + 65536);
                    }
                    Err(e) => return Err(MediaError::Decoder(format!("ProcessOutput: {e}"))),
                }
            }
            Ok(frames)
        }
    }

    unsafe fn configure(&mut self, first_packet: &[u8]) -> Result<(), MediaError> {
        let params = extract_param_sets(first_packet);
        let mut input_ok = false;
        for index in 0..16u32 {
            let Ok(in_type) = self.transform.GetInputAvailableType(0, index) else {
                break;
            };
            let subtype = in_type.GetGUID(&MF_MT_SUBTYPE).unwrap_or_default();
            if subtype != MFVideoFormat_H264 {
                continue;
            }
            if !params.is_empty() {
                let _ = in_type.SetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &params);
            }
            if self.transform.SetInputType(0, &in_type, 0).is_ok() {
                input_ok = true;
                break;
            }
        }
        if !input_ok {
            return Err(MediaError::Decoder(
                "no se pudo fijar el tipo de entrada H.264".into(),
            ));
        }
        self.set_output_type()?;
        if let Ok(codec) = self.transform.cast::<ICodecAPI>() {
            set_codec(&codec, &CODECAPI_AVLowLatencyMode, VARIANT::from(true));
        }
        let info = self
            .transform
            .GetOutputStreamInfo(0)
            .map_err(|e| MediaError::Decoder(e.to_string()))?;
        self.provides_samples = (info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32) != 0;
        self.out_cb_size = info
            .cbSize
            .max(self.width * self.height * 3 / 2 + 65536);
        self.transform
            .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
            .map_err(|e| MediaError::Decoder(format!("begin streaming: {e}")))?;
        let _ = self.transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        self.configured = true;
        Ok(())
    }

    unsafe fn set_output_type(&mut self) -> Result<(), MediaError> {
        for index in 0..16u32 {
            let Ok(out_type) = self.transform.GetOutputAvailableType(0, index) else {
                break;
            };
            let subtype = out_type.GetGUID(&MF_MT_SUBTYPE).unwrap_or_default();
            if subtype != MFVideoFormat_NV12 {
                continue;
            }
            if self.transform.SetOutputType(0, &out_type, 0).is_err() {
                continue;
            }
            let (mut width, mut height, mut stride) = (0u32, 0u32, 0i32);
            if let Ok(current) = self.transform.GetOutputCurrentType(0) {
                let size = current.GetUINT64(&MF_MT_FRAME_SIZE).unwrap_or(0);
                width = (size >> 32) as u32;
                height = (size & 0xffff_ffff) as u32;
                stride = current
                    .GetUINT32(&MF_MT_DEFAULT_STRIDE)
                    .map(|v| v as i32)
                    .unwrap_or(0);
            }
            if width == 0 || height == 0 {
                let size = out_type.GetUINT64(&MF_MT_FRAME_SIZE).unwrap_or(0);
                width = (size >> 32) as u32;
                height = (size & 0xffff_ffff) as u32;
                stride = out_type
                    .GetUINT32(&MF_MT_DEFAULT_STRIDE)
                    .map(|v| v as i32)
                    .unwrap_or(0);
            }
            if width == 0 || height == 0 {
                continue;
            }
            self.width = width;
            self.height = height;
            self.y_stride = if stride == 0 {
                width as usize
            } else {
                stride.unsigned_abs() as usize
            };
            self.uv_stride = self.y_stride;
            return Ok(());
        }
        Err(MediaError::Decoder("no se pudo fijar la salida NV12".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detecta_tipos_nal_y_parametros() {
        let stream = [
            0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1f, // SPS
            0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80, // PPS
            0, 0, 1, 0x65, 0x88, 0x84, 0x21, // IDR
        ];
        let types = nal_types(&stream);
        assert_eq!(types, vec![7, 8, 5]);
        let params = extract_param_sets(&stream);
        assert_eq!(params, &stream[..16]);
    }

    /// Prueba real del códec: codifica un patrón en tiempo real y lo decodifica de vuelta.
    #[test]
    fn roundtrip_h264_encode_decode() {
        let (w, h, fps) = (640u32, 360u32, 30u32);
        // El codificador software de Microsoft es síncrono y fiable en cualquier equipo;
        // el hardware (NVENC) queda para cuando se le pasen superficies D3D11.
        let mut encoder =
            Encoder::new_software(w, h, fps, 2_000_000).expect("codificador H.264 software");
        let mut packets = Vec::new();
        let mut first_packet_at: Option<u64> = None;
        let mut frames = 0u64;
        // El codificador software de Microsoft bufferiza ~16 fotogramas: se alimentan
        // hasta 90 para reunir 45 paquetes y poder comprobar el roundtrip.
        while frames < 90 && packets.len() < 45 {
            let i = frames;
            let mut rgba = vec![0u8; (w * h * 4) as usize];
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let o = (y * w as usize + x) * 4;
                    rgba[o] = ((x + (i as usize) * 12) % 256) as u8;
                    rgba[o + 1] = (y % 256) as u8;
                    rgba[o + 2] = ((64 + i * 20) % 256) as u8;
                    rgba[o + 3] = 255;
                }
            }
            let produced = encoder.encode(&rgba, i * 33_333).unwrap();
            if !produced.is_empty() && first_packet_at.is_none() {
                first_packet_at = Some(i);
            }
            packets.extend(produced);
            frames += 1;
        }
        assert!(!packets.is_empty(), "el codificador no produjo paquetes");
        assert!(packets.iter().any(|p| p.keyframe), "falta un fotograma clave");
        let first = &packets[0];
        assert_eq!(&first.data[..4], &[0, 0, 0, 1], "debe empezar con código de inicio");
        assert!(nal_types(&first.data).contains(&7), "el fotograma clave debe llevar SPS");
        assert_eq!(
            sps_dimensions(&first.data),
            Some((w, h)),
            "el SPS debe declarar el tamaño visible 640x360 (no el codificado 640x368)"
        );
        println!(
            "H.264: codec='{}' hardware={} paquetes={} bytes_total={} primer_paquete_tras_fotograma={:?}",
            encoder.codec_name(),
            encoder.is_hardware(),
            packets.len(),
            packets.iter().map(|p| p.data.len()).sum::<usize>(),
            first_packet_at
        );
        if encoder.is_hardware() {
            assert!(
                first_packet_at.unwrap_or(u64::MAX) <= 2,
                "el codificador hardware no debería bufferizar fotogramas"
            );
        }

        let mut decoder = Decoder::new().expect("decodificador H.264");
        let mut decoded = Vec::new();
        let mut first_decoded_at = None; // índice del paquete que produce el primer fotograma
        for (idx, p) in packets.iter().enumerate() {
            let got = decoder.decode(&p.data, w, h, p.timestamp_us).unwrap();
            if !got.is_empty() && first_decoded_at.is_none() {
                first_decoded_at = Some(idx);
            }
            decoded.extend(got);
        }
        println!(
            "H.264 decode: paquetes_entrada={} fotogramas_salida={} primer_fotograma_tras_paquete={:?}",
            packets.len(),
            decoded.len(),
            first_decoded_at
        );
        assert!(!decoded.is_empty(), "el decodificador no produjo fotogramas");
        let frame = &decoded[0];
        assert_eq!((frame.width, frame.height), (w, h));
        assert_eq!(frame.rgba.len(), (w * h * 4) as usize);
        let non_black = frame
            .rgba
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|p| p[0] > 8 || p[1] > 8)
            .count();
        assert!(non_black > 10_000, "la imagen decodificada parece vacía");
        assert_eq!(decoder.visible_dimensions(), (w, h));
    }

    fn encode_stream(w: u32, h: u32, frames: u64, start_ts_us: u64) -> Vec<Packet> {
        let mut encoder = Encoder::new_software(w, h, 30, 1_500_000).expect("codificador H.264");
        let mut packets = Vec::new();
        for i in 0..frames {
            let mut rgba = vec![0u8; (w * h * 4) as usize];
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let o = (y * w as usize + x) * 4;
                    rgba[o] = ((x + i as usize * 7) % 256) as u8;
                    rgba[o + 1] = ((y + i as usize * 3) % 256) as u8;
                    rgba[o + 2] = ((64 + i * 11) % 256) as u8;
                    rgba[o + 3] = 255;
                }
            }
            packets.extend(
                encoder
                    .encode(&rgba, start_ts_us + i * 33_333)
                    .expect("encode"),
            );
        }
        packets
    }

    /// B.4: un cambio de resolución a mitad del flujo (SPS nuevos) reinicia el
    /// decodificador y los fotogramas posteriores salen con las nuevas dimensiones.
    #[test]
    fn cambio_de_resolucion_a_mitad_de_stream() {
        let (aw, ah) = (320u32, 180u32);
        let (bw, bh) = (640u32, 360u32);
        let stream_a = encode_stream(aw, ah, 60, 0);
        assert!(!stream_a.is_empty());
        assert_eq!(sps_dimensions(&stream_a[0].data), Some((aw, ah)));
        let b_start_ts = 60 * 33_333u64;
        let stream_b = encode_stream(bw, bh, 95, b_start_ts);
        assert!(!stream_b.is_empty());
        assert_eq!(sps_dimensions(&stream_b[0].data), Some((bw, bh)));

        let mut decoder = Decoder::new().expect("decodificador H.264");
        let mut frames_a = 0usize;
        for p in &stream_a {
            frames_a += decoder.decode(&p.data, aw, ah, p.timestamp_us).unwrap().len();
        }
        assert_eq!(decoder.visible_dimensions(), (aw, ah));

        let mut frames_b: Vec<DecodedFrame> = Vec::new();
        for p in &stream_b {
            frames_b.extend(decoder.decode(&p.data, bw, bh, p.timestamp_us).unwrap());
        }
        assert_eq!(
            decoder.visible_dimensions(),
            (bw, bh),
            "el SPS nuevo debe actualizar las dimensiones visibles"
        );
        assert!(
            !frames_b.is_empty(),
            "el decodificador debe emitir fotogramas tras el cambio de resolución"
        );
        for f in &frames_b {
            assert_eq!((f.width, f.height), (bw, bh));
            assert_eq!(f.rgba.len(), (bw * bh * 4) as usize);
            // El timestamp recibido es el del paquete que lo produjo.
            assert!(f.timestamp_us >= b_start_ts, "timestamp inesperado: {}", f.timestamp_us);
        }
        let _ = frames_a;
    }
}

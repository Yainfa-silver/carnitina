//! Parseo puro de flujos H.264 Annex B: tipos de NAL, SPS/PPS y dimensiones
//! visibles del SPS (con recorte). Portable (sin Windows ni Media Foundation):
//! lo usan el decodificador (`h264.rs`) y el harness de fuzzing (`h264_decode`).
//!
//! Todas las funciones son totales: entradas arbitrarias devuelven `None`/vacío
//! o un resultado parcial, nunca pánico ni desbordamiento.
/// Tipos de NAL presentes en un flujo Annex B (bits bajos del primer byte de cada NAL).
pub fn nal_types(data: &[u8]) -> Vec<u8> {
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
pub fn extract_param_sets(data: &[u8]) -> Vec<u8> {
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


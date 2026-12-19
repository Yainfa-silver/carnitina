//! Conversión de color entre RGBA y NV12 (YUV 4:2:0), BT.709 rango limitado.
//! Aritmética entera con punto fijo: sin dependencias y rápida.

#[inline]
fn clamp_u8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// Convierte RGBA (4 bytes/píxel) a NV12 (plano Y seguido de plano UV entrelazado).
/// Requiere anchura y altura pares.
pub fn rgba_to_nv12(rgba: &[u8], width: usize, height: usize) -> Vec<u8> {
    debug_assert!(width.is_multiple_of(2) && height.is_multiple_of(2));
    debug_assert_eq!(rgba.len(), width * height * 4);
    let mut out = vec![0u8; width * height * 3 / 2];
    let (y_plane, uv_plane) = out.split_at_mut(width * height);

    for y in (0..height).step_by(2) {
        for x in (0..width).step_by(2) {
            let mut r_acc = 0i32;
            let mut g_acc = 0i32;
            let mut b_acc = 0i32;
            for dy in 0..2 {
                for dx in 0..2 {
                    let i = ((y + dy) * width + (x + dx)) * 4;
                    let r = i32::from(rgba[i]);
                    let g = i32::from(rgba[i + 1]);
                    let b = i32::from(rgba[i + 2]);
                    r_acc += r;
                    g_acc += g;
                    b_acc += b;
                    let luma = ((47 * r + 157 * g + 16 * b + 128) >> 8) + 16;
                    y_plane[(y + dy) * width + x + dx] = clamp_u8(luma);
                }
            }
            // Croma a partir del promedio del bloque 2x2.
            let r = r_acc >> 2;
            let g = g_acc >> 2;
            let b = b_acc >> 2;
            let cb = ((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128;
            let cr = ((112 * r - 102 * g - 10 * b + 128) >> 8) + 128;
            let uv = (y / 2) * width + x;
            uv_plane[uv] = clamp_u8(cb);
            uv_plane[uv + 1] = clamp_u8(cr);
        }
    }
    out
}

/// Convierte un fotograma NV12 (con zancadas opcionales) a RGBA.
pub fn nv12_to_rgba(
    y_plane: &[u8],
    uv_plane: &[u8],
    width: usize,
    height: usize,
    y_stride: usize,
    uv_stride: usize,
) -> Vec<u8> {
    let mut out = vec![0u8; width * height * 4];
    for y in 0..height {
        let y_row = &y_plane[y * y_stride..y * y_stride + width];
        let uv_row_start = (y / 2) * uv_stride;
        let uv_row = &uv_plane[uv_row_start..uv_row_start + width];
        let o_row = y * width * 4;
        for (x, &luma) in y_row.iter().enumerate().take(width) {
            let c = (i32::from(luma) - 16).max(0) * 298;
            let uv_x = (x / 2) * 2;
            let d = i32::from(uv_row[uv_x]) - 128;
            let e = i32::from(uv_row[uv_x + 1]) - 128;
            let o = o_row + x * 4;
            out[o] = clamp_u8((c + 459 * e + 128) >> 8);
            out[o + 1] = clamp_u8((c - 55 * d - 136 * e + 128) >> 8);
            out[o + 2] = clamp_u8((c + 541 * d + 128) >> 8);
            out[o + 3] = 255;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid(width: usize, height: usize, rgb: [u8; 3]) -> Vec<u8> {
        let mut v = Vec::with_capacity(width * height * 4);
        for _ in 0..width * height {
            v.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
        }
        v
    }

    #[test]
    fn ida_y_vuelta_colores_solidos() {
        let (w, h) = (64, 32);
        for rgb in [
            [0u8, 0, 0],
            [255, 255, 255],
            [255, 0, 0],
            [0, 255, 0],
            [0, 0, 255],
            [128, 128, 128],
            [30, 160, 220],
        ] {
            let rgba = solid(w, h, rgb);
            let nv12 = rgba_to_nv12(&rgba, w, h);
            assert_eq!(nv12.len(), w * h * 3 / 2);
            let (y, uv) = nv12.split_at(w * h);
            let back = nv12_to_rgba(y, uv, w, h, w, w);
            assert_eq!(back.len(), w * h * 4);
            for px in back.as_chunks::<4>().0 {
                for c in 0..3 {
                    let diff = (i32::from(px[c]) - i32::from(rgb[c])).abs();
                    assert!(
                        diff <= 6,
                        "color {rgb:?}: canal {c} quedó {} (diff {diff})",
                        px[c]
                    );
                }
                assert_eq!(px[3], 255);
            }
        }
    }

    #[test]
    fn zancadas_mayores_que_la_anchura() {
        let (w, h) = (4, 2);
        // Y con zancada 8, UV con zancada 8.
        let mut y = vec![0u8; 8 * 2];
        for row in 0..2 {
            for x in 0..4 {
                y[row * 8 + x] = 235;
            }
        }
        let mut uv = vec![0u8; 8];
        for x in (0..4).step_by(2) {
            uv[x] = 128;
            uv[x + 1] = 128;
        }
        let rgba = nv12_to_rgba(&y, &uv, w, h, 8, 8);
        assert!(rgba
            .as_chunks::<4>()
            .0
            .iter()
            .all(|p| p[0] == 255 && p[1] == 255 && p[2] == 255 && p[3] == 255));
    }
}

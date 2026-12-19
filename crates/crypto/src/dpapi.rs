//! Protección de datos locales con DPAPI (Windows). En otras plataformas el
//! módulo no existe y `keystore` guarda la clave sin cifrar (solo desarrollo).
//!
//! Único punto del crate que necesita `unsafe` (llamadas Win32 de DPAPI); el permiso
//! se concede función a función, no a todo el módulo.

use windows::core::w;
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

#[derive(Debug, thiserror::Error)]
pub enum DpapiError {
    #[error("CryptProtectData falló")]
    Protect,
    #[error("CryptUnprotectData falló")]
    Unprotect,
}

/// Cifra con la clave del usuario actual de Windows. Sin interacción (UI prohibida).
#[allow(unsafe_code)]
pub fn protect(data: &[u8]) -> Result<Vec<u8>, DpapiError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` apunta a `data`, válido durante la llamada; `output` es escrito por
    // la API y liberado con LocalFree tras copiarlo.
    unsafe {
        CryptProtectData(
            &input,
            w!("rd-identity"),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| DpapiError::Protect)?;
        // Un resultado vacío puede venir con `pbData` nulo: no se construye un slice.
        let copy = if output.pbData.is_null() || output.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        let _ = LocalFree(HLOCAL(output.pbData as *mut core::ffi::c_void));
        Ok(copy)
    }
}

#[allow(unsafe_code)]
pub fn unprotect(blob: &[u8]) -> Result<Vec<u8>, DpapiError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: blob.len() as u32,
        pbData: blob.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: mismo contrato que `protect`.
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| DpapiError::Unprotect)?;
        // Mismo caso límite que en `protect`: sin datos no se crea slice.
        let copy = if output.pbData.is_null() || output.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        let _ = LocalFree(HLOCAL(output.pbData as *mut core::ffi::c_void));
        Ok(copy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ida_y_vuelta() {
        let secret = b"secreto de prueba";
        let blob = protect(secret).unwrap();
        assert_ne!(&blob[..], &secret[..]);
        assert_eq!(unprotect(&blob).unwrap(), secret);
    }
}

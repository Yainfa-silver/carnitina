//! En la compilación release de Windows la app es de subsistema gráfico (sin
//! consola). Para que cualquier `println!`/`eprintln!` heredado de las librerías
//! no falle por no tener salida estándar, se redirigen stdout y stderr a NUL.

#[cfg(all(windows, not(debug_assertions)))]
#[allow(unsafe_code)]
pub fn redirigir_salida_a_nul() {
    use windows::core::w;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};

    // SAFETY: abre el dispositivo NUL del sistema con acceso de escritura y
    // asigna ese handle válido a las salidas estándar del proceso. Todos los
    // punteros proceden de literales vivos y el handle pertenece al proceso.
    unsafe {
        if let Ok(handle) = CreateFileW(
            w!("NUL"),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        ) {
            let _ = SetStdHandle(STD_OUTPUT_HANDLE, handle);
            let _ = SetStdHandle(STD_ERROR_HANDLE, handle);
        }
    }
}

#[cfg(not(all(windows, not(debug_assertions))))]
pub fn redirigir_salida_a_nul() {}

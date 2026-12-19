//! Recepción de archivos en el host (Fase 5, punto 6): sanitiza el nombre,
//! escribe siempre dentro del directorio de recepción, limita tamaño/trozos y
//! exige el permiso explícito `file_transfer`.
//!
//! Estado de la parte de red/cliente: el protocolo (`ChannelFrame::File*`) y
//! esta máquina de recepción están implementados y probados; falta la interfaz
//! de envío del cliente y la aceptación por archivo en el host (ver FASE5.md).

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use rd_proto::{Permissions, MAX_FILE_CHUNK_BYTES, MAX_FILE_NAME_BYTES, MAX_FILE_SIZE_BYTES};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FileError {
    #[error("permiso de transferencia de archivos denegado")]
    Denied,
    #[error("nombre de archivo no válido")]
    InvalidName,
    #[error("tamaño de archivo no permitido")]
    InvalidSize,
    #[error("oferta desconocida o estado de transferencia inválido")]
    InvalidState,
    #[error("trozo de archivo fuera de orden o demasiado grande")]
    InvalidChunk,
    #[error("error de E/S: {0}")]
    Io(String),
}

fn io_err(e: std::io::Error) -> FileError {
    FileError::Io(e.to_string())
}

/// Guarda de permiso para la transferencia de archivos. Deniega por defecto.
pub struct FileTransferGuard {
    permissions: Permissions,
}

impl FileTransferGuard {
    pub fn new(permissions: Permissions) -> Self {
        Self { permissions }
    }

    pub fn is_allowed(&self) -> bool {
        self.permissions.file_transfer
    }

    pub fn check(&self) -> Result<(), FileError> {
        if self.is_allowed() {
            Ok(())
        } else {
            Err(FileError::Denied)
        }
    }
}

/// Toma solo el nombre base y rechaza rutas vacías, caracteres de control,
/// separadores reservados, nombres de dispositivo de Windows y nombres largos.
pub fn sanitize_filename(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed.rsplit(['/', '\\']).next()?;
    if base.is_empty() || base == "." || base == ".." {
        return None;
    }
    if base
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return None;
    }
    if base.ends_with(' ') || base.ends_with('.') || base.len() > MAX_FILE_NAME_BYTES {
        return None;
    }
    let stem = base.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem[3..].chars().all(|c| c.is_ascii_digit()));
    if reserved {
        return None;
    }
    Some(base.to_string())
}

/// Elige un nombre libre dentro de `dir` sin sobrescribir archivos existentes.
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let candidate = dir.join(name);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (name, String::new()),
    };
    for n in 1..10_000u32 {
        let candidate = dir.join(format!("{stem} ({n}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("archivo-{}", rd_crypto::random_hex(8)))
}

struct Incoming {
    #[allow(dead_code)]
    name: String,
    size: u64,
    path: PathBuf,
    file: File,
    received: u64,
}

/// Receptor de archivos de una sesión. Crea los archivos en `dir` (siempre
/// dentro de él) y solo escribe con permiso `file_transfer`.
pub struct FileReceiver {
    dir: PathBuf,
    guard: FileTransferGuard,
    active: HashMap<u32, Incoming>,
}

impl FileReceiver {
    pub fn new(dir: impl Into<PathBuf>, permissions: Permissions) -> Self {
        Self {
            dir: dir.into(),
            guard: FileTransferGuard::new(permissions),
            active: HashMap::new(),
        }
    }

    pub fn is_allowed(&self) -> bool {
        self.guard.is_allowed()
    }

    /// Acepta una oferta: valida nombre y tamaño y crea (sin sobrescribir) el
    /// archivo de destino. Devuelve la ruta creada.
    pub fn handle_offer(&mut self, id: u32, name: &str, size: u64) -> Result<PathBuf, FileError> {
        self.guard.check()?;
        if size > MAX_FILE_SIZE_BYTES {
            return Err(FileError::InvalidSize);
        }
        let clean = sanitize_filename(name).ok_or(FileError::InvalidName)?;
        if self.active.contains_key(&id) {
            return Err(FileError::InvalidState);
        }
        fs::create_dir_all(&self.dir).map_err(io_err)?;
        let path = unique_path(&self.dir, &clean);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(io_err)?;
        self.active.insert(
            id,
            Incoming {
                name: clean,
                size,
                path: path.clone(),
                file,
                received: 0,
            },
        );
        Ok(path)
    }

    /// Escribe un trozo en orden secuencial. Rechaza offsets no contiguos,
    /// trozos vacíos/demasiado grandes y datos que excedan el tamaño ofertado.
    pub fn handle_chunk(&mut self, id: u32, offset: u64, data: &[u8]) -> Result<u64, FileError> {
        self.guard.check()?;
        if data.is_empty() || data.len() > MAX_FILE_CHUNK_BYTES {
            return Err(FileError::InvalidChunk);
        }
        let inc = self.active.get_mut(&id).ok_or(FileError::InvalidState)?;
        if offset != inc.received {
            return Err(FileError::InvalidChunk);
        }
        let end = inc
            .received
            .checked_add(data.len() as u64)
            .ok_or(FileError::InvalidSize)?;
        if end > inc.size {
            return Err(FileError::InvalidSize);
        }
        inc.file.write_all(data).map_err(io_err)?;
        inc.received = end;
        Ok(end)
    }

    /// Finaliza la transferencia; exige que se hayan recibido todos los bytes.
    pub fn handle_complete(&mut self, id: u32) -> Result<PathBuf, FileError> {
        self.guard.check()?;
        let mut inc = self.active.remove(&id).ok_or(FileError::InvalidState)?;
        if inc.received != inc.size {
            let path = inc.path.clone();
            drop(inc.file);
            let _ = fs::remove_file(&path);
            return Err(FileError::InvalidSize);
        }
        inc.file.flush().map_err(io_err)?;
        Ok(inc.path)
    }

    /// Cancela una transferencia en curso y borra el archivo parcial.
    pub fn cancel(&mut self, id: u32) {
        if let Some(inc) = self.active.remove(&id) {
            let path = inc.path;
            drop(inc.file);
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "rd-files-{name}-{}",
            rd_crypto::random_hex(4)
        ))
    }

    #[test]
    fn sin_permiso_de_file_transfer_deniega_oferta_y_trozo() {
        let dir = temp_dir("deny");
        let mut receiver = FileReceiver::new(&dir, Permissions::view_and_control());
        assert!(!receiver.is_allowed());
        assert_eq!(
            receiver.handle_offer(1, "a.txt", 3),
            Err(FileError::Denied)
        );
        assert_eq!(
            receiver.handle_chunk(1, 0, b"abc"),
            Err(FileError::Denied)
        );
        assert_eq!(receiver.handle_complete(1), Err(FileError::Denied));
        assert!(!dir.exists() || fs::read_dir(&dir).unwrap().next().is_none());
        let guard = FileTransferGuard::new(Permissions::default());
        assert_eq!(guard.check(), Err(FileError::Denied));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transfiere_archivo_por_trozos_y_reconstruye() {
        let dir = temp_dir("ok");
        let perms = Permissions {
            file_transfer: true,
            ..Permissions::view_only()
        };
        let mut receiver = FileReceiver::new(&dir, perms);
        let path = receiver.handle_offer(7, "datos.bin", 6).unwrap();
        assert_eq!(path.parent(), Some(dir.as_path()));
        assert_eq!(receiver.handle_chunk(7, 0, &[1, 2, 3]).unwrap(), 3);
        assert_eq!(receiver.handle_chunk(7, 3, &[4, 5, 6]).unwrap(), 6);
        let done = receiver.handle_complete(7).unwrap();
        assert_eq!(fs::read(&done).unwrap(), vec![1, 2, 3, 4, 5, 6]);

        // Un trozo después de completar ya no tiene oferta activa.
        assert_eq!(
            receiver.handle_chunk(7, 6, &[7]),
            Err(FileError::InvalidState)
        );

        // No se sobrescribe un archivo existente: se elige otro nombre.
        let second = receiver.handle_offer(8, "datos.bin", 1).unwrap();
        assert_ne!(second, done);
        assert_ne!(second.file_name(), done.file_name());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rechaza_trozos_fuera_de_orden_o_excesivos_y_completado_incompleto() {
        let dir = temp_dir("bad");
        let perms = Permissions {
            file_transfer: true,
            ..Permissions::view_only()
        };
        let mut receiver = FileReceiver::new(&dir, perms);
        receiver.handle_offer(1, "a.bin", 4).unwrap();
        assert_eq!(receiver.handle_chunk(1, 1, b"a"), Err(FileError::InvalidChunk));
        assert_eq!(receiver.handle_chunk(1, 0, b""), Err(FileError::InvalidChunk));
        assert_eq!(
            receiver.handle_chunk(1, 0, &vec![0u8; MAX_FILE_CHUNK_BYTES + 1]),
            Err(FileError::InvalidChunk)
        );
        receiver.handle_chunk(1, 0, b"ab").unwrap();
        assert_eq!(receiver.handle_complete(1), Err(FileError::InvalidSize));
        // El archivo parcial se borra al completar incompleto.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

        assert_eq!(
            receiver.handle_offer(2, "x", MAX_FILE_SIZE_BYTES + 1),
            Err(FileError::InvalidSize)
        );
        receiver.handle_offer(3, "c.bin", 10).unwrap();
        assert_eq!(
            receiver.handle_offer(3, "d.bin", 1),
            Err(FileError::InvalidState)
        );
        receiver.cancel(3);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nombre_con_ruta_se_sanea_y_no_sale_del_directorio() {
        assert_eq!(sanitize_filename("..\\evil.txt").as_deref(), Some("evil.txt"));
        assert_eq!(sanitize_filename("/etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(sanitize_filename("C:\\temp\\a.txt").as_deref(), Some("a.txt"));
        assert_eq!(sanitize_filename(".."), None);
        assert_eq!(sanitize_filename("a/b/"), None);
        assert_eq!(sanitize_filename("con.txt"), None);
        assert_eq!(sanitize_filename("a\0b"), None);
        assert_eq!(sanitize_filename("a:b"), None);
        assert_eq!(sanitize_filename(&"a".repeat(MAX_FILE_NAME_BYTES + 1)), None);
        assert_eq!(sanitize_filename("informe final.pdf").as_deref(), Some("informe final.pdf"));

        let dir = temp_dir("traversal");
        let perms = Permissions {
            file_transfer: true,
            ..Permissions::view_only()
        };
        let mut receiver = FileReceiver::new(&dir, perms);
        let path = receiver
            .handle_offer(1, "..\\..\\fuera.txt", 0)
            .unwrap();
        assert_eq!(path.parent(), Some(dir.as_path()));
        assert_eq!(path.file_name().and_then(|n| n.to_str()), Some("fuera.txt"));
        receiver.handle_complete(1).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}

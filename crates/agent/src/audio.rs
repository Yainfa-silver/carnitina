//! Audio remoto (Fase 5, punto 6): guarda de permiso `audio`, límite de tamaño
//! por fotograma y sumidero abstracto. La captura/reproducción real en Windows
//! (WASAPI) no está implementada en esta entrega; ver `docs/FASE5.md`.

use rd_proto::{Permissions, MAX_AUDIO_FRAME_BYTES};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AudioError {
    #[error("permiso de audio denegado")]
    Denied,
    #[error("fotograma de audio vacío o demasiado grande")]
    InvalidFrame,
}

pub trait AudioSink: Send {
    fn push_frame(&mut self, timestamp_us: u64, data: &[u8]) -> Result<(), String>;
}

/// Sumidero nulo: descarta el audio (plataformas sin salida integrada).
pub struct NullAudioSink;

impl AudioSink for NullAudioSink {
    fn push_frame(&mut self, _timestamp_us: u64, _data: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

/// Guarda de permiso para audio: sin `permissions.audio` no se acepta ningún
/// fotograma, y los tamaños fuera de límite se rechazan siempre.
pub struct AudioGuard<S: AudioSink> {
    sink: S,
    permissions: Permissions,
}

impl<S: AudioSink> AudioGuard<S> {
    pub fn new(sink: S, permissions: Permissions) -> Self {
        Self { sink, permissions }
    }

    pub fn is_allowed(&self) -> bool {
        self.permissions.audio
    }

    pub fn push_frame(&mut self, timestamp_us: u64, data: &[u8]) -> Result<(), AudioError> {
        if !self.is_allowed() {
            return Err(AudioError::Denied);
        }
        if data.is_empty() || data.len() > MAX_AUDIO_FRAME_BYTES {
            return Err(AudioError::InvalidFrame);
        }
        self.sink
            .push_frame(timestamp_us, data)
            .map_err(|_| AudioError::InvalidFrame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    type Frames = Vec<(u64, Vec<u8>)>;

    #[derive(Clone, Default)]
    struct FakeSink(Arc<Mutex<Frames>>);

    impl AudioSink for FakeSink {
        fn push_frame(&mut self, timestamp_us: u64, data: &[u8]) -> Result<(), String> {
            self.0.lock().unwrap().push((timestamp_us, data.to_vec()));
            Ok(())
        }
    }

    #[test]
    fn sin_permiso_de_audio_deniega_fotogramas() {
        let sink = FakeSink::default();
        let mut guard = AudioGuard::new(sink.clone(), Permissions::view_and_control());
        assert!(!guard.is_allowed());
        assert_eq!(guard.push_frame(10, &[1, 2, 3]), Err(AudioError::Denied));
        assert!(sink.0.lock().unwrap().is_empty());
    }

    #[test]
    fn con_permiso_de_audio_valida_tamano_y_reenvia() {
        let sink = FakeSink::default();
        let perms = Permissions {
            audio: true,
            ..Permissions::view_only()
        };
        let mut guard = AudioGuard::new(sink.clone(), perms);
        assert!(guard.is_allowed());
        assert_eq!(guard.push_frame(10, &[]), Err(AudioError::InvalidFrame));
        assert_eq!(
            guard.push_frame(10, &vec![0u8; MAX_AUDIO_FRAME_BYTES + 1]),
            Err(AudioError::InvalidFrame)
        );
        assert!(sink.0.lock().unwrap().is_empty());
        guard.push_frame(11, &[1, 2, 3]).unwrap();
        let got = sink.0.lock().unwrap().clone();
        assert_eq!(got, vec![(11, vec![1, 2, 3])]);
    }
}

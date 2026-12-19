//! Funciones ejercitadas por los objetivos de `cargo-fuzz` y por el runner
//! nativo `native_fuzz`. Cualquier entrada debe procesarse sin pánico (y, en los
//! formatos con ida y vuelta, de forma consistente).

use rd_proto::{
    ChannelFrame, InputEvent, MouseButton, Permissions, SignalMessage, PROTOCOL_VERSION,
};

/// `ChannelFrame::decode` sobre bytes arbitrarios. Si la trama es válida, debe
/// volver a codificarse y decodificarse en la misma trama.
pub fn channel_frame(data: &[u8]) {
    if let Ok(frame) = ChannelFrame::decode(data) {
        let reencoded = frame.encode();
        assert_eq!(
            ChannelFrame::decode(&reencoded),
            Ok(frame.clone()),
            "ida y vuelta inconsistente"
        );
        if let ChannelFrame::Input(ev) = &frame {
            let json = serde_json::to_vec(ev).expect("InputEvent serializa");
            assert_eq!(serde_json::from_slice::<InputEvent>(&json).ok().as_ref(), Some(ev));
        }
    }
}

/// `SignalMessage` desde JSON arbitrario: si parsea, debe sobrevivir a
/// serializar y volver a parsear.
pub fn signal_message(data: &[u8]) {
    if let Ok(msg) = serde_json::from_slice::<SignalMessage>(data) {
        let text = serde_json::to_string(&msg).expect("SignalMessage serializa");
        let back = serde_json::from_str::<SignalMessage>(&text).ok();
        assert_eq!(back, Some(msg), "ida y vuelta JSON inconsistente");
    }
}

/// Parser puro de H.264 Annex B que el decodificador aplica a paquetes del agente
/// (SPS para dimensiones visibles, NAL de parámetros y tipos de NAL).
pub fn h264_decode(data: &[u8]) {
    let _ = rd_media::h264_parse::sps_dimensions(data);
    let params = rd_media::h264_parse::extract_param_sets(data);
    assert!(
        params.len() <= data.len() + 8,
        "extract_param_sets devolvió más bytes de los razonables ({} > {})",
        params.len(),
        data.len() + 8
    );
    let types = rd_media::h264_parse::nal_types(data);
    assert!(
        types.len() <= data.len(),
        "nal_types devolvió más NAL que bytes de entrada"
    );
}

/// Parser de tramas del canal directo: prefijo de longitud u32 big-endian más
/// carga; si la trama es válida se decodifica además su contenido como `ChannelFrame`.
pub fn direct_frame(data: &[u8]) {
    if let Ok(payload) = rd_net::direct::parse_framed_frame(data) {
        let _ = ChannelFrame::decode(payload);
    }
}

pub fn is_known_target(target: &str) -> bool {
    matches!(
        target,
        "channel_frame" | "signal_message" | "h264_decode" | "direct_frame"
    )
}

pub fn run_target(target: &str, data: &[u8]) {
    match target {
        "channel_frame" => channel_frame(data),
        "signal_message" => signal_message(data),
        "h264_decode" => h264_decode(data),
        "direct_frame" => direct_frame(data),
        other => panic!("objetivo desconocido: {other}"),
    }
}

pub fn max_input_len(target: &str) -> usize {
    match target {
        "h264_decode" => 4096,
        "signal_message" => 2048,
        _ => 8192,
    }
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect()
}

/// Semillas iniciales por objetivo (se combinan con el corpus persistido).
pub fn seed_corpus(target: &str) -> Vec<Vec<u8>> {
    match target {
        "channel_frame" => vec![
            ChannelFrame::Confirm.encode(),
            ChannelFrame::Ping(1).encode(),
            ChannelFrame::Pong(0x0102_0304_0506_0708).encode(),
            ChannelFrame::RequestKeyframe.encode(),
            ChannelFrame::Input(InputEvent::MouseMove { x: 100, y: 200 }).encode(),
            ChannelFrame::Input(InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            })
            .encode(),
            ChannelFrame::Input(InputEvent::Wheel {
                delta_x: -120,
                delta_y: 120,
            })
            .encode(),
            ChannelFrame::Input(InputEvent::Key {
                scan_code: 30,
                extended: true,
                pressed: false,
            })
            .encode(),
            ChannelFrame::Video {
                width: 64,
                height: 48,
                timestamp_us: 1,
                jpeg: vec![0xff, 0xd8, 0xff, 0xd9],
            }
            .encode(),
            ChannelFrame::VideoPatch {
                x: 1,
                y: 2,
                width: 16,
                height: 8,
                timestamp_us: 2,
                jpeg: vec![0xff, 0xd8, 0xff, 0xd9],
            }
            .encode(),
            ChannelFrame::VideoH264 {
                width: 640,
                height: 360,
                timestamp_us: 3,
                keyframe: true,
                data: vec![0, 0, 0, 1, 0x67, 0x4d, 0x40, 0x1e],
            }
            .encode(),
        ],
        "signal_message" => vec![
            serde_json::to_vec(&SignalMessage::Hello {
                challenge: "0123456789abcdef".into(),
                protocol_version: PROTOCOL_VERSION,
            })
            .unwrap(),
            serde_json::to_vec(&SignalMessage::RegisterDevice {
                device_id: "0123456789abcdef".into(),
                name: "equipo".into(),
                public_key: "ab".repeat(32),
                signature: "cd".repeat(64),
                protocol_version: PROTOCOL_VERSION,
            })
            .unwrap(),
            serde_json::to_vec(&SignalMessage::PairRequest {
                device_id: "0123456789abcdef".into(),
                code: "123456".into(),
                client_public_key: "ab".repeat(32),
                client_name: "cliente".into(),
                protocol_version: PROTOCOL_VERSION,
            })
            .unwrap(),
            serde_json::to_vec(&SignalMessage::SessionRequest {
                request_id: "req".into(),
                device_id: "0123456789abcdef".into(),
                client_public_key: "ab".repeat(32),
                client_name: "cliente".into(),
                ephemeral_public_key: "cd".repeat(32),
                permissions: Permissions::view_and_control(),
                signature: "ef".repeat(64),
                protocol_version: PROTOCOL_VERSION,
            })
            .unwrap(),
            serde_json::to_vec(&SignalMessage::SessionReady {
                session_id: "ses".into(),
                token: "tok".into(),
                agent_public_key: "ab".repeat(32),
                ephemeral_public_key: "cd".repeat(32),
                permissions: Permissions::view_only(),
                signature: "ef".repeat(64),
            })
            .unwrap(),
            serde_json::to_vec(&SignalMessage::SessionResponse {
                session_id: "ses".into(),
                accept: true,
                agent_ephemeral_public_key: Some("cd".repeat(32)),
                granted: Permissions::view_only(),
                signature: Some("ef".repeat(64)),
                reason: None,
            })
            .unwrap(),
            serde_json::to_vec(&SignalMessage::DirectOffer {
                session_id: "ses".into(),
                candidates: vec![rd_proto::DirectCandidateInfo::host("192.168.1.50:40000")],
            })
            .unwrap(),
            serde_json::to_vec(&SignalMessage::DirectCandidate {
                session_id: "ses".into(),
                candidates: vec![rd_proto::DirectCandidateInfo::host("192.168.1.50:40000")],
                client_ip: "203.0.113.10".into(),
            })
            .unwrap(),
            serde_json::to_vec(&SignalMessage::Error {
                code: "invalid_candidate".into(),
                message: "candidato directo no permitido".into(),
            })
            .unwrap(),
            // Par antiguo sin `protocol_version` (se lee como 0).
            br#"{"type":"hello","challenge":"abc"}"#.to_vec(),
        ],
        "h264_decode" => vec![
            Vec::new(),
            vec![0, 0, 0, 1, 0x67],
            vec![0, 0, 1, 0x67, 0x42, 0x00, 0x1e],
            // Prefijo real de fotograma clave del codificador software (AUD+SPS+PPS+IDR).
            hex("00000001091000000001674d401e965605017fcb8088000003000800000301e06d044229c00000000168ce3c80000000"),
            // Flujo de la prueba unitaria: SPS+PPS+IDR con inicio de 3 y 4 bytes.
            hex("000000016742001f0000000168ce3c8000000165888421"),
            // Bytes de prevención de emulación.
            hex("00000001674d401e965605017fcb808800000003000800000301e06d"),
        ],
        "direct_frame" => {
            let mut out = Vec::new();
            for payload in [
                ChannelFrame::Confirm.encode(),
                ChannelFrame::Ping(7).encode(),
                ChannelFrame::Input(InputEvent::MouseMove { x: 1, y: 2 }).encode(),
            ] {
                let mut f = Vec::new();
                f.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                f.extend_from_slice(&payload);
                out.push(f);
            }
            out.push(vec![0, 0, 0, 0]);
            out.push(vec![0xff, 0xff, 0xff, 0xff]);
            out.push(vec![0, 0, 0, 5, 1, 2]);
            out.push(vec![0, 0, 0]);
            out.push(hex("0000000801070000000000000001"));
            out
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semillas_pasan_todos_los_objetivos() {
        for target in ["channel_frame", "signal_message", "h264_decode", "direct_frame"] {
            for seed in seed_corpus(target) {
                assert!(seed.len() <= max_input_len(target), "{target}: semilla demasiado grande");
                run_target(target, &seed);
            }
        }
    }
}

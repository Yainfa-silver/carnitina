//! Prueba end-to-end: servidor + agente real (captura incluida) + cliente simulado.
//!
//! Requiere un escritorio interactivo con sesión gráfica activa, por eso está
//! marcada como `#[ignore]`. Ejecutar con:
//!   cargo test -p rd-agent --test e2e -- --ignored --nocapture

use std::{process::Stdio, time::Duration};

use futures_util::{SinkExt, StreamExt};
use rd_crypto::{device_id_from_public_key, verify_hex, Ephemeral, Identity, Role, SecureChannel};
use rd_proto::{
    session_ready_payload, session_request_payload, ChannelFrame, DirectCandidateInfo, Permissions,
    SignalMessage, PROTOCOL_VERSION,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
};
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn recv_msg(ws: &mut Ws) -> SignalMessage {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => return serde_json::from_str::<SignalMessage>(&t).unwrap(),
            Message::Binary(_) => panic!("binario inesperado"),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("mensaje inesperado: {other:?}"),
        }
    }
}

async fn recv_binary(ws: &mut Ws) -> Vec<u8> {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => return b,
            Message::Text(t) => panic!("texto inesperado: {t}"),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("mensaje inesperado: {other:?}"),
        }
    }
}

async fn send(ws: &mut Ws, msg: &SignalMessage) {
    ws.send(Message::Text(serde_json::to_string(msg).unwrap()))
        .await
        .unwrap();
}

/// Valida un fotograma de vídeo (JPEG o H.264) y devuelve (ancho, alto, bytes, códec).
fn describe_video(frame: &ChannelFrame) -> Option<(u32, u32, usize, &'static str)> {
    match frame {
        ChannelFrame::Video {
            width,
            height,
            jpeg,
            ..
        } => {
            assert!(*width > 0 && *height > 0);
            assert_eq!(&jpeg[..2], &[0xFF, 0xD8], "el fotograma no es un JPEG");
            Some((*width, *height, jpeg.len(), "JPEG"))
        }
        ChannelFrame::VideoPatch {
            width,
            height,
            jpeg,
            ..
        } => {
            assert!(*width > 0 && *height > 0);
            assert_eq!(&jpeg[..2], &[0xFF, 0xD8], "el parche no es un JPEG");
            Some((*width, *height, jpeg.len(), "JPEG-parche"))
        }
        ChannelFrame::VideoH264 {
            width,
            height,
            data,
            ..
        } => {
            assert!(*width > 0 && *height > 0);
            assert!(
                data.starts_with(&[0, 0, 0, 1]) || data.starts_with(&[0, 0, 1]),
                "H.264 Annex B inválido"
            );
            Some((*width, *height, data.len(), "H.264"))
        }
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requiere un escritorio interactivo (captura de pantalla real)"]
async fn agente_real_empareja_y_transmite_video() {
    // 1. Servidor en un puerto efímero.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, rd_server::app()).await.unwrap();
    });

    // 2. Agente real en un directorio de datos temporal y con consentimiento automático.
    let data_dir = std::env::temp_dir().join(format!("rd-e2e-{}", rd_crypto::random_hex(4)));
    let mut child = Command::new(env!("CARGO_BIN_EXE_rd-agent"))
        .env("RD_SERVER_URL", format!("ws://{addr}/ws"))
        .env("RD_DATA_DIR", &data_dir)
        .env("RD_DEV_AUTO_CONSENT", "1")
        .env("RD_INSECURE_DEV", "1")
        .env("RD_FPS", "5")
        .env(
            "RUST_LOG",
            std::env::var("RD_E2E_LOG").unwrap_or_else(|_| "warn".into()),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("no se pudo lanzar el agente");
    let stdout = child.stdout.take().unwrap();
    let mut lines = BufReader::new(stdout).lines();

    // 3. Leer del agente su ID y su código de emparejamiento.
    let mut device_id = String::new();
    let mut code = String::new();
    let read_banner = async {
        while let Some(line) = lines.next_line().await.unwrap() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("Número de este equipo") {
                if let Some((_, value)) = rest.split_once(':') {
                    device_id = value.trim().to_string();
                }
            }
            if line.contains("Código de acceso") {
                if let Some((_, rest)) = line.split_once(':') {
                    code = rest
                        .split_whitespace()
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    break;
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), read_banner)
        .await
        .expect("el agente no mostró el código de emparejamiento a tiempo");
    assert_eq!(device_id.len(), 16, "ID inesperado: {device_id:?}");
    assert_eq!(code.len(), 6, "código inesperado: {code:?}");
    println!("agente registrado: id={device_id} código={code}");

    // 4. Cliente: emparejamiento.
    let client_id = Identity::generate();
    let (mut ws, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let _hello = recv_msg(&mut ws).await;
    send(
        &mut ws,
        &SignalMessage::PairRequest {
            device_id: device_id.clone(),
            code: code.clone(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente E2E".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let agent_public_key = match recv_msg(&mut ws).await {
        SignalMessage::PairOutcome {
            accepted,
            device_id: d,
            agent_public_key,
            reason,
            ..
        } => {
            assert!(accepted, "emparejamiento rechazado: {reason:?}");
            assert_eq!(d, device_id);
            agent_public_key
        }
        other => panic!("se esperaba PairOutcome, llegó {other:?}"),
    };
    assert_eq!(
        device_id_from_public_key(&agent_public_key).as_deref(),
        Some(device_id.as_str())
    );
    drop(ws);
    println!("emparejamiento correcto");

    // 5. Cliente: solicitud de sesión.
    let (mut ws, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let _hello = recv_msg(&mut ws).await;
    let client_eph = Ephemeral::generate();
    let client_eph_pub = client_eph.public_hex();
    let request_id = rd_crypto::random_hex(8);
    let requested = Permissions::view_and_control();
    let signature = client_id.sign_hex(&session_request_payload(
        &request_id,
        &device_id,
        &client_id.public_key_hex(),
        &client_eph_pub,
        requested,
    ));
    send(
        &mut ws,
        &SignalMessage::SessionRequest {
            request_id,
            device_id: device_id.clone(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente E2E".into(),
            ephemeral_public_key: client_eph_pub.clone(),
            permissions: requested,
            signature,
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;

    let (session_id, token, agent_eph, ready_sig, granted) = match tokio::time::timeout(
        Duration::from_secs(30),
        recv_msg(&mut ws),
    )
    .await
    .expect("sin respuesta a la solicitud de sesión")
    {
        SignalMessage::SessionReady {
            session_id,
            token,
            ephemeral_public_key,
            signature,
            permissions,
            ..
        } => (session_id, token, ephemeral_public_key, signature, permissions),
        SignalMessage::SessionRejected { reason, .. } => {
            panic!("sesión rechazada: {reason}")
        }
        other => panic!("se esperaba SessionReady, llegó {other:?}"),
    };
    assert_eq!(granted, requested);
    assert!(verify_hex(
        &agent_public_key,
        &session_ready_payload(&session_id, &token, &client_eph_pub, &agent_eph, granted),
        &ready_sig
    ));
    let keys = client_eph
        .derive_keys(&agent_eph, &session_id, &token, &client_eph_pub, &agent_eph)
        .unwrap();
    let mut channel = SecureChannel::new(&keys, Role::Client, session_id.as_bytes());

    // 6. Confirmación y recepción de vídeo real capturado por el agente.
    let confirm = channel.seal(&ChannelFrame::Confirm.encode()).unwrap();
    ws.send(Message::Binary(confirm)).await.unwrap();
    let agent_confirm = channel.open(&recv_binary(&mut ws).await).unwrap();
    assert_eq!(
        ChannelFrame::decode(&agent_confirm).unwrap(),
        ChannelFrame::Confirm
    );

    let video = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let data = recv_binary(&mut ws).await;
            let plain = channel.open(&data).expect("descifrado del fotograma");
            let frame = ChannelFrame::decode(&plain).unwrap();
            if let Some(desc) = describe_video(&frame) {
                return desc;
            }
        }
    })
    .await
    .expect("no llegó ningún fotograma de vídeo a tiempo");
    println!(
        "fotograma recibido: {}x{}, {} bytes {}",
        video.0, video.1, video.2, video.3
    );

    // 7b. C.4: un extremo QUIC falso no puede completar el Confirm (no conoce las
    // subclaves de sesión); el agente cierra ese intento y el relay sigue mandando
    // vídeo. Después se intenta el canal directo legítimo.
    let localhost: std::net::IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
    let fake_listener =
        rd_net::direct::Listener::bind_on(localhost).expect("listener QUIC falso");
    let fake_candidate =
        std::net::SocketAddr::new(localhost, fake_listener.port()).to_string();
    send(
        &mut ws,
        &SignalMessage::DirectOffer {
            session_id: session_id.clone(),
            candidates: vec![DirectCandidateInfo::host(fake_candidate)],
        },
    )
    .await;
    let fake_conn = tokio::time::timeout(Duration::from_secs(15), fake_listener.accept())
        .await
        .expect("el agente no intentó conectar al listener falso")
        .expect("conexión al listener falso rechazada");
    // El agente envía primero su Confirm cifrado; el falso no puede abrirlo.
    let mut fake_recv = fake_conn.accept_recv().await.unwrap();
    let agent_confirm_ct = fake_recv.recv().await.unwrap();
    assert_ne!(
        agent_confirm_ct,
        ChannelFrame::Confirm.encode(),
        "el Confirm debe viajar cifrado, nunca en claro"
    );
    assert!(
        agent_confirm_ct.len() >= 16,
        "el Confirm cifrado debe incluir el tag de autenticación"
    );
    // El falso no tiene las subclaves: envía basura; el agente debe rechazarla y cerrar.
    let mut fake_send = fake_conn.open_send().await.unwrap();
    fake_send.send(&[0xAB; 48]).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(3), fake_recv.recv()).await;
    assert!(
        matches!(closed, Ok(Err(_))),
        "el agente debió cerrar el canal directo falso tras un Confirm inválido: {closed:?}"
    );
    // El relay sigue entregando vídeo sellado mientras tanto.
    let relay_after_fake = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let data = recv_binary(&mut ws).await;
            let plain = channel.open(&data).expect("descifrado del relay tras el intento falso");
            if describe_video(&ChannelFrame::decode(&plain).unwrap()).is_some() {
                return;
            }
        }
    })
    .await;
    assert!(relay_after_fake.is_ok(), "el relay dejó de entregar vídeo tras el intento directo falso");
    println!("intento directo falso rechazado; el relay sigue entregando vídeo");
    // Dar tiempo a que el bucle del agente procese el cierre del intento falso
    // antes de ofrecer el candidato legítimo.
    tokio::time::sleep(Duration::from_millis(250)).await;
    drop(fake_listener);
    drop(fake_conn);

    // 7. Canal directo P2P (QUIC sobre UDP en loopback).
    let listener = rd_net::direct::Listener::bind_on(localhost).expect("listener QUIC directo");
    let candidate = std::net::SocketAddr::new(localhost, listener.port()).to_string();
    send(
        &mut ws,
        &SignalMessage::DirectOffer {
            session_id: session_id.clone(),
            candidates: vec![DirectCandidateInfo::host(candidate.clone())],
        },
    )
    .await;
    let direct_conn = tokio::time::timeout(Duration::from_secs(15), listener.accept())
        .await
        .expect("el agente no intentó conectar al canal directo a tiempo")
        .expect("conexión directa rechazada");
    let mut d_send = direct_conn.open_send().await.unwrap();
    let direct_aad = format!("{session_id}|direct");
    let mut d_channel = SecureChannel::new(
        &keys.derive_subkeys("direct"),
        Role::Client,
        direct_aad.as_bytes(),
    );
    let d_confirm = d_channel.seal(&ChannelFrame::Confirm.encode()).unwrap();
    d_send.send(&d_confirm).await.unwrap();
    let mut d_recv = direct_conn.accept_recv().await.unwrap();
    let first_direct = d_recv.recv().await.unwrap();
    let plain = d_channel.open(&first_direct).unwrap();
    assert_eq!(ChannelFrame::decode(&plain).unwrap(), ChannelFrame::Confirm);

    // Ping por el camino directo: el agente responde Pong y manda vídeo por QUIC.
    let ping_ct = d_channel.seal(&ChannelFrame::Ping(77).encode()).unwrap();
    d_send.send(&ping_ct).await.unwrap();
    let (mut got_pong, mut direct_video) = (false, None);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !(got_pong && direct_video.is_some()) {
        let data = tokio::time::timeout_at(deadline, d_recv.recv())
            .await
            .expect("no llegaron respuestas por el canal directo a tiempo")
            .unwrap();
        let plain = d_channel.open(&data).expect("descifrado directo");
        let frame = ChannelFrame::decode(&plain).unwrap();
        match &frame {
            ChannelFrame::Pong(id) => {
                assert_eq!(*id, 77);
                got_pong = true;
            }
            _ => match describe_video(&frame) {
                Some((_, _, len, kind)) => direct_video = Some((len, kind)),
                None => panic!("frame inesperado en el canal directo: {frame:?}"),
            },
        }
    }
    let (direct_len, direct_kind) = direct_video.unwrap();
    println!(
        "canal directo verificado: Pong y vídeo {direct_kind} de {direct_len} bytes por QUIC"
    );

    // 8. Fin de sesión ordenado y cierre coordinado del canal directo (C.3): al
    // terminar la sesión WS, el agente debe cerrar el QUIC de inmediato, no por timeout.
    send(
        &mut ws,
        &SignalMessage::EndSession {
            session_id: session_id.clone(),
        },
    )
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut saw_close = false;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout_at(deadline, d_recv.recv()).await {
            // Puede quedar algún fotograma ya en vuelo; se consume hasta el cierre.
            Ok(Ok(_)) => continue,
            Ok(Err(_)) => {
                saw_close = true;
                break;
            }
            Err(_) => break,
        }
    }
    assert!(
        saw_close,
        "el canal directo no se cerró de inmediato al terminar la sesión (C.3)"
    );
    println!("cierre coordinado verificado: el canal directo se cerró al terminar la sesión");
    let _ = child.kill().await;
    let _ = std::fs::remove_dir_all(&data_dir);
}

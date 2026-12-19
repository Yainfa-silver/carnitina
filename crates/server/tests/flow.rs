//! Pruebas de integración del servidor: registro, emparejamiento, sesión y relay cifrado.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use rd_audit::AuditLog;
use rd_server::store::ServerStore;
use rd_crypto::{device_id_from_public_key, verify_hex, Ephemeral, Identity, Role, SecureChannel};
use rd_proto::{
    register_payload, session_ready_payload, session_request_payload, ChannelFrame,
    DirectCandidateInfo, InputEvent, MouseButton, Permissions, SignalMessage, PROTOCOL_VERSION,
};
use tokio::net::TcpStream;
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn start_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, rd_server::app()).await.unwrap();
    });
    addr
}

async fn connect(addr: SocketAddr) -> Ws {
    let (ws, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    ws
}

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
    let text = serde_json::to_string(msg).unwrap();
    ws.send(Message::Text(text)).await.unwrap();
}

/// Registra un agente con una identidad concreta y pide un código de emparejamiento.
async fn register_agent_with(addr: SocketAddr, id: &Identity) -> (Ws, String) {
    let mut ws = connect(addr).await;
    let challenge = match recv_msg(&mut ws).await {
        SignalMessage::Hello {
            challenge,
            protocol_version,
        } => {
            assert_eq!(protocol_version, PROTOCOL_VERSION);
            challenge
        }
        other => panic!("se esperaba Hello, llegó {other:?}"),
    };
    let signature = id.sign_hex(&register_payload(&challenge));
    send(
        &mut ws,
        &SignalMessage::RegisterDevice {
            device_id: id.device_id(),
            name: "PC de prueba".into(),
            public_key: id.public_key_hex(),
            signature,
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    match recv_msg(&mut ws).await {
        SignalMessage::Registered { device_id } => assert_eq!(device_id, id.device_id()),
        other => panic!("se esperaba Registered, llegó {other:?}"),
    }
    send(&mut ws, &SignalMessage::CreatePairingCode).await;
    let code = match recv_msg(&mut ws).await {
        SignalMessage::PairingCode { code, .. } => code,
        other => panic!("se esperaba PairingCode, llegó {other:?}"),
    };
    (ws, code)
}

/// Registra un agente nuevo y devuelve su conexión, identidad y un código de emparejamiento.
async fn register_agent(addr: SocketAddr) -> (Ws, Identity, String) {
    let id = Identity::generate();
    let (ws, code) = register_agent_with(addr, &id).await;
    (ws, id, code)
}

fn signed_session_request(
    device_id: &str,
    client: &Identity,
    requested: Permissions,
) -> SignalMessage {
    let eph = Ephemeral::generate().public_hex();
    let rid = rd_crypto::random_hex(8);
    let signature = client.sign_hex(&session_request_payload(
        &rid,
        device_id,
        &client.public_key_hex(),
        &eph,
        requested,
    ));
    SignalMessage::SessionRequest {
        request_id: rid,
        device_id: device_id.to_string(),
        client_public_key: client.public_key_hex(),
        client_name: "Cliente".into(),
        ephemeral_public_key: eph,
        permissions: requested,
        signature,
        protocol_version: PROTOCOL_VERSION,
    }
}

async fn pair_client(
    agent_ws: &mut Ws,
    client_ws: &mut Ws,
    device_id: &str,
    code: String,
    client: &Identity,
) {
    send(
        client_ws,
        &SignalMessage::PairRequest {
            device_id: device_id.to_string(),
            code,
            client_public_key: client.public_key_hex(),
            client_name: "Cliente".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let request_id = match recv_msg(agent_ws).await {
        SignalMessage::PairingRequest { request_id, .. } => request_id,
        other => panic!("se esperaba PairingRequest, llegó {other:?}"),
    };
    send(
        agent_ws,
        &SignalMessage::PairResponse {
            request_id,
            accept: true,
        },
    )
    .await;
    assert!(matches!(
        recv_msg(client_ws).await,
        SignalMessage::PairOutcome { accepted: true, .. }
    ));
    assert!(matches!(
        recv_msg(agent_ws).await,
        SignalMessage::PairingCompleted { .. }
    ));
}

#[tokio::test]
async fn registro_rechaza_firma_invalida() {
    let addr = start_server().await;
    let id = Identity::generate();
    let mut ws = connect(addr).await;
    let _hello = recv_msg(&mut ws).await;
    send(
        &mut ws,
        &SignalMessage::RegisterDevice {
            device_id: id.device_id(),
            name: "impostor".into(),
            public_key: id.public_key_hex(),
            signature: "00".repeat(64),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    match recv_msg(&mut ws).await {
        SignalMessage::Error { code, .. } => assert_eq!(code, "register_failed"),
        other => panic!("se esperaba Error, llegó {other:?}"),
    }
}

#[tokio::test]
async fn codigo_de_emparejamiento_es_de_un_solo_uso() {
    let addr = start_server().await;
    let (mut agent_ws, agent_id, code) = register_agent(addr).await;
    let client_id = Identity::generate();

    let mut c1 = connect(addr).await;
    let _ = recv_msg(&mut c1).await;
    send(
        &mut c1,
        &SignalMessage::PairRequest {
            device_id: agent_id.device_id(),
            code: code.clone(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente 1".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let request_id = match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingRequest { request_id, .. } => request_id,
        other => panic!("se esperaba PairingRequest, llegó {other:?}"),
    };
    send(
        &mut agent_ws,
        &SignalMessage::PairResponse {
            request_id,
            accept: true,
        },
    )
    .await;
    let outcome = recv_msg(&mut c1).await;
    assert!(matches!(outcome, SignalMessage::PairOutcome { accepted: true, .. }));
    assert!(matches!(
        recv_msg(&mut agent_ws).await,
        SignalMessage::PairingCompleted { .. }
    ));

    // Reutilizar el mismo código debe fallar.
    let mut c2 = connect(addr).await;
    let _ = recv_msg(&mut c2).await;
    send(
        &mut c2,
        &SignalMessage::PairRequest {
            device_id: agent_id.device_id(),
            code,
            client_public_key: Identity::generate().public_key_hex(),
            client_name: "Cliente 2".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    match recv_msg(&mut c2).await {
        SignalMessage::Error { code, .. } => assert_eq!(code, "pairing_failed"),
        other => panic!("se esperaba Error, llegó {other:?}"),
    }
}

#[tokio::test]
async fn emparejamiento_rechazado_lo_notifica_al_cliente() {
    let addr = start_server().await;
    let (mut agent_ws, agent_id, code) = register_agent(addr).await;
    let client_id = Identity::generate();
    let mut client_ws = connect(addr).await;
    let _ = recv_msg(&mut client_ws).await;
    send(
        &mut client_ws,
        &SignalMessage::PairRequest {
            device_id: agent_id.device_id(),
            code,
            client_public_key: client_id.public_key_hex(),
            client_name: "No bienvenido".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let request_id = match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingRequest { request_id, .. } => request_id,
        other => panic!("se esperaba PairingRequest, llegó {other:?}"),
    };
    send(
        &mut agent_ws,
        &SignalMessage::PairResponse {
            request_id,
            accept: false,
        },
    )
    .await;
    match recv_msg(&mut client_ws).await {
        SignalMessage::PairOutcome { accepted, reason, .. } => {
            assert!(!accepted);
            assert!(reason.is_some());
        }
        other => panic!("se esperaba PairOutcome, llegó {other:?}"),
    }
}

#[tokio::test]
async fn flujo_completo_de_sesion_y_relay_cifrado() {
    let addr = start_server().await;
    let (mut agent_ws, agent_id, code) = register_agent(addr).await;

    // --- Emparejamiento ---
    let client_id = Identity::generate();
    let mut client_ws = connect(addr).await;
    let _ = recv_msg(&mut client_ws).await;

    // Un intento con código incorrecto no invalida el correcto.
    let wrong = if code == "000000" { "111111" } else { "000000" };
    send(
        &mut client_ws,
        &SignalMessage::PairRequest {
            device_id: agent_id.device_id(),
            code: wrong.into(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    assert!(matches!(
        recv_msg(&mut client_ws).await,
        SignalMessage::Error { .. }
    ));
    send(
        &mut client_ws,
        &SignalMessage::PairRequest {
            device_id: agent_id.device_id(),
            code: code.clone(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let pair_req = match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingRequest {
            request_id,
            client_public_key,
            ..
        } => {
            assert_eq!(client_public_key, client_id.public_key_hex());
            request_id
        }
        other => panic!("se esperaba PairingRequest, llegó {other:?}"),
    };
    send(
        &mut agent_ws,
        &SignalMessage::PairResponse {
            request_id: pair_req,
            accept: true,
        },
    )
    .await;
    match recv_msg(&mut client_ws).await {
        SignalMessage::PairOutcome {
            accepted,
            agent_public_key,
            ..
        } => {
            assert!(accepted);
            assert_eq!(agent_public_key, agent_id.public_key_hex());
        }
        other => panic!("se esperaba PairOutcome, llegó {other:?}"),
    }
    assert!(matches!(
        recv_msg(&mut agent_ws).await,
        SignalMessage::PairingCompleted { .. }
    ));

    // --- Solicitud de sesión ---
    let client_eph = Ephemeral::generate();
    let client_eph_pub = client_eph.public_hex();
    let request_id = rd_crypto::random_hex(8);
    let requested = Permissions::view_and_control();
    let signature = client_id.sign_hex(&session_request_payload(
        &request_id,
        &agent_id.device_id(),
        &client_id.public_key_hex(),
        &client_eph_pub,
        requested,
    ));
    send(
        &mut client_ws,
        &SignalMessage::SessionRequest {
            request_id: request_id.clone(),
            device_id: agent_id.device_id(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            ephemeral_public_key: client_eph_pub.clone(),
            permissions: requested,
            signature: signature.clone(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;

    // --- El agente recibe la solicitud y verifica la firma del cliente ---
    let (session_id, token, incoming_eph, incoming_sig) = match recv_msg(&mut agent_ws).await {
        SignalMessage::SessionIncoming {
            session_id,
            token,
            device_id,
            client_public_key,
            ephemeral_public_key,
            signature,
            request_id: incoming_request,
            permissions,
            ..
        } => {
            assert_eq!(device_id, agent_id.device_id());
            assert_eq!(client_public_key, client_id.public_key_hex());
            assert_eq!(incoming_request, request_id);
            assert_eq!(permissions, requested);
            assert!(verify_hex(
                &client_public_key,
                &session_request_payload(
                    &incoming_request,
                    &device_id,
                    &client_public_key,
                    &ephemeral_public_key,
                    permissions,
                ),
                &signature
            ));
            (session_id, token, ephemeral_public_key, signature)
        }
        other => panic!("se esperaba SessionIncoming, llegó {other:?}"),
    };
    assert_eq!(incoming_sig, signature);
    assert_eq!(incoming_eph, client_eph_pub);

    // --- El agente acepta y firma la respuesta ---
    // El agente concede solo "ver": el cliente debe recibir exactamente eso.
    let granted = Permissions::view_only();
    let agent_eph = Ephemeral::generate();
    let agent_eph_pub = agent_eph.public_hex();
    let agent_keys = agent_eph
        .derive_keys(
            &incoming_eph,
            &session_id,
            &token,
            &incoming_eph,
            &agent_eph_pub,
        )
        .unwrap();
    let mut agent_channel = SecureChannel::new(&agent_keys, Role::Agent, session_id.as_bytes());
    let ready_sig = agent_id.sign_hex(&session_ready_payload(
        &session_id,
        &token,
        &incoming_eph,
        &agent_eph_pub,
        granted,
    ));
    send(
        &mut agent_ws,
        &SignalMessage::SessionResponse {
            session_id: session_id.clone(),
            accept: true,
            agent_ephemeral_public_key: Some(agent_eph_pub.clone()),
            granted,
            signature: Some(ready_sig),
            reason: None,
        },
    )
    .await;

    // --- El cliente valida la respuesta contra la clave del agente emparejada ---
    let (token_c, agent_pub_c, agent_eph_c, sig_c, granted_c) = match recv_msg(&mut client_ws).await {
        SignalMessage::SessionReady {
            session_id: sid,
            token,
            agent_public_key,
            ephemeral_public_key,
            signature,
            permissions,
        } => {
            assert_eq!(sid, session_id);
            (token, agent_public_key, ephemeral_public_key, signature, permissions)
        }
        other => panic!("se esperaba SessionReady, llegó {other:?}"),
    };
    assert_eq!(granted_c, granted);
    assert_eq!(agent_pub_c, agent_id.public_key_hex());
    assert_eq!(
        device_id_from_public_key(&agent_pub_c).as_deref(),
        Some(agent_id.device_id().as_str())
    );
    assert!(verify_hex(
        &agent_pub_c,
        &session_ready_payload(&session_id, &token_c, &client_eph_pub, &agent_eph_c, granted_c),
        &sig_c
    ));
    let client_keys = client_eph
        .derive_keys(&agent_eph_c, &session_id, &token_c, &client_eph_pub, &agent_eph_c)
        .unwrap();
    let mut client_channel = SecureChannel::new(&client_keys, Role::Client, session_id.as_bytes());

    // --- Relay cifrado en ambas direcciones ---
    let confirm = client_channel.seal(&ChannelFrame::Confirm.encode()).unwrap();
    client_ws.send(Message::Binary(confirm)).await.unwrap();
    let relayed = recv_binary(&mut agent_ws).await;
    let plain = agent_channel.open(&relayed).unwrap();
    assert_eq!(ChannelFrame::decode(&plain).unwrap(), ChannelFrame::Confirm);

    let agent_confirm = agent_channel.seal(&ChannelFrame::Confirm.encode()).unwrap();
    agent_ws.send(Message::Binary(agent_confirm)).await.unwrap();
    let video = ChannelFrame::Video {
        width: 1280,
        height: 720,
        timestamp_us: 42,
        jpeg: vec![0xff, 0xd8, 1, 2, 3, 0xff, 0xd9],
    };
    let video_ct = agent_channel.seal(&video.encode()).unwrap();
    agent_ws.send(Message::Binary(video_ct)).await.unwrap();
    let first = client_channel.open(&recv_binary(&mut client_ws).await).unwrap();
    assert_eq!(ChannelFrame::decode(&first).unwrap(), ChannelFrame::Confirm);
    let second = client_channel.open(&recv_binary(&mut client_ws).await).unwrap();
    assert_eq!(ChannelFrame::decode(&second).unwrap(), video);

    // Entrada del cliente hacia el agente.
    let input = ChannelFrame::Input(InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let input_ct = client_channel.seal(&input.encode()).unwrap();
    client_ws.send(Message::Binary(input_ct.clone())).await.unwrap();
    let got = agent_channel.open(&recv_binary(&mut agent_ws).await).unwrap();
    assert_eq!(ChannelFrame::decode(&got).unwrap(), input);

    // Un paquete manipulado no descifra y no rompe el contador.
    let mut tampered = input_ct;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    client_ws.send(Message::Binary(tampered)).await.unwrap();
    let got_bad = agent_channel.open(&recv_binary(&mut agent_ws).await);
    assert!(got_bad.is_err());

    // El siguiente paquete legítimo sigue funcionando.
    let next = ChannelFrame::Input(InputEvent::MouseMove { x: 100, y: 200 });
    let next_ct = client_channel.seal(&next.encode()).unwrap();
    client_ws.send(Message::Binary(next_ct)).await.unwrap();
    let got_next = agent_channel.open(&recv_binary(&mut agent_ws).await).unwrap();
    assert_eq!(ChannelFrame::decode(&got_next).unwrap(), next);

    // --- Candidatos directos (ICE-like: host/srflx/relay) ---
    // IP pública ajena: se rechaza con invalid_candidate y no llega nada al agente.
    send(
        &mut client_ws,
        &SignalMessage::DirectOffer {
            session_id: session_id.clone(),
            candidates: vec![DirectCandidateInfo::host("8.8.8.8:40000")],
        },
    )
    .await;
    match recv_msg(&mut client_ws).await {
        SignalMessage::Error { code, .. } => assert_eq!(code, "invalid_candidate"),
        other => panic!("se esperaba Error invalid_candidate, llegó {other:?}"),
    }
    // Lista mixta: se descarta la pública ajena y el relay no configurado, y se
    // reenvían al agente solo los candidatos permitidos con la IP observada.
    send(
        &mut client_ws,
        &SignalMessage::DirectOffer {
            session_id: session_id.clone(),
            candidates: vec![
                DirectCandidateInfo::host("192.168.1.50:40000"),
                DirectCandidateInfo::srflx("8.8.8.8:40000"),
                DirectCandidateInfo::relay("198.51.100.7:3478"),
            ],
        },
    )
    .await;
    match recv_msg(&mut agent_ws).await {
        SignalMessage::DirectCandidate {
            session_id: sid,
            candidates,
            client_ip,
        } => {
            assert_eq!(sid, session_id);
            assert_eq!(candidates, vec![DirectCandidateInfo::host("192.168.1.50:40000")]);
            assert_eq!(client_ip, "127.0.0.1");
        }
        other => panic!("se esperaba DirectCandidate, llegó {other:?}"),
    }
    // La misma IP observada (loopback en la prueba) también se admite.
    send(
        &mut client_ws,
        &SignalMessage::DirectOffer {
            session_id: session_id.clone(),
            candidates: vec![
                DirectCandidateInfo::srflx("127.0.0.1:41000"),
                DirectCandidateInfo::host("127.0.0.1:41001"),
            ],
        },
    )
    .await;
    match recv_msg(&mut agent_ws).await {
        SignalMessage::DirectCandidate { candidates, .. } => {
            assert_eq!(
                candidates,
                vec![
                    DirectCandidateInfo::srflx("127.0.0.1:41000"),
                    DirectCandidateInfo::host("127.0.0.1:41001"),
                ]
            );
        }
        other => panic!("se esperaba DirectCandidate, llegó {other:?}"),
    }

    // --- Fin de sesión desde el cliente ---
    send(
        &mut client_ws,
        &SignalMessage::EndSession {
            session_id: session_id.clone(),
        },
    )
    .await;
    match recv_msg(&mut agent_ws).await {
        SignalMessage::PeerDisconnected { session_id: sid, .. } => assert_eq!(sid, session_id),
        other => panic!("se esperaba PeerDisconnected, llegó {other:?}"),
    }
}

#[tokio::test]
async fn solicitud_de_sesion_con_firma_invalida_se_rechaza() {
    let addr = start_server().await;
    let (_agent_ws, agent_id, _code) = register_agent(addr).await;
    let client_id = Identity::generate();
    let mut client_ws = connect(addr).await;
    let _ = recv_msg(&mut client_ws).await;
    send(
        &mut client_ws,
        &SignalMessage::SessionRequest {
            request_id: "r1".into(),
            device_id: agent_id.device_id(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            ephemeral_public_key: Ephemeral::generate().public_hex(),
            permissions: Permissions::view_and_control(),
            signature: "00".repeat(64),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    match recv_msg(&mut client_ws).await {
        SignalMessage::SessionRejected { reason, .. } => assert_eq!(reason, "solicitud_no_valida"),
        other => panic!("se esperaba SessionRejected, llegó {other:?}"),
    }
}

/// La app no pide el número de equipo: con `device_id` vacío el servidor
/// resuelve el agente por el código activo. Un código incorrecto se rechaza.
#[tokio::test]
async fn emparejamiento_por_codigo_sin_numero_de_equipo() {
    let addr = start_server().await;
    let (mut agent_ws, agent_id, code) = register_agent(addr).await;
    let client_id = Identity::generate();

    // Código incorrecto con device_id vacío: pairing_failed.
    let mut malo = connect(addr).await;
    let _ = recv_msg(&mut malo).await;
    send(
        &mut malo,
        &SignalMessage::PairRequest {
            device_id: String::new(),
            code: "000000".into(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    match recv_msg(&mut malo).await {
        SignalMessage::Error { code, .. } => assert_eq!(code, "pairing_failed"),
        other => panic!("se esperaba Error pairing_failed, llegó {other:?}"),
    }

    // Código correcto con device_id vacío: el agente recibe la solicitud.
    let mut client_ws = connect(addr).await;
    let _ = recv_msg(&mut client_ws).await;
    send(
        &mut client_ws,
        &SignalMessage::PairRequest {
            device_id: String::new(),
            code,
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente app".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let request_id = match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingRequest {
            request_id,
            client_name,
            ..
        } => {
            assert_eq!(client_name, "Cliente app");
            request_id
        }
        other => panic!("se esperaba PairingRequest, llegó {other:?}"),
    };
    send(
        &mut agent_ws,
        &SignalMessage::PairResponse {
            request_id,
            accept: true,
        },
    )
    .await;
    match recv_msg(&mut client_ws).await {
        SignalMessage::PairOutcome {
            accepted,
            device_id,
            agent_public_key,
            ..
        } => {
            assert!(accepted);
            assert_eq!(device_id, agent_id.device_id());
            assert_eq!(agent_public_key, agent_id.public_key_hex());
        }
        other => panic!("se esperaba PairOutcome, llegó {other:?}"),
    }
    match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingCompleted { client_name, .. } => {
            assert_eq!(client_name, "Cliente app")
        }
        other => panic!("se esperaba PairingCompleted, llegó {other:?}"),
    }
}

#[tokio::test]
async fn rafagas_de_mensajes_son_limitadas() {
    let addr = start_server().await;
    let mut ws = connect(addr).await;
    let _ = recv_msg(&mut ws).await;
    for _ in 0..120 {
        send(&mut ws, &SignalMessage::CreatePairingCode).await;
    }
    let mut limited = 0;
    for _ in 0..120 {
        match recv_msg(&mut ws).await {
            SignalMessage::Error { code, .. } if code == "rate_limited" => limited += 1,
            SignalMessage::Error { .. } => {}
            other => panic!("respuesta inesperada: {other:?}"),
        }
    }
    assert!(limited >= 60, "se esperaban al menos 60 respuestas limitadas, hubo {limited}");
}

#[tokio::test]
async fn agente_no_puede_conceder_mas_de_lo_pedido() {
    let addr = start_server().await;
    let (mut agent_ws, agent_id, code) = register_agent(addr).await;
    let client_id = Identity::generate();
    let mut client_ws = connect(addr).await;
    let _ = recv_msg(&mut client_ws).await;
    send(
        &mut client_ws,
        &SignalMessage::PairRequest {
            device_id: agent_id.device_id(),
            code,
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let request_id = match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingRequest { request_id, .. } => request_id,
        other => panic!("se esperaba PairingRequest, llegó {other:?}"),
    };
    send(
        &mut agent_ws,
        &SignalMessage::PairResponse {
            request_id,
            accept: true,
        },
    )
    .await;
    let _ = recv_msg(&mut client_ws).await;
    let _ = recv_msg(&mut agent_ws).await;

    // El cliente pide solo "ver".
    let eph = Ephemeral::generate().public_hex();
    let rid = rd_crypto::random_hex(8);
    let requested = Permissions::view_only();
    let signature = client_id.sign_hex(&session_request_payload(
        &rid,
        &agent_id.device_id(),
        &client_id.public_key_hex(),
        &eph,
        requested,
    ));
    send(
        &mut client_ws,
        &SignalMessage::SessionRequest {
            request_id: rid,
            device_id: agent_id.device_id(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            ephemeral_public_key: eph.clone(),
            permissions: requested,
            signature,
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let (session_id, token) = match recv_msg(&mut agent_ws).await {
        SignalMessage::SessionIncoming {
            session_id, token, ..
        } => (session_id, token),
        other => panic!("se esperaba SessionIncoming, llegó {other:?}"),
    };

    // Un agente (o atacante con acceso al agente) intenta conceder control.
    let agent_eph = Ephemeral::generate().public_hex();
    let escalated = Permissions::view_and_control();
    let sig = agent_id.sign_hex(&session_ready_payload(&session_id, &token, &eph, &agent_eph, escalated));
    send(
        &mut agent_ws,
        &SignalMessage::SessionResponse {
            session_id,
            accept: true,
            agent_ephemeral_public_key: Some(agent_eph),
            granted: escalated,
            signature: Some(sig),
            reason: None,
        },
    )
    .await;
    match recv_msg(&mut client_ws).await {
        SignalMessage::SessionRejected { reason, .. } => assert_eq!(reason, "permisos_no_validos"),
        other => panic!("se esperaba SessionRejected, llegó {other:?}"),
    }
}

#[tokio::test]
async fn version_incompatible_se_rechaza_en_todos_los_handshakes() {
    let addr = start_server().await;
    let (mut agent_ws, agent_id, code) = register_agent(addr).await;
    let old_version = PROTOCOL_VERSION - 1;

    // --- Registro con versión anterior ---
    let old_agent = Identity::generate();
    let mut old_ws = connect(addr).await;
    let challenge = match recv_msg(&mut old_ws).await {
        SignalMessage::Hello {
            challenge,
            protocol_version,
        } => {
            assert_eq!(protocol_version, PROTOCOL_VERSION, "Hello debe declarar la versión");
            assert!(!challenge.is_empty());
            challenge
        }
        other => panic!("se esperaba Hello, llegó {other:?}"),
    };
    send(
        &mut old_ws,
        &SignalMessage::RegisterDevice {
            device_id: old_agent.device_id(),
            name: "agente antiguo".into(),
            public_key: old_agent.public_key_hex(),
            signature: old_agent.sign_hex(&register_payload(&challenge)),
            protocol_version: old_version,
        },
    )
    .await;
    match recv_msg(&mut old_ws).await {
        SignalMessage::Error { code, message } => {
            assert_eq!(code, "version_incompatible");
            assert!(message.contains("incompatible"), "mensaje poco claro: {message}");
        }
        other => panic!("se esperaba Error version_incompatible, llegó {other:?}"),
    }
    // No ha quedado registrado: emparejar contra su ID responde agente desconectado.
    let mut probe = connect(addr).await;
    let _ = recv_msg(&mut probe).await;
    send(
        &mut probe,
        &SignalMessage::PairRequest {
            device_id: old_agent.device_id(),
            code: "000000".into(),
            client_public_key: Identity::generate().public_key_hex(),
            client_name: "sonda".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    match recv_msg(&mut probe).await {
        SignalMessage::Error { code, .. } => assert_eq!(code, "agent_offline"),
        other => panic!("se esperaba Error agent_offline, llegó {other:?}"),
    }

    // --- Emparejamiento con versión anterior ---
    let client_id = Identity::generate();
    let mut client_ws = connect(addr).await;
    let _ = recv_msg(&mut client_ws).await;
    send(
        &mut client_ws,
        &SignalMessage::PairRequest {
            device_id: agent_id.device_id(),
            code: code.clone(),
            client_public_key: client_id.public_key_hex(),
            client_name: "cliente antiguo".into(),
            protocol_version: old_version,
        },
    )
    .await;
    match recv_msg(&mut client_ws).await {
        SignalMessage::Error { code, .. } => assert_eq!(code, "version_incompatible"),
        other => panic!("se esperaba Error version_incompatible, llegó {other:?}"),
    }
    // El agente no recibió nada de ese intento: el siguiente mensaje es ya la
    // solicitud legítima con la misma versión.
    send(
        &mut client_ws,
        &SignalMessage::PairRequest {
            device_id: agent_id.device_id(),
            code,
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let pair_request_id = match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingRequest { request_id, .. } => request_id,
        other => panic!("se esperaba PairingRequest, llegó {other:?}"),
    };
    send(
        &mut agent_ws,
        &SignalMessage::PairResponse {
            request_id: pair_request_id,
            accept: true,
        },
    )
    .await;
    assert!(matches!(
        recv_msg(&mut client_ws).await,
        SignalMessage::PairOutcome { accepted: true, .. }
    ));
    assert!(matches!(
        recv_msg(&mut agent_ws).await,
        SignalMessage::PairingCompleted { .. }
    ));

    // --- Solicitud de sesión con versión anterior ---
    let eph_pub = Ephemeral::generate().public_hex();
    let rid = rd_crypto::random_hex(8);
    let requested = Permissions::view_only();
    let signature = client_id.sign_hex(&session_request_payload(
        &rid,
        &agent_id.device_id(),
        &client_id.public_key_hex(),
        &eph_pub,
        requested,
    ));
    send(
        &mut client_ws,
        &SignalMessage::SessionRequest {
            request_id: rid.clone(),
            device_id: agent_id.device_id(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            ephemeral_public_key: eph_pub.clone(),
            permissions: requested,
            signature: signature.clone(),
            protocol_version: old_version,
        },
    )
    .await;
    match recv_msg(&mut client_ws).await {
        SignalMessage::Error { code, .. } => assert_eq!(code, "version_incompatible"),
        other => panic!("se esperaba Error version_incompatible, llegó {other:?}"),
    }
    // El agente solo ve la solicitud válida posterior, no la rechazada.
    send(
        &mut client_ws,
        &SignalMessage::SessionRequest {
            request_id: rid.clone(),
            device_id: agent_id.device_id(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente".into(),
            ephemeral_public_key: eph_pub,
            permissions: requested,
            signature,
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    match recv_msg(&mut agent_ws).await {
        SignalMessage::SessionIncoming { request_id, .. } => assert_eq!(request_id, rid),
        other => panic!("se esperaba SessionIncoming, llegó {other:?}"),
    }
}

#[tokio::test]
async fn cliente_desconecta_durante_emparejamiento_no_deja_estado_ni_panico() {
    let addr = start_server().await;
    let (mut agent_ws, agent_id, code) = register_agent(addr).await;
    let client_id = Identity::generate();
    let mut client_ws = connect(addr).await;
    let _ = recv_msg(&mut client_ws).await;
    send(
        &mut client_ws,
        &SignalMessage::PairRequest {
            device_id: agent_id.device_id(),
            code,
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente fugaz".into(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let request_id = match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingRequest { request_id, .. } => request_id,
        other => panic!("se esperaba PairingRequest, llegó {other:?}"),
    };

    // El cliente desaparece mientras el host decide.
    drop(client_ws);
    match recv_msg(&mut agent_ws).await {
        SignalMessage::Error { code, .. } => assert_eq!(code, "pairing_cancelled"),
        other => panic!("se esperaba Error pairing_cancelled, llegó {other:?}"),
    }
    // La respuesta tardía del agente a una solicitud cancelada se ignora sin pánico.
    send(
        &mut agent_ws,
        &SignalMessage::PairResponse {
            request_id,
            accept: true,
        },
    )
    .await;

    // El servidor sigue sano: el agente puede generar otro código.
    send(&mut agent_ws, &SignalMessage::CreatePairingCode).await;
    match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingCode { code, .. } => assert_eq!(code.len(), 6),
        other => panic!("se esperaba PairingCode, llegó {other:?}"),
    }
}

#[tokio::test]
async fn persistencia_sqlite_sobrevive_al_reinicio_y_exige_emparejamiento() {
    let dir = std::env::temp_dir().join(format!("rd-flow-store-{}", rd_crypto::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("state.db");
    let audit_path = dir.join("audit.jsonl");

    let start = |store: Arc<ServerStore>, audit: Arc<AuditLog>| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = rd_server::AppState::with_audit(audit).with_store(store);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, rd_server::app_with_state(state)).await;
        });
        (addr, handle)
    };

    let agent_id = Identity::generate();
    let client_id = Identity::generate();
    let unpaired_id = Identity::generate();

    // --- Primera ejecución: emparejar y comprobar que se persiste ---
    let store1 = Arc::new(ServerStore::open(&db_path).unwrap());
    let audit1 = Arc::new(AuditLog::open(&audit_path).unwrap());
    let (addr1, server1) = start(store1.clone(), audit1).await;
    let (mut agent_ws, code) = register_agent_with(addr1, &agent_id).await;
    let mut client_ws = connect(addr1).await;
    let _ = recv_msg(&mut client_ws).await;
    pair_client(&mut agent_ws, &mut client_ws, &agent_id.device_id(), code, &client_id).await;
    assert!(store1.is_paired(&agent_id.device_id(), &client_id.public_key_hex()));
    assert!(!store1.is_paired(&agent_id.device_id(), &unpaired_id.public_key_hex()));
    drop(client_ws);
    drop(agent_ws);
    tokio::time::sleep(Duration::from_millis(50)).await;
    server1.abort();
    let _ = server1.await;

    // --- Reinicio: reabrir SQLite y auditoría, y volver a arrancar el servidor ---
    let store2 = Arc::new(ServerStore::open(&db_path).unwrap());
    let audit2 = Arc::new(AuditLog::open(&audit_path).unwrap());
    let pairings = store2.list_pairings().unwrap();
    assert_eq!(pairings.len(), 1);
    assert_eq!(pairings[0].agent_device_id, agent_id.device_id());
    assert_eq!(pairings[0].client_public_key, client_id.public_key_hex());
    let audit_rows = store2.audit_records().unwrap();
    assert!(
        audit_rows.iter().any(|r| r.kind == "pair_accepted"),
        "la auditoría SQLite debe conservar pair_accepted tras reiniciar"
    );
    let report = rd_audit::verify(&audit_path).unwrap();
    assert_eq!(report.entries, audit_rows.len() as u64);
    assert!(report.entries >= 3);

    let (addr2, server2) = start(store2.clone(), audit2).await;
    let (mut agent2, _code2) = register_agent_with(addr2, &agent_id).await;

    // Cliente no emparejado: el servidor con store lo rechaza explícitamente.
    let mut stranger = connect(addr2).await;
    let _ = recv_msg(&mut stranger).await;
    send(
        &mut stranger,
        &signed_session_request(&agent_id.device_id(), &unpaired_id, Permissions::view_only()),
    )
    .await;
    match recv_msg(&mut stranger).await {
        SignalMessage::SessionRejected { reason, .. } => assert_eq!(reason, "no_autorizado"),
        other => panic!("se esperaba SessionRejected no_autorizado, llegó {other:?}"),
    }

    // Cliente emparejado antes del reinicio: la sesión se admite y llega al agente.
    let mut paired = connect(addr2).await;
    let _ = recv_msg(&mut paired).await;
    send(
        &mut paired,
        &signed_session_request(&agent_id.device_id(), &client_id, Permissions::view_only()),
    )
    .await;
    match recv_msg(&mut agent2).await {
        SignalMessage::SessionIncoming { device_id, .. } => {
            assert_eq!(device_id, agent_id.device_id());
        }
        other => panic!("se esperaba SessionIncoming, llegó {other:?}"),
    }
    assert!(
        store2.audit_count().unwrap()
            > audit_rows.len() as u64,
        "las decisiones nuevas deben seguir replicándose en SQLite"
    );

    drop(stranger);
    drop(paired);
    drop(agent2);
    server2.abort();
    let _ = server2.await;
    drop(store2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn heartbeat_cierra_conexion_medio_abierta_y_mantiene_la_activa() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = rd_server::AppState::new()
        .with_heartbeat(Duration::from_millis(40), Duration::from_millis(120));
    tokio::spawn(async move {
        let _ = axum::serve(listener, rd_server::app_with_state(state)).await;
    });

    // Conexión medio abierta: recibe Hello y deja de leer (no contesta Pings).
    let (mut dead, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let _ = recv_msg(&mut dead).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    let closed = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            match dead.next().await {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(closed, "el servidor debe cerrar una conexión medio abierta sin Pong");

    // Conexión viva: lee y contesta a los Pings; el heartbeat no la cierra.
    let (mut alive, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let _ = recv_msg(&mut alive).await;
    let start = std::time::Instant::now();
    let mut closed_alive = false;
    while start.elapsed() < Duration::from_millis(400) {
        match tokio::time::timeout(Duration::from_millis(30), alive.next()).await {
            Ok(Some(Ok(Message::Ping(payload)))) => {
                let _ = alive.send(Message::Pong(payload)).await;
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {
                closed_alive = true;
                break;
            }
            _ => {}
        }
    }
    assert!(!closed_alive, "una conexión activa que responde no debe cerrarse");
}

#[tokio::test]
async fn cliente_desconecta_antes_de_aceptar_la_sesion() {
    let addr = start_server().await;
    let (mut agent_ws, agent_id, _code) = register_agent(addr).await;
    let client_id = Identity::generate();
    let mut client_ws = connect(addr).await;
    let _ = recv_msg(&mut client_ws).await;
    let eph_pub = Ephemeral::generate().public_hex();
    let rid = rd_crypto::random_hex(8);
    let requested = Permissions::view_and_control();
    let signature = client_id.sign_hex(&session_request_payload(
        &rid,
        &agent_id.device_id(),
        &client_id.public_key_hex(),
        &eph_pub,
        requested,
    ));
    send(
        &mut client_ws,
        &SignalMessage::SessionRequest {
            request_id: rid,
            device_id: agent_id.device_id(),
            client_public_key: client_id.public_key_hex(),
            client_name: "Cliente fugaz".into(),
            ephemeral_public_key: eph_pub.clone(),
            permissions: requested,
            signature,
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    let (session_id, token, client_eph) = match recv_msg(&mut agent_ws).await {
        SignalMessage::SessionIncoming {
            session_id,
            token,
            ephemeral_public_key,
            ..
        } => (session_id, token, ephemeral_public_key),
        other => panic!("se esperaba SessionIncoming, llegó {other:?}"),
    };
    assert_eq!(client_eph, eph_pub);

    // El cliente se va antes de que el host acepte.
    drop(client_ws);

    // El agente responde tarde a una sesión que ya no existe: se ignora sin pánico.
    let agent_eph = Ephemeral::generate();
    let agent_eph_pub = agent_eph.public_hex();
    let granted = Permissions::view_only();
    let sig = agent_id.sign_hex(&session_ready_payload(
        &session_id,
        &token,
        &client_eph,
        &agent_eph_pub,
        granted,
    ));
    send(
        &mut agent_ws,
        &SignalMessage::SessionResponse {
            session_id,
            accept: true,
            agent_ephemeral_public_key: Some(agent_eph_pub),
            granted,
            signature: Some(sig),
            reason: None,
        },
    )
    .await;

    // El servidor sigue sano y el agente registrado: la siguiente respuesta es del
    // nuevo CreatePairingCode (si la respuesta tardía hubiera generado algo, llegaría antes).
    send(&mut agent_ws, &SignalMessage::CreatePairingCode).await;
    match recv_msg(&mut agent_ws).await {
        SignalMessage::PairingCode { code, .. } => assert_eq!(code.len(), 6),
        other => panic!("se esperaba PairingCode, llegó {other:?}"),
    }
}

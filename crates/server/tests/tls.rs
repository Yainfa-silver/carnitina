//! Prueba de extremo a extremo de TLS: wss con certificado de confianza,
//! y rechazo de certificados no confiables y de ws:// sin modo de desarrollo.

use futures_util::StreamExt;
use rcgen::{CertificateParams, KeyPair, SanType};
use rd_net::NetError;
use rd_proto::SignalMessage;
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn wss_acepta_certificado_de_confianza_y_rechaza_el_resto() {
    let dir = std::env::temp_dir().join(format!("rd-tls-{}", rd_crypto::random_hex(4)));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");

    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params
        .subject_alt_names
        .push(SanType::IpAddress([127, 0, 0, 1].into()));
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();

    let acceptor = rd_server::tls::acceptor(&cert_path, &key_path).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(rd_server::tls::serve(listener, acceptor, rd_server::app()));

    let url = format!("wss://localhost:{port}/ws");
    let ca = cert_path.to_str().unwrap();
    let mut ws = rd_net::connect_with_ca(&url, Some(ca))
        .await
        .expect("la conexión wss con CA de confianza debe funcionar");
    match ws.next().await.unwrap().unwrap() {
        Message::Text(text) => {
            let msg: SignalMessage = serde_json::from_str(&text).unwrap();
            assert!(matches!(msg, SignalMessage::Hello { .. }));
        }
        other => panic!("se esperaba Hello, llegó {other:?}"),
    }

    // Sin CA de confianza el certificado autofirmado debe rechazarse.
    assert!(rd_net::connect_with_ca(&url, None).await.is_err());

    // ws:// sin RD_INSECURE_DEV debe rechazarse antes de conectar.
    let plain = format!("ws://127.0.0.1:{port}/ws");
    assert!(matches!(
        rd_net::connect_with_ca(&plain, None).await,
        Err(NetError::InsecureNotAllowed)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

//! Servidor HTTPS/WSS: TLS 1.3 obligatorio, handshake con límite de tiempo y
//! `TCP_NODELAY` para minimizar la latencia de los eventos de entrada.

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use axum::{extract::connect_info::ConnectInfo, Router};
use hyper::{body::Incoming, Request};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ServerConfig,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum TlsSetupError {
    #[error("no se pudo leer el certificado o la clave: {0}")]
    Read(String),
    #[error("configuración TLS no válida: {0}")]
    Config(String),
}

/// Carga certificado y clave PEM y construye el aceptor TLS 1.3.
pub fn acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, TlsSetupError> {
    let certs = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| TlsSetupError::Read(format!("{}: {e}", cert_path.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsSetupError::Read(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsSetupError::Read("el fichero de certificado está vacío".into()));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| TlsSetupError::Read(format!("{}: {e}", key_path.display())))?;

    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsSetupError::Config(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TlsSetupError::Config(e.to_string()))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Acepta conexiones TLS y sirve la aplicación hasta que `shutdown` termina.
/// Al salir se deja de aceptar y se libera el puerto de escucha.
pub async fn serve_with_shutdown<F>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(conn) => conn,
                    Err(e) => {
                        tracing::warn!("error al aceptar conexión: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let _ = tcp.set_nodelay(true);
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(e)) => {
                            tracing::debug!(%peer, "handshake TLS fallido: {e}");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(%peer, "handshake TLS caducado");
                            return;
                        }
                    };
                    let service = app.map_request(move |mut req: Request<Incoming>| {
                        req.extensions_mut().insert(ConnectInfo::<SocketAddr>(peer));
                        req
                    });
                    let service = TowerToHyperService::new(service);
                    let _ = Builder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(TokioIo::new(tls), service)
                        .await;
                });
            }
        }
    }
}

/// Acepta conexiones TLS y sirve la aplicación indefinidamente.
pub async fn serve(listener: TcpListener, acceptor: TlsAcceptor, app: Router) -> std::io::Result<()> {
    serve_with_shutdown(listener, acceptor, app, std::future::pending()).await
}

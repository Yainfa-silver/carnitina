use std::{net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc};

use rd_audit::AuditLog;
use rd_server::{app_with_state, store::ServerStore, tls, AppState};
use tracing_subscriber::EnvFilter;

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let addr: SocketAddr = match std::env::var("RD_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8443".to_string())
        .parse()
    {
        Ok(addr) => addr,
        Err(_) => {
            eprintln!("RD_BIND debe tener formato ip:puerto");
            return ExitCode::FAILURE;
        }
    };

    let cert = env_path("RD_TLS_CERT");
    let key = env_path("RD_TLS_KEY");
    let insecure_dev = std::env::var("RD_INSECURE_DEV").map(|v| v == "1").unwrap_or(false);

    let acceptor = match (cert, key) {
        (Some(cert), Some(key)) => match tls::acceptor(&cert, &key) {
            Ok(acceptor) => Some(acceptor),
            Err(e) => {
                eprintln!("TLS: {e}");
                return ExitCode::FAILURE;
            }
        },
        (None, None) if insecure_dev => {
            tracing::warn!("RD_INSECURE_DEV=1: el servidor sirve ws:// sin TLS. NO usar en producción.");
            None
        }
        _ => {
            eprintln!(
                "Falta configuración TLS. Define RD_TLS_CERT y RD_TLS_KEY (PEM).\n\
                 Para generar un certificado de desarrollo: cargo run -p rd-server --bin gen_dev_cert\n\
                 Para desarrollo local sin TLS: RD_INSECURE_DEV=1"
            );
            return ExitCode::FAILURE;
        }
    };

    let audit_path = env_path("RD_AUDIT_LOG").unwrap_or_else(|| PathBuf::from("server-audit.jsonl"));
    let audit = match AuditLog::open(&audit_path) {
        Ok(log) => Arc::new(log),
        Err(e) => {
            eprintln!("no se pudo abrir el registro de auditoría {}: {e}", audit_path.display());
            return ExitCode::FAILURE;
        }
    };

    let db_path = env_path("RD_DB_PATH").unwrap_or_else(|| PathBuf::from("server-state.db"));
    let store = match ServerStore::open(&db_path) {
        Ok(store) => Arc::new(store),
        Err(e) => {
            eprintln!("no se pudo abrir la base de datos {}: {e}", db_path.display());
            return ExitCode::FAILURE;
        }
    };

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("no se pudo escuchar en {addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let scheme = if acceptor.is_some() { "wss" } else { "ws" };
    tracing::info!(%addr, %scheme, audit = %audit_path.display(), db = %db_path.display(), "servidor de señalización escuchando");

    let mut relay_ips = Vec::new();
    if let Ok(spec) = std::env::var("RD_TURN_SERVER") {
        if let Some(addr) = rd_net::turn::resolve_server(&spec, 443).await {
            relay_ips.push(addr.ip());
        }
    }
    let router = app_with_state(
        AppState::with_audit(audit)
            .with_store(store)
            .with_relay_ips(relay_ips),
    );
    let result = match acceptor {
        Some(acceptor) => tls::serve(listener, acceptor, router).await,
        None => {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        }
    };
    if let Err(e) = result {
        eprintln!("error del servidor: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

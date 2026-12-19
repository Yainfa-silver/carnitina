use std::{process::ExitCode, sync::Arc};

use rd_agent::config::Config;
use rd_agent::consent::ConsentPolicy;
use rd_agent::store;
use rd_agent::transport::{run_agent, AgentContext};
use rd_audit::AuditLog;
use tracing_subscriber::EnvFilter;

fn build_policy() -> Arc<dyn ConsentPolicy> {
    // Atajo de desarrollo: solo compilado en depuración y solo con la variable explícita.
    #[cfg(all(windows, debug_assertions))]
    if std::env::var("RD_DEV_AUTO_CONSENT").map(|v| v == "1").unwrap_or(false) {
        eprintln!("AVISO: consentimiento automático activado (solo para pruebas)");
        return Arc::new(rd_agent::consent::AutoApproveForTests);
    }
    #[cfg(windows)]
    {
        Arc::new(rd_agent::consent::DialogConsent)
    }
    #[cfg(not(windows))]
    {
        Arc::new(rd_agent::consent::DenyAll)
    }
}

/// Comandos de administración: `clients`, `revoke <prefijo|all>`, `audit-verify`, `identity`.
fn admin_command(args: &[String], dir: &std::path::Path) -> Option<ExitCode> {
    let cmd = args.first()?.as_str();
    let code = match cmd {
        "clients" => match store::load_paired(dir) {
            Ok(clients) if clients.is_empty() => {
                println!("No hay equipos con acceso a este ordenador.");
                ExitCode::SUCCESS
            }
            Ok(clients) => {
                for c in clients {
                    println!("{}  {}  (con acceso desde: {})", &c.client_public_key[..16.min(c.client_public_key.len())], c.client_name, c.paired_at_unix);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        "revoke" => {
            let Some(prefix) = args.get(1) else {
                eprintln!("uso: rd-agent revoke <prefijo-de-clave|all>");
                return Some(ExitCode::FAILURE);
            };
            match store::revoke(dir, prefix) {
                Ok(0) => {
                    println!("Ningún equipo coincide con «{prefix}».");
                    ExitCode::FAILURE
                }
                Ok(n) => {
                    println!("{n} equipo(s) ya no tienen acceso. No podrán conectarse.");
                    if let Ok(log) = AuditLog::open(dir.join("audit.jsonl")) {
                        let _ = log.append("clients_revoked", serde_json::json!({ "count": n, "prefix": prefix }));
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "audit-verify" => match rd_audit::verify(&dir.join("audit.jsonl")) {
            Ok(report) => {
                println!("Cadena íntegra: {} registros. Último hash: {}", report.entries, report.last_hash);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ALERTA: {e}");
                ExitCode::FAILURE
            }
        },
        "identity" => match store::load_or_create_identity(dir) {
            Ok(id) => {
                println!("{}", id.device_id());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("comando desconocido: {cmd}\nComandos: clients | revoke <prefijo|all> | audit-verify | identity");
            ExitCode::FAILURE
        }
    };
    Some(code)
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_writer(std::io::stderr)
        .init();

    let dir = store::data_dir();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("service") => {
            return match rd_agent::service::run_as_service() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("servicio: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Some("session-helper") => {}
        _ => {
            if let Some(code) = admin_command(&args, &dir) {
                return code;
            }
        }
    }

    let config = Config::from_env();
    let identity = match store::load_or_create_identity(&dir) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("no se pudo cargar la identidad del agente: {e}");
            return ExitCode::FAILURE;
        }
    };
    let audit = match AuditLog::open(dir.join("audit.jsonl")) {
        Ok(log) => Arc::new(log),
        Err(e) => {
            eprintln!("no se pudo abrir el registro de auditoría: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("==========================================================");
    println!(" Escritorio remoto: este equipo");
    println!(" Número de este equipo : {}", identity.device_id());
    println!(" Servidor              : {}", config.server_url);
    println!(" Terminar ahora        : botón de la barra roja o Ctrl+Alt+F12");
    println!("==========================================================");
    println!("Conectando con el servidor...");

    let _ = audit.append("agent_started", serde_json::json!({ "device_id": identity.device_id(), "version": env!("CARGO_PKG_VERSION") }));

    run_agent(AgentContext {
        config,
        identity,
        policy: build_policy(),
        data_dir: dir,
        audit,
        eventos: None,
        parada: None,
    })
    .await;
    ExitCode::SUCCESS
}

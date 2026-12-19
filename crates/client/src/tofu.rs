//! Confianza TLS al primer uso (TOFU) para la conexión directa por IP.
//!
//! La huella SHA-256 del certificado del host se guarda en el directorio de
//! datos del cliente (`known_hosts.json`) asociada a `ip:puerto`. Una huella
//! nueva exige confirmación explícita; una huella distinta de la guardada
//! bloquea la conexión hasta que el usuario la acepte de nuevo.

use std::path::Path;

use crate::store;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MotivoConfirmacion {
    PrimeraVez,
    Cambiada { anterior: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionHuella {
    /// La huella coincide con la guardada; se puede conectar sin preguntar.
    Aceptada { huella: String },
    /// Hay que mostrar la huella y esperar confirmación explícita antes de
    /// guardar nada ni abrir la conexión de aplicación.
    RequiereConfirmacion {
        huella: String,
        motivo: MotivoConfirmacion,
    },
}

/// Decide qué hacer con la huella observada al consultar el TLS del host.
pub fn evaluar(data_dir: &Path, host: &str, observada: &str) -> Result<DecisionHuella, String> {
    let observada = rd_net::normalize_fingerprint(observada)
        .ok_or_else(|| "la huella del servidor no es SHA-256 válida".to_string())?;
    match store::pin_for(data_dir, host) {
        None => Ok(DecisionHuella::RequiereConfirmacion {
            huella: observada,
            motivo: MotivoConfirmacion::PrimeraVez,
        }),
        Some(guardada) if guardada == observada => Ok(DecisionHuella::Aceptada { huella: observada }),
        Some(guardada) => Ok(DecisionHuella::RequiereConfirmacion {
            huella: observada,
            motivo: MotivoConfirmacion::Cambiada { anterior: guardada },
        }),
    }
}

/// Guarda la huella confirmada por el usuario para `host`.
pub fn confirmar(data_dir: &Path, host: &str, huella: &str) -> Result<(), String> {
    let huella = rd_net::normalize_fingerprint(huella)
        .ok_or_else(|| "la huella a guardar no es SHA-256 válida".to_string())?;
    store::save_pin(data_dir, host, &huella)
}

/// `true` solo si ya hay una huella guardada idéntica a la observada.
pub fn huella_confiada(data_dir: &Path, host: &str, observada: &str) -> bool {
    match (
        store::pin_for(data_dir, host),
        rd_net::normalize_fingerprint(observada),
    ) {
        (Some(guardada), Some(actual)) => guardada == actual,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn dir_temporal(nombre: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "rd-tofu-{nombre}-{}",
            rd_crypto::random_hex(4)
        ))
    }

    #[test]
    fn primera_conexion_exige_confirmacion_y_no_guarda_sin_ella() {
        let dir = dir_temporal("primera");
        let host = "192.168.1.20:8443";
        let huella = "ab".repeat(32);
        let decision = evaluar(&dir, host, &huella).unwrap();
        assert_eq!(
            decision,
            DecisionHuella::RequiereConfirmacion {
                huella: huella.clone(),
                motivo: MotivoConfirmacion::PrimeraVez,
            }
        );
        assert_eq!(store::pin_for(&dir, host), None);
        assert!(!huella_confiada(&dir, host, &huella));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn conexion_posterior_con_huella_igual_se_permite_sin_preguntar() {
        let dir = dir_temporal("igual");
        let host = "192.168.1.20:8443";
        let huella = "cd".repeat(32);
        confirmar(&dir, host, &huella).unwrap();
        assert!(huella_confiada(&dir, host, &huella));
        assert_eq!(
            evaluar(&dir, host, &huella).unwrap(),
            DecisionHuella::Aceptada {
                huella: huella.clone()
            }
        );
        // Puede escribirse con dos puntos y mayúsculas: se normaliza.
        let legible = rd_net::fingerprint_display(&huella);
        assert_eq!(
            evaluar(&dir, host, &legible).unwrap(),
            DecisionHuella::Aceptada { huella }
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn huella_distinta_bloquea_hasta_confirmacion_explicita() {
        let dir = dir_temporal("cambiada");
        let host = "192.168.1.20:8443";
        let anterior = "11".repeat(32);
        let nueva = "22".repeat(32);
        confirmar(&dir, host, &anterior).unwrap();
        let decision = evaluar(&dir, host, &nueva).unwrap();
        assert_eq!(
            decision,
            DecisionHuella::RequiereConfirmacion {
                huella: nueva.clone(),
                motivo: MotivoConfirmacion::Cambiada {
                    anterior: anterior.clone()
                },
            }
        );
        // Sin confirmación la huella guardada no cambia y la nueva no es confiable.
        assert!(!huella_confiada(&dir, host, &nueva));
        assert_eq!(store::pin_for(&dir, host).as_deref(), Some(anterior.as_str()));
        // Tras confirmación explícita sí se sustituye.
        confirmar(&dir, host, &nueva).unwrap();
        assert!(huella_confiada(&dir, host, &nueva));
        assert!(!huella_confiada(&dir, host, &anterior));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn huella_mal_formada_se_rechaza() {
        let dir = dir_temporal("mala");
        assert!(evaluar(&dir, "h", "no-es-huella").is_err());
        assert!(confirmar(&dir, "h", "1234").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

//! Regla de firewall de Windows para el modo Compartir.
//!
//! El botón «Permitir en el firewall» lanza un PowerShell normal que pide
//! elevación (UAC) y, ya elevado, ejecuta `New-NetFirewallRule` para una regla
//! de entrada TCP del puerto usado y el ejecutable actual, solo en perfiles
//! privados. Nada de esto se ejecuta en pruebas ni al arrancar la app.

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglaFirewall {
    pub nombre: String,
    pub puerto: u16,
    pub programa: PathBuf,
}

impl ReglaFirewall {
    pub fn nueva(puerto: u16, programa: PathBuf) -> Self {
        Self {
            nombre: format!("Escritorio remoto RD (TCP {puerto})"),
            puerto,
            programa,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoFirewall {
    Aplicada,
    Cancelada,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComandoElevacion {
    pub programa: String,
    pub argumentos: Vec<String>,
}

fn ps_cadena(texto: &str) -> String {
    texto.replace('\'', "''")
}

/// Script PowerShell que crea (reemplazando otra igual) la regla de entrada TCP.
pub fn script_regla(regla: &ReglaFirewall) -> String {
    let nombre = ps_cadena(&regla.nombre);
    let programa = ps_cadena(&regla.programa.to_string_lossy());
    format!(
        "$ErrorActionPreference = 'Stop'; \
         Remove-NetFirewallRule -DisplayName '{nombre}' -ErrorAction SilentlyContinue; \
         New-NetFirewallRule -DisplayName '{nombre}' -Direction Inbound -Action Allow \
         -Protocol TCP -LocalPort {puerto} -Program '{programa}' -Profile Private \
         -ErrorAction Stop | Out-Null",
        puerto = regla.puerto
    )
}

/// Script que se ejecuta sin elevar y pide UAC con `Start-Process -Verb RunAs`
/// para lanzar el script de la regla ya elevado (codificado en UTF-16LE/base64).
pub fn script_lanzador(regla: &ReglaFirewall) -> String {
    let interno = ps_cadena(&script_regla(regla));
    format!(
        "$interno = '{interno}'; \
         $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($interno)); \
         try {{ \
           $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs \
             -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand',$encoded) \
             -Wait -PassThru -WindowStyle Hidden; \
           exit $p.ExitCode \
         }} catch {{ \
           Write-Output $_.Exception.Message; \
           exit 1223 \
         }}"
    )
}

fn base64_estandar(bytes: &[u8]) -> String {
    const TABLA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut salida = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for trozo in bytes.chunks(3) {
        let b0 = u32::from(trozo[0]);
        let b1 = trozo.get(1).copied().map(u32::from);
        let b2 = trozo.get(2).copied().map(u32::from);
        let n = (b0 << 16) | (b1.unwrap_or(0) << 8) | b2.unwrap_or(0);
        salida.push(TABLA[((n >> 18) & 63) as usize] as char);
        salida.push(TABLA[((n >> 12) & 63) as usize] as char);
        if b1.is_some() {
            salida.push(TABLA[((n >> 6) & 63) as usize] as char);
        } else {
            salida.push('=');
        }
        if b2.is_some() {
            salida.push(TABLA[(n & 63) as usize] as char);
        } else {
            salida.push('=');
        }
    }
    salida
}

fn base64_utf16le(texto: &str) -> String {
    let mut bytes = Vec::with_capacity(texto.len() * 2);
    for unidad in texto.encode_utf16() {
        bytes.extend_from_slice(&unidad.to_le_bytes());
    }
    base64_estandar(&bytes)
}

/// Argumentos de PowerShell (`-EncodedCommand`) para lanzar el script elevador.
pub fn comando_elevacion(regla: &ReglaFirewall) -> ComandoElevacion {
    ComandoElevacion {
        programa: "powershell.exe".to_string(),
        argumentos: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-EncodedCommand".into(),
            base64_utf16le(&script_lanzador(regla)),
        ],
    }
}

/// Interpreta la salida del lanzador: 0 = regla aplicada, 1223 (cancelado por
/// el usuario en UAC) = cancelada, cualquier otro código = error.
pub fn interpretar_salida(codigo: Option<i32>, salida: &str) -> ResultadoFirewall {
    match codigo {
        Some(0) => ResultadoFirewall::Aplicada,
        Some(1223) => ResultadoFirewall::Cancelada,
        otro => {
            let detalle = salida.trim();
            if otro.is_none() && detalle.is_empty() {
                ResultadoFirewall::Error("el lanzador de PowerShell terminó sin código".into())
            } else {
                ResultadoFirewall::Error(format!(
                    "código {}: {}",
                    otro.map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
                    if detalle.is_empty() { "sin detalle" } else { detalle }
                ))
            }
        }
    }
}

/// Lanza el UAC y espera el resultado. Solo debe llamarse tras pulsar el botón
/// «Permitir en el firewall»; las pruebas no la ejecutan.
pub fn lanzar_regla_firewall(regla: &ReglaFirewall) -> ResultadoFirewall {
    let comando = comando_elevacion(regla);
    match std::process::Command::new(&comando.programa)
        .args(&comando.argumentos)
        .output()
    {
        Ok(salida) => {
            let texto = format!(
                "{}{}",
                String::from_utf8_lossy(&salida.stdout),
                String::from_utf8_lossy(&salida.stderr)
            );
            interpretar_salida(salida.status.code(), &texto)
        }
        Err(e) => ResultadoFirewall::Error(format!("no se pudo lanzar PowerShell: {e}")),
    }
}

/// Instrucciones para crear la regla a mano si el usuario cancela el UAC.
pub fn indicaciones_manuales(regla: &ReglaFirewall) -> String {
    format!(
        "No se creó la regla automáticamente. Para permitir la conexión a mano:\n\
         1) Abre «Windows Defender Firewall con seguridad avanzada» o una PowerShell como administrador.\n\
         2) Ejecuta este comando (permite TCP {} para este programa solo en redes privadas):\n\
         {}",
        regla.puerto,
        script_regla(regla)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regla() -> ReglaFirewall {
        ReglaFirewall::nueva(8443, PathBuf::from(r"C:\Program Files\RD\rd-app.exe"))
    }

    #[test]
    fn la_regla_limita_puerto_programa_y_perfil_privado() {
        let script = script_regla(&regla());
        assert!(script.contains("New-NetFirewallRule"));
        assert!(script.contains("-Direction Inbound"));
        assert!(script.contains("-Action Allow"));
        assert!(script.contains("-Protocol TCP"));
        assert!(script.contains("-LocalPort 8443"));
        assert!(script.contains(r"-Program 'C:\Program Files\RD\rd-app.exe'"));
        assert!(script.contains("-Profile Private"));
        assert!(script.contains("Remove-NetFirewallRule"));
    }

    #[test]
    fn comillas_en_rutas_se_escapan_en_powershell() {
        let r = ReglaFirewall::nueva(9000, PathBuf::from(r"C:\O'Brien\rd-app.exe"));
        let script = script_regla(&r);
        assert!(script.contains(r"C:\O''Brien\rd-app.exe"));
        assert!(!script.contains("O'Brien"));
    }

    fn decodificar_utf16_base64(texto: &str) -> String {
        const ALFABETO: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut valores = Vec::new();
        for c in texto.bytes() {
            if c == b'=' {
                continue;
            }
            let idx = ALFABETO.iter().position(|a| *a == c).unwrap();
            valores.push(idx as u32);
        }
        let mut bytes = Vec::new();
        for trozo in valores.chunks(4) {
            let mut n = 0u32;
            for (i, v) in trozo.iter().enumerate() {
                n |= v << (18 - 6 * i);
            }
            bytes.push(((n >> 16) & 0xff) as u8);
            if trozo.len() > 2 {
                bytes.push(((n >> 8) & 0xff) as u8);
            }
            if trozo.len() > 3 {
                bytes.push((n & 0xff) as u8);
            }
        }
        let mut unidades: Vec<u16> = Vec::new();
        let mut i = 0usize;
        while i + 1 < bytes.len() {
            unidades.push(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
            i += 2;
        }
        String::from_utf16(&unidades).unwrap()
    }

    #[test]
    fn el_comando_pide_uac_y_embebe_el_script_sin_ejecutarlo() {
        let cmd = comando_elevacion(&regla());
        assert_eq!(cmd.programa, "powershell.exe");
        assert!(cmd.argumentos.contains(&"-EncodedCommand".to_string()));
        let encoded = cmd.argumentos.last().unwrap();
        let lanzador = decodificar_utf16_base64(encoded);
        assert!(lanzador.contains("-Verb RunAs"));
        assert!(lanzador.contains("Start-Process"));
        assert!(lanzador.contains("exit 1223"));
        assert!(lanzador.contains("New-NetFirewallRule"));
        assert!(lanzador.contains("-LocalPort 8443"));
        // El PowerShell interior es exactamente el de la regla, con comillas escapadas.
        assert!(lanzador.contains(&ps_cadena(&script_regla(&regla()))));
    }

    #[test]
    fn salida_del_lanzador_distingue_exito_cancelacion_y_error() {
        assert_eq!(interpretar_salida(Some(0), ""), ResultadoFirewall::Aplicada);
        assert_eq!(
            interpretar_salida(Some(1223), "La operación se canceló"),
            ResultadoFirewall::Cancelada
        );
        match interpretar_salida(Some(1), "acceso denegado") {
            ResultadoFirewall::Error(detalle) => {
                assert!(detalle.contains("acceso denegado"));
                assert!(detalle.contains('1'));
            }
            otro => panic!("se esperaba Error, llegó {otro:?}"),
        }
        assert!(matches!(
            interpretar_salida(None, ""),
            ResultadoFirewall::Error(_)
        ));
    }

    #[test]
    fn indicaciones_manuales_traen_el_comando_completo() {
        let texto = indicaciones_manuales(&regla());
        assert!(texto.contains("administrador"));
        assert!(texto.contains("New-NetFirewallRule"));
        assert!(texto.contains("-LocalPort 8443"));
    }
}

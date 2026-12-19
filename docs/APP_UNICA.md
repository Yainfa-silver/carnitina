# Aplicación única `rd-app` — estado por fases

Fecha: 19/12/2026. Plan: `PLAN.md`, `docs/FASE5.md`. Este documento registra el estado real de
las fases F1–F7, los ficheros cambiados, las pruebas que lo verifican y lo que no se pudo
verificar en este equipo. El protocolo sigue en **v11**: no se cambió `PROTOCOL_VERSION` ni los
vectores congelados de `crates/proto`.

## Resumen de arquitectura

- **Un solo binario `rd-app`** (crate `crates/app`, paquete `rd-app`) que enlaza las librerías
  `rd-server`, `rd-agent`, `rd-client`, `rd-net`, etc. Abre una ventana eframe/egui con dos
  acciones: «Compartir este equipo» y «Conectar a otro equipo».
- **Modo Compartir:** un hilo propio (`rd-compartir`) con runtime tokio multi-hilo y dos workers
  arranca el servidor TLS (`rd_server::tls::serve_with_shutdown`) y el agente
  (`rd_agent::transport::run_agent`) dentro del mismo proceso. La interfaz se comunica con ese
  hilo por canales (`std::sync::mpsc` para eventos, `oneshot` para la parada). El agente usa
  `wss://127.0.0.1:<puerto>/ws` y valida el certificado autofirmado por la ruta PEM del
  certificado generado (no necesita `RD_TLS_CA` en el entorno).
- **Certificado y TOFU (D1):** el certificado autofirmado se genera una sola vez en
  `%LOCALAPPDATA%\RemoteDesktop\app\tls\{cert.pem,key.pem}` con SAN para `localhost`,
  `127.0.0.1`, `::1` y las IPs IPv4 locales. El cliente consulta la huella SHA-256 por TLS 1.3
  sin enviar datos de aplicación (`rd_net::probe_fingerprint`), la muestra y exige confirmación
  explícita la primera vez; la guarda en `%LOCALAPPDATA%\RemoteDesktop\client\known_hosts.json`
  (clave `ip:puerto`). Si una conexión posterior presenta otra huella, se bloquea
  (`ErrorConexion::HuellaCambiada`) y solo se sustituye tras aceptación explícita. Las conexiones
  de aplicación usan `rd_net::connect_pinned` (verificador propio que solo acepta la huella
  fijada y valida las firmas TLS 1.3). El camino clásico (raíces públicas + `RD_TLS_CA`) queda
  solo en «Opciones avanzadas» de la pantalla de conexión.
- **Firewall (D2):** botón «Permitir en el firewall» en la pantalla de Compartir. Lanza
  PowerShell sin elevar que hace `Start-Process -Verb RunAs` (UAC) y, ya elevado, ejecuta
  `New-NetFirewallRule` para TCP, el puerto actual, la ruta de `rd-app.exe` y perfil `Private`.
  Si el UAC se cancela o falla, se muestran instrucciones y el comando manual. No se ejecutó en
  este entorno.
- **Consentimiento separado (D4):** `rd_agent::consent::decidir_por_separado` pregunta en
  diálogos Win32 distintos por «Ver tu pantalla», «Controlar tu ratón y teclado» y «Copiar y
  pegar texto» (solo si se pide). Denegar ver deniega toda la solicitud; permitir ver y denegar
  control devuelve `Permissions { view: true, control: false, .. }`, que el agente respeta en
  `PermissionGuard`. Los diálogos siguen ejecutándose en `spawn_blocking`, fuera del hilo de la
  interfaz.
- **Cancelación de `run_agent`:** antes no había forma externa de pararlo (solo el atajo global
  y el cierre de conexión). Se añadió a `AgentContext` `parada: Option<watch::Receiver<bool>>`
  y `eventos: Option<UnboundedSender<AgentEvento>>`; `run_agent` compite la conexión con la
  señal de parada, al activarse cancela la sesión en curso, para el hilo del atajo global
  (`spawn_kill_hotkey_cancelable`, que ahora sondea con `PeekMessageW` y se une con
  `JoinHandle`), y vuelve. La CLI (`rd-agent`) sigue con `parada: None` y comportamiento
  indefinido.
- **Servidor:** `rd_server::tls::serve_with_shutdown` permite cerrar el bucle de aceptación y
  liberar el puerto; `serve` se mantiene como envoltorio. `AppState::with_store` sigue activo:
  el servidor embebido persiste emparejamientos y auditoría en
  `%LOCALAPPDATA%\RemoteDesktop\app\server-state.db` y `server-audit.jsonl`.

## Estado por fases

| Fase | Estado | Ficheros principales | Pruebas que lo verifican | No verificado |
|---|---|---|---|---|
| F1 · Un solo ejecutable | **hecho** | `Cargo.toml`, `Cargo.lock`, `crates/app/{Cargo.toml,src/main.rs,src/lib.rs,src/ui.rs,src/textos.rs,src/salida.rs}`, `crates/client/src/{lib.rs,main.rs}` (cliente convertido en librería + binario) | `cargo build --release -p rd-app`; `cargo test --workspace` (182 pasan, 4 ignoradas); el resto de binarios siguen compilando | Interacción manual con la ventana (no hay prueba de GUI automatizada) |
| F2 · Certificado automático y TOFU | **hecho** | `crates/app/src/{certificado.rs,conexion.rs}`, `crates/net/src/lib.rs`, `crates/net/Cargo.toml` (`sha2`, `hex` ya presentes en el workspace), `crates/client/src/{tofu.rs,store.rs,errores.rs}` | `rd-net`: `primera_consulta_de_huella_y_conexion_fijada`, `huellas_se_normalizan_y_se_muestran_por_pares`. `rd-client`: `tofu::tests::*` (4), `store::tests::huellas_guardadas_por_host`. `rd-app`: `certificado::tests::*` (2), `conexion::tests::tofu_primera_vez_igual_y_huella_cambiada_bloqueada` | Revocación de huellas y protección DPAPI de la clave del certificado (no implementadas) |
| F3 · Botón Compartir | **hecho** | `crates/app/src/{compartir.rs,red_local.rs,ui.rs}`, `crates/agent/src/{transport/mod.rs,config.rs,win.rs,lib.rs,main.rs}`, `crates/server/src/tls.rs` | `rd-app`: `compartir_abre_puerto_y_al_detener_libera_todo`, `si_el_puerto_preferido_esta_ocupado_se_usa_otro_y_se_informa`, `el_puerto_ocupado_se_salta_y_se_elige_otro` | Prueba manual del botón en la ventana; UAC y firewall no se ejecutaron |
| F4 · Conectar por IP | **hecho** (automático por loopback) | `crates/client/src/net.rs` (`emparejar`, `run_session_con`, `SeguridadTls`, `NetEvent::FalloConexion`), `crates/app/src/{conexion.rs,ui.rs}`, `crates/server/src/lib.rs` (resolución por código con `device_id` vacío), `crates/server/tests/flow.rs`, `crates/agent/src/{consent.rs,textos.rs}` | `rd-app`: `cliente_por_loopback_empareja_y_el_host_aprueba_automatico_en_pruebas` (solo `cfg(all(test, windows, debug_assertions))` con `AutoApproveForTests`), `parsea_ip_y_puerto_opcional_y_construye_la_url`, `rechaza_ip_y_puerto_invalidos`, `nombre_visible_se_limpia_y_tiene_valor_por_defecto`. `rd-server`: `emparejamiento_por_codigo_sin_numero_de_equipo`. `rd-agent`: `consent::tests::*` (5) | Conexión entre dos PC reales no ejecutada |
| F5 · Firewall y diagnóstico | **hecho** (código y pruebas unitarias; UAC sin ejecutar) | `crates/app/src/{firewall.rs,ui.rs,textos.rs}`, `crates/client/src/errores.rs` (`clasificar_error`, `MensajeError`) | `rd-client`: `errores::tests::{los_cinco_errores_de_producto_tienen_mensaje_y_accion_distintos, los_errores_de_red_se_clasifican_por_su_causa, codigos_del_servidor_y_rechazos_se_traducen}`. `rd-app`: `firewall::tests::*` (5) | No se lanzó el UAC ni se creó ninguna regla de firewall real |
| F6 · Empaquetado | **hecho** (portable); instalador **preparado sin ejecutar** | `packaging/empaquetar_portable.ps1`, `packaging/README_PORTABLE.txt`, `packaging/rd-app.iss`; salida `target/release/rd-app/rd-app.exe` y `README.txt` | `cargo build --release -p rd-app`; smoke test del exe portable en release: arrancó y siguió en marcha 4 s con `LOCALAPPDATA` redirigido a `target/smoke-localappdata` y sin variables `RD_*`; se cerró con `Kill()` | `ISCC.exe` (Inno Setup) no está instalado: el `.iss` no se compiló. El arranque se probó con `LOCALAPPDATA` temporal para no tocar el perfil real |
| F7 · Pruebas y checklist | **hecho** (automatizadas); checklist manual **pendiente del supervisor** | `docs/APP_UNICA.md`, `docs/PRUEBA_APP_UNICA.md`, `docs/THREAT_MODEL.md`, `README.md`, pruebas en los módulos anteriores | `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo audit`, `cargo deny check` | Falta la prueba manual en dos PC de la misma red (`docs/PRUEBA_APP_UNICA.md`) |

## Cambios de protocolo

- `PROTOCOL_VERSION` sigue en **11**; `crates/proto` no se tocó y los 21 vectores congelados v11
  no cambian. No hay tramas nuevas ni permisos nuevos (`Permissions::supported()` no cambia).
- Única extensión semántica en el servidor: `PairRequest { device_id: "" }` ahora resuelve el
  agente por el único código de emparejamiento activo que coincide (`resolve_agent_by_code`).
  Si no hay coincidencia o hay dos agentes con el mismo código activo, responde
  `pairing_failed`. Se mantienen el límite de 5 intentos por código, 5 intentos/min por IP y la
  aprobación explícita del host. El campo `device_id` no cambia de tipo ni de sitio en el JSON,
  por lo que clientes y agentes antiguos siguen siendo compatibles.

## Verificación ejecutada (19/12/2026)

```text
cargo test --workspace
  TOTAL: 182 pasan, 0 fallan, 4 ignoradas
  (bench_conversion_1440p, captura_dxgi_obtiene_fotograma,
   mover_el_cursor_no_anade_fotogramas, agente_real_empareja_y_transmite_video)
cargo clippy --workspace --all-targets -- -D warnings   # sin avisos
cargo audit      # 0 vulnerabilidades; 2 avisos informativos ya conocidos (paste, ttf-parser)
cargo deny check # advisories ok, bans ok, licenses ok, sources ok
cargo build --release -p rd-app  # target/release/rd-app/rd-app.exe (portable, ~15,8 MB)
```

Dependencias: `rd-app` es un miembro nuevo del workspace; sus dependencias directas ya estaban
en `Cargo.lock` (incluidas `eframe`, `rcgen`, `windows 0.58`, `sha2`, `hex`). No se añadieron
crates externos nuevos. `Cargo.lock` solo cambia por el paquete local `rd-app`.

## Lo que no se pudo verificar en este entorno

- Prueba entre dos PC de la misma red (firewall real, UAC real, recepción real de vídeo/entrada
  y cierre limpio en ambos extremos): queda en `docs/PRUEBA_APP_UNICA.md`.
- Los diálogos Win32 de consentimiento separados están compilados y la lógica está cubierta con
  pruebas unitarias; no se abrió un diálogo real en un escritorio interactivo.
- El instalador de Inno Setup no se generó porque `iscc` no está instalado en esta máquina.
- No se ejecutó ninguna regla de firewall ni UAC (prohibido por las reglas de esta tarea).

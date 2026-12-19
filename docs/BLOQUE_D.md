# Bloque D: calidad y verificación (estado real)

Fecha: 19/12/2026. Complementa a [ESTUDIO_Y_PLAN.md](ESTUDIO_Y_PLAN.md). Cubre D.1–D.6.

## Resumen

| Punto | Estado |
|---|---|
| D.1 Fuzzing real | Objetivos `cargo-fuzz` (4) y runner nativo ejecutado en Windows. **Falta** ejecutar 1 h por objetivo con libFuzzer en CI (workflow listo, sin ejecutar aún). |
| D.2 Auditoría de dependencias | `cargo audit` y `cargo deny check` en verde. Vulnerabilidad real encontrada y corregida (actualización de criptografía). |
| D.3 CI mínima | Workflows `ci.yml` y `fuzz-nightly.yml` creados; no ejecutados en GitHub desde este entorno. |
| D.4 Documentación | Conteos recalculados y FASE2/FASE3/FASE4 corregidas (instantáneas históricas + notas de estado). |
| D.5 Revisión de `unsafe` | Permisos acotados, `SAFETY` completo, guarda de puntero nulo en DPAPI y lint obligatorio. |
| D.6 Prueba manual en dos equipos | **Pendiente**: requiere un segundo equipo. Checklist en [PRUEBA_MANUAL.md](PRUEBA_MANUAL.md); en un solo equipo la e2e real (loopback) pasa. |

## D.1 — Fuzzing

### Objetivos (`fuzz/`)

Crate independiente con 4 objetivos `cargo-fuzz` más un runner nativo:

- `channel_frame`: `ChannelFrame::decode` + ida y vuelta de codificación; valida también
  la ida y vuelta JSON de `InputEvent`.
- `signal_message`: `SignalMessage` desde JSON arbitrario + ida y vuelta.
- `h264_decode` (nuevo): parser puro H.264 Annex B que aplica el decodificador
  (`sps_dimensions`, `extract_param_sets`, `nal_types`). Para poder compilarlo en
  Linux/CI fuera de Windows, el parser se movió a `crates/media/src/h264_parse.rs`,
  portable y sin `unsafe`; `h264.rs` lo reutiliza.
- `direct_frame` (nuevo): parser de tramas del canal directo (prefijo de longitud
  u32 big-endian, `rd_net::direct::parse_framed_frame`/`frame_payload_len`) y
  decodificación de la carga como `ChannelFrame`.

Semillas iniciales en `fuzz/src/lib.rs` (incluye un prefijo real de fotograma clave
H.264 generado por el codificador software) y prueba `semillas_pasan_todos_los_objetivos`.

### Ejecución real en este entorno (Windows)

`cargo fuzz` **compila** los 4 objetivos en Windows (`cargo +nightly fuzz build`,
correcto), pero **no puede ejecutarlos**: su README limita la ejecución de libFuzzer a
sistemas Unix y en Windows el binario falla al arrancar (`STATUS_DLL_NOT_FOUND`). Esta
máquina no tiene WSL ni Docker.

Para tener fuzzing real ejecutado aquí se añadió `fuzz/src/bin/native_fuzz.rs`, un
runner de mutación (sin cobertura) con corpus persistido en `fuzz/native-corpus/` y
artefactos de fallo en `fuzz/native-artifacts/`:

```powershell
cd fuzz
cargo run --release --bin native_fuzz -- channel_frame 120
```

Campaña ejecutada el 19/12/2026: 4 procesos en paralelo, 120 s por objetivo,
`release`, 0 pánicos:

| Objetivo | Ejecuciones | Pánicos | Corpus persistido |
|---|---:|---:|---:|
| `channel_frame` | 360 346 624 | 0 | 256 entradas |
| `signal_message` | 246 412 288 | 0 | 256 entradas |
| `h264_decode` | 297 728 000 | 0 | 256 entradas |
| `direct_frame` | 338 939 904 | 0 | 256 entradas |
| **Total** | **1 243 426 816** | **0** | — |

Limitaciones: (1) es mutación por corrupción sin guiado por cobertura y con 2 min por
objetivo, **no** la hora por objetivo con libFuzzer; (2) el runner nativo no sustituye
al job de CI.

### Lo que falta para cerrar la aceptación

El workflow `.github/workflows/fuzz-nightly.yml` ejecuta en `ubuntu-latest`, en matriz,
`cargo +nightly fuzz run <objetivo> -- -max_total_time=3600` (1 hora por objetivo),
restaura/guarda corpus y sube artefactos. `ci.yml` añade un smoke de 60 s por objetivo
en `pull_request`. **No se han ejecutado en GitHub desde este entorno**; hay que
empujar el repositorio para que corran. Los 4 objetivos compilan en Windows con
`cargo fuzz build`; en Linux deberían compilar igual (ninguna dependencia es exclusiva
de Windows), pero no se ha verificado una compilación Linux en esta máquina.

## D.2 — Auditoría de dependencias

### Vulnerabilidad encontrada y corregida

`cargo audit` inicial: **RUSTSEC-2026-0620** en `curve25519-dalek 4.1.3` (bug de
multiplicación escalar en el backend AVX-512; corregido en ≥ 5.1.0), arrastrado por
`ed25519-dalek 2.2.0` y `x25519-dalek 2.0.1`.

Corrección aplicada en `crates/crypto`:

- `ed25519-dalek` 2 → **3.0.0** y `x25519-dalek` 2 → **3.0.0** (`curve25519-dalek`
  queda en **5.1.0**).
- `rand 0.8` (solo se usaba para `OsRng`) se sustituye por **`getrandom` 0.4**
  (`fill`/`u32`): `Identity::generate` deriva la semilla de 32 bytes y usa
  `SigningKey::from_bytes`; `Ephemeral::generate` usa `StaticSecret::from(bytes)` de un
  solo uso; `random_hex`/`random_code` usan `getrandom` directamente.
- Los 17 tests de `rd-crypto` siguen pasando (firmas, X25519/HKDF, canal, DPAPI,
  almacén, releases).

Estado final:

- `cargo audit`: **exit 0**, 0 vulnerabilidades, 2 avisos de crates sin mantenimiento
  (permitidos):
  - `RUSTSEC-2024-0436` `paste 1.0.15`: solo aparece como dependencia de `metal`
    (backend de macOS; no se compila en Windows ni Linux).
  - `RUSTSEC-2026-0192` `ttf-parser 0.25.1`: vía `ab_glyph`/`epaint` (egui 0.29); el
    cliente solo parsea las fuentes incluidas en el propio binario. No hay versión
    corregida disponible.
- `cargo deny check` (con `deny.toml`): **`advisories ok, bans ok, licenses ok,
  sources ok`**. Configuración: solo registro de crates.io, sin git; `wildcards = "deny"`
  con `allow-wildcard-paths = true` para los crates internos referenciados por ruta;
  `multiple-versions = "warn"`; licencias permisivas habituales más `OFL-1.1` y
  `LicenseRef-UFL-1.0` (fuentes de `epaint_default_fonts`); crates privados del
  workspace ignorados en la comprobación de licencias.
- Avisos residuales de `cargo deny` (no fallo): duplicados de versiones (varios
  crates presentes en Windows y Linux del grafo, p. ej. `windows-sys`, `syn`) y
  licencias de la lista permitida que no se usan.

## D.3 — CI

`.github/workflows/ci.yml`:

- `test-linux` (`ubuntu-latest`): `cargo test --workspace` (ignora las 4 de escritorio),
  `cargo clippy --workspace --all-targets -- -D warnings`, test del harness de fuzzing.
  Instala dependencias gráficas de eframe.
- `test-windows` (`windows-latest`): clippy (`-D warnings`) y tests del workspace
  (compila los módulos Windows: DXGI, Media Foundation, Win32). Las pruebas `#[ignore]`
  con escritorio real no se ejecutan en un runner sin sesión gráfica; quedan en la
  checklist manual.
- `supply-chain`: `cargo audit` + `cargo deny check`.
- `fuzz-smoke`: 60 s de libFuzzer por objetivo en `pull_request`/manual, con caché de
  corpus y subida de artefactos.

`.github/workflows/fuzz-nightly.yml`: diario (03:17 UTC) o manual; 1 hora de libFuzzer
por objetivo (matriz de 4), corpus cacheado y artefactos subidos.

**No ejecutados en GitHub desde aquí.** La sintaxis de ambos YAML se validó con
PyYAML (`yaml.safe_load`) tras corregir una línea con `: ` sin comillas; no se ha
lanzado ningún run real.

## D.4 — Documentación corregida

Recuento real tras Bloques A–D (`cargo test --workspace`, 19/12/2026):
**105 pruebas pasan y 4 están ignoradas** (requieren escritorio o son benchmark
manual):

| Crate / suite | Pasan | Ignoradas |
|---|---:|---:|
| `rd-agent` unitarias | 32 | 3 (captura DXGI, cursor, benchmark de conversión) |
| `rd-agent` e2e | 0 | 1 (escritorio real) |
| `rd-audit` | 5 | 0 |
| `rd-client` | 6 | 0 |
| `rd-crypto` | 17 | 0 |
| `rd-media` | 5 | 0 |
| `rd-net` | 8 | 0 |
| `rd-proto` | 15 | 0 |
| `rd-server` unitarias | 6 | 0 |
| `rd-server` integración (`flow`) | 10 | 0 |
| `rd-server` TLS | 1 | 0 |
| **Total workspace** | **105** | **4** |

Además, `fuzz/` (crate aparte) tiene 1 prueba de harness que pasa.
`cargo clippy --workspace --all-targets -- -D warnings`: sin avisos.

Correcciones aplicadas en documentos anteriores:

- `FASE2.md`: aviso de instantánea histórica (protocolo actual v7, no v2), recuento de
  pruebas actualizado y estado del fuzzing/auditoría actualizado.
- `FASE3.md`: ya no dice que el listener escuche en `0.0.0.0:0` (ahora `bind_on(ip)`),
  refleja la validación de candidatos y el cierre coordinado (Bloque C), protocolo
  actual v7, y separa fuzzing (hecho localmente + CI) de auditoría externa (pendiente).
- `FASE4.md`: nota de protocolo/estado actual, dirty rects y petición de fotograma
  clave marcados como resueltos en Bloque B, y `rd-media` con 5 pruebas.

## D.5 — Revisión de `unsafe`

- Eliminado `#![allow(unsafe_code)]` de `crates/net/src/direct.rs`: el módulo no tenía
  ningún bloque `unsafe`.
- `crates/crypto/src/dpapi.rs`: permiso a nivel de función (`protect`/`unprotect`), no
  de módulo; añadida guarda para no construir un slice si `pbData` es nulo o `cbData`
  es 0 antes de `from_raw_parts`/`LocalFree`.
- `crates/agent/src/win.rs`: permiso por función (`ask_yes_no`, `spawn_kill_hotkey`,
  `indicator_proc`, `show`, `drop`); comentario `SAFETY` sobre el callback `WNDPROC`.
- `crates/agent/src/input/mod.rs`: eliminado `allow` del módulo `win`; permiso solo en
  `WindowsInjector::inject` y en la prueba que lee la unión `INPUT`, con `SAFETY`.
- `crates/agent/src/capture/dxgi.rs` y `crates/media/src/h264.rs` conservan un
  `#![allow(unsafe_code)]` de módulo **justificado** (muchas llamadas a DXGI/D3D11 y
  Media Foundation/COM); todos los bloques `unsafe` explícitos llevan su comentario
  `SAFETY` (añadidos los 3 de las pruebas de DXGI y el de `input`) y el contrato
  general de los helpers `unsafe` privados está documentado en la cabecera del módulo.
- Nuevo lint de workspace: `[workspace.lints.clippy]
  undocumented_unsafe_blocks = "deny"`. `cargo clippy --workspace --all-targets --
  -D warnings` pasa.

## D.6 — Prueba manual en dos equipos

No ejecutada: requiere un segundo equipo en la misma LAN y aprobar diálogos reales.
La checklist está en [PRUEBA_MANUAL.md](PRUEBA_MANUAL.md). Lo verificado en un solo
equipo: la e2e real (agente + servidor + cliente simulado por loopback) pasa con
captura DXGI, relay, intento QUIC falso, canal directo y cierre coordinado; los
diálogos nativos y la ventana del cliente no se han probado con clics reales.

## Pendiente tras el Bloque D

1. **Empujar el repositorio y ejecutar CI** (incluido `fuzz-nightly` 1 h por objetivo).
2. **Prueba manual en dos equipos** (checklist).
3. **Auditoría externa** (pentest): sigue siendo el bloqueo para producción.
4. Resto del plan: Bloque E (decisiones de producto: WebRTC/ICE/TURN, servicio de
   Windows, persistencia), H.264 por hardware, actualizador firmado y Authenticode.

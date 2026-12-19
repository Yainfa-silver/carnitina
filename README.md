# Remote Desktop

Aplicación de control remoto de escritorio con foco en latencia baja y seguridad fuerte.

- Plan completo: [PLAN.md](PLAN.md)
- Fase 1 (MVP): [docs/FASE1.md](docs/FASE1.md)
- **Fase 2 (seguridad y robustez): [docs/FASE2.md](docs/FASE2.md)**
- Canal directo P2P (QUIC) y medición de RTT: [docs/FASE3.md](docs/FASE3.md)
- Captura DXGI y códec H.264: [docs/FASE4.md](docs/FASE4.md)
- Bloque B (rendimiento de vídeo: sin copias, hilos, parches JPEG): [docs/BLOQUE_B.md](docs/BLOQUE_B.md)
- Bloque C (seguridad del canal directo): [docs/BLOQUE_C.md](docs/BLOQUE_C.md)
- Bloque D (calidad y verificación: fuzzing, auditoría de dependencias, CI, unsafe): [docs/BLOQUE_D.md](docs/BLOQUE_D.md)
- Fase 5 (producto y conectividad, estado real): [docs/FASE5.md](docs/FASE5.md)
- Aplicación única `rd-app` (estado por fases F1–F7): [docs/APP_UNICA.md](docs/APP_UNICA.md)
- Prueba manual de `rd-app` en dos PC: [docs/PRUEBA_APP_UNICA.md](docs/PRUEBA_APP_UNICA.md)
- Checklist de prueba manual en dos equipos: [docs/PRUEBA_MANUAL.md](docs/PRUEBA_MANUAL.md)
- Modelo de amenazas: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- Publicación firmada: [docs/RELEASE.md](docs/RELEASE.md)
- Política de seguridad: [SECURITY.md](SECURITY.md)

> Estado: MVP en Windows con seguridad de Fase 2 implementada. **Sin auditoría externa:
> no usar en producción.**

## Estructura

```
crates/
├── proto/     Tipos compartidos: señalización, permisos, eventos de entrada, frames del canal
├── crypto/    Ed25519, X25519+HKDF, ChaCha20-Poly1305, DPAPI, almacén de claves, verificación de releases
├── audit/     Registro de auditoría con cadena de hashes
├── net/       Conexión wss (TLS 1.3) y canal directo QUIC P2P (UDP) para agente y cliente
├── media/     NV12 ↔ RGBA y códec H.264 sobre Media Foundation (codificador/decodificador)
├── agent/     Agente host (Windows)
│   └── src/
│       ├── capture/    DXGI Desktop Duplication (por defecto) con reserva GDI (xcap)
│       ├── encode/     JPEG por software y H.264 (Media Foundation); auto cae a JPEG si el hardware falla
│       ├── input/      SendInput con PermissionGuard
│       ├── transport/  Bucle de red: registro, emparejamiento, sesión, límites, auditoría
│       ├── store.rs    Identidad (DPAPI) y clientes emparejados; revocación
│       ├── consent.rs  Diálogos Sí/No separados para vista y control
│       └── win.rs      Diálogos, atajo Ctrl+Alt+F12, indicador
├── server/    Señalización + relay cifrado (axum + TLS 1.3); límites y alertas
│   └── src/bin/gen_dev_cert.rs   Certificado autofirmado de desarrollo
└── client/    Viewer de escritorio (eframe/egui)
fuzz/          Objetivos cargo-fuzz + runner nativo de mutación (crate aparte)
.github/       CI (tests, clippy, cargo-audit/deny, fuzzing rápido y nocturno)
deny.toml      Política de dependencias de cargo-deny
```

## Aplicación única `rd-app` (uso normal)

`rd-app` reúne en un solo ejecutable el modo **Compartir este equipo** (servidor de
señalización/relay y agente embebidos en un hilo propio) y **Conectar a otro equipo** (IP,
puerto opcional, código de acceso y nombre visible). No necesita certificados previos,
variables de entorno ni consolas: el certificado del host se genera solo la primera vez y el
cliente confirma su huella SHA-256 (TOFU). El botón «Permitir en el firewall» pide UAC una vez
para abrir el puerto TCP en redes privadas. Solo funciona mientras la app está abierta (no
instala servicio).

```powershell
cargo build --release -p rd-app
# binario: target\release\rd-app.exe
# carpeta portable con README: powershell -ExecutionPolicy Bypass -File packaging\empaquetar_portable.ps1
```

Detalle de fases, pruebas y límites: [docs/APP_UNICA.md](docs/APP_UNICA.md). Checklist de prueba
manual en dos PC: [docs/PRUEBA_APP_UNICA.md](docs/PRUEBA_APP_UNICA.md). Instalador Inno Setup
preparado (sin ejecutar): `packaging\rd-app.iss`.

## Requisitos

- Rust estable ([rustup](https://rustup.rs)).
- Windows: Visual Studio Build Tools con «Desarrollo para escritorio con C++».

## Puesta en marcha (Windows)

### 1. Certificado de desarrollo

```powershell
cargo run -p rd-server --bin gen_dev_cert -- dev-certs
```

Genera `dev-certs\cert.pem` y `dev-certs\key.pem`. Para producción usa un certificado de una CA real.

### 2. Servidor

```powershell
$env:RD_TLS_CERT = "dev-certs\cert.pem"
$env:RD_TLS_KEY  = "dev-certs\key.pem"
cargo run --release -p rd-server
```

Escucha en `127.0.0.1:8443` por defecto (`RD_BIND` para cambiarlo).

### 3. Agente (equipo que se controla)

```powershell
$env:RD_SERVER_URL = "wss://localhost:8443/ws"
$env:RD_TLS_CA     = "dev-certs\cert.pem"   # solo si el certificado no es de una CA pública
cargo run --release -p rd-agent
```

Muestra el ID del equipo y un código de 6 dígitos (caduca en 5 minutos).

### 4. Cliente

```powershell
$env:RD_SERVER_URL = "wss://localhost:8443/ws"
$env:RD_TLS_CA     = "dev-certs\cert.pem"
cargo run --release -p rd-client
```

Introduce ID y código, pulsa **Emparejar** y acepta en el host. Después pulsa **Conectar**
(marca «Solo ver» si no quieres dar control) y acepta en el host la vista y, si procede, el control.

Durante la sesión, la barra inferior muestra `Canal: Directo (P2P)` si el canal QUIC directo
funciona (candidatos `host`/`srflx` por UDP, o `relay` por TURN sobre TCP), o `Canal: Relay
(servidor)`, junto con el RTT medido (Ping/Pong). Windows puede pedir permiso de firewall para el
puerto UDP efímero del cliente que ofrece el canal directo. Para NAT/internet configura
`RD_STUN_SERVER` (cliente, STUN por UDP) y/o `RD_TURN_SERVER`/`RD_TURN_USER`/`RD_TURN_PASS` en
cliente, agente y servidor (TURN sobre TCP, por defecto puerto 443; el servidor solo admite
candidatos `relay` cuya IP coincida con `RD_TURN_SERVER`). El agente prueba los candidatos en
orden y solo cambia de ruta tras verificar el `Confirm` cifrado; si todos fallan, sigue el relay
WSS del servidor. En la sesión se puede pedir también permiso de portapapeles (solo texto) y hay
un selector de monitor si el host tiene varios.

### Servicio de Windows (manual, requiere administrador)

El agente puede ejecutarse como servicio (`rd-agent service`), que lanza
`rd-agent session-helper` en la sesión interactiva activa con el token del usuario.
Esta fase **no instala el servicio automáticamente**. Desde una consola de
administrador, con el binario en una ruta fija:

```powershell
sc.exe create RdAgent binPath= "\"C:\ruta\rd-agent.exe\" service" start= auto
sc.exe start RdAgent
sc.exe stop RdAgent
sc.exe delete RdAgent
```

El helper hereda el entorno del usuario de la sesión (`RD_SERVER_URL`, `RD_TLS_CA`,
`RD_DATA_DIR`, etc. deben definirse como variables de entorno del sistema o del
usuario). El servicio solo controla el proceso del helper; no captura ni inyecta
entrada por sí mismo.

### Atajo de corte

**Ctrl+Alt+F12** en el host cierra la sesión en cualquier momento.

## Comandos de administración del agente

```powershell
cargo run -p rd-agent -- clients              # lista clientes emparejados
cargo run -p rd-agent -- revoke <prefijo>     # revoca clientes por prefijo de clave
cargo run -p rd-agent -- revoke all           # revoca todos
cargo run -p rd-agent -- audit-verify         # comprueba la cadena de auditoría local
cargo run -p rd-agent -- identity             # muestra el ID de este equipo
```

## Variables de entorno

| Variable | Componente | Por defecto |
|---|---|---|
| `RD_TLS_CERT`, `RD_TLS_KEY` | servidor | obligatorias salvo `RD_INSECURE_DEV=1` |
| `RD_BIND` | servidor | `127.0.0.1:8443` |
| `RD_AUDIT_LOG` | servidor | `server-audit.jsonl` |
| `RD_DB_PATH` | servidor | `server-state.db` (SQLite: emparejamientos y espejo de auditoría) |
| `RD_STUN_SERVER` | cliente | (desactivado; `host[:puerto]`, puerto 3478) |
| `RD_TURN_SERVER` | cliente, agente y servidor | (desactivado; `host[:puerto]`, puerto 443 TCP; el servidor solo autoriza candidatos relay de esta IP) |
| `RD_TURN_USER`, `RD_TURN_PASS` | cliente y agente | vacíos (credenciales TURN de larga duración) |
| `RD_SERVER_URL` | agente / cliente | `wss://localhost:8443/ws` |
| `RD_TLS_CA` | agente / cliente | (raíces públicas) |
| `RD_INSECURE_DEV` | todos | `0`. `1` permite `ws://` (solo desarrollo local) |
| `RD_DATA_DIR` | agente / cliente | `%LOCALAPPDATA%\RemoteDesktop\{agent,client}` |
| `RD_DEVICE_NAME` | agente | nombre del equipo |
| `RD_FPS`, `RD_JPEG_QUALITY` | agente | `20`, `65` |
| `RD_CAPTURE` | agente | `auto` (DXGI y, si falla, xcap). Valores: `auto`, `dxgi`, `xcap` |
| `RD_VIDEO` | agente | `auto` (H.264 solo si el hardware funciona; si no, JPEG). Valores: `auto`, `jpeg`, `h264` |
| `RD_VIDEO_BITRATE_KBPS` | agente | `8000` |
| `RD_MAX_SESSION_SECS` | agente | `3600` |
| `RD_IDLE_TIMEOUT_SECS` | agente | `900` |
| `RUST_LOG` | todos | `info` |

## Pruebas

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo audit          # vulnerabilidades conocidas (0)
cargo deny check     # avisos, licencias, bans y fuentes (ver deny.toml)
```

Pruebas con escritorio real (requieren sesión gráfica interactiva):

```powershell
cargo test -p rd-agent --lib capture::dxgi -- --ignored --nocapture
cargo test -p rd-agent --test e2e -- --ignored --nocapture
```

Estado del vídeo: captura DXGI activa por defecto con parches JPEG por rectángulos
sucios; H.264 por hardware (NVENC) aún no codifica desde memoria del sistema (ver
[docs/FASE4.md](docs/FASE4.md) y [docs/BLOQUE_B.md](docs/BLOQUE_B.md)), así que `auto`
sigue usando JPEG; `RD_VIDEO=h264` permite probar el códec software (latencia alta).

Fuzzing:

```powershell
# Runner nativo de mutación (Windows/Linux; corpus en fuzz/native-corpus):
cd fuzz
cargo run --release --bin native_fuzz -- channel_frame 120
cargo test --lib      # prueba de semillas del harness
```

```bash
# libFuzzer guiado por cobertura (Linux/macOS; en CI Ubuntu):
cargo install cargo-fuzz
cd fuzz && ./fuzz.sh 3600   # 1 hora por objetivo (4 objetivos)
```

Detalle del estado de calidad (fuzzing, auditoría de dependencias, CI, revisión de
`unsafe` y checklist manual pendiente en dos equipos): [docs/BLOQUE_D.md](docs/BLOQUE_D.md).

## Principios

- **Denegar por defecto**: permisos vacíos, consentimiento «No» por defecto, `PermissionGuard`.
- **Cifrado extremo a extremo** con claves efímeras firmadas por ambos extremos.
- **Sin puertos entrantes en el agente**.
- **Sin `unsafe`** fuera de Win32/DPAPI/DXGI/Media Foundation; cada bloque `unsafe` lleva
  su comentario `SAFETY` y el lint `undocumented_unsafe_blocks` está en `deny`.

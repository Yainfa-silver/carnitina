# Plan: aplicación de escritorio remoto

Documento vivo. Describe la arquitectura **real** del proyecto, el estado de cada fase, lo que
falta y las decisiones pendientes. El detalle de cada bloque está en `docs/`.

Última actualización: 19/12/2026 (protocolo v11, Fase 5 en curso; ver `docs/FASE5.md`).

---

## 1. Objetivos

| Requisito | Objetivo | Estado |
|---|---|---|
| Latencia | Captura → pantalla del cliente: 30–60 ms en LAN; 80–150 ms por internet. Entrada → efecto en host: < 20 ms de overhead propio. | Sin medir extremo a extremo en dos equipos. Canal directo LAN probado en un solo equipo por loopback. |
| Seguridad | Cifrado extremo a extremo, consentimiento explícito, autenticación de dispositivos, mínimos privilegios y auditoría con cadena de hashes. | Implementado (ver §4). Sin auditoría externa. |
| Plataforma | Windows (host y cliente). Después macOS y Linux. | Solo Windows. |

**Estado general:** MVP funcional en un equipo. No apto para uso con terceros hasta cerrar los
puntos de §6.

---

## 2. Arquitectura implementada

```
 ┌──────────────┐   wss/TLS 1.3    ┌────────────────────┐   wss/TLS 1.3    ┌──────────────┐
 │   Cliente    │◄────────────────►│ Servidor           │◄────────────────►│   Agente     │
 │ (rd-client)  │  señalización +  │ (rd-server)        │  señalización +  │ (rd-agent)   │
 └──────┬───────┘  relay cifrado   │ señalización, relay│  relay cifrado   └──────┬───────┘
        │                          │ y auditoría        │                         │
        │                          └────────────────────┘                         │
        │        Canal directo QUIC (UDP), cifrado extremo a extremo             │
        └────────────────────────────────────────────────────────────────────────┘
                 Si el directo falla o no hay LAN, todo pasa por el relay del servidor
```

Crates del workspace:

| Crate | Responsabilidad |
|---|---|
| `proto` | Tipos compartidos: señalización (`SignalMessage`), permisos, eventos de entrada, tramas del canal (`ChannelFrame`). Versión de protocolo `PROTOCOL_VERSION = 11`. |
| `crypto` | Ed25519 (identidad), X25519 + HKDF (claves de sesión), ChaCha20-Poly1305 (canal), DPAPI (clave privada en disco), almacén de claves y verificación de releases firmados. |
| `audit` | Registro de auditoría con cadena de hashes SHA-256 y comando de verificación. |
| `net` | Conexión wss (TLS 1.3), canal directo QUIC (`quinn`), descubrimiento STUN y TURN mínimo sobre TCP/443 con credenciales de larga duración. |
| `media` | Conversión NV12 ↔ RGBA, parser H.264 (SPS/NAL) y codificador/decodificador H.264 sobre Media Foundation. |
| `agent` | Host (Windows): captura DXGI/xcap multimonitor con reserva GDI, codificación JPEG (con parches por rectángulos sucios) y H.264, inyección con `SendInput` y `PermissionGuard`, portapapeles de texto y cursor remoto, servicio Windows con helper de sesión, consentimiento con diálogos, indicador y atajo de corte. |
| `server` | Señalización, emparejamiento, sesiones, relay cifrado, límites de tasa, alertas, heartbeat WebSocket y persistencia SQLite de emparejamientos/auditoría. Auditoría de cada decisión. |
| `client` | Viewer de escritorio (eframe/egui) con decodificación en hilo propio. |
| `fuzz/` | Objetivos `cargo-fuzz` (4) y runner nativo de mutación. Crate aparte. |

### Decisiones de arquitectura tomadas

| Decisión | Motivo | Consecuencia |
|---|---|---|
| Canal de medios sobre **QUIC propio**, no WebRTC | Control directo del protocolo de vídeo y de los parches sucios; menos dependencias. | Falta ICE/STUN/TURN: el directo solo funciona en LAN (ver §5, E.1). |
| **Sin puertos entrantes en el agente** | Superficie de ataque mínima. | El cliente es quien escucha QUIC; el agente siempre conecta hacia fuera. |
| **Denegar por defecto** | Un cliente emparejado no obtiene nada sin permiso explícito. | `PermissionGuard` en el inyector; `ver` y `controlar` se piden y conceden por separado. |
| **Cifrado extremo a extremo** | El servidor solo reenvía bytes cifrados. | Claves efímeras X25519 firmadas por ambos extremos; AAD = `session_id`. |
| **`unsafe` acotado** | Minimizar código no verificado. | `unsafe_code = "deny"` en el workspace; permiso solo en módulos Win32/DXGI/Media Foundation con `SAFETY`. |
| **Códec elegido una vez por sesión** | Evitar reconfiguraciones repetidas. | H.264 se usa solo si el hardware funciona; en `auto` cae a JPEG. |

---

## 3. Estado por fase

| Fase | Contenido | Estado |
|---|---|---|
| 0 | Prototipo técnico: captura, codificación y transporte entre dos PCs | Parcial: captura y transporte probados en un equipo; sin medición de latencia en LAN real. |
| 1 | MVP: agente, cliente, señalización, emparejamiento, relay, indicador y corte | **Hecho en lo funcional.** Pendiente: servicio de Windows y login/MFA. |
| 2 | Seguridad y robustez: permisos granulares, auditoría, límites, alertas | **Hecho.** Pendiente: actualizaciones firmadas con Authenticode en uso real y revisión externa. |
| 3 | Canal directo QUIC y medición de RTT (Ping/Pong) | **Hecho para LAN.** Sin NAT traversal. |
| 4 | Captura DXGI y códec H.264 | DXGI hecho. **H.264 por hardware no funciona** (NVENC devuelve E_UNEXPECTED con memoria del sistema); JPEG es el códec efectivo. |
| 4.5 | Estabilización | Bloques A (integridad y recursos), B (vídeo y rendimiento), C (seguridad del canal directo) **completados**. Bloque D parcial. Bloque E pendiente de decisiones. |
| 5 | Producto y conectividad (ver §5) | Parcial: 1–4 implementados con pruebas; 5 y 6 parciales; 7 con pruebas unitarias/integración y pendiente de e2e real. Detalle en [docs/FASE5.md](docs/FASE5.md). |
| 6 | Multiplataforma y escala | Pendiente. |

### Fase 4.5: resumen

- **A. Integridad y recursos (completado):** versión de protocolo verificada en todos los
  handshakes con `version_incompatible`; endpoint QUIC cerrado sin `mem::forget`; `expect` del
  servidor eliminados; `VideoGate` descarta el GOP H.264 tras una pérdida y pide fotograma clave.
- **B. Vídeo y rendimiento (completado):** captura sin copias extra (conversión −70,8 % en
  2560×1440); decodificación fuera de la UI; captura y codificación en hilos separados; SPS para
  dimensiones; parches JPEG por rectángulos sucios (−99,7 % en la prueba 120×40). Detalle:
  [docs/BLOQUE_B.md](docs/BLOQUE_B.md).
- **C. Seguridad del canal directo (completado):** candidatos restringidos en servidor y agente;
  `bind_on(ip)` en lugar de `0.0.0.0`; cierre coordinado; un QUIC falso no completa el `Confirm`
  y la sesión continúa por relay. Detalle: [docs/BLOQUE_C.md](docs/BLOQUE_C.md).
- **D. Calidad y verificación (parcial):** fuzzing local sin pánicos (1 243 millones de ejecuciones
  con el runner nativo); `cargo audit` y `cargo deny` en verde; workflows de CI creados pero **no
  ejecutados en GitHub**; `unsafe` revisado. Pendiente: prueba manual en dos equipos. Detalle:
  [docs/BLOQUE_D.md](docs/BLOQUE_D.md).

### Verificación actual

```powershell
cargo test --workspace                                   # 145 pasan, 4 ignoradas (escritorio real)
cargo clippy --workspace --all-targets -- -D warnings    # sin avisos
cargo audit                                              # 0 vulnerabilidades
cargo deny check
```

Las pruebas `#[ignore]` requieren sesión gráfica y se ejecutan a mano (ver §7).

---

## 4. Seguridad

Resumen; el análisis completo está en [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

**Ya implementado**

- TLS 1.3 con verificación de certificado en señalización; `ws://` solo con `RD_INSECURE_DEV=1`.
- Identidad de dispositivo Ed25519 (ID derivado de la clave pública), clave privada cifrada con DPAPI.
- Emparejamiento por código de 6 dígitos: un solo uso, 5 minutos, 5 intentos por código, límite por IP y alerta.
- Consentimiento separado para vista y control, «No» por defecto, indicador permanente y corte con **Ctrl+Alt+F12**.
- Canal cifrado ChaCha20-Poly1305 con contadores estrictos; cualquier fallo cierra la sesión.
- Permisos firmados: el servidor no concede más de lo pedido.
- Límites de tamaño y de tasa por conexión; máximo 20 conexiones por IP; timeouts de autenticación.
- Auditoría con cadena de hashes (`audit-verify`), revocación de clientes (`revoke`).
- Duración máxima (1 h) e inactividad (15 min) por sesión.
- Candidatos directos restringidos a IP observada o LAN privada.

**Riesgos abiertos**

- El agente confía en el `client_ip` que le reenvía el servidor.
- Sin aislamiento del decodificador de Media Foundation.
- Un administrador local puede saltarse el indicador (fuera del alcance de espacio de usuario).
- La clave QUIC del canal directo no se valida como certificado; la identidad depende del `Confirm`.
- Ningún componente ha pasado auditoría externa.

---

## 5. Pendiente

### 5.1 Antes de cualquier uso con terceros (bloqueante)

1. **Prueba manual en dos equipos** de la LAN, con checklist de [docs/PRUEBA_MANUAL.md](docs/PRUEBA_MANUAL.md).
2. **Medir latencia extremo a extremo** (captura → pantalla) con método objetivo.
3. **Servicio de Windows con helper de sesión** (A1): implementado en código y probado en lógica; falta registrarlo y probarlo en una máquina real con SYSTEM.
4. **Ejecutar la CI en GitHub** (`ci.yml` y `fuzz-nightly.yml`) y corregir lo que falle.
5. **Persistencia del servidor** (P4): implementada con SQLite (`RD_DB_PATH`) para emparejamientos y espejo de auditoría; ver `docs/FASE5.md`.

### 5.2 Vídeo

- **H.264 por hardware (V1):** resolver NVENC con superficies D3D11 NV12, `IMFDXGIBuffer` y
  `IMFTrackedSample`, con prueba de 300 fotogramas sin error en la GPU de desarrollo. Debe resolverse
  antes de la Fase 5.1 porque define el formato de superficies del resto del pipeline.
- **Latencia del codificador software (V3):** bufferiza ~17 fotogramas; no sirve para `auto`.
- **Petición de fotograma clave y pérdidas:** cubierto para H.264 por `VideoGate`; falta medirlo en red real.
- **Multimonitor (C5)** y cambio de escala/rotación.

### 5.3 Conectividad

- **ICE/STUN/TURN (E.1):** implementados candidatos `host`/`srflx` (STUN UDP) y `relay`
  (TURN mínimo sobre TCP/443), con verificación del `Confirm` antes de cambiar de ruta y
  pruebas locales de QUIC sobre TURN; falta validar con servidores STUN/TURN reales en internet.
- **TURN sobre TCP/443:** implementado (Allocate/CreatePermission/Send/Data Indication con
  credenciales de larga duración); sin ChannelData ni refresh de asignación todavía.

### 5.4 Seguridad de producción

- Fuzzing libFuzzer de 1 h por objetivo en CI (workflow listo, sin ejecutar).
- `cargo audit` y `cargo deny` en CI.
- Revisión externa (pentest) del protocolo y del agente.
- Firma Authenticode y actualizador que use `rd_crypto::release`.
- Replicación externa del último hash de auditoría (los truncados no se detectan solo con la cadena).
- Aislamiento o límites del decodificador de Media Foundation.

### 5.5 Producto (Fase 5, en orden de dependencias)

1. Servicio de Windows + helper de sesión (A1).
2. ICE/STUN/TURN (§5.3).
3. Persistencia del servidor (E.3).
4. Portapapeles y cursor remoto (A6).
5. Multimonitor (C5).
6. Transferencia de archivos y audio, cada uno con su fila en THREAT_MODEL y pruebas de `PermissionGuard`.
7. Reconexión automática y detección de congestión (A4, A7, P5).

Fuera de alcance por ahora: pantalla de login/UAC (requiere servicio SYSTEM), panel de
administración, modo desatendido.

### 5.6 Plataformas (Fase 6)

- macOS (ScreenCaptureKit, permisos de accesibilidad).
- Linux (PipeWire/X11/Wayland; Wayland exige interacción del usuario por el portal).

---

## 6. Decisiones que necesitan respuesta

Estas decisiones dependen del uso previsto. Mientras no se tomen, el trabajo de Fase 5 queda bloqueado.

| ID | Pregunta | Recomendación |
|---|---|---|
| E.1 | ¿WebRTC o QUIC propio para internet? | Mantener QUIC en LAN y añadir ICE/STUN/TURN (`str0m` o `webrtc`). |
| E.2 | ¿Servicio de Windows ahora o después de la Fase 5? | Antes de cualquier despliegue fuera de tu equipo. |
| E.3 | ¿Persistencia del servidor? | SQLite con emparejamientos y auditoría. |
| E.4 | ¿Modelo de negocio: uso personal, empresa o producto público? | Condiciona MFA, panel de administración y modo desatendido. |
| E.5 | ¿Modo desatendido en la primera versión? | No: añade riesgo de abuso y no está en el MVP. |

---

## 7. Checklist de prueba manual (dos equipos)

Detalle en [docs/PRUEBA_MANUAL.md](docs/PRUEBA_MANUAL.md). Resumen:

1. Servidor en un equipo; agente y cliente en equipos distintos de la misma LAN.
2. Emparejar; aceptar solo vista; comprobar que la entrada se ignora.
3. Conceder control; mover ratón, teclear, abrir una aplicación.
4. Confirmar «Canal: Directo (P2P)» y RTT < 10 ms en LAN.
5. Desconectar Wi-Fi del cliente 10 s; comprobar que la UI avisa y se recupera o cierra limpiamente.
6. Ctrl+Alt+F12 en el host: cierre inmediato y `session_ended` en el log.
7. `rd-agent revoke`: el cliente no puede volver a conectar.
8. Reiniciar el servidor durante una sesión: mensaje de error y recuperación.
9. `rd-agent audit-verify`: cadena válida.

Registrar cada resultado con fecha y versión (commit).

---

## 8. Proceso

- **Control de versiones:** hay un único commit (`first commit`) y 29 ficheros modificados sin
  confirmar. Hacer commit y fijar finales de línea con `.gitattributes` antes de seguir.
- **Protocolo:** congelar vectores de prueba (bytes esperados por tipo de trama) para detectar cambios
  accidentales. Cada cambio de protocolo sube `PROTOCOL_VERSION` y añade su fila al THREAT_MODEL si
  aplica.
- **Cada corrección llega con su prueba de aceptación**, no solo con el código.
- **Documentación:** las cifras de pruebas se recalculan al cerrar cada bloque. Los documentos de
  fase son instantáneas; el estado vigente está en este archivo.

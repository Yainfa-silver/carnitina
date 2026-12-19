# Estudio previo a la siguiente fase y plan de correcciones

Fecha: 19/12/2026. Alcance: estado real del código tras Fases 0–4 (incluye canal directo QUIC,
captura DXGI y pila H.264). Este documento no añade funcionalidad: separa lo que está roto, lo que
está a medias y lo que falta, y ordena el trabajo antes de empezar la Fase 5.

Convención de severidad: **Crítico** (rompe funcionalidad o seguridad), **Alto** (degrada de forma
importante o deja un riesgo real), **Medio** (deuda o mala práctica), **Bajo** (cosmético o menor).

---

## 1. Resumen ejecutivo

- El sistema **funciona de extremo a extremo** en una máquina: captura DXGI, JPEG, relay cifrado,
  canal directo QUIC, Ping/Pong y control de entrada. Las pruebas automáticas pasan y clippy está limpio.
- **El vídeo comprimido con H.264 no es utilizable todavía.** El hardware (NVENC) no codifica y la
  reserva por software tiene latencia inaceptable. En la práctica el producto sigue siendo JPEG.
- **Hay un defecto de integridad del vídeo H.264**: si se descartan paquetes, el decodificador queda
  corrupto hasta el siguiente fotograma clave, y no existe petición de fotograma clave. Hoy no se
  dispara porque el H.264 no se usa en `auto`, pero bloquea cualquier activación.
- **La versión de protocolo no se verifica en ningún punto**. Un cliente antiguo y un agente nuevo
  fallarán de forma opaca en lugar de rechazarse con un mensaje claro.
- **Hay una fuga de recursos** en cada sesión de canal directo (`mem::forget` del endpoint QUIC).
- **Hay trabajo innecesario por fotograma** en la captura (dos copias completas de ~14 MB a 1440p) y
  la decodificación del cliente ocurre en el hilo de la interfaz.
- **Faltan piezas de producto y de despliegue** que la Fase 1 del plan original preveía: servicio de
  Windows, TURN, login/MFA, y todo lo que las Fases 3–4 incluyen. Además, el canal directo funciona
  solo en LAN.
- **La seguridad no ha sido validada externamente** y el fuzzing no se ha ejecutado nunca.

Conclusión: antes de la Fase 5 conviene una **fase de estabilización (Fase 4.5)** de unos
10–15 días de trabajo que cierre los puntos críticos y altos de este documento. Avanzar sin ello
acumula deuda sobre el protocolo de vídeo, que es la parte más difícil de cambiar después.

---

## 2. Fallos encontrados

### 2.1 Vídeo y códec

| ID | Sev. | Hallazgo | Evidencia | Impacto |
|---|---|---|---|---|
| V1 | Crítico | El H.264 por hardware (NVENC) se configura pero `ProcessOutput` devuelve `0x8000FFFF` (E_UNEXPECTED) con muestras en memoria del sistema. | `crates/media/src/h264.rs`; log de e2e: `H.264 falló al codificar… se cambia a JPEG` | No hay compresión por hardware. La promesa de latencia baja del plan no se cumple. |
| V2 | Crítico | Al descartar paquetes H.264 (`try_send` lleno en `emit`, y en el canal directo `plain_tx.try_send`), el decodificador pierde referencias. No hay petición de fotograma clave desde el cliente. | `transport/mod.rs` (emit, DirectState), `net.rs` no envía petición de keyframe; `request_keyframe` no tiene ruta de protocolo | Artefactos y pantalla corrupta de forma indefinida hasta el siguiente GOP (2 s con `2·fps`). Bloqueante para activar H.264. |
| V3 | Alto | El codificador software de Microsoft bufferiza ~17 fotogramas; el decodificador tarda ~35 paquetes en emitir el primero. | `docs/FASE4.md`, prueba de roundtrip | Latencia de cientos de ms. Por eso `auto` lo descarta. Correcto, pero deja H.264 sin alternativa válida. |
| V4 | Alto | `encode()` en modo asíncrono bloquea el hilo de captura: espera hasta 200 ms a `NeedInput` y 30 ms a salida con `yield_now`. | `h264.rs`, `Encoder::encode` | Cuando el MFT tarda, la captura se detiene y el ritmo se degrada sin control. |
| V5 | Alto | `select_encoder` reintenta crear el codificador en cada cambio de resolución, y se ejecuta también con `RD_VIDEO=auto` aunque el hardware ya se sabe que falla. | `transport/mod.rs` | Coste de arranque repetido y sesiones con ciclos de reconfiguración. |
| V6 | Medio | El decodificador usa `timestamp` 0 en el cliente (`decode(..., 0)`) y el recorte visible depende de `width/height` del paquete, no de SPS. | `app.rs`, `FrameData::H264` | Sincronización y recortes incorrectos si cambia la resolución en mitad de la sesión. |
| V7 | Medio | El MFT de decodificación se elige con software primero; el de hardware no se prueba. | `Decoder::new` | Sin usar NVDEC ni Quick Sync en el cliente. |

### 2.2 Captura DXGI

| ID | Sev. | Hallazgo | Evidencia | Impacto |
|---|---|---|---|---|
| C1 | Alto | Por fotograma se hacen dos copias completas: `self.pixels.clone()` y luego `Arc::new(...)`. A 2560×1440 son ~14,7 MB × 2 por fotograma. | `capture/dxgi.rs` líneas ~261–262 | Ancho de banda de memoria y CPU desperdiciados a 20 fps (~590 MB/s). |
| C2 | Alto | La conversión BGRA→RGBA es un bucle por píxel sin SIMD en el hilo de captura. | `process_acquired` | Mismo hilo que codifica JPEG: limita el FPS real a 1440p. |
| C3 | Medio | No se usan `GetFrameDirtyRects`/`GetFrameMoveRects`; cualquier cambio reenvía la imagen completa. | Documentado en FASE4 | Con cambios pequeños (cursor, reloj) se codifica el fotograma entero. |
| C4 | Medio | `pointer_only = LastPresentTime == 0 && AccumulatedFrames == 0` es una heurística. | `dxgi.rs` | Podría omitir un fotograma real en casos límite. Verificar con pruebas de escritorio. |
| C5 | Medio | Un solo monitor (primera salida adjunta). Monitores rotados caen a GDI sin escalar. | `dxgi.rs` | Multimonitor no soportado (Fase 3 del plan). |
| C6 | Bajo | Se usa `RD_FPS` como tope pero el refresco de 2 s reenvía la imagen completa aunque no haya cambios. | `maybe_refresh` | Ancho de banda innecesario con pantalla estática. |

### 2.3 Canal directo QUIC

| ID | Sev. | Hallazgo | Evidencia | Impacto |
|---|---|---|---|---|
| D1 | Crítico | `DirectConn::dial` hace `std::mem::forget(endpoint)`: cada sesión directa deja un socket UDP y tareas de quinn vivas para siempre. | `crates/net/src/direct.rs` línea ~190 | Fuga de recursos por sesión. Con sesiones largas o repetidas, agotamiento de descriptores/puertos. |
| D2 | Alto | El agente marca cualquier `ip:puerto` que le envíe el cliente (validado solo como no nulo). | `server/src/lib.rs::on_direct_offer`, `agent/transport` | Un cliente emparejado puede hacer que el agente envíe paquetes QUIC a destinos arbitrarios (ya listado en THREAT_MODEL, pero sin mitigación). |
| D3 | Alto | `AcceptAnyServerCert`: el certificado QUIC no se valida. La identidad depende solo del `Confirm` cifrado. | `direct.rs` | Es una decisión defendible, pero no hay prueba de que un intruso no pueda degradar a relay de forma silenciosa (downgrade). |
| D4 | Alto | La ruta directa solo funciona en LAN. La IP candidata es la de la interfaz hacia el servidor, no una lista de candidatos. | `local_ip_for` | Con VPN, varias NIC o Hyper-V se ofrece una IP inalcanzable. No hay ICE. |
| D5 | Medio | La tarea de cliente y de agente no se detienen cuando termina la sesión WS; dependen del timeout de inactividad de quinn (10 s). | `direct_accept_task` | Cierre tardío y posible doble vídeo breve tras reconexión. |
| D6 | Bajo | `Listener::bind` escucha en `0.0.0.0:0` (todas las interfaces) durante toda la sesión. | `direct.rs` | Superficie innecesaria; solo debería aceptar la IP del agente. |

### 2.4 Protocolo y servidor

| ID | Sev. | Hallazgo | Evidencia | Impacto |
|---|---|---|---|---|
| P1 | Crítico | `PROTOCOL_VERSION = 4` **no se comprueba en ningún handshake**. Solo aparece en su definición. | grep: única ocurrencia de uso es la constante | Incompatibilidades silenciosas entre cliente, agente y servidor (ya ocurrió al pasar de 2 a 4). |
| P2 | Alto | Las tramas de vídeo no llevan número de secuencia ni índice de GOP. | `ChannelFrame::Video` / `VideoH264` | Imposible detectar pérdidas en el relay o reordenar; base necesaria para V2. |
| P3 | Alto | Los `expect("sesión existe")` y `expect("código existe")` del servidor pueden provocar pánico si hay carreras entre estructuras. | `server/src/lib.rs` líneas ~323, 568, 587 | Un pánico en el manejador tumba la tarea de la conexión (y el estado puede quedar inconsistente). Revisar si son invariantes reales. |
| P4 | Alto | El estado de emparejamientos y sesiones está en memoria (ya reconocido). | FASE2 | Reinicio del servidor = todos los agentes deben reconectarse y los códigos se pierden. |
| P5 | Medio | No hay `Ping` de nivel de sesión en el relay para detectar conexiones medio abiertas del servidor. | `net.rs` (solo ping por RTT) | La sesión puede quedarse "congelada" sin aviso más allá del idle timeout del agente. |
| P6 | Medio | Los mensajes de error de señalización son cadenas libres (`"pairing_failed"` etc.) sin catálogo versionado. | `proto` | Difícil de internacionalizar y de mantener la compatibilidad. |

### 2.5 Agente y cliente (producto)

| ID | Sev. | Hallazgo | Evidencia | Impacto |
|---|---|---|---|---|
| A1 | Crítico | El agente es un proceso de consola del usuario, no un servicio de Windows. Si el usuario cierra sesión o reinicia, no hay acceso. | PLAN Fase 1 lo exigía; `main.rs` | Producto no desplegable en equipos ajenos. |
| A2 | Alto | El decodificado de vídeo (JPEG y H.264) se hace en el **hilo de la UI** (`update`). | `app.rs`, `ui_session` | A 1440p la interfaz se congela durante la decodificación. Afecta directamente a la percepción de latencia. |
| A3 | Alto | Conversión NV12→RGBA por píxel en el cliente, sin optimizar. | `media/color.rs` | Coste alto en CPU en el mismo hilo de UI. |
| A4 | Alto | El cliente no detecta pérdida de conexión de vídeo distinta a cierre de WS (no hay "sin fotogramas durante N s"). | `net.rs` | La UI muestra "Sesión activa" con imagen congelada. |
| A5 | Medio | La interfaz no ha sido probada de forma interactiva (clics, diálogos reales). | Documentado en el resumen anterior | Riesgo de regresiones no detectadas en la experiencia. |
| A6 | Medio | Cursor remoto no se dibuja (el cursor no va en la imagen y no hay canal de cursor). | FASE4 | Dificulta el control real. |
| A7 | Medio | Sin reconexión automática ni reintento de sesión tras caída de red. | `net.rs` | El usuario debe reconectar a mano. |
| A8 | Bajo | Mensajes de estado en español sin i18n. | `app.rs` | Aceptable por ahora. |

### 2.6 Seguridad y calidad de ingeniería

| ID | Sev. | Hallazgo | Evidencia | Impacto |
|---|---|---|---|---|
| S1 | Alto | El fuzzing no se ha ejecutado nunca (`cargo-fuzz` no instalado; requiere nightly). | `fuzz/`; `cargo fuzz --version` falla | La robustez de los decodificadores de red solo está cubierta por una prueba determinista de 20 000 entradas. |
| S2 | Alto | `cargo audit` no está instalado; no hay análisis de dependencias en el flujo. | `cargo audit --version` falla | Dependencias (quinn, rustls, windows, xcap, image) sin auditoría de CVE. |
| S3 | Alto | Decodificadores de Media Foundation (H.264/NV12) procesan datos del par sin aislamiento. | THREAT_MODEL, fila de entrada al decodificador | Un fallo del decodificador del sistema afecta al proceso cliente. Mitigar con proceso aislado o límites de tamaño. |
| S4 | Alto | Ningún código ha pasado revisión externa. | SECURITY.md | Requisito del plan antes de cualquier uso real. |
| S5 | Medio | Hay `unsafe` en 6 módulos (`dpapi`, `win`, `input::win`, `capture/dxgi`, `media/h264`, `direct` con `allow`). | Grep de `allow(unsafe_code)` | Cada bloque necesita revisión de `SAFETY`; no hay test de sanitizers. |
| S6 | Medio | No hay CI (ni local ni remoto). Las pruebas e2e y DXGI requieren escritorio. | `.github` inexistente | Regresiones no se detectan al tocar código. |
| S7 | Medio | La documentación afirma cifras de tests (82, 16, etc.) que ya están desactualizadas tras añadir `rd-media` y canal directo. | `docs/FASE2.md`, `FASE3.md` | Información engañosa. |
| S8 | Bajo | Logs con nombres de cliente (dato personal) sin política de retención. | THREAT_MODEL | Cumplimiento (RGPD). |

### 2.7 Desviaciones respecto al plan original

- **WebRTC** (Fase 0 del plan) no se usa: se eligió QUIC. Es técnicamente razonable, pero conviene
  decidirlo formalmente en `PLAN.md`, porque WebRTC aporta ICE, STUN/TURN y SRTP resueltos.
- **TURN** (Fase 1) no existe. El relay propio hace de respaldo, pero no atraviesa cortafuegos que
  solo permiten TCP/443 con TLS en un puerto no estándar (ya señalado en riesgos).
- **Login con MFA** y **emparejamiento por cuenta** (Fase 1) no existen: el emparejamiento es por
  código y clave de dispositivo.
- **Servicio de Windows** (Fase 1) no existe (ver A1).

---

## 3. Lo que falta

Agrupado por bloque. Las prioridades se refieren a la secuencia recomendada.

**Para cerrar el MVP real (bloquea uso con terceros):**
1. Servicio de Windows con helper de sesión (captura en el escritorio del usuario activo).
2. Versión de protocolo verificada en el handshake, con mensaje de error explícito.
3. Vídeo H.264 funcional: hardware real o software con latencia aceptable, y recuperación de errores.
4. Pruebas en dos equipos reales y medición de latencia extremo a extremo (Fase 0 del plan).
5. Protección contra reinicio del servidor (persistencia de emparejamientos) o decisión explícita de no hacerla.

**Para seguridad de producción:**
6. Fuzzing ejecutado en CI (Linux) con corpus y tiempo mínimo.
7. `cargo audit` y `cargo deny` en CI.
8. Revisión externa (pentest) del protocolo y del agente.
9. Firma Authenticode y actualizador que use `verify_release`.
10. Replicación externa del hash de auditoría.

**Para conectividad real:**
11. ICE/STUN/TURN (o WebRTC) para atravesar NAT.
12. Selección de candidatos múltiples y verificación de conectividad antes de cambiar de ruta.

**Funciones de producto (Fase 3 del plan):** portapapeles, transferencia de archivos, audio,
multimonitor, modo desatendido, pantalla de login/UAC, panel de administración.

**Plataformas (Fase 4):** macOS y Linux.

---

## 4. Plan de correcciones

Cada paso tiene criterio de aceptación verificable. Las estimaciones son orientativas para un
desarrollador.

### Fase 4.5 — Estabilización (antes de la Fase 5)

> **Estado Bloque A: completado (19/12/2026).** Protocolo v5 con versión verificada en
> `Hello`/`RegisterDevice`/`PairRequest`/`SessionRequest` (`version_incompatible` + auditoría);
> `DirectConn` conserva y cierra su endpoint QUIC (fuera `mem::forget`); eliminados los tres
> `expect` del servidor con pruebas de desconexión durante emparejamiento y sesión; `VideoGate`
> descarta el GOP H.264 tras una pérdida y pide fotograma clave (también al cambiar de ruta).
> Pruebas: 3 de integración nuevas en `flow.rs`, 1 de endpoints en `rd-net`, 2 de protocolo en
> `rd-proto`, 6 unitarias de `VideoGate` en `rd-agent`. `cargo test --workspace`, clippy
> (`-D warnings`), release y e2e con escritorio real: en verde.

**Bloque A: críticos de integridad y recursos (2–3 días)**

- **A.1 (P1) Verificar la versión de protocolo.** Enviar `protocol_version` en `Hello` y en
  `PairRequest`/`SessionRequest`; el servidor rechaza con `version_incompatible` y el cliente muestra
  el texto y la versión necesaria.
  *Aceptación:* test de integración que conecta un cliente con versión 3 y recibe el error; la
  sesión no se crea.
- **A.2 (D1) Eliminar la fuga del endpoint directo.** Sustituir `mem::forget` por un campo
  `endpoint` dentro de `DirectConn` que se cierre en `close()` y en `Drop`.
  *Aceptación:* test que abre y cierra 50 conexiones y comprueba que el número de sockets/tareas
  vuelve al valor inicial (contar con `Endpoint::wait_idle` y `Drop`).
- **A.3 (P3) Revisar los `expect` del servidor.** Sustituir por manejo de error que cierre la sesión
  con `error`, y añadir una prueba de carrera (desconexión durante emparejamiento).
  *Aceptación:* ningún `expect` sobre datos derivados de entrada de red; `grep expect` limpio en
  `server/src/lib.rs` salvo invariantes documentadas.
- **A.4 (V2) Nunca descartar fotogramas H.264 sueltos.** Si el canal de salida está lleno, se descarta
  el GOP completo hasta el siguiente fotograma clave y se marca `need_keyframe`. El agente responde
  con un fotograma clave forzado (`CODECAPI_AVEncVideoForceKeyFrame`).
  *Aceptación:* test unitario de la cola con simulación de saturación; el cliente deja de mostrar
  artefactos tras una pérdida simulada.

> **Estado Bloque B: completado (19/12/2026).** Sin copias en DXGI y conversión en
> búfer reutilizado (benchmark release 2560×1440: 5209 → 1522 µs, −70,8 %); decodificación
> en hilo propio del cliente; captura y codificación en hilos separados con códec elegido
> una vez por sesión; SPS parseado para dimensiones visibles y reinicio por cambio de
> resolución; rectángulos sucios con parches JPEG (prueba 120×40: 330 180 → 1025 B,
> −99,7 %) y petición de fotograma completo (`RequestKeyframe`); heurística de puntero
> validada con línea base. Protocolo v6. Detalle y limitaciones en
> [BLOQUE_B.md](BLOQUE_B.md).

**Bloque B: vídeo y rendimiento (4–5 días)**

- **B.1 (C1, C2) Eliminar copias y acelerar conversión.** Usar un único búfer compartido con
  `Arc<[u8]>` y escribir directamente desde la textura staging; convertir BGRA→RGBA sin copia
  (mismo búfer, intercambio de canales en bloque) o pasar BGRA al codificador.
  *Aceptación:* benchmark en `cargo bench` o medición con reloj: tiempo de captura por fotograma a
  2560×1440 reducido ≥ 50 %; cero copias extra por fotograma (verificable con contador).
- **B.2 (A2, A3) Decodificar fuera de la UI.** Hilo dedicado de decodificación con canal de
  fotogramas; la UI solo sube la textura. Conversión NV12→RGBA en el hilo de decodificación.
  *Aceptación:* la UI mantiene 60 fps mientras llegan 20 fps de vídeo 1440p (medido con
  `frame_time` de egui).
- **B.3 (V4, V5) Codificación no bloqueante y selección estable.** Eliminar las esperas activas de
  `encode()`; el codificador asíncrono se mueve a un hilo propio con cola acotada. Elegir códec una
  sola vez por sesión (no por cambio de resolución: reconfigurar).
  *Aceptación:* el hilo de captura nunca espera más de 2 ms por fotograma en la prueba.
- **B.4 (V6) Timestamps y recorte reales.** Pasar el `timestamp_us` del fotograma al decodificador y
  leer la altura visible del SPS para el recorte.
  *Aceptación:* prueba con cambio de resolución a mitad del stream.
- **B.5 (C3) Rectángulos sucios.** Usar `GetFrameDirtyRects` y `GetFrameMoveRects` para codificar solo
  la región cambiada (con JPEG, parches; con H.264, región de interés si el MFT lo admite).
  *Aceptación:* con el reloj en pantalla, el ancho de banda baja ≥ 80 % frente al fotograma completo.
- **B.6 (C4) Validar la heurística de puntero.** Medir con una prueba de escritorio real que solo se
  omiten los movimientos de ratón; documentar la condición.

> **Estado Bloque C: completado (19/12/2026).** Candidatos directos restringidos en
> servidor (misma IP observada o privada RFC 1918/ULA; pública ajena → `invalid_candidate`)
> y revalidados en el agente (privada / IP del cliente declarada / loopback solo con
> `RD_INSECURE_DEV=1`); `Listener::bind_on(ip)` liga solo la interfaz elegida (sin
> `0.0.0.0`); `DirectLink`/`DirectState` abortan su tarea al terminar la sesión (cierre
> QUIC inmediato); probado que un QUIC falso no completa el `Confirm` y el relay sigue.
> Protocolo v7 (`DirectCandidate.client_ip`). Detalle en [BLOQUE_C.md](BLOQUE_C.md).

**Bloque C: seguridad del canal directo (2 días)**

- **C.1 (D2) Restringir candidatos.** El servidor reenvía el candidato solo si la IP del candidato
  coincide con la IP observada del cliente en la conexión de señalización (salvo LAN privada), y el
  agente solo acepta IPs privadas o la IP del cliente; rechaza loopback salvo modo de desarrollo.
  *Aceptación:* test que intenta un candidato de IP pública ajena y recibe `invalid_candidate`.
- **C.2 (D6) Escuchar solo en la interfaz elegida** (la IP local calculada), no en `0.0.0.0`.
- **C.3 (D5) Cierre coordinado:** al terminar la sesión WS se cierra el canal directo de inmediato.
- **C.4 (D3) Documentar y probar la degradación:** prueba de que un servidor QUIC falso no completa
  el `Confirm` y la sesión continúa por relay sin fugar de claves.

> **Estado Bloque D (19/12/2026): parcialmente completado.**
> - D.1: 4 objetivos `cargo-fuzz` (incl. `h264_decode` y `direct_frame`) y runner nativo
>   de mutación; campaña local de 120 s por objetivo: 1 243 426 816 ejecuciones, 0 pánicos.
>   `cargo fuzz run` no funciona en Windows (sin WSL/Docker): libFuzzer 1 h/objetivo queda
>   en `.github/workflows/fuzz-nightly.yml`, **aún no ejecutado**.
> - D.2: `cargo audit` encontró RUSTSEC-2026-0620 en `curve25519-dalek 4.1.3`; corregido
>   subiendo `ed25519-dalek`/`x25519-dalek` a 3.0.0 (`curve25519-dalek 5.1.0`) y usando
>   `getrandom` 0.4. `cargo audit` y `cargo deny check` en verde (2 avisos informativos de
>   crates sin mantenimiento en egui; documentados).
> - D.3: `ci.yml` (Linux tests+clippy, Windows clippy+tests, supply-chain, fuzz smoke) y
>   `fuzz-nightly.yml` (1 h/objetivo) creados; no ejecutados en GitHub desde aquí.
> - D.4: FASE2/FASE3/FASE4 corregidas; recuento actual 105 pruebas (+4 ignoradas).
> - D.5: `unsafe` revisado, `SAFETY` completo y lint `undocumented_unsafe_blocks = "deny"`;
>   DPAPI con guarda de puntero nulo.
> - D.6: checklist en `docs/PRUEBA_MANUAL.md`; **pendiente** (requiere dos equipos).
> Detalle en [BLOQUE_D.md](BLOQUE_D.md).

**Bloque D: calidad y verificación (2–3 días)**

- **D.1 (S1) Fuzzing real.** Instalar nightly y `cargo-fuzz` (en Linux/WSL o en CI). Ejecutar
  `channel_frame` y `signal_message` ≥ 1 h cada uno; añadir los objetivos `h264_decode` y
  `direct_frame`. Guardar el corpus.
  *Aceptación:* cero crashes en 1 h por objetivo; artefactos archivados.
- **D.2 (S2) Auditoría de dependencias.** `cargo install cargo-audit cargo-deny`; añadir
  `deny.toml` con licencias y avisos. *Aceptación:* `cargo audit` y `cargo deny check` sin avisos
  altos sin resolver.
- **D.3 (S6) CI mínima.** Workflow con: `cargo test --workspace`, `cargo clippy -D warnings`,
  `cargo audit`, `cargo deny`, y job nocturno de fuzzing. Las pruebas que requieren escritorio se
  marcan `#[ignore]` y se ejecutan en un runner Windows con sesión interactiva (o se documenta como
  manual).
- **D.4 (S7) Actualizar la documentación:** recalcular conteos de tests, corregir FASE2/FASE3 y
  retirar afirmaciones no verificadas.
- **D.5 (S5) Revisión de `unsafe`:** un bloque `SAFETY` por llamada, y eliminar `allow` globales
  donde solo hay un bloque.
- **D.6 (A5) Prueba manual guiada:** checklist de dos equipos (ver sección 5) ejecutada y registrada.

**Bloque E: decisiones que el usuario debe tomar (antes de la Fase 5)**

- E.1 **¿WebRTC o QUIC propio?** Recomendación: mantener QUIC en LAN y adoptar **ICE/STUN/TURN**
  (crate `webrtc` o `str0m`) para internet. Esto requiere cambiar la señalización de candidatos.
- E.2 **¿Servicio de Windows ahora o después de la Fase 5?** Recomendación: antes de cualquier
  despliegue fuera de tu equipo.
- E.3 **¿Persistencia del servidor?** Recomendación: SQLite con emparejamientos y auditoría.
- E.4 **Modelo de negocio y uso previsto** (decisión pendiente en PLAN.md §9): condiciona MFA y
  panel de administración.

### Fase 5 — Propuesta (tras la estabilización)

Ordenada por dependencias, no por atractivo:

1. **Servicio de Windows + helper de sesión** (A1). Sin esto no hay producto desplegable.
2. **ICE/STUN/TURN** (sección 3, punto 11) para que el canal directo funcione fuera de LAN.
3. **Persistencia del servidor** (P4, E.3).
4. **Portapapeles y cursor remoto** (A6): mejoran la usabilidad con poco riesgo.
5. **Multimonitor** (C5).
6. **Transferencia de archivos y audio**, cada uno con su fila en THREAT_MODEL y pruebas de permiso
   nuevo (`PermissionGuard`).
7. **Reconexión automática y detección de congestión** (A4, A7, P5).

H.264 por hardware (V1) debe resolverse **antes** de la Fase 5.1, porque define el formato de
superficies que usará el resto del pipeline. Plan técnico: superficies D3D11 NV12 (textura con
`D3D11_BIND_SHADER_RESOURCE | RENDER_TARGET`), `IMFDXGIBuffer` y `IMFTrackedSample`, con prueba
de regresión que codifique 300 fotogramas sin error en la GPU de desarrollo (RTX 4070).

---

## 5. Checklist de prueba manual (dos equipos)

1. Servidor en un equipo, agente y cliente en equipos distintos de la misma LAN.
2. Emparejar; aceptar vista sin control; comprobar que la entrada se ignora.
3. Conceder control; mover ratón, teclear, abrir una aplicación.
4. Confirmar en la barra "Canal: Directo (P2P)" y RTT razonable (< 10 ms en LAN).
5. Desconectar Wi-Fi del cliente 10 s; comprobar que la UI avisa y se recupera o cierra limpiamente.
6. Pulsar Ctrl+Alt+F12 en el host; comprobar cierre inmediato y audit log con `session_ended`.
7. Revocar el cliente con `rd-agent revoke`; comprobar que no puede volver a conectar.
8. Reiniciar el servidor durante una sesión; comprobar el mensaje de error y la recuperación.
9. Ejecutar `rd-agent audit-verify` y confirmar cadena válida.

Registrar el resultado de cada punto con fecha y versión (`git` no está inicializado: añadir control
de versiones antes de la Fase 5 es una tarea previa).

---

## 6. Recomendaciones de proceso

- Inicializar un repositorio git con `.gitignore` actual; sin historial no hay forma de auditar
  cambios ni de revertir.
- Congelar el protocolo v4 con un fichero de vectores de prueba (bytes esperados por tipo de trama)
  para detectar cambios accidentales.
- Cada corrección del plan debe llegar con su prueba de aceptación, no solo con el código.

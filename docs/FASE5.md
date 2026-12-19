# Fase 5 — Producto y conectividad (estado real)

Fecha: 19/12/2026. Plan de referencia: `PLAN.md` §5.5 y `docs/ESTUDIO_Y_PLAN.md` §4.
Cada punto indica estado (**hecho / parcial / pendiente**), ficheros, pruebas y lo que
no se ha podido verificar en esta máquina. El protocolo pasó de v7 a **v11** en esta
fase; los vectores congelados de `crates/proto` están en
`vectores_congelados_de_tramas_v11` (21 tramas).

| # | Punto | Estado |
|---|---|---|
| 1 | Servicio de Windows + helper de sesión (A1) | **hecho** (código y pruebas de lógica; no se instaló el servicio) |
| 2 | ICE/STUN/TURN (E.1, §5.3) | **hecho** (pruebas en loopback con STUN/TURN locales y QUIC sobre TURN; falta prueba real en internet) |
| 3 | Persistencia del servidor (P4, E.3) | **hecho** (SQLite con reinicio real del servidor en prueba de integración) |
| 4 | Portapapeles y cursor remoto (A6) | **hecho** (protocolo, guardas, monitor y normalización; FFI Windows compilado; falta prueba interactiva) |
| 5 | Multimonitor (C5) | **parcial** (protocolo, enumeración, selección y captura por índice; sin prueba con dos monitores reales) |
| 6 | Transferencia de archivos y audio | **parcial** (protocolo, límites, receptor de archivos y guardas de permiso probados; falta UI/envío del cliente y audio real) |
| 7 | Reconexión automática y congestión (A4, A7, P5) | **parcial** (watchdog, backoff, detector de congestión y heartbeat del servidor con pruebas; falta prueba e2e de caída de red) |

---

## 1. Servicio de Windows + helper de sesión (A1) — hecho (código)

**Ficheros**: `crates/agent/src/service.rs` (nuevo), `crates/agent/src/lib.rs`,
`crates/agent/src/main.rs`, `crates/agent/Cargo.toml` (features Win32 de servicios,
WTS, hilos, entorno, seguridad), `README.md`, `docs/THREAT_MODEL.md`.

**Diseño**

- `rd-agent service` entra en el despachador del SCM (`StartServiceCtrlDispatcherW`),
  registra el manejador de control y anuncia `SERVICE_RUNNING` con
  `STOP`, `SHUTDOWN` y `SESSIONCHANGE`.
- El servicio corre como LocalSystem pero **no captura ni inyecta**: enumera las
  sesiones con `WTSEnumerateSessionsW`, elige la sesión interactiva activa (nunca la
  0; prefiere la de consola) y lanza `rd-agent.exe session-helper` dentro de esa
  sesión con `WTSQueryUserToken` → `DuplicateTokenEx(TokenPrimary)` →
  `CreateEnvironmentBlock` → `CreateProcessAsUserW`.
- `HelperSupervisor` mantiene un único helper: si termina lo relanza con backoff
  exponencial (2 s → 30 s); si la sesión activa cambia, detiene el anterior y lanza
  el nuevo; al parar el servicio detiene el helper (`TerminateProcess` con espera de
  2 s). La sesión 0 se rechaza también en el propio supervisor.
- `rd-agent session-helper` ejecuta el agente normal (captura DXGI, diálogos,
  indicador y Ctrl+Alt+F12) dentro de la sesión del usuario.

**Pruebas**: `elige_sesion_de_consola_activa_y_excluye_la_cero`,
`sin_sesiones_interactivas_activas_no_hay_candidata`,
`supervisor_lanza_en_la_sesion_activa_y_no_en_la_cero`,
`supervisor_relanza_con_backoff_tras_caida_del_helper`,
`supervisor_cambia_de_helper_si_cambia_la_sesion_activa`,
`supervisor_se_detiene_al_apagar_y_reintenta_si_falla_el_lanzamiento`
(`crates/agent/src/service.rs`).

**No verificado**: registrar/arrancar el servicio con SCM y comprobar el lanzamiento
real del helper en la sesión de un usuario (requiere SYSTEM y modificar el sistema;
prohibido en esta tarea). Procedimiento manual en `README.md`.

---

## 2. ICE/STUN/TURN (E.1, §5.3) — hecho (código y pruebas locales)

**Protocolo v8**: `DirectCandidateInfo { kind, addr }` (`host`, `srflx`, `relay`);
`DirectOffer.candidates` y `DirectCandidate.candidates` pasan a ser listas (máx. 8).
Vectores congelados actualizados a v11 (incluye el nuevo JSON de candidatos en las
pruebas de `proto`).

**Ficheros**:
- `crates/net/src/ice.rs` (nuevo): STUN mínimo RFC 5389 (Binding, XOR-MAPPED-ADDRESS
  IPv4/IPv6, MESSAGE-INTEGRITY HMAC-SHA1, clave de larga duración MD5,
  `stun_binding` sobre un socket concreto, `stun_server_from_env`).
- `crates/net/src/turn.rs` (nuevo): TURN sobre TCP RFC 5766 (Allocate con
  autenticación 401/438 y credenciales de larga duración, CreatePermission,
  Send/Data Indication, framing STUN/ChannelData, `TurnSocket` que implementa
  `quinn::AsyncUdpSocket`; ambos extremos usan el mismo servidor TURN, sin
  ChannelData ni refresh — ver limitaciones abajo).
- `crates/net/src/direct.rs`: `Listener::bind_socket`, `Listener::bind_with_stun`
  (STUN sobre el mismo socket UDP que QUIC para que el puerto reflexivo sea real),
  `Listener::bind_turn`, `DirectConn::dial_turn`,
  `agent_accepts_relay_candidate` (solo la IP del TURN configurado).
- `crates/net/Cargo.toml`: `getrandom`, `hmac`, `sha1`, `md-5` (los tres últimos ya
  estaban en `Cargo.lock`; `md-5 0.10.6` es nuevo, licencia MIT/Apache-2.0; `cargo
  audit` y `cargo deny check` en verde).
- `crates/server/src/lib.rs` + `main.rs`: valida cada candidato (`host`/`srflx` con la
  política del Bloque C; `relay` solo si la IP es la de `RD_TURN_SERVER`, resuelto al
  arrancar), audita rechazos, reenvía la lista permitida y añade `client_ip`.
- `crates/agent/src/transport/mod.rs`: `DirectTarget { addr, turn }`; `DirectConn`
  prueba los candidatos en orden (6 s de dial, 3 s de `Confirm`); **solo tras
  verificar el `Confirm` cifrado** emite `DirectEvent::Ready` y cambia de ruta; si
  falla uno sigue con el siguiente o vuelve al relay. `DirectCandidate` de tipo
  `relay` solo se acepta si `RD_TURN_SERVER` está configurado y la IP coincide con
  la del servidor TURN.
- `crates/client/src/net.rs`: el cliente liga el listener local + STUN opcional
  (`RD_STUN_SERVER`) y, si hay `RD_TURN_SERVER`, un listener TURN sobre TCP;
  acepta el primer candidato que confirme entre sus listeners (el otro se cierra) y
  ofrece todos los candidatos en `DirectOffer`.
- `crates/agent/tests/e2e.rs`, `fuzz/src/lib.rs`: adaptados a la lista de candidatos.

**Pruebas**:
- `crates/net/src/ice.rs`: `xor_address_ida_y_vuelta_ipv4_e_ipv6`,
  `mensaje_malformado_y_error_code`, `message_integrity_hmac_sha1_se_genera_y_verifica`,
  `binding_contra_servidor_stun_local`,
  `binding_ignora_respuestas_con_origen_o_tipo_incorrectos_y_agota_tiempo`.
- `crates/net/src/turn.rs`: `quic_sobre_turn_tcp_loopback` (dos asignaciones TURN con
  autenticación real contra un servidor TURN falso local; QUIC abre streams y envía
  datos por TCP/loopback), `credenciales_incorrectas_fallan`,
  `resolucion_de_servidor_con_puerto_por_defecto`.
- `crates/net/src/direct.rs`:
  `bind_with_stun_usa_el_mismo_socket_que_el_listener`,
  `valida_candidatos_del_agente` (incluye relay aceptado/rechazado).
- `crates/server/src/lib.rs`: `politica_de_candidatos_por_tipo_y_relay_configurado`;
  `crates/server/tests/flow.rs`: lista mixta en el flujo completo (pública ajena y
  relay no configurado se descartan; host/srflx permitidos se reenvían).
- `crates/agent/src/transport/mod.rs`: `candidato_que_no_confirma_pasa_al_siguiente`,
  `quic_falso_no_completa_confirm_y_emite_closed` (el primer candidato con `Confirm`
  inválido no cambia de ruta; el siguiente válido sí).

**No verificado / limitaciones**:
- No se probó contra un servidor STUN/TURN real ni en internet/NAT/corporativo; las
  pruebas usan servidores falsos en loopback (el de TURN implementa Allocate con
  401 + MESSAGE-INTEGRITY, CreatePermission y reenvío UDP real entre sockets).
- TURN no implementa ChannelData ni renueva la asignación (Lifetime pedido 1 h) y
  ambos extremos deben usar el mismo servidor TURN (el cliente crea permiso para la
  IP de su propia dirección relayada). `RD_TURN_SERVER` del servidor solo resuelve la
  primera dirección; si el TURN usa otra IP de relay, el candidato se rechaza.
- STUN no usa TLS (Binding por UDP); solo se consulta al servidor configurado
  explícitamente (`RD_STUN_SERVER`); no hay servidor público por defecto.
- El fallo de un candidato no se notifica al servidor (se prueba el siguiente en
  silencio).

---

## 3. Persistencia del servidor (P4, E.3) — hecho

**Ficheros**: `crates/audit/src/lib.rs` (`AuditRecord`, `append_record`,
`alert_record`), `crates/server/src/store.rs` (nuevo), `crates/server/src/lib.rs`,
`crates/server/src/main.rs`, `crates/server/Cargo.toml` (`rusqlite 0.44` con
`bundled`; `libsqlite3-sys` licencia MIT, `cargo audit`/`deny` en verde),
`crates/server/tests/flow.rs`.

**Diseño**: SQLite (`RD_DB_PATH`, por defecto `server-state.db`) con tablas
`pairings` y `audit`. Cada emparejamiento aceptado se guarda en `pairings`; cada
registro de auditoría (con `seq`, `ts_ms`, `kind`, `data_json`, `prev`, `hash`) se
escribe también en `audit`, además del JSONL con cadena de hashes de `rd-audit`.
Con store configurado (es el caso de `rd-server` en producción), el servidor exige
que `(device_id, client_public_key)` esté emparejado para aceptar `SessionRequest`
(si no, `SessionRejected { reason: "no_autorizado" }` y auditoría
`session_unauthorized`). `AppState::new()` sin store sigue siendo el modo de pruebas
unitarias existente.

**Pruebas**:
- `crates/server/src/store.rs`: `emparejamientos_y_auditoria_sobreviven_a_reabrir_la_base`,
  `upsert_de_emparejamiento_no_duplica`.
- `crates/server/tests/flow.rs`: `persistencia_sqlite_sobrevive_al_reinicio_y_exige_emparejamiento`
  (empareja con un servidor real, lo para, reabre la base y la auditoría, arranca
  otro servidor: el cliente emparejado llega a `SessionIncoming`; uno no emparejado
  recibe `no_autorizado`; la cadena JSONL valida y su número de registros coincide
  con la tabla `audit`; las decisiones posteriores se siguen replicando).

**Nota de migración**: antes de esta fase el servidor no guardaba emparejamientos;
un par emparejado con una versión anterior deberá repetir el emparejamiento una vez
tras actualizar, porque el servidor parte de una base vacía.

---

## 4. Portapapeles y cursor remoto (A6) — hecho (pruebas automáticas)

**Protocolo v9**: `ChannelFrame::ClipboardText { text }` (solo texto, máximo
`MAX_CLIPBOARD_BYTES = 256 KiB`) y `ChannelFrame::Cursor { x, y, visible }` como
trama propia (posición normalizada 0..=65535 sobre el escritorio virtual).
`Permissions::supported()` incluye `clipboard`; el host pregunta aparte por el
permiso en `DialogConsent`.

**Ficheros**: `crates/proto/src/lib.rs`, `crates/agent/src/clipboard.rs` (nuevo),
`crates/agent/src/win.rs` (`normalize_cursor`, `cursor_position`), `crates/agent/src/lib.rs`,
`crates/agent/src/consent.rs`, `crates/agent/src/transport/mod.rs`,
`crates/client/src/net.rs`, `crates/client/src/app.rs`.

**Diseño**: `ClipboardGuard` deniega lectura/escritura si no hay permiso
`clipboard` y limita el tamaño; backend Windows sobre `CF_UNICODETEXT`; el agente
detecta cambios del host con `GetClipboardSequenceNumber` y `ClipboardMonitor` (no
envía el valor inicial ni el eco de lo escrito desde el cliente); el cliente tiene
un checkbox para pedir permiso de portapapeles, envía el texto local con Ctrl+V
(evento Paste) si está concedido y copia al portapapeles local el texto recibido con
`ctx.copy_text`. El cursor se sondea cada 50 ms en el host, se normaliza y se envía
por la ruta activa (relay o directo) solo cuando cambia; el cliente lo dibuja sobre
la imagen en su posición escalada. Al cambiar de ruta se reenvía la posición.

**Pruebas**: `frame_clipboard_y_cursor_validan_y_rechazan` y vectores v11 en
`rd-proto`; `sin_permiso_de_portapapeles_se_deniega_todo`,
`con_permiso_de_portapapeles_solo_texto_y_tamano_limitado`,
`monitor_ignora_el_valor_inicial_y_el_eco_propio` en `rd-agent::clipboard`;
`normalizacion_del_cursor_en_escritorio_virtual` en `rd-agent::win`.

**No verificado**: lectura/escritura real del portapapeles y posición real del
cursor en un escritorio Windows interactivo (las funciones Windows están compiladas
y con `SAFETY`, pero no hay prueba automática de escritorio para ellas; se probaron
las guardas, el monitor, la normalización y el protocolo).

---

## 5. Multimonitor (C5) — parcial

**Protocolo v10**: `MonitorInfo { x, y, width, height, primary }`,
`ChannelFrame::Monitors { monitors }` (agente → cliente) y
`ChannelFrame::SelectMonitor { index }` (cliente → agente).

**Ficheros**: `crates/proto/src/lib.rs`, `crates/agent/src/capture/mod.rs`
(`list_monitors`, `open_source_on`, orden primario primero con xcap),
`crates/agent/src/capture/dxgi.rs` (`DxgiCapturer::new_on`, salida adjunta por
índice con la primaria primero), `crates/agent/src/transport/mod.rs` (selector de
monitor en el hilo de captura, envío de la lista tras el `Confirm`, cambio de monitor
y resincronización de vídeo), `crates/client/src/net.rs` y `crates/client/src/app.rs`
(desplegable de monitores en la sesión).

**Pruebas**: `frame_monitores_y_seleccion` y vectores v11 de `rd-proto`.

**No verificado / pendiente**: no hay dos monitores en esta máquina para probar la
captura DXGI/xcap real ni el cambio de monitor en caliente. El orden de monitores se
normaliza poniendo el primario primero en ambas rutas, pero no se verificó que el
índice de DXGI y el de xcap coincidan en un equipo con monitores rotados o en
posiciones no estándar. Prueba manual pendiente en dos monitores.

---

## 6. Transferencia de archivos y audio — parcial

**Protocolo v11**: `FileOffer { id, name, size }`, `FileAccept { id, accept }`,
`FileChunk { id, offset, data }`, `FileComplete { id }`, `Audio { timestamp_us, data }`,
con límites `MAX_FILE_SIZE_BYTES = 100 MiB`, `MAX_FILE_CHUNK_BYTES = 64 KiB`,
`MAX_FILE_NAME_BYTES = 512`, `MAX_AUDIO_FRAME_BYTES = 64 KiB`.

**Ficheros**: `crates/proto/src/lib.rs`, `crates/agent/src/files.rs` (nuevo),
`crates/agent/src/audio.rs` (nuevo), `crates/agent/src/lib.rs`,
`crates/client/src/net.rs` (rechaza frames de archivo/audio inesperados del agente),
`docs/THREAT_MODEL.md` (filas propias).

**Diseño**
- `files.rs`: `FileTransferGuard` (deniega sin `permissions.file_transfer`),
  `sanitize_filename` (solo nombre base; rechaza `..`, controles, `:<>"|?*`,
  dispositivos Windows, nombres largos), `FileReceiver` con directorio fijo de
  recepción, creación `create_new` sin sobrescribir, trozos secuenciales con offset
  exacto, comprobación de tamaño final, cancelación con borrado del parcial.
- `audio.rs`: `AudioGuard<S: AudioSink>` (deniega sin `permissions.audio`, valida
  tamaño no vacío y <= 64 KiB, reenvía al sumidero abstracto) y `NullAudioSink`.
- `Permissions::supported()` **no** incluye todavía `file_transfer` ni `audio`, para
  que un cliente no pueda obtener en una sesión real un permiso cuya parte de
  producto no está completa.

**Pruebas**: `frame_archivos_y_audio_validan_tamanos` y vectores v11 en `rd-proto`;
en `rd-agent::files`: `sin_permiso_de_file_transfer_deniega_oferta_y_trozo`,
`transfiere_archivo_por_trozos_y_reconstruye`,
`rechaza_trozos_fuera_de_orden_o_excesivos_y_completado_incompleto`,
`nombre_con_ruta_se_sanea_y_no_sale_del_directorio`; en `rd-agent::audio`:
`sin_permiso_de_audio_deniega_fotogramas`,
`con_permiso_de_audio_valida_tamano_y_reenvia`.

**Falta (por eso es parcial)**: la interfaz de envío del cliente y el cableado de
los frames `File*` en el bucle de sesión (el receptor y las guardas están probados de
forma aislada, pero no hay todavía un flujo archivo de extremo a extremo ni diálogo
de aceptación por archivo en el host); no hay captura/reproducción real de audio en
Windows (WASAPI) ni cableado del frame `Audio` en sesión.

---

## 7. Reconexión automática y congestión (A4, A7, P5) — parcial

**Ficheros**: `crates/client/src/resilience.rs` (nuevo), `crates/client/src/main.rs`,
`crates/client/src/net.rs`, `crates/client/src/app.rs`,
`crates/server/src/lib.rs`, `crates/server/tests/flow.rs`.

**Diseño**
- **A4 (pérdida de vídeo)**: `FrameLossDetector` en el cliente vigila el último
  fotograma (compartido entre relay y canal directo). A los 5 s sin vídeo emite
  `NetEvent::Stalled` (la UI avisa y pide un fotograma clave por la ruta activa); a
  los 15 s cierra la sesión como error reintentable. La UI limpia el aviso al
  recuperar imagen.
- **A7 (reconexión automática)**: `NetEvent::Closed { reason, retryable }` distingue
  errores de red/servidor/vídeo de rechazos del host, versión, permisos o fin de
  sesión del usuario. Si es reintentable, la app aplica `ReconnectPolicy` (máximo 5
  intentos, backoff 1→2→4→8→8 s), vuelve a solicitar sesión con los mismos permisos
  y agente y muestra el aviso; cada intento es una `SessionRequest` nueva que el host
  debe aprobar (modo atendido). Cancelar detiene los reintentos; un `SessionActive`
  los reinicia.
- **Congestión**: `CongestionDetector` usa EWMA de RTT y jitter con histéresis
  (entra > 250 ms o jitter > 80 ms; sale < 175 ms y < 40 ms) sobre los RTT de
  Ping/Pong; la UI muestra «Congestión» y un aviso al cambiar el estado.
- **P5 (relay medio abierto)**: el servidor envía `Ping` WebSocket cada 15 s y cierra
  la conexión tras 45 s sin actividad/Pong (auditoría `conn_timeout`), notificando
  `PeerDisconnected` / desconexión de agente por el camino existente. Configurable en
  `AppState::with_heartbeat(interval, timeout)` para pruebas.

**Pruebas**: `watchdog_avisa_una_vez_y_luego_declara_perdida`,
`reconexion_backoff_exponencial_acotado_y_reseteable`,
`congestion_por_rtt_entra_y_sale_con_histeresis`,
`jitter_alto_tambien_indica_congestion` (`rd-client::resilience`);
`heartbeat_cierra_conexion_medio_abierta_y_mantiene_la_activa`
(`crates/server/tests/flow.rs`: con heartbeat 40/120 ms una conexión que no lee se
cierra y una que contesta Pings sigue viva).

**Falta**: prueba manual/e2e de caída real de red con la GUI (por eso queda parcial);
la adaptación de bitrate/calidad ante congestión solo avisa, no cambia el codificador
(H.264 no tiene `set_bitrate` implementado y JPEG usa calidad fija); la reconexión
requiere aprobación del host en cada intento.

---

## Verificación ejecutada (19/12/2026)

```text
cargo test --workspace
  TOTAL: 145 pasan, 0 fallan, 4 ignoradas (las 4 de escritorio real/benchmark:
  bench_conversion_1440p, captura_dxgi_obtiene_fotograma,
  mover_el_cursor_no_anade_fotogramas y agente_real_empareja_y_transmite_video)
cargo clippy --workspace --all-targets -- -D warnings   # sin avisos
cargo audit      # 0 vulnerabilidades; 2 avisos informativos ya conocidos (paste, ttf-parser)
cargo deny check # advisories ok, bans ok, licenses ok, sources ok
```

Dependencias nuevas: `md-5 0.10.6` en `rd-net` (ya estaban `hmac`, `sha1`,
`getrandom` en el árbol); `rusqlite 0.44.0` con `bundled` en `rd-server`
(`libsqlite3-sys 0.41.0` y auxiliares). Todas con licencias permitidas en `deny.toml`
y sin vulnerabilidades conocidas en `cargo audit`.

## Pruebas manuales pendientes del supervisor

1. **Servicio de Windows**: registrar `RdAgent` con `sc.exe create` en una máquina de
   pruebas, arrancarlo como LocalSystem, iniciar sesión con un usuario, comprobar que
   `session-helper` aparece en esa sesión y captura; cerrar y reabrir sesión; detener
   el servicio y comprobar que no queda helper.
2. **Dos equipos / internet real**: STUN (`RD_STUN_SERVER`) entre NAT, TURN TCP/443
   real (`RD_TURN_SERVER/USER/PASS` en cliente y agente, y en el servidor para
   autorizar la IP relay), confirmar `Canal: Directo (P2P)` o paso por TURN y vuelta
   al relay al cortar; medir latencia.
3. **TURN real**: probar Allocate con credenciales reales (401/438), expiración de
   asignación (> 1 h no probado), red que solo permite TCP/443.
4. **Multimonitor**: dos monitores (incluido uno a la izquierda/rotado), cambiar en
   el desplegable y comprobar que la imagen, el ratón y el cursor apuntan al monitor
   elegido.
5. **Portapapeles y cursor**: en escritorio real, conceder/denegar permiso, copiar
   texto en ambos sentidos (Ctrl+V en el cliente), comprobar límite 256 KiB y que el
   cursor remoto se dibuja en la posición correcta.
6. **Reconexión/congestión**: cortar Wi‑Fi 10 s, ver aviso «Sin imagen» y los
   reintentos con aprobación del host; simular RTT alto/jitter y ver el aviso de
   congestión.

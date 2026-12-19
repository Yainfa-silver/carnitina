# Transporte directo P2P y medición de latencia

> **Nota de estado (19/12/2026).** Esta es la descripción de la Fase 3; los Bloques B y
> C cambiaron después varios puntos (marcados abajo): listener ligado solo a la IP
> elegida, candidatos validados, cierre coordinado y protocolo actual **v7**. El estado
> vigente está en [BLOQUE_C.md](BLOQUE_C.md), [BLOQUE_D.md](BLOQUE_D.md) y
> [ESTUDIO_Y_PLAN.md](ESTUDIO_Y_PLAN.md).

Primer bloque de la siguiente fase: bajar la latencia del transporte antes de tocar
captura/codificación (DXGI + H.264 por hardware queda como siguiente bloque).

## Qué hace ahora

- **Canal directo P2P sobre QUIC (UDP)** entre cliente y agente cuando están en la misma red
  (o en el mismo equipo). Si el agente logra conectar con el candidato ofrecido por el cliente,
  vídeo y entrada dejan de pasar por el servidor. Mientras no haya canal directo, o si se cae a
  mitad de sesión, **la sesión sigue por el relay** sin interrupción.
- **Interfaz**: la barra de estado del cliente muestra `Canal: Directo (P2P)` o
  `Canal: Relay (servidor)` y el **RTT** medido por Ping/Pong por el camino activo.
- **Subclaves independientes** para el canal directo y `Confirm` cifrado mutuo antes de usarlo.

## Cómo se establece

1. La sesión arranca por el relay de siempre (señalización, `SessionReady`, `Confirm` por WS).
2. El **cliente (viewer)** abre un `Listener` QUIC efímero **ligado solo a la IP local
   de la interfaz hacia el servidor** (`Listener::bind_on(ip)` desde el Bloque C; antes
   escuchaba en `0.0.0.0:0`) y envía `DirectOffer { session_id, candidate: "<ip>:<puerto>" }`.
3. El servidor valida que la oferta viene del cliente de una sesión activa y que la IP
   del candidato es la observada del cliente o una IP privada de LAN (Bloque C; una
   pública ajena recibe `invalid_candidate`), y reenvía `DirectCandidate` con
   `client_ip`.
4. El **agente** (sin abrir puertos: conexión saliente) valida el candidato, conecta por QUIC
   con un tiempo límite de 6 s, abre su stream y **envía primero su `Confirm`**; luego acepta
   el stream del cliente y comprueba el `Confirm` recibido.
5. El cliente acepta la conexión (15 s de plazo), abre su stream, **envía su `Confirm`** y
   después acepta el del agente. Si ambos `Confirm` cuadran, el canal directo queda activo.
6. El agente pasa a enviar los fotogramas por QUIC y el cliente manda la entrada (y los Ping) por
   QUIC. El WebSocket sigue abierto solo para control (`EndSession`, `PeerDisconnected`).

Detalle importante de QUIC: un stream unidireccional **no es visible para el otro extremo hasta
que se escribe el primer byte**, así que ambos lados escriben su `Confirm` antes de esperar el
stream del otro.

## Seguridad

- **Claves**: el canal directo usa `SessionKeys::derive_subkeys("direct")` (HKDF-SHA256), nunca
  las mismas claves con los mismos nonces que el canal del relay. AAD = `"<session_id>|direct"`.
  El servidor no conoce las claves de sesión y tampoco puede descifrar el canal directo.
- **Autenticación**: el certificado TLS autofirmado de QUIC **no se valida** (mismo criterio que
  WebRTC cuando la identidad se comprueba arriba). La identidad se demuestra con las claves de
  sesión firmadas por ambos extremos: un servidor QUIC falso no puede responder el `Confirm`.
  QUIC aporta cifrado de transporte, fiabilidad y control de congestión; el contenido sigue
  cifrado extremo a extremo con ChaCha20-Poly1305.
- **Candidato** (endurecido en el Bloque C): el servidor exige que la oferta venga del
  cliente de la sesión activa y que la IP sea la observada o una privada de LAN; el
  agente revalida (privada / IP declarada del cliente / loopback solo con
  `RD_INSECURE_DEV=1`). El agente sigue sin aceptar conexiones entrantes: solo marca.
- **Cierre** (Bloque C): al terminar la sesión se aborta la tarea directa en ambos
  extremos y la conexión QUIC se cierra de inmediato.
- **Riesgo nuevo**: el cliente abre un puerto UDP de escucha (solo en su IP local)
  mientras hay sesión. Es efímero y solo sirve el protocolo QUIC del canal directo;
  Windows puede pedir permiso de firewall. El servidor ve la IP local del cliente en el
  candidato y el agente recibe además la IP observada del cliente (`client_ip`).

## Medición de latencia

`ChannelFrame::Ping(id)` / `ChannelFrame::Pong(id)` viajan por el camino activo (directo o relay).
El cliente envía un ping por segundo y muestra el último RTT en la barra de estado. El RTT por
relay incluye cliente→servidor→agente→servidor→cliente; el RTT directo es cliente↔agente. No
depende de que los relojes de ambos equipos estén sincronizados.

## Cambios de protocolo

- `SignalMessage::DirectOffer { session_id, candidate }` (cliente → servidor) y
  `SignalMessage::DirectCandidate { session_id, candidate }` (servidor → agente).
- `ChannelFrame::Ping(u64)` y `ChannelFrame::Pong(u64)`.
- `ClientConfig`/rutas de agente y cliente usan el nuevo crate `rd-net` (`direct` para QUIC).
- Versión actual del protocolo: **v7**. `DirectCandidate` añade `client_ip` (Bloque C);
  el canal directo admite `RequestKeyframe` (Bloque B).

## Verificación

- `rd-net`: 8 tests (conexión QUIC loopback con tramas grandes, dial a puerto cerrado,
  IP local, validación de candidatos del agente, listener en la IP elegida, aborto que
  cierra la conexión, parser de trama con longitud y liberación de endpoints).
- `rd-crypto`: las subclaves derivadas no abren lo cifrado con las claves de sesión ni son
  iguales entre etiquetas distintas.
- `rd-proto`: Ping/Pong, `RequestKeyframe`, `VideoPatch` y rechazo de longitudes inválidas.
- `rd-agent` e2e (`--ignored`, requiere escritorio): tras verificar el vídeo por relay,
  ofrece un candidato QUIC falso (rechazado; el relay sigue), luego el legítimo (se cruzan
  los `Confirm`, `Pong` y vídeo por QUIC) y comprueba el cierre coordinado al terminar.
  Última ejecución: **pasa**.
- `cargo clippy --workspace --all-targets -- -D warnings`: sin avisos.

## Limitaciones y pendientes

1. **Solo LAN / mismo equipo**. No hay ICE, STUN, TURN ni hole punching: a través de NAT de
   internet el agente no podrá conectar y se sigue usando el relay. El siguiente paso natural
   es intercambiar candidatos ICE y usar QUIC con perforación de NAT o WebRTC.
2. **Un único candidato** (la IP local principal). No se prueban varias interfaces a la vez; si
   el equipo tiene varias redes puede ofrecerse la que no toca.
3. **Sin reintento automático**: el cliente ofrece un único candidato y no reintenta; el
   agente sí admite un intento nuevo si el anterior terminó (la e2e encadena un intento
   falso y luego el legítimo). Si el directo se cae a mitad se sigue por el relay.
4. **Vídeo**: la captura DXGI ya está integrada (ver [FASE4.md](FASE4.md)) y existe la pila
   H.264 con reserva JPEG; el H.264 por hardware (NVENC) aún no codifica desde memoria del
   sistema. El vídeo por defecto es JPEG con parches por rectángulos sucios (Bloque B).
5. La tasa de envío de vídeo es fija (`RD_FPS`); sin control de congestión propio específico
   para vídeo (QUIC aporta el suyo a nivel de transporte).
6. **Fuzzing**: runner nativo ejecutado en Windows y objetivos de `cargo-fuzz` en CI
   (ver [BLOQUE_D.md](BLOQUE_D.md)); el job de libFuzzer aún no se ha ejecutado. La
   **auditoría externa** sigue pendiente.

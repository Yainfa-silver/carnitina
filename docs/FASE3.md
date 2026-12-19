# Transporte directo P2P y medición de latencia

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
2. El **cliente (viewer)** abre un `Listener` QUIC efímero en `0.0.0.0:0` (puerto UDP aleatorio)
   y envía `DirectOffer { session_id, candidate: "<ip-local>:<puerto>" }`. La IP local es la de
   la interfaz que se usaría para llegar al servidor de señalización.
3. El servidor valida que la oferta viene del cliente de una sesión activa con esa sesión y
   reenvía `DirectCandidate` al agente.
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
- **Candidato**: el servidor exige que la oferta venga del cliente de la sesión activa y que sea
  una `ip:puerto` válida con puerto distinto de cero. El agente solo marca la dirección recibida;
  no acepta conexiones entrantes.
- **Riesgo nuevo**: el cliente abre un puerto UDP de escucha mientras hay sesión. Es efímero y
  solo sirve el protocolo QUIC del canal directo; Windows puede pedir permiso de firewall.
  El servidor ve la IP local del cliente dentro del candidato (metadato adicional de
  señalización; ya veía su IP pública).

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

## Verificación

- `rd-net`: conexión QUIC loopback con tramas de 300 KB y 200 KB en ambos sentidos; dial a un
  puerto UDP cerrado falla en lugar de colgarse; IP local hacia una URL loopback.
- `rd-crypto`: las subclaves derivadas no abren lo cifrado con las claves de sesión ni son
  iguales entre etiquetas distintas.
- `rd-proto`: Ping/Pong por el canal y rechazo de longitudes inválidas.
- `rd-agent` e2e (`--ignored`, requiere escritorio): tras verificar el vídeo por relay, ofrece un
  candidato QUIC, el agente real conecta, se cruzan los `Confirm`, se obtiene un `Pong` y un
  fotograma JPEG por el canal directo. Última ejecución: **pasa** (JPEG de ~270 KB por QUIC).
- `cargo clippy --workspace --all-targets -- -D warnings`: sin avisos.

## Limitaciones y pendientes

1. **Solo LAN / mismo equipo**. No hay ICE, STUN, TURN ni hole punching: a través de NAT de
   internet el agente no podrá conectar y se sigue usando el relay. El siguiente paso natural
   es intercambiar candidatos ICE y usar QUIC con perforación de NAT o WebRTC.
2. **Un único candidato** (la IP local principal). No se prueban varias interfaces a la vez; si
   el equipo tiene varias redes puede ofrecerse la que no toca.
3. **Sin reintento**: si el directo falla al inicio no se vuelve a intentar en esa sesión; si se
   cae a mitad se sigue por el relay y tampoco se reintenta.
4. **Vídeo**: la captura DXGI ya está integrada (ver [FASE4.md](FASE4.md)) y existe la pila
   H.264 con reserva JPEG; el H.264 por hardware (NVENC) aún no codifica desde memoria del
   sistema, por lo que el vídeo por defecto sigue siendo JPEG.
5. La tasa de envío de vídeo es fija (`RD_FPS`); sin control de congestión propio específico
   para vídeo (QUIC aporta el suyo a nivel de transporte).
6. Fuzzing y auditoría externa siguen pendientes (ver `docs/FASE2.md`).

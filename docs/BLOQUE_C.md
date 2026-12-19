# Bloque C: seguridad del canal directo (estado real)

Fecha: 19/12/2026. Complementa a [ESTUDIO_Y_PLAN.md](ESTUDIO_Y_PLAN.md). Cubre C.1–C.4.

## C.1 — Candidatos restringidos (servidor y agente)

### Servidor (`crates/server/src/lib.rs`)

`on_direct_offer` solo reenvía el candidato si, además de venir del cliente de una
sesión activa, cumple `direct_candidate_allowed(candidate_ip, observed_ip)`:

- la IP del candidato **es la IP observada** del cliente en la conexión de
  señalización (incluye loopback cuando el servidor/agente están en localhost);
- o es una **IP privada de red local** (RFC 1918 `10/8`, `172.16/12`, `192.168/16`;
  ULA IPv6 `fc00::/7`) — caso NAT: el servidor ve la IP pública del cliente pero este
  ofrece su IP de LAN;
- nunca una IP pública distinta de la observada, ni `0.0.0.0`/`::`, multicast,
  loopback ajeno o rangos no privados como `169.254/16`.

Si no cumple: auditoría `direct_offer_rejected` (con `candidate_ip` y motivo),
respuesta `Error { code: "invalid_candidate", ... }` al cliente y nada se reenvía al
agente.

Al reenviar, `DirectCandidate` incluye `client_ip` = IP observada del cliente.

### Agente (`crates/agent/src/transport/mod.rs` + `rd_net::direct`)

Antes de lanzar la tarea QUIC, el agente revalida el candidato con
`rd_net::direct::agent_accepts_candidate(addr, client_ip, allow_loopback)`:

- IP privada de LAN → acepta;
- loopback → solo con `RD_INSECURE_DEV=1` (modo desarrollo), aunque coincida con la
  IP declarada del cliente;
- IP pública → solo si coincide con la `client_ip` declarada por el servidor;
- puerto 0, no especificada o multicast → rechaza.

Si rechaza: auditoría `direct_candidate_rejected` y se continúa por el relay.
Es defensa en profundidad: un servidor buggy o un mensaje manipulado no hace que el
agente marque IPs arbitrarias.

### Protocolo v7 (incompatible con v6)

- `SignalMessage::DirectCandidate` añade `client_ip: String` (`serde(default)` para
  leer pares anteriores como cadena vacía → candidatos públicos rechazados).

## C.2 — Listener solo en la interfaz elegida

- `rd_net::direct::Listener::bind_on(ip)` liga el endpoint QUIC a `SocketAddr::new(ip, 0)`.
  Se eliminó `Listener::bind()` (que usaba `0.0.0.0:0`).
- El cliente calcula primero `local_ip_for(server_url)`, liga el listener a esa IP
  concreta y ofrece `SocketAddr::new(ip, puerto).to_string()` (IPv6 sale entre
  corchetes, `[fd00::1]:puerto`). Si no hay IP local, no se ofrece canal directo.
- `Listener::local_ip()` permite verificar la interfaz ligada.
- Prueba: `listener_se_liga_solo_a_la_ip_elegida`.

## C.3 — Cierre coordinado

- **Agente**: `DirectState` guarda el `JoinHandle` de la tarea directa; su `Drop`
  llama a `abort()`. Al terminar la sesión (`PeerDisconnected`, `EndSession`,
  `Ctrl+Alt+F12`, cierre del WS, límites, captura detenida…) se suelta
  `ActiveSession` → `DirectState::drop` → la tarea se aborta, se sueltan
  `DirectConn`/`Listener` y la conexión QUIC se cierra (el `Drop` de `DirectConn`
  cierra conexión y endpoint).
- **Cliente**: `DirectLink` guarda el `JoinHandle` de `direct_accept_task`; su `Drop`
  (fin de sesión, cancelación, error, desconexión) aborta la tarea → se cierra el
  listener (incluso si el agente aún no había conectado) y la conexión directa.
- Antes se dependía de los timeouts (15 s de accept, 6 s de dial, 10 s de inactividad
  de QUIC).
- Pruebas: `rd-net::abortar_tarea_duena_cierra_la_conexion_de_inmediato` (el extremo
  par ve el cierre en < 2 s), agente `soltar_direct_state_aborta_la_tarea_y_cierra_la_conexion`
  y e2e real: tras `EndSession`, `d_recv.recv()` termina por cierre en < 3 s.

## C.4 — Degradación con un servidor QUIC falso

- El `Confirm` del agente viaja sellado con las subclaves derivadas de la sesión
  (`derive_subkeys("direct")`, AAD `"<session_id>|direct"`); el primer mensaje del
  cliente también debe abrir con esas claves y ser `Confirm`. Un extremo que no las
  conozca no puede completar el intercambio.
- Agente (unitaria, sin escritorio): `quic_falso_no_completa_confirm_y_emite_closed`.
  Un listener QUIC falso recibe el `Confirm` cifrado del agente (≥ 17 bytes, distinto
  del `Confirm` en claro), envía basura y el agente rechaza, cierra la conexión y
  emite `DirectEvent::Closed`; el bucle principal sigue por el relay.
- E2E real (`--ignored`, escritorio): antes del canal directo legítimo se ofrece un
  listener falso; el agente intenta conectar, el falso comprueba que el `Confirm` no
  va en claro y no puede completarlo, el agente cierra ese intento, **el relay sigue
  entregando vídeo** y luego se establece el canal directo legítimo.
- No hay fuga de claves: el intento fallido solo transporta un `Confirm` cifrado con
  ChaCha20-Poly1305; las claves de sesión nunca salen del cliente y el agente.

## Verificación ejecutada

- `cargo test --workspace`: **104 pruebas pasan**, 4 ignoradas (benchmark y pruebas con
  escritorio). Nuevas: 3 en `rd-net` (validación de candidatos del agente, listener en
  IP elegida, aborto que cierra), 1 unitaria en servidor (tabla de política),
  comprobaciones de candidatos en el flujo de integración del servidor, 2 en el agente
  (QUIC falso y `DirectState::drop`).
- `cargo clippy --workspace --all-targets -- -D warnings`: sin avisos.
- E2E real: pasa (ver logs: `intento directo falso rechazado; el relay sigue
  entregando vídeo`, `canal directo P2P activo`, `cierre coordinado verificado`).
- `cargo build --release --workspace`: correcto.

## Limitaciones y notas

1. **Confianza en el servidor para la IP del cliente**: el agente acepta un candidato
   público si coincide con el `client_ip` que declara el servidor. Un servidor
   comprometido puede mentir en `client_ip` y dirigir el agente a una IP pública
   arbitraria (un intento a la vez, 6 s). El servidor ya puede hacer de relay y ver
   metadatos; la defensa cubre al cliente/servidor buggy, no a un servidor malicioso.
2. **IPs privadas de LAN**: siguen permitidas sin más comprobación (caso NAT). Un
   cliente emparejado puede hacer que el agente envíe paquetes QUIC a otra IP privada
   de su LAN (un intento a la vez, 6 s). Es el compromiso necesario para el canal
   directo en LAN; la alternativa estricta sería exigir que la IP privada coincida
   con la observada, lo que rompería el caso NAT.
3. **La IP observada del cliente se comunica al agente** en `DirectCandidate`
   (`client_ip`): metadato nuevo para el host; ya la vería en una conexión directa.
4. `direct_candidate_allowed`/`agent_accepts_candidate` tratan IPv6 ULA como privada;
   los enlaces locales IPv6 (`fe80::/10`) y las IPv4-mapped se manejan de forma
   conservadora (las mapped privadas se aceptan como privadas).
5. Un candidato rechazado en el agente no notifica al servidor ni al cliente; la
   sesión sigue por relay sin más. El cliente no reintenta otros candidatos (sigue
   habiendo un único candidato).
6. **ICE/STUN/TURN** sigue pendiente: con NAT simétrico o fuera de LAN no hay canal
   directo. Este bloque solo endurece el mecanismo existente.

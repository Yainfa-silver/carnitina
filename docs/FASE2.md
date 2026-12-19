# Fase 2: seguridad y robustez (estado real)

> **Instantánea histórica de la Fase 2.** El estado actual (protocolo v7, Bloques A–D)
> está en [ESTUDIO_Y_PLAN.md](ESTUDIO_Y_PLAN.md) y [BLOQUE_D.md](BLOQUE_D.md). El
> recuento de pruebas de abajo se actualizó el 19/12/2026 al estado vigente.

Este documento describe lo implementado en la Fase 2 de [PLAN.md](../PLAN.md), lo que se ha
verificado y lo que queda pendiente. Complementa a [FASE1.md](FASE1.md).

## Resumen

| Objetivo del plan | Estado |
|---|---|
| TLS en el servidor (wss, TLS 1.3) | Hecho. Verificado con binarios reales y con prueba automática. |
| Permisos granulares por sesión | Hecho: ver y controlar por separado, negociados y firmados. |
| Auditoría con cadena de hashes | Hecho en servidor y agente, con verificación y detección de manipulación. |
| Rate limiting | Hecho: por conexión, por IP y para emparejamiento. |
| Alertas | Hecho: fuerza bruta de emparejamiento, descifrado fallido y registros alterados. |
| Protección de claves en disco | Hecho: DPAPI en Windows, con migración automática de ficheros antiguos. |
| Límites de sesión | Hecho: duración máxima e inactividad. |
| Revocación de clientes | Hecho: `rd-agent revoke`. |
| Fuzzing | 4 objetivos `cargo-fuzz` listos (incl. `h264_decode` y `direct_frame`); runner nativo ejecutado en Windows y workflows de CI/noche creados. Pendiente ejecutar libFuzzer 1 h/objetivo en CI. Ver [BLOQUE_D.md](BLOQUE_D.md). |
| Modelo de amenazas | Hecho: [THREAT_MODEL.md](THREAT_MODEL.md). |
| Firma de código y actualizaciones firmadas | Verificación de manifiestos implementada y probada. Firma Authenticode y descarga automática: procedimiento en [RELEASE.md](RELEASE.md); el agente aún no se actualiza solo. |
| Auditoría externa (pentest) | **Pendiente.** Requiere personas externas al proyecto. |

## Qué cambia para el usuario

- **El servidor exige TLS**. Sin `RD_TLS_CERT` y `RD_TLS_KEY` no arranca, salvo con `RD_INSECURE_DEV=1`
  (solo desarrollo local). Los clientes y agentes se niegan a usar `ws://` sin ese mismo modo.
- **Permisos elegibles**. El cliente puede marcar «Solo ver». El diálogo del host pregunta
  primero por la vista y después por el control (por defecto «No»). Si se deniega la vista, se rechaza la sesión.
- **Indicador distinto**: «CONTROL REMOTO ACTIVO» o «VISTA REMOTA (sin control)».
- **Cierre automático** tras 1 hora (`RD_MAX_SESSION_SECS`) o 15 min sin entrada (`RD_IDLE_TIMEOUT_SECS`).
- **Clave del agente cifrada** con DPAPI. Los ficheros antiguos en texto plano se migran al primer arranque.

## Protocolo

`PROTOCOL_VERSION` pasó a **2** en la Fase 2. La versión actual es **7** (cambios de
los Bloques A, B y C: verificación de versión en el saludo, vídeo H.264/parches y
`client_ip` en `DirectCandidate`). Cambios incompatibles con la Fase 1:

- `SessionRequest` y `SessionIncoming` llevan `permissions`, y la firma del cliente las cubre.
- `SessionResponse` lleva `granted`, y `SessionReady` lleva `permissions`. La firma del agente cubre los permisos concedidos.
- El servidor rechaza cualquier concesión que no sea subconjunto de lo pedido (`permisos_no_validos`).

## Auditoría

Dos registros JSONL con cadena de hashes SHA-256 (`crates/audit`):

- **Servidor**: `RD_AUDIT_LOG` (por defecto `server-audit.jsonl`). Registra registros de agentes,
  emparejamientos, solicitudes y sesiones, límites alcanzados y alertas.
- **Agente**: `%LOCALAPPDATA%\RemoteDesktop\agent\audit.jsonl`. Registra cada decisión local de
  emparejamiento y sesión (con permisos pedidos y concedidos), inicio y fin de sesión, y alertas.

Cada línea contiene `seq`, `ts`, `kind`, `data`, `prev` y `hash`. Cualquier cambio, inserción o
borrado intermedio se detecta al abrir el registro (el agente se niega a seguir escribiendo en una cadena rota).

Verificación manual en el agente:

```powershell
rd-agent audit-verify
```

**Limitación conocida**: borrar los últimos registros no rompe la cadena. Para cubrirlo hay que
replicar periódicamente el último hash a un sitio externo (pendiente de decidir dónde).

## Límites y alertas en el servidor

| Límite | Valor | Respuesta |
|---|---|---|
| Mensajes de señalización | ráfaga 50, 25/s | error `rate_limited` |
| Binarios (vídeo/entrada) | ráfaga 4000, 2000/s | descartados |
| Infracciones seguidas | 200 | cierre de conexión |
| Conexiones simultáneas por IP | 20 | HTTP 429 |
| Intentos de emparejamiento por IP | ráfaga 5, 5/min | error `rate_limited` y auditoría |
| Conexión sin registrar ni emparejar | 20 s | cierre |
| Tamaño de mensaje | 8 MiB binario, 64 KiB señalización | cierre o descarte |

Alerta `intentos_de_emparejamiento_fallidos` cada 5 fallos desde la misma IP.

## Pruebas

Recuento actual (19/12/2026, tras Bloques A–D; `cargo test --workspace`): **105 pruebas
pasan y 4 están ignoradas** (requieren escritorio o son benchmark manual). El detalle
por suite está en [BLOQUE_D.md](BLOQUE_D.md#d4--documentación-corregida). Resumen:

- `rd-crypto`: 17 tests. Incluye DPAPI real, migración del almacén de claves y
  verificación de manifiestos de release.
- `rd-audit`: 5 tests.
- `rd-proto`: 15 tests (permisos, versiones, Ping/Pong, parches, robustez con entradas aleatorias).
- `rd-net`: 8 tests (wss/TLS, QUIC loopback, candidatos directos, cierre).
- `rd-media`: 5 tests (color, parser SPS/NAL, roundtrip H.264 y cambio de resolución).
- `rd-server`: 6 unitarias, 10 de integración y 1 de TLS.
- `rd-agent`: 32 unitarias (+3 de escritorio ignoradas) y 1 e2e ignorada (pasa con
  escritorio real).
- `rd-client`: 6 tests (decodificación en hilo aparte, parches, petición de completo).
- `fuzz/` (crate aparte): 1 test del harness; 4 objetivos `cargo-fuzz`.

Prueba de humo manual: servidor con TLS y agente real conectándose con verificación de
certificado; registro, código de emparejamiento y auditoría encadenada generados correctamente.

`cargo clippy --workspace --all-targets -- -D warnings`: sin avisos (incluye
`undocumented_unsafe_blocks`). `cargo audit` y `cargo deny check`: en verde (ver
[BLOQUE_D.md](BLOQUE_D.md)).

## Pendiente

0. **Transporte directo P2P**: primera parte hecha (QUIC directo en LAN con vuelta automática al
   relay y medición de RTT). Ver [FASE3.md](FASE3.md). ICE/STUN/TURN para internet sigue pendiente.

1. **Fuzzing**: ejecutado localmente con el runner nativo (0 pánicos en ~1.240 M de
   ejecuciones); los objetivos de `cargo-fuzz` (libFuzzer, 1 h por objetivo) están en
   `.github/workflows/fuzz-nightly.yml` pero **aún no se han ejecutado en CI**.
2. **Auditoría externa** del código y del protocolo antes de cualquier publicación.
3. **Replicación externa del hash de auditoría** (ver Limitación).
4. **Actualizador del agente** que use `rd_crypto::release::verify_release`.
5. **Firma Authenticode** de los binarios (requiere certificado comprado; ver RELEASE.md).
6. **Rate limiting y cabeceras** en un proxy de borde si se expone a internet (WAF / DDoS).
7. **Persistencia del servidor** (hoy el estado de emparejamientos y sesiones está en memoria).
8. **Estafas de soporte técnico**: avisos en la interfaz del cliente.
9. **Permisos no implementados** (portapapeles, archivos, audio): no se conceden nunca.

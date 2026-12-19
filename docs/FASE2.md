# Fase 2: seguridad y robustez (estado real)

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
| Fuzzing | Harness preparado (`fuzz/`) y prueba determinista de robustez. **No ejecutado en CI aún.** |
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

`PROTOCOL_VERSION` pasa a **2**. Cambios incompatibles con la Fase 1:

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

Estado de la última ejecución: todas pasan.

- `rd-crypto`: 16 tests. Incluye DPAPI real, migración del almacén de claves, verificación de
  manifiestos de release (firma falsa, artefacto modificado, downgrade).
- `rd-audit`: 5 tests. Detección de modificación, eliminación, reanudación de cadena rota y alertas.
- `rd-proto`: 11 tests. Permisos, firmas que cambian con los permisos y prueba de robustez con 20 000 entradas aleatorias.
- `rd-net`: 5 tests.
- `rd-server` (unitarias): 6 tests. Incluye límite de conexiones por IP.
- `rd-server` (integración): 7 tests de flujo completo, rechazo de firmas inválidas, código de un solo uso, límite de ráfagas y **rechazo de escalado de permisos**.
- `rd-server` (TLS): 1 test. wss con certificado de confianza, rechazo sin CA y rechazo de `ws://`.
- `rd-agent`: 11 unitarias y 1 e2e (`--ignored`, requiere escritorio) que pasa con captura real.

Prueba de humo manual: servidor con TLS y agente real conectándose con verificación de certificado;
registro, código de emparejamiento y auditoría encadenada generados correctamente.

Clippy (`--all-targets`) sin avisos.

## Pendiente

0. **Transporte directo P2P**: primera parte hecha (QUIC directo en LAN con vuelta automática al
   relay y medición de RTT). Ver [FASE3.md](FASE3.md). ICE/STUN/TURN para internet sigue pendiente.

1. **Ejecutar el fuzzing** (`cargo fuzz run channel_frame`) en Linux o CI. Requiere nightly y libFuzzer.
2. **Auditoría externa** del código y del protocolo antes de cualquier publicación.
3. **Replicación externa del hash de auditoría** (ver Limitación).
4. **Actualizador del agente** que use `rd_crypto::release::verify_release`.
5. **Firma Authenticode** de los binarios (requiere certificado comprado; ver RELEASE.md).
6. **Rate limiting y cabeceras** en un proxy de borde si se expone a internet (WAF / DDoS).
7. **Persistencia del servidor** (hoy el estado de emparejamientos y sesiones está en memoria).
8. **Estafas de soporte técnico**: avisos en la interfaz del cliente.
9. **Permisos no implementados** (portapapeles, archivos, audio): no se conceden nunca.

# Fase 1: MVP funcional (estado real)

Este documento describe lo que hay implementado, sus propiedades de seguridad y lo que
queda pendiente respecto al plan de [PLAN.md](../PLAN.md).

## Qué funciona hoy

| Área | Implementado |
|---|---|
| Identidad de dispositivo | Par de claves Ed25519 por agente y por cliente. El ID (16 hex) se deriva de la clave pública: `sha256(pubkey)[..8]`. Claves guardadas en `%LOCALAPPDATA%\RemoteDesktop`. |
| Registro del agente | Handshake con reto del servidor (`Hello.challenge`); el agente firma `rd-register-v1|challenge`. El servidor verifica firma y derivación del ID. |
| Emparejamiento | Código numérico de 6 dígitos, 5 minutos de validez, un solo uso, máximo 5 intentos. El host muestra un diálogo Sí/No antes de aceptar. El cliente valida que la clave del agente corresponde al ID. |
| Sesión | El cliente firma la solicitud (Ed25519) con claves efímeras X25519. El agente comprueba que el cliente está emparejado, verifica la firma y pide consentimiento local. El agente firma la aceptación vinculando `session_id`, `token` y ambas claves efímeras. |
| Cifrado | ChaCha20-Poly1305 con claves derivadas por X25519 + HKDF-SHA256 y AAD = `session_id`. Contadores estrictos por dirección: un paquete manipulado, reordenado o repetido se rechaza y cierra la sesión. |
| Relay | El servidor reenvía binarios entre las dos conexiones de la sesión. No conoce las claves y no puede descifrar. |
| Vídeo | Captura de pantalla con `xcap` (GDI BitBlt) y codificación JPEG por software (por defecto 20 fps, calidad 65). |
| Entrada | Ratón (movimiento absoluto, botones, rueda) y teclado (scan codes) vía `SendInput` en el host, protegido por `PermissionGuard`. |
| Indicador | Barra roja siempre visible y sin foco en la parte superior de la pantalla mientras hay sesión activa. |
| Corte de emergencia | Atajo global Ctrl+Alt+F12 en el host; el botón «Desconectar» del cliente también cierra la sesión. |
| Otros | Eliminación de dispositivos emparejados en el cliente. El agente renueva el código de emparejamiento automáticamente. |

## Flujo de una sesión

1. Agente → servidor: `Hello` (reto) → `RegisterDevice` (firma) → `Registered`.
2. Agente → servidor: `CreatePairingCode` → `PairingCode` (se muestra en consola).
3. Cliente → servidor: `PairRequest` (ID + código + clave pública) → servidor → agente: `PairingRequest` → diálogo en el host → `PairResponse` → cliente: `PairOutcome`.
4. Cliente → servidor: `SessionRequest` (firma + clave efímera) → agente: `SessionIncoming`.
5. Agente: comprueba emparejamiento y firma; pide consentimiento; `SessionResponse` (firmado + clave efímera) → cliente: `SessionReady`.
6. Ambos derivan las claves y envían `Confirm` cifrado. A partir de ahí los binarios del WebSocket se reenvían entre ambos.
7. Dentro del canal cifrado viajan `ChannelFrame`: `Confirm`, `Input(InputEvent)` (cliente → agente) y `Video{width, height, timestamp_us, jpeg}` (agente → cliente).
8. `EndSession` (de cualquiera de los dos) cierra la sesión y ambas conexiones.

## Pruebas automatizadas

- `rd-crypto`: 7 tests (identidad, firmas, derivación de claves, cifrado bidireccional, rechazo de manipulación/reordenamiento/replay/AAD incorrecto).
- `rd-proto`: 8 tests (permisos, serialización JSON, frames binarios y rechazo de frames inválidos).
- `rd-server`: 5 tests de integración (registro con firma inválida, código de un solo uso, emparejamiento rechazado, flujo completo de sesión + relay cifrado + manipulación, solicitud con firma inválida).
- `rd-agent`: tests unitarios (máquina de estados, consentimiento, inyector, almacenamiento, conversión de eventos) + prueba end-to-end `--ignored` que arranca servidor y agente reales y verifica recepción de un fotograma JPEG cifrado.
- `rd-client`: tests de almacenamiento y de traducción de teclas.

## Pendiente / limitaciones conocidas

Estas son las diferencias conscientes entre este MVP y la Fase 1 completa del plan:

1. **Transporte**: no hay P2P directo (ICE/STUN/TURN) ni WebRTC todavía. Todo el tráfico pasa por el relay del servidor. El cifrado extremo a extremo ya está resuelto a nivel de aplicación, así que el relay no ve el contenido, pero la latencia añade un salto. Sustituir el relay por WebRTC (DTLS-SRTP) o un canal directo es el siguiente gran paso de rendimiento.
2. **TLS**: el servidor sirve `ws://` sin TLS. En producción es obligatorio `wss://` con TLS 1.3 (el cifrado de aplicación no protege los metadatos de señalización ni evita que alguien con acceso a la red vea IDs y códigos de emparejamiento).
3. **Vídeo**: JPEG por software, sin H.264 por hardware, sin adaptación de resolución/bitrate y sin detección de regiones cambiadas. A 1440p o más, el rendimiento en debug es bajo; úsese release. La migración a DXGI Desktop Duplication + H.264 (NVENC/QSV/AMF) es el otro gran paso de latencia.
4. **Agente como servicio**: el agente es un proceso de consola en la sesión del usuario. No hay servicio SYSTEM, ni captura de UAC/escritorio seguro, ni Ctrl+Alt+Del.
5. **Cuentas y MFA**: no hay registro de usuarios ni inicio de sesión con MFA/passkeys. La identidad se basa en claves de dispositivo y emparejamiento aprobado por el host.
6. **Servidor**: estado en memoria, sin persistencia (PostgreSQL/Redis), sin rate limiting general, sin auditoría con cadena de hashes, sin cabeceras de seguridad ni límites por conexión.
7. **Almacenamiento de claves**: archivos en `%LOCALAPPDATA%` sin protección DPAPI/TPM.
8. **Teclado**: no se traducen símbolos que requieren Mayús/AltGr (`:`, `@`, etc. en distribución española); no hay portapapeles, transferencia de archivos, audio ni selección de monitor.
9. **Escalado**: la imagen se envía a la resolución nativa del monitor principal.
10. **Consentimiento automático**: `RD_DEV_AUTO_CONSENT=1` aprueba todo sin preguntar, pero **solo existe en compilaciones de depuración** y se usa para la prueba end-to-end. En release no está compilado.
11. **Distribución**: sin firma de código (Authenticode), sin instalador, sin actualizaciones firmadas.
12. **Cliente**: UI mínima (emparejar, conectar, ver, desconectar); sin pantalla completa ni atajos de teclado local; la sesión se corta si el cliente pierde la conexión (reconexión automática pendiente).

# Modelo de amenazas (STRIDE)

Alcance: agente (host), cliente (viewer), servidor de señalización/relay, registro de auditoría
y canal de actualizaciones. Versión: Fase 2.

## 1. Activos

| Activo | Por qué importa |
|---|---|
| Control del escritorio del host | Un atacante con control puede hacer cualquier cosa en el equipo. |
| Contenido de la pantalla y teclado | Contraseñas, datos personales y corporativos. |
| Clave privada del agente y del cliente | Suplantar el dispositivo o el cliente. |
| Lista de clientes emparejados | Quién puede conectarse sin aprobación cada vez. |
| Binario del agente | Un agente troyanizado da acceso total a todos los equipos que lo instalen. |
| Registro de auditoría | Evidencia de qué pasó y cuándo. |

## 2. Actores

- **Atacante de red**: observa y modifica tráfico entre cliente, servidor y agente.
- **Atacante externo sin cuenta**: puede conectarse al servidor y enviar mensajes arbitrarios.
- **Cliente malicioso emparejado**: ya tiene una relación de confianza; puede abusar de ella.
- **Estafador de soporte técnico**: convence a una víctima para aceptar una sesión.
- **Atacante con acceso local** al equipo del usuario (malware ya presente).
- **Operador del servidor**: no debe poder leer contenido de sesiones.

## 3. Análisis por categoría

### S — Suplantación

| Amenaza | Mitigación implementada | Riesgo residual |
|---|---|---|
| Un servidor falso se hace pasar por el servidor real | TLS 1.3 con verificación de certificado (`rd-net`); `ws://` solo con `RD_INSECURE_DEV=1`. | Si el usuario confía en una CA comprometida. |
| Un agente falso se hace pasar por un equipo emparejado | El agente firma el reto del servidor con su clave Ed25519; el ID se deriva de la clave. Cliente verifica la clave del agente contra la fijada al emparejar. | Pérdida de la clave privada del agente. |
| Cliente falso pide sesión | La solicitud va firmada y el agente comprueba que la clave está emparejada. | Clave de cliente robada. Mitigable con `rd-agent revoke`. |
| Un intermediario se coloca en la sesión (MITM sobre el relay) | Claves efímeras X25519 firmadas por ambos extremos; la firma vincula `session_id`, `token`, ambas claves y los permisos. | Ninguno conocido a nivel criptográfico. |
| Código de emparejamiento adivinado | 6 dígitos, un solo uso, 5 min, 5 intentos por código, 5 intentos/min por IP, alerta cada 5 fallos. | Un atacante con muchas IPs puede probar más códigos; el host debe aprobar siempre. |
| Un servidor QUIC falso en el canal directo | El certificado autofirmado de QUIC no se valida; la identidad se demuestra con el `Confirm` cifrado con subclaves de la sesión (X25519 firmado). | Un intermediario no puede completar el `Confirm`; sí puede provocar que el intento falle y se siga por el relay. |
| Candidato directo envenenado (SSRF / redirección) | `DirectOffer` lleva hasta 8 candidatos `host`/`srflx`/`relay`. El servidor solo reenvía del cliente de la sesión activa: `host`/`srflx` si la IP es la observada o una privada de LAN (RFC 1918 / ULA); `relay` solo si la IP coincide con `RD_TURN_SERVER` configurado en el servidor. Una lista sin candidatos válidos recibe `invalid_candidate`. El agente revalida: privada de LAN, IP del cliente declarada, loopback solo con `RD_INSECURE_DEV=1`; `relay` solo si `RD_TURN_SERVER` está configurado y la IP coincide. Solo cambia de ruta tras verificar el `Confirm` cifrado. | El cliente emparejado aún puede dirigir intentos (en orden, 6 s de dial + 3 s de Confirm cada uno) a otra IP privada de su LAN; el agente confía en el `client_ip` que declara el servidor (un servidor comprometido podría autorizar una pública); los candidatos `relay` exigen configurar el TURN en servidor y agente. Un servidor honesto no puede ser usado contra terceros. |
| Servidor STUN/TURN falso o credenciales filtradas | El descubrimiento STUN solo se hace si `RD_STUN_SERVER` está definido; un STUN falso solo puede devolver una dirección reflexiva errónea y provocar que el directo falle y se use el relay. TURN usa credenciales de larga duración (`RD_TURN_USER`/`RD_TURN_PASS`) con MESSAGE-INTEGRITY HMAC-SHA1; el contenido QUIC sigue cifrado extremo a extremo y el `Confirm` no depende del TURN. | El servidor TURN ve IPs, puertos y volúmenes de tráfico (no el contenido), y puede denegar el servicio; los candidatos relayados no llevan autenticación propia (el servidor solo valida la IP del TURN configurado). |
| Servidor embebido con certificado autofirmado (modo Compartir, D1) | El certificado y la clave se generan una sola vez en `%LOCALAPPDATA%\RemoteDesktop\app\tls` con SAN de `localhost`, `127.0.0.1`, `::1` e IPs locales. El cliente consulta la huella SHA-256 por TLS 1.3 sin enviar datos de aplicación y exige confirmación explícita la primera vez; la guarda en `known_hosts.json` por `ip:puerto`. Una huella distinta bloquea la conexión y solo se sustituye tras confirmación explícita. Las conexiones usan `connect_pinned` (verificador propio que solo acepta la huella fijada y valida las firmas TLS 1.3); el agente embebido valida el PEM del servidor. El camino clásico (CA pública/`RD_TLS_CA`) queda solo en «Opciones avanzadas». | El usuario puede aceptar una huella nueva sin comprobarla; un usuario con acceso local (malware) puede leer la clave del certificado (no usa DPAPI) y suplantar al host ante clientes que ya confían en esa huella, o reescribir `known_hosts.json`. No hay revocación de huellas. |
| Emparejamiento sin número de equipo (app única) | Con `device_id` vacío el servidor resuelve el agente por el único código activo que coincide; si hay más de uno o ninguno, rechaza como `pairing_failed`. Se mantienen el límite de 5 intentos por código, 5/min por IP, la tasa por conexión y la aprobación explícita del host (emparejamiento y sesión). | Un atacante en la LAN puede probar códigos dentro de los límites; una colisión de códigos entre dos agentes hace fallar el emparejamiento (falla cerrado, no elige víctima). |
| Cliente remoto conectándose por IP a un host de la LAN | El cliente solo abre conexiones `wss://` al `ip:puerto` que escribe el usuario; el certificado se fija por huella antes de enviar datos de aplicación. | El usuario decide a qué IP conectarse; un host malicioso en esa IP puede recibir la solicitud de emparejamiento (el código debe ser el vigente y el host real debe aprobar). |
| Fuga de la IP local del cliente | Los candidatos viajan solo por la señalización TLS hacia el servidor y el agente de la sesión. Las consultas STUN van solo al servidor configurado (`RD_STUN_SERVER`); las conexiones TURN solo al servidor configurado. | El servidor, el agente, el servidor STUN y el servidor TURN ven direcciones IP del cliente (metadatos adicionales); no hay STUN/TURN públicos por defecto. |
| Fuga de IP, puerto y huella del host en la LAN (modo Compartir) | La pantalla de Compartir muestra IPs, puerto, número y código solo en el monitor local; el handshake TLS no envía datos de aplicación y el servidor no tiene endpoint de descubrimiento ni listado público. | Cualquier equipo de la LAN puede comprobar que hay un servidor TLS escuchando en ese puerto y obtener su huella; no puede emparejar sin un código vigente y la aprobación del host. |

### T — Manipulación

| Amenaza | Mitigación | Riesgo residual |
|---|---|---|
| Modificar, reordenar o repetir paquetes de sesión | ChaCha20-Poly1305 con contadores estrictos por dirección y AAD = `session_id`. Cualquier fallo cierra la sesión y genera alerta. | Ninguno conocido. |
| Modificar el registro de auditoría | Cadena de hashes SHA-256 (`rd-audit`); `audit-verify` y la apertura del log detectan alteraciones e inserciones. | Truncar los últimos registros no se detecta solo con la cadena: replicar periódicamente el último hash a un almacén externo. |
| Modificar el binario del agente | Actualizaciones con manifiesto firmado Ed25519, hash y tamaño; rechazo de downgrade (`rd_crypto::release`). Firma de código Authenticode (ver `RELEASE.md`). | Compromiso de la clave de publicación. |
| Modificar la clave privada en disco | Clave cifrada con DPAPI (usuario de Windows). | Malware que ya actúa como el usuario puede descifrarla. |
| Modificar la huella TLS guardada o el certificado local | Las huellas están en `known_hosts.json` y el certificado/clave local en `%LOCALAPPDATA%\RemoteDesktop\app\tls`; un cambio de huella observado en el servidor se bloquea hasta confirmación explícita. | Malware local con el usuario puede reescribir `known_hosts.json` o leer la clave del certificado (sin DPAPI) y suplantar al host ante clientes que ya confían en esa huella. |
| Regla de firewall creada con UAC (D2) | Solo se lanza al pulsar «Permitir en el firewall»; PowerShell sin elevar pide UAC con `Start-Process -Verb RunAs` y ejecuta `New-NetFirewallRule` limitado a TCP, puerto actual, ruta de `rd-app.exe` y perfil `Private`; los textos se escapan para PowerShell. Si se cancela el UAC no se crea nada y se muestran instrucciones manuales. | El usuario concede UAC a un PowerShell elevado; un binario o ruta manipulados por malware local podrían ejecutar otro comando elevado si el usuario acepta el UAC. La regla persiste tras cerrar la app y debe borrarse a mano. |
| Permisos escalados por el agente | El cliente pide permisos y los firma; el servidor rechaza cualquier concesión que no sea subconjunto de lo pedido; el cliente lo vuelve a comprobar. | Un agente comprometido puede conceder lo que quiera *a su propio cliente*, pero no más de lo pedido. |
| Permisos de vista y control concedidos juntos (D4) | El host pregunta por separado «Ver tu pantalla», «Controlar tu ratón y teclado» y «Copiar y pegar texto» (este solo si se pidió). Denegar ver deniega la solicitud; permitir ver y denegar control concede solo `view`. El agente recorta después al subconjunto pedido y soportado y `PermissionGuard` bloquea la inyección sin `control`. | El usuario puede permitir control sin leer el segundo diálogo; los textos explican el alcance y Ctrl+Alt+F12 sigue disponible. |
| Consentimiento automático en pruebas | `AutoApproveForTests` existe solo con `cfg(debug_assertions)`; la prueba e2e que lo usa está condicionada a `cfg(all(test, windows, debug_assertions))`. La compilación release de `rd-app` no lo incluye ni lee `RD_DEV_AUTO_CONSENT`. | Ninguno en release. |
| El cliente remoto sobrescribe el portapapeles del host | Escribir el portapapeles exige el permiso `clipboard` pedido y concedido explícitamente en el diálogo del host; sin él `ClipboardGuard` deniega lectura y escritura; solo texto UTF-8 y máximo 256 KiB; el eco se evita con el número de secuencia. | Un cliente con permiso concedido puede sustituir el texto del portapapeles durante la sesión; el usuario debe concederlo conscientemente. |
| Transferencia de archivos (recepción en host) abusa de rutas o del disco | `FileTransferGuard` exige `file_transfer` (denegado por defecto; no se incluye en `supported()` todavía); `sanitize_filename` toma solo el nombre base y rechaza `..`, controles, caracteres reservados, dispositivos Windows y nombres largos; `FileReceiver` escribe con `create_new` sin sobrescribir en un directorio fijo, exige offsets secuenciales, limita a 100 MiB totales y 64 KiB por trozo y borra el parcial al cancelar o completar mal. | Faltan el diálogo de aceptación por archivo y el envío desde la UI del cliente (punto 6 parcial); el archivo recibido se guarda sin cifrar adicional en el directorio de recepción del host. |
| Audio remoto no autorizado o abusivo | `AudioGuard` exige el permiso `audio` (denegado por defecto; no está en `supported()`), rechaza fotogramas vacíos o > 64 KiB y valida antes de reenviar al sumidero. | No hay captura/reproducción real ni cableado en sesión (punto 6 parcial); cuando se implemente, el micrófono y el altavoz del host serán superficie sensible y necesitarán aviso visible. |

### R — Repudio

| Amenaza | Mitigación | Riesgo residual |
|---|---|---|
| El usuario niega haber aprobado una sesión | Auditoría local en el host de cada decisión (`session_decision`) con permisos pedidos y concedidos; auditoría en el servidor de cada solicitud. | Quien controla el host puede alterar el log si ya tiene privilegios: la cadena lo detecta, no lo impide. |
| El cliente niega haber pedido una sesión | Cada solicitud está firmada con la clave del cliente. | Ninguno conocido. |

### I — Divulgación de información

| Amenaza | Mitigación | Riesgo residual |
|---|---|---|
| El servidor (o un intruso en él) lee pantalla o teclas | Cifrado extremo a extremo entre cliente y agente; el servidor solo reenvía bytes cifrados. | Metadatos: quién se conecta con quién, cuándo y cuánto dura. |
| Escucha en la red | TLS 1.3 en señalización; el canal de sesión va cifrado además por dentro. | Ninguno conocido. |
| Claves en disco legibles | DPAPI en Windows. | Ver T. |
| Logs con datos sensibles | Solo se registran IDs, nombres de cliente (saneados), claves truncadas a 16 caracteres y motivos. Nunca contenido. | Nombres de cliente en el log: son datos personales. |
| Enumeración de dispositivos | IDs de 64 bits derivados de clave pública; sin listado público. | Un ID conocido sigue requiriendo código y aprobación. |
| Fuga de portapapeles, posición del cursor o archivos por el canal | El portapapeles (solo texto), el cursor (posición normalizada) y cualquier archivo viajan cifrados extremo a extremo dentro del canal de sesión; el portapapeles exige permiso separado y el cursor solo se envía durante una sesión activa. | El agente emparejado con permiso de vista/portapapeles puede recibir lo que el usuario copie o envíe; no se enmascara contenido sensible. |

### D — Denegación de servicio

| Amenaza | Mitigación | Riesgo residual |
|---|---|---|
| Inundación de mensajes | Token bucket por conexión: 50 mensajes de señalización de ráfaga y 25/s; 4000 binarios de ráfaga y 2000/s; cierre tras 200 infracciones seguidas. | Un atacante con muchas conexiones (ver siguiente). |
| Muchas conexiones desde una IP | Máximo 20 conexiones simultáneas por IP (`429`). | IPs distribuidas: requiere protección en el borde (WAF/DDoS de la nube). |
| Conexiones que nunca se autentican | Timeout de 20 s sin registro ni emparejamiento; handshake TLS con timeout de 10 s. | Conexiones lentas dentro del límite de tiempo. |
| Mensajes enormes | Límite de 8 MiB por mensaje WebSocket y 64 KiB para señalización. | Ninguno conocido. |
| Cuelgue por panic con entrada maliciosa | Decodificadores sin `unwrap` sobre datos externos; pruebas de robustez y harness de fuzzing (`fuzz/`). | Fuzzing aún no ejecutado en CI (ver FASE2.md). |
| Agente que se desconecta constantemente | El servidor reemplaza la conexión anterior del mismo ID y audita la desconexión. | Un atacante con la clave del agente puede desplazarlo. |
| Conexiones medio abiertas en el relay (P5) | El servidor envía `Ping` WebSocket cada 15 s y cierra tras 45 s sin actividad/Pong (auditoría `conn_timeout`), notificando al par y al agente. | Una red que descarta silenciosamente durante menos de 45 s sigue pareciendo viva hasta el timeout. |
| Servidor y agente embebidos escuchando en la LAN (modo Compartir) | Solo mientras la app está abierta y el usuario comparte; TCP en el puerto elegido (8443 o siguiente libre), TLS 1.3 con handshake limitado, límites de conexiones por IP, tasa, tamaño de mensaje y timeouts existentes. Al dejar de compartir o cerrar se esperan y/o abortan servidor, agente y atajo, y se libera el puerto. No se instala servicio ni arranque automático. | La IP, el puerto y la huella quedan visibles en la LAN mientras se comparte; un atacante puede consumir cuota de conexiones/intentos dentro de los límites o detectar que hay una app compartiendo. Un fallo del proceso único (servidor+agente) afecta a ambos. Sin protección DDoS de borde. |
| Servidor embebido sin límite de intentos de emparejamiento desde la LAN | Se reutilizan las defensas del servidor: 5 intentos por código, 5/min por IP, máximo 20 conexiones por IP, timeouts de autenticación y auditoría con alertas cada 5 fallos. El código solo se muestra en la pantalla local del host y el host debe aprobar cada emparejamiento y cada sesión. | Un atacante con muchas IPs de la LAN puede probar más códigos dentro de la ventana de 5 minutos; el host siempre debe aprobar. |
| Reconexión automática del cliente (A7) abusando del servidor | Máximo 5 reintentos con backoff 1→2→4→8→8 s; solo se reintentan errores de red/servidor/pérdida de vídeo; cada intento es una `SessionRequest` nueva firmada que el host debe aprobar; rechazos, versión incompatible y fin de sesión no se reintentan. | Un cliente emparejado puede generar hasta 5 solicitudes automáticas por caída; el host sigue decidiendo cada una y puede denegarlas. |

### E — Elevación de privilegios

| Amenaza | Mitigación | Riesgo residual |
|---|---|---|
| Cliente emparejado obtiene control sin permiso | Permisos por sesión; `PermissionGuard` en el inyector; el agente nunca captura si no hay `view`. `ClipboardGuard` bloquea portapapeles sin `clipboard`; `FileTransferGuard` y `AudioGuard` bloquean archivos/audio sin `file_transfer`/`audio` (no habilitados en `supported()` todavía); las pruebas automáticas cubren denegación y concesión de cada guarda. | Ninguno conocido para los permisos habilitados; archivos y audio aún no están cableados a sesiones reales. |
| Sesión dura indefinidamente | Duración máxima (`RD_MAX_SESSION_SECS`, 1 h) e inactividad (`RD_IDLE_TIMEOUT_SECS`, 15 min). | Dentro del límite, el cliente tiene el control. |
| Un cliente revocado sigue entrando | `rd-agent revoke` elimina la clave de la lista; la comprobación se hace en cada solicitud. | Sesiones ya abiertas hasta que se cierren (el corte local siempre está disponible). |
| Ejecución de código por el propio agente | `unsafe_code = "deny"` en el workspace; `unsafe` solo en módulos Win32 acotados (`dpapi.rs`, `win.rs`, `input::win`, `capture/dxgi.rs`, `media/h264.rs`), con `SAFETY` documentado y `allow(unsafe_code)` local. | Las llamadas Win32 y los MFT de Media Foundation son superficie de riesgo. |
| Entrada maliciosa al decodificador de vídeo | El H.264/JPEG solo procede del agente emparejado (clave verificada y canal cifrado); aun así el decodificador de Media Foundation procesa datos del par. | Un agente comprometido o un fallo del decodificador del sistema podría afectar al cliente; aislamiento/sandbox del decodificador pendiente. El codificador H.264 software está descartado en modo `auto` por latencia. |
| Servicio SYSTEM que lanza el helper de sesión (A1) | El servicio solo elige una sesión interactiva activa distinta de la 0 y crea `rd-agent session-helper` con el token del usuario de esa sesión; el servicio no captura, no inyecta, no escucha red ni acepta IPC. El helper sigue corriendo como el usuario y conserva consentimiento, indicador y Ctrl+Alt+F12. | Un administrador local o malware con SYSTEM puede sustituir el binario o el servicio; no hay protección anti-tampering ni modo desatendido (fuera de alcance). |

## 4. Amenazas fuera del alcance actual

- **Pantalla de login, UAC y escritorio seguro**: no se controlan (requiere servicio SYSTEM, Fase 3).
- **Malware con privilegios de administrador en el host**: puede inyectar en el proceso del agente, leer su memoria o desactivar el indicador. No hay defensa completa en espacio de usuario.
- **Compromiso del proveedor de la nube o del operador del servidor**: los metadatos siguen siendo visibles para el operador.
- **Ataques de canal lateral sobre la CPU del host**: fuera de alcance.
- **Coacción del usuario local**: el consentimiento depende de que el usuario lea el diálogo.

## 5. Riesgo social: estafas de soporte técnico

El principal vector real para este tipo de software es la ingeniería social. Medidas:
- El diálogo del host indica el **nombre del cliente** y los **permisos exactos** (ver / controlar) por separado.
- El control es **«No» por defecto**.
- Indicador rojo permanente con el modo activo y atajo de corte **Ctrl+Alt+F12**.
- El emparejamiento requiere aprobación explícita en el host; un código de soporte no basta.
- Límite de duración e inactividad.

Pendiente recomendado: avisos en la interfaz del cliente sobre estafas de soporte técnico.

## 6. Mantenimiento

Revisar este documento al cambiar el protocolo, añadir permisos (portapapeles, archivos, audio) o cambiar el modelo de confianza. Cada nueva capacidad debe añadir su fila en cada categoría STRIDE aplicable.

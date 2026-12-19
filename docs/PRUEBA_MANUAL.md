# Checklist de prueba manual (dos equipos)

Pendiente de ejecutar: requiere **dos equipos** en la misma LAN y una persona que
acepte los diálogos en el host. Este documento registra los pasos y su estado.

Preparación:

- Equipo A (host): servidor de señalización + agente (`rd-server` y `rd-agent`).
- Equipo B (control): cliente (`rd-client`).
- Certificado TLS válido para el servidor (o `RD_TLS_CA` apuntando al certificado en
  ambos equipos). Para pruebas con `ws://` local, `RD_INSECURE_DEV=1` en los tres
  procesos (solo desarrollo).
- Firewall: el agente solo hace conexiones salientes hacia el servidor; el cliente
  abre un puerto UDP efímero para el canal directo (Windows puede pedir permiso).

| # | Paso | Resultado esperado | Estado |
|---|---|---|---|
| 1 | Arrancar servidor en A y agente en A; arrancar cliente en B contra el servidor | Agente muestra ID y código; cliente conecta | Pendiente (2 equipos) |
| 2 | Emparejar desde B con ID y código; en A dos diálogos: aceptar vista y denegar control | A muestra permisos; el cliente queda emparejado | Pendiente (diálogos reales) |
| 3 | Conectar desde B sin marcar «Solo ver», aceptar solo vista en A | Sesión activa en modo «VISTA REMOTA»; mover/teclear en B no afecta a A (permiso `PermissionGuard`) | Pendiente |
| 4 | Repetir aceptando vista y control en A; mover ratón, teclear y abrir una app desde B | Entrada llega a A; la barra roja indica «CONTROL REMOTO ACTIVO» | Pendiente |
| 5 | Observar la barra de estado en B | `Canal: Directo (P2P)` en la misma LAN y RTT bajo (< 10 ms típico en LAN) | Pendiente |
| 6 | Desconectar la red de B 10 s y reconectar | La UI avisa del error y la sesión se cierra limpiamente (no queda «congelada») | Pendiente |
| 7 | Pulsar Ctrl+Alt+F12 en A durante la sesión | La sesión se corta de inmediato en ambos extremos; `audit-verify` sigue siendo válido | Pendiente (atajo real) |
| 8 | Revocar el cliente en A (`rd-agent revoke <prefijo>`) y reintentar desde B | B recibe «no autorizado»; no se crea sesión | Pendiente |
| 9 | Reiniciar el servidor durante una sesión | Los extremos muestran el error; el agente reintenta el registro | Pendiente |
| 10 | Ejecutar `rd-agent audit-verify` en A | Cadena de auditoría válida | Pendiente |
| 11 | (Opcional, NAT) Conectar B desde otra red | El directo falla y la sesión sigue por el relay | Pendiente (requiere ICE/TURN para directo) |

## Verificado en un solo equipo (sustituto parcial)

- `cargo test -p rd-agent --test e2e -- --ignored --nocapture`: agente real en
  loopback, captura DXGI real, emparejamiento, sesión, intento QUIC falso rechazado,
  canal directo y cierre coordinado. Pasa.
- `cargo test -p rd-agent --lib capture::dxgi -- --ignored --nocapture`: captura DXGI
  real y lectura de rectángulos sucios.
- Diálogos nativos y ventana del cliente: no probados con clics reales (pendiente de
  los pasos 2–4 y 7).

Registrar cada ejecución con fecha, versión (commit) y resultado cuando se haga en dos
equipos.

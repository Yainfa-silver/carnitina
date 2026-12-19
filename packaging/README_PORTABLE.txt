Escritorio remoto — versión portable
====================================

rd-app.exe es la aplicación completa: no necesita instalar Rust, .NET ni
variables de entorno.

Cómo usarla en dos equipos de la misma red
------------------------------------------
1. Copia esta carpeta al otro equipo y abre rd-app.exe en los dos.
2. En el equipo que se va a ver: pulsa «Compartir este equipo».
   - Si Windows muestra un aviso de firewall o el botón «Permitir en el
     firewall» pide permisos de administrador, acepta (solo se abre el puerto
     TCP de la aplicación en redes privadas).
3. En el otro equipo: pulsa «Conectar a otro equipo», escribe la IP, el puerto
   (si no es 8443), el código de acceso y tu nombre, y pulsa «Conectar».
4. La primera vez, comprueba que la huella SHA-256 que muestra el cliente es
   la misma que aparece en la pantalla del equipo compartido y pulsa «Confiar
   y conectar». Esa huella queda guardada: si algún día cambia, la aplicación
   bloquea la conexión y avisa.
5. En el equipo compartido, pulsa «Permitir» para el emparejamiento y después
   decide por separado si permites ver la pantalla y si permites controlar el
   ratón y el teclado. Puedes permitir solo ver.
6. Mientras se comparte, el equipo muestra una barra roja con «Terminar ahora»
   (también Ctrl+Alt+F12). Al cerrar la aplicación o pulsar «Dejar de
   compartir» se cierra el servidor integrado y se libera el puerto.

Qué se guarda en este equipo
----------------------------
- %LOCALAPPDATA%\RemoteDesktop\app: certificado TLS del modo Compartir,
  auditoría y base de datos del servidor integrado.
- %LOCALAPPDATA%\RemoteDesktop\agent: identidad del agente, clientes
  emparejados y auditoría.
- %LOCALAPPDATA%\RemoteDesktop\client: identidad del cliente, equipos
  emparejados y huellas TLS confirmadas (known_hosts.json).

La aplicación solo funciona mientras está abierta; no instala ningún servicio.
No usa variables de entorno para el uso normal. Las opciones técnicas están en
«Opciones avanzadas» dentro de la pantalla de conexión.

Modelo de amenazas y límites
----------------------------
Es un MVP sin auditoría externa: no lo uses con terceros. Detalles en
docs/THREAT_MODEL.md y docs/APP_UNICA.md del repositorio.

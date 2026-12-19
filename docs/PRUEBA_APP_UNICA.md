# Prueba manual de `rd-app` en dos PC de la misma red

Pendiente de ejecutar por el supervisor. Anota fecha, commit/versión y resultado de cada paso.
No hace falta Rust ni variables de entorno: usar `target\release\rd-app\rd-app.exe` (o la carpeta
portable copiada a cada equipo).

## Preparación

1. Dos PC Windows en la misma red local (mismo router/switch), con la app abierta en los dos.
   Anota IP de A (el que comparte) y de B (el que se conecta).
2. Comprueba en cada PC que no hay procesos `rd-app` previos y que el puerto 8443 está libre
   (`Get-NetTCPConnection -LocalPort 8443 -ErrorAction SilentlyContinue`).
3. En A pulsa **Compartir este equipo**. Debe aparecer:
   - estado **Compartiendo** en verde;
   - la lista de IPs locales, puerto (8443 o el siguiente libre si estaba ocupado), número de
     equipo y un código de acceso de 6 dígitos;
   - la huella SHA-256 del certificado.

| Comprobación | Resultado esperado | OK / fallo |
|---|---|---|
| A muestra IPs, puerto, número, código y huella | Todo visible y legible | |
| El puerto figura en escucha en A (`Get-NetTCPConnection -LocalPort <puerto> -State Listen`) | Aparece la conexión | |
| El certificado se creó en `%LOCALAPPDATA%\RemoteDesktop\app\tls` | `cert.pem` y `key.pem` presentes | |
| Cerrar y volver a pulsar Compartir | Misma huella (no se regenera el certificado) | |
| Si 8443 está ocupado por otro proceso, A elige otro puerto | El puerto mostrado es distinto de 8443 | |

## Firewall (UAC)

4. En A pulsa **Permitir en el firewall**.
   - Debe aparecer el aviso de UAC pidiendo permiso para PowerShell.
   - Acepta. La app debe mostrar «Regla creada para TCP <puerto> en redes privadas».
   - Comprueba en una consola: `Get-NetFirewallRule -DisplayName "Escritorio remoto RD*"` y que
     la regla permita TCP en ese puerto, programa `rd-app.exe`, perfil privado.
5. Pulsa otra vez el botón (la regla se reemplaza sin duplicarse) y comprueba que hay una sola
   regla con ese nombre.
6. Cancela el UAC en una tercera pulsación: la app debe mostrar «Has cancelado el permiso de
   administrador» y las instrucciones/comando manual. No debe crearse ni modificarse nada.
7. Prueba manual alternativa: con el firewall bloqueando (desactiva temporalmente la regla),
   B debe ver el error de «puerto cerrado o bloqueado» con la acción de permitir en el firewall.
8. Al terminar, borra la regla de prueba si no quieres dejarla:
   `Remove-NetFirewallRule -DisplayName "Escritorio remoto RD*"` (como administrador).

## Primera conexión (TOFU) y consentimiento separado

9. En B pulsa **Conectar a otro equipo**, escribe la IP de A, deja el puerto vacío (o el que
   muestre A si no es 8443), el código de acceso actual y un nombre visible. Pulsa **Conectar**.
10. En B aparece el modal «Confirma la identidad del otro equipo» con la huella SHA-256. Compara
    carácter a carácter con la huella que muestra A.
    - Prueba primero **Cancelar**: no debe conectarse ni guardarse nada (no aparece
      `known_hosts.json` con ese host).
    - Vuelve a intentarlo y pulsa **Confiar y conectar** solo si coincide.
11. En A debe aparecer el diálogo de emparejamiento de primera vez («\<nombre\> quiere conectarse
    a este equipo por primera vez»). Pulsa **No permitir** y comprueba que B muestra «La otra
    persona rechazó la conexión» con su acción.
12. En B repite la conexión (ahora la huella ya está guardada y no debe pedir confirmación). En
    A pulsa **Permitir** en el emparejamiento.
13. En A aparece el diálogo **Ver tu pantalla**. Pulsa **Permitir**.
14. En A aparece el siguiente diálogo **Controlar tu ratón y teclado**. Pulsa **No permitir**.
    - B debe entrar en sesión en modo «Solo mirar»; mueve el ratón y teclea en B: el escritorio
      de A no debe moverse ni recibir teclas.
    - En A no hay indicador de control, sí el aviso de que están viendo la pantalla.
15. En B pulsa **Terminar**. Ambos vuelven a estar listos; A sigue mostrando «Compartiendo» y un
    código nuevo o el vigente.
16. Repite la conexión desde B pidiendo de nuevo vista y control; en A permite esta vez los dos
    diálogos por separado. Comprueba que el ratón/teclado de B controlan A, que aparece la barra
    roja con «Terminar ahora» y que **Ctrl+Alt+F12** en A corta la sesión.
17. Si se pide portapapeles (la app pide vista y control; el permiso de portapapeles no se
    solicita desde esta UI): verificar que no aparece un tercer diálogo si no se pidió.

## Errores de diagnóstico

18. **IP incorrecta:** escribe `192.168.1.999` o texto y pulsa Conectar. Debe mostrar «La
    dirección IP no es válida» con acción, sin abrir conexión.
19. **IP inalcanzable:** escribe una IP válida de la misma subred que no exista (p. ej.
    `192.168.1.250`) o apaga el Wi-Fi de A. Debe mostrar «No se puede llegar a esa dirección IP»
    con acción (o el mensaje de puerto si el router responde RST).
20. **Puerto cerrado o bloqueado:** escribe la IP de A con un puerto donde no escuche nada
    (p. ej. 8444). Debe mostrar «El puerto está cerrado o bloqueado» con la acción del firewall.
21. **Código incorrecto o caducado:** escribe un código de 6 dígitos erróneo. Debe mostrar «Código
    de acceso incorrecto o caducado» con acción. Espera a que caduque un código (5 min desde que
    se generó) y prueba el viejo: mismo mensaje.
22. **Host rechazó:** en el diálogo de emparejamiento o de sesión de A pulsa «No permitir». B
    debe mostrar «La otra persona rechazó la conexión» con acción.
23. **Huella cambiada (bloqueo):** con la app cerrada en A, renombra
    `%LOCALAPPDATA%\RemoteDesktop\app\tls` (o borra `cert.pem` y `key.pem`) para forzar un
    certificado nuevo; vuelve a compartir en A (huella nueva). En B pulsa Conectar con la IP de A:
    debe aparecer el modal rojo «La identidad del otro equipo ha cambiado» con huella guardada y
    huella recibida. Pulsa **Cancelar**: no se conecta y la huella guardada no cambia. Repite y
    pulsa **Aceptar la nueva huella y conectar**: ahora sí conecta y guarda la nueva huella.
    Restaura después el estado que quieras.
24. **Puerto ocupado:** con A compartiendo en 8443, abre una segunda instancia de `rd-app` y
    pulsa Compartir: debe mostrar 8444 (u otro libre) en pantalla.

## Cierre y ausencia de residuos

25. Con una sesión activa, cierra la ventana de A (Cerrar) o pulsa **Dejar de compartir**.
    - B debe recibir el aviso de cierre/desconexión.
    - `Get-Process rd-app` no debe mostrar procesos en A (solo la ventana cerrada; no hay
      `rd-agent`, `rd-server` ni helpers).
    - `Get-NetTCPConnection -LocalPort <puerto> -State Listen` no debe devolver nada.
    - Vuelve a abrir `rd-app` y comprueba que puede usar el mismo puerto.
26. Repite el cierre desde B (botón **Terminar** o cerrar la ventana) y comprueba en B que no
    queda ningún proceso `rd-app` ni conexión al puerto de A.
27. Corta la red de B a mitad de sesión: B debe cerrar la sesión y mostrar un error con acción;
    A debe volver a «Compartiendo» sin procesos residuales. Al reconectar, A pedirá aprobación
    de nuevo (modo atendido).

## Registro

| Paso | Fecha | Commit | Resultado | Observaciones |
|---|---|---|---|---|
| | | | | |

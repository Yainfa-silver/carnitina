# Política de seguridad

## Reportar una vulnerabilidad

No abras issues públicos para vulnerabilidades. Escribe a `security@PENDIENTE.example` con:

- Descripción y componente afectado (agente, cliente, servidor, auditoría, actualizaciones).
- Pasos para reproducir.
- Impacto estimado.

Respuesta inicial en un máximo de 72 horas.

## Garantías de diseño

- **Transporte**: TLS 1.3 obligatorio para la señalización. Verificación del certificado en cliente y agente.
- **Extremo a extremo**: la sesión va cifrada con ChaCha20-Poly1305 y claves efímeras X25519 firmadas por ambas partes. El servidor no puede leer pantalla ni teclas.
- **Identidad**: cada dispositivo y cliente tiene una clave Ed25519. El ID se deriva de la clave.
- **Consentimiento**: emparejamiento y cada sesión requieren aprobación local en el host. El control es «No» por defecto.
- **Permisos mínimos**: ver y controlar son permisos separados. El agente nunca concede más de lo pedido.
- **Límites**: tasa de mensajes, conexiones por IP, intentos de emparejamiento, duración e inactividad.
- **Auditoría**: registros con cadena de hashes en el servidor y en el agente, con alertas.
- **Claves en reposo**: DPAPI en Windows.
- **Sin puertos entrantes en el agente**: todas sus conexiones son salientes.
- **Sin `unsafe`** fuera de los módulos Win32 y DPAPI, documentados con `SAFETY`.

## Estado

La Fase 2 está implementada y probada, pero **no ha pasado auditoría externa**.
Ver [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) y [docs/FASE2.md](docs/FASE2.md) para riesgos residuales y pendientes.
No usar en entornos de producción hasta completar la auditoría.

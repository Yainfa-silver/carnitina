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
- **Sin `unsafe`** fuera de los módulos Win32, DPAPI, DXGI y Media Foundation; cada bloque
  `unsafe` explícito lleva comentario `SAFETY` y el lint `undocumented_unsafe_blocks`
  está en `deny` (ver [docs/BLOQUE_D.md](docs/BLOQUE_D.md)).
- **Dependencias**: `cargo audit` sin vulnerabilidades y `cargo deny check` en verde;
  fuzzing nativo ejecutado y objetivos de libFuzzer en CI (1 h por objetivo, pendiente de
  ejecutar en GitHub).

## Estado

La Fase 2 y los Bloques A–D están implementados y probados (105 pruebas + 4 de escritorio,
fuzzing nativo y auditoría de dependencias), pero **no ha pasado auditoría externa ni la
prueba manual en dos equipos**. Ver [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md),
[docs/BLOQUE_D.md](docs/BLOQUE_D.md) y [docs/PRUEBA_MANUAL.md](docs/PRUEBA_MANUAL.md).
No usar en entornos de producción hasta completar la auditoría.

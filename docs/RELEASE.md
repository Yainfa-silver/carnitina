# Publicación firmada de binarios

Objetivo: que un usuario pueda comprobar que el agente que instala es el que publicó el proyecto,
y que el propio agente rechace versiones no firmadas o anteriores.

## 1. Firma de código Windows (Authenticode)

Requisitos: certificado de firma de código (OV o EV). Un certificado EV reduce los avisos de
SmartScreen más rápido, pero es más caro y exige hardware (token) o HSM en la nube.

```powershell
cargo build --release --workspace

# Firma con marca de tiempo (el timestamp mantiene la validez tras expirar el certificado)
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
  /a target\release\rd-agent.exe target\release\rd-client.exe

# Verificación
signtool verify /pa /v target\release\rd-agent.exe
```

Los binarios firmados no deben incluir secretos. Revisar con `cargo tree` y `cargo audit` antes de firmar.

## 2. Manifiesto firmado para actualizaciones

El manifiesto lo firma una clave Ed25519 de publicación, distinta de cualquier clave de dispositivo.
La clave privada de publicación vive **offline** (o en un HSM) y nunca en el repositorio ni en CI
sin aprobación manual.

Formato (`ReleaseManifest` en `rd_crypto::release`):

```json
{
  "version": "0.2.0",
  "artifact": "rd-agent.exe",
  "sha256": "<sha256 del binario firmado con signtool>",
  "size": 12345678
}
```

El manifiesto se firma sobre sus bytes JSON exactos. El agente verifica, en este orden:

1. Firma Ed25519 del manifiesto con la clave de publicación embebida en el binario.
2. Tamaño y SHA-256 del artefacto descargado.
3. Versión estrictamente mayor que la instalada (rechazo de downgrade).

Si cualquiera falla, no se instala nada.

> Estado: la verificación está implementada y probada en `rd_crypto::release`. El mecanismo de
> descarga e instalación del agente aún no está conectado (pendiente en Fase 3).

## 3. Rotación de claves

- La clave de publicación lleva fecha de caducidad documentada.
- Antes de rotarla, se publica una versión que acepte **ambas** claves durante una ventana.
- Si la clave se compromete: publicar una versión de emergencia firmada con la clave nueva y
  retirar la antigua del binario.

## 4. Checklist antes de publicar

- [ ] `cargo test --workspace` y `cargo clippy --workspace --all-targets` sin errores.
- [ ] Prueba e2e del agente (`cargo test -p rd-agent --test e2e -- --ignored`).
- [ ] `cargo audit` sin vulnerabilidades sin resolver.
- [ ] Fuzzing ejecutado sin fallos (ver `fuzz/`).
- [ ] Binarios firmados con Authenticode y verificados con `signtool verify`.
- [ ] Manifiesto generado, firmado offline y verificado con `verify_release`.
- [ ] Notas de versión con cambios de seguridad.

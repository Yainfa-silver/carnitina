# Captura DXGI y códec H.264

> **Nota de estado (19/12/2026).** Esta fase introdujo el protocolo **v4**; el actual es
> **v7**. El Bloque B (ver [BLOQUE_B.md](BLOQUE_B.md)) resolvió después las copias de
> captura, los rectángulos sucios, la petición de fotograma clave y los hilos de
> captura/codificación/decodificación. Lo que sigue describe la Fase 4 y las
> correcciones se indican donde aplica.

Bloque siguiente tras el canal directo P2P: reducir el coste de captura/codificación.
Estado: **DXGI Desktop Duplication operativo**; **pila H.264 (Media Foundation) operativa
por software**; **H.264 por hardware (NVENC) detectado y configurado pero aún no funcional**.

## Qué hay ahora

### Captura DXGI Desktop Duplication (`crates/agent/src/capture/dxgi.rs`)

- Backend por defecto en Windows (`RD_CAPTURE=auto`): intenta DXGI y si falla (monitor
  rotado, sin salidas, error de dispositivo) cae a la captura GDI con xcap.
  `RD_CAPTURE=dxgi` lo fuerza; `RD_CAPTURE=xcap` usa solo GDI.
- **Solo se captura y codifica cuando el escritorio cambia**. Las actualizaciones que
  solo mueven el puntero se ignoran (antes, con xcap, se enviaban 20 fps siempre).
- Si el escritorio lleva 2 s sin cambiar se reenvía el último fotograma (refresco para
  recuperación de decodificadores y para no dejar la sesión sin imagen).
- Imagen B8G8R8A8 de DXGI convertida a RGBA en un único búfer reutilizado y compartido
  con `Arc` (sin copias por fotograma desde el Bloque B; antes se convertía a un búfer y
  se clonaba), y solo en la región sucia.
- `DXGI_ERROR_ACCESS_LOST` / dispositivo perdido se convierten en `CaptureError::Lost`:
  el hilo de captura cierra la fuente, espera 200 ms y la recrea (cambio de resolución,
  UAC, bloqueo de sesión, etc.).
- El bucle de captura limita a `RD_FPS` y descarta fotogramas si el consumidor va lento.

### Códec H.264 (`crates/media`, nuevo crate `rd-media`)

- `color`: conversión RGBA ↔ NV12 con aritmética entera (BT.709 rango limitado),
  con zancadas y recorte.
- `h264::Encoder` (Media Foundation):
  - enumera MFT hardware (`NVENC`, Quick Sync, AMF) y, si no sirve, el software
    de Microsoft; desbloquea MFT asíncronos (`MF_TRANSFORM_ASYNC_UNLOCK`), entrega
    gestor D3D11 (`MFT_MESSAGE_SET_D3D_MANAGER`) y conduce eventos
    `METransformNeedInput` / `METransformHaveOutput`;
  - modo CBR, GOP corto (`2·fps`), sin B-frames, baja latencia cuando el MFT lo admite;
  - salida Annex B autocontenida: SPS/PPS antepuestos a cada fotograma clave si el
    MFT no los incluye en banda.
- `h264::Decoder` (Media Foundation): H.264 → NV12 con `CODECAPI_AVLowLatencyMode`,
  recorte del relleno de alineación (p. ej. NV12 640×368 → 640×360), reconversión a RGBA.
- `Encoder::new` (hardware→software) y `Encoder::new_software` (solo software, pruebas).

### Integración

- **Protocolo v4 en esta fase** (actual **v7**): `ChannelFrame::VideoH264 { width, height,
  timestamp_us, keyframe, data }` (tipo 6). El JPEG existente (`ChannelFrame::Video`) se
  mantiene; el Bloque B añadió `VideoPatch` y `RequestKeyframe`.
- **Agente** (`RD_VIDEO`):
  - `auto` (por defecto): H.264 solo si el MFT es por hardware. Si el primer fotograma
    falla al codificar (caso actual del NVENC), se cambia a JPEG automáticamente **sin
    cortar la sesión**.
  - `jpeg`: fuerza JPEG.
  - `h264`: fuerza H.264 hardware o software (útil para pruebas; ver limitaciones).
  - `RD_VIDEO_BITRATE_KBPS` (por defecto 8000).
- **Cliente**: decodifica JPEG y H.264 (decodificador persistente; tras un error se
  recrea y se espera al siguiente fotograma clave). Funciona por relay y por canal directo.

## Verificación

- `cargo test --workspace`: todas las pruebas pasan. `rd-media` tiene **5 pruebas**:
  conversión de color (2), detección de NAL y extracción de SPS/PPS, roundtrip real
  H.264 (45 paquetes con el MFT software de Microsoft) y cambio de resolución a mitad
  de flujo (Bloque B). Recuento total actual en [BLOQUE_D.md](BLOQUE_D.md).
- `cargo clippy --workspace --all-targets -- -D warnings`: sin avisos.
- `cargo build --release --workspace`: correcto.
- Prueba DXGI real (`cargo test -p rd-agent --lib capture::dxgi -- --ignored --nocapture`):
  fotograma inicial 2560×1440 y lecturas posteriores con rectángulos sucios reales
  (verificado tras el Bloque B).
- e2e real (`cargo test -p rd-agent --test e2e -- --ignored --nocapture`): pasa con
  captura DXGI activa, relay (2560×1440 JPEG), intento QUIC falso rechazado, canal
  directo QUIC (`Pong` + vídeo directo) y cierre coordinado (ampliado en Bloques B y C).
  Los logs muestran: `captura: DXGI Desktop Duplication`, `vídeo: H.264
  codec=NVIDIA H.264 Encoder MFT hardware=true`, fallo al codificar, cambio automático
  a JPEG y vídeo funcionando.

## Métricas del códec software (contexto para entender la política `auto`)

Con el codificador software de Microsoft (`H264 Encoder MFT`), en la prueba de roundtrip:

- El primer paquete no sale hasta el **fotograma 17** (buffer de ~16 fotogramas).
- El decodificador software no entrega el primer fotograma hasta el **paquete ~35**
  (45 paquetes de entrada → 8 fotogramas de salida en la prueba).

Es decir, varios cientos de ms de latencia: válido para transcodificación, no para
escritorio remoto interactivo. Por eso `auto` no lo usa.

## Limitaciones y pendientes

1. **NVENC por hardware aún no codifica.** Se enumera (`NVIDIA H.264 Encoder MFT`), se
   desbloquea, se configuran tipos H.264/NV12, se le entrega el gestor D3D11 y responde
   a los eventos (NeedInput/HaveOutput), pero `ProcessOutput` devuelve `E_UNEXPECTED`
   con muestras NV12 en memoria del sistema. Siguiente paso: alimentarlo con superficies
   D3D11 (`IMFDXGIBuffer`/`IMFTexture` en textura NV12) y liberar muestras con
   `IMFTrackedSample`. Alternativa: AMF/Quick Sync si su MFT acepta memoria del sistema.
2. Mientras tanto el vídeo real sigue siendo **JPEG por software**; el módulo H.264
   existe, está probado en software y el cliente ya lo decodifica.
3. **DXGI**:
   - Rectángulos sucios (`GetFrameDirtyRects`/`GetFrameMoveRects`): **resuelto en el
     Bloque B** (se consultan, se codifica la región sucia como parche JPEG).
   - Monitores rotados no soportados (se cae a GDI).
   - Un solo monitor (la primera salida adjunta al escritorio).
   - Sin HDR/color amplio; formato B8G8R8A8.
   - El cursor hardware no forma parte de la imagen (igual que antes con GDI).
   - El contenido protegido (DRM) aparece en negro; no se detecta `ProtectedContentMaskedOut`.
   - El refresco de 2 s reenvía el fotograma completo (coste de ancho de banda con
     pantalla estática); cuando el códec sea H.264 convendrá un fotograma clave periódico.
4. **H.264**: sin negociación de códec por sesión (el agente decide; el cliente acepta
   ambos); sin control de congestión específico. La **petición de fotograma clave del
   cliente** (`RequestKeyframe`) se añadió en el Bloque B. El decodificador de hardware
   (NVDEC) no se usa (se prefiere el software, que funciona sin dispositivo D3D). Los
   parches JPEG no aplican a H.264 (sin ROI).
5. **Protocolo v4 en esta fase**, actual **v7** (incompatible con agentes/clientes de
   fases anteriores).
6. Lo de fases previas: fuzzing y auditoría de dependencias hechos en el Bloque D
   ([BLOQUE_D.md](BLOQUE_D.md)); siguen pendientes la ejecución de libFuzzer en CI, la
   auditoría externa, el actualizador y ICE/STUN/TURN para internet.

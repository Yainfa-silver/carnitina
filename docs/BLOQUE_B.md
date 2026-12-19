# Bloque B: vídeo y rendimiento (estado real)

Fecha: 19/12/2026. Complementa a [ESTUDIO_Y_PLAN.md](ESTUDIO_Y_PLAN.md). Cubre B.1–B.6.

## Qué cambia

### B.1 — Sin copias y conversión rápida (DXGI)

`crates/agent/src/capture/dxgi.rs`:

- Un único búfer RGBA (`canvas: Arc<Vec<u8>>`) se reutiliza entre fotogramas y se
  comparte con el fotograma entregado sin copiarlo. Si el consumidor aún lo retiene,
  no se adquiere otro fotograma: DXGI acumula los cambios y el siguiente acquire los
  incluye.
- La conversión BGRA→RGBA se hace **en el búfer reutilizado** (operaciones de 32 bits
  por píxel en little-endian) y solo sobre la región sucia.
- Si un fotograma no cabe en la cola del codificador, el hilo de captura lo descarta y
  llama a `FrameSource::recover_delivery`: la captura reprograma esos cambios para el
  siguiente fotograma (no se pierden ni se acumula latencia).
- Medición real (release, 2560×1440, 5 rondas con búferes calientes,
  `cargo test --release -p rd-agent --lib bench_conversion_1440p -- --ignored --nocapture`):
  **antiguo 5209 µs (conversión escalar + clon completo) → nuevo 1522 µs, reducción
  70,8 %**. Cero copias completas extra por fotograma.

### B.2 — Decodificación fuera del hilo de UI

`crates/client/src/decode.rs` (nuevo), `app.rs`, `main.rs`:

- Hilo `rd-decode` con cola de entrada acotada (2) y ranura de salida «último
  fotograma»; la UI solo entrega fotogramas codificados con `try_send` y sube a
  textura el último RGBA decodificado.
- Decodifica JPEG completos, **aplica parches JPEG sobre un lienzo** y decodifica
  H.264 con `rd_media::h264::Decoder` (recorte visible del SPS y `timestamp_us` reales).
- Si la cola se llena o la ruta cambia (`mark_discontinuity`), se descarta lo pendiente
  y se pide al agente un fotograma autocontenido (`RequestKeyframe`). Errores del
  decodificador también disparan la petición.
- Pruebas: `jpeg_completo_y_parche_se_aplican_sobre_el_lienzo`,
  `discontinuidad_descarta_parche_y_pide_fotograma_completo` y
  `submit_es_no_bloqueante_con_un_jpeg_grande` (con un JPEG 1920×1080, `submit` vuelve
  en < 2 ms).

### B.3 — Codificación no bloqueante y selección estable de códec

`crates/agent/src/encode/pipeline.rs` (nuevo), `transport/mod.rs`, `rd-media`:

- Hilo `rd-encode` propio con cola acotada captura→codificador (capacidad 1) y
  codificador→red (capacidad 2). El hilo de captura (`rd-capture`) solo captura y hace
  `try_send` (no espera nunca al codificador; prueba
  `encolar_fotograma_no_bloquea_aunque_el_codificador_este_ocupado`: 50 envíos en < 2 ms).
- El códec se elige **una sola vez por sesión** (`SelectedCodec`); un cambio de
  resolución reconfigura el mismo códec (o cae a JPEG si el hardware falla). El
  fallback H.264→JPEG se mantiene dentro del hilo codificador.
- En `rd-media` las esperas activas (`yield_now`) de la codificación asíncrona se
  sustituyeron por esperas pasivas (`sleep` de 200 µs), ahora que no bloquean a la
  captura ni a la red.

### B.4 — Timestamps y recorte reales (SPS)

`crates/media/src/h264.rs`, `client/net.rs`, `client/decode.rs`:

- `sps_dimensions()`: parser del SPS (Annex B, exp-Golomb sin/con signo, perfiles altos
  con listas de escalado, cropping) que devuelve las **dimensiones visibles** ya
  recortadas. `Decoder` las toma del SPS (la pista del paquete queda como reserva) y
  reinicia el MFT si un SPS nuevo cambia la resolución a mitad de flujo.
- `ChannelFrame::VideoH264.timestamp_us` y `Video`/`VideoPatch.timestamp_us` se
  propagan hasta `rd_media::h264::Decoder::decode(..., timestamp_us)`; antes H.264
  recibía siempre 0.
- Pruebas: `cambio_de_resolucion_a_mitad_de_stream` (320×180 → 640×360 en el mismo
  decodificador; los fotogramas posteriores salen 640×360 con timestamps de la segunda
  tanda) y verificación del SPS en el roundtrip (640×360 frente al codificado 640×368).

### B.5 — Rectángulos sucios y parches JPEG

- **Captura** (`dxgi.rs`): consulta `GetFrameDirtyRects` y `GetFrameMoveRects` con
  búferes dimensionados por `TotalMetadataBufferSize` (llamar con búfer nulo devuelve
  `E_INVALIDARG`; verificado en escritorio real). Une rectángulos sucios y de
  movimiento (origen y destino) en una caja envolvente; si cubre ≥ 60 % de la pantalla
  o no hay información, entrega fotograma completo (`dirty_rects` vacío).
- **Codificación** (`encode/mod.rs`): si el fotograma trae `dirty_rects` pequeños, el
  JPEG se codifica solo de esa región y se marca `keyframe = false`, `region = Some`.
  La petición de fotograma clave (`force_full`) fuerza siempre un completo.
- **Protocolo v6** (incompatible con v5):
  - `ChannelFrame::VideoPatch { x, y, width, height, timestamp_us, jpeg }` (tipo 7):
    sustituye esa región del lienzo del cliente.
  - `ChannelFrame::RequestKeyframe` (tipo 8): cliente → agente, pide un fotograma
    autocontenido. El agente lo acepta por relay y por canal directo, marca el gate y
    el codificador fuerza el siguiente completo/clave.
- **Gate unificado** (`encode/gate.rs`): un paquete no autocontenido (inter-frame H.264
  o parche JPEG) nunca se envía si se perdió algo antes o cambió la ruta; se descarta
  hasta el siguiente completo/clave y se pide uno forzado. Cubre también la pérdida de
  paquetes en la cola del canal directo.
- **Cliente**: `DecodeWorker` mantiene el lienzo, aplica parches con comprobación de
  límites y dimensiones; un parche sin completo previo o fuera de rango se descarta y
  pide resincronizar.
- Medición de ancho de banda (prueba `parche_de_reloj_reduce_el_peso_mas_de_un_80_por_ciento`,
  2560×1440, calidad 65, región 120×40): **fotograma completo 330 180 B → parche 1025 B,
  reducción 99,7 %**.

### B.6 — Heurística de «solo puntero»

- Predicado aislado `is_pointer_only(info)` = `LastPresentTime == 0 && AccumulatedFrames == 0`,
  con prueba unitaria.
- Prueba real `mover_el_cursor_no_anade_fotogramas` (requiere escritorio interactivo):
  compara 0,75 s sin entrada con 0,75 s moviendo el cursor. En esta máquina el
  escritorio tiene cambios ambientales continuos (14 fotogramas en ambos tramos: el
  cursor no añadió ninguno). En un escritorio realmente quieto la línea base es 0 y la
  exigencia es de 0 fotogramas. Condición documentada: la omisión solo es fiable si no
  hay otras ventanas animándose; si el escritorio cambia, DXGI entrega un fotograma con
  rectángulos sucios reales y el cursor viaja en el mismo fotograma que ese cambio.

## Verificación ejecutada

- `cargo test --workspace`: **98 pruebas pasan**, 4 ignoradas (3 de captura/benchmark
  con escritorio y la e2e).
- `cargo clippy --workspace --all-targets -- -D warnings`: sin avisos.
- `cargo test -p rd-agent --test e2e -- --ignored --nocapture`: pasa con DXGI real
  (2560×1440 JPEG por relay y por canal directo QUIC; log: `captura: DXGI Desktop
  Duplication`, `vídeo: H.264 codec=NVIDIA H.264 Encoder MFT hardware=true`, fallback
  automático a JPEG y `canal directo P2P activo`).
- Pruebas reales de captura: `captura_dxgi_obtiene_fotograma` (rectángulos sucios
  reales de 2–17 regiones), `mover_el_cursor_no_anade_fotogramas` y
  `bench_conversion_1440p` en release.

## Limitaciones y pendientes

1. **H.264 por hardware sigue sin codificar** (NVENC, `E_UNEXPECTED` con memoria del
   sistema; requiere superficies D3D11). `auto` sigue usando JPEG; con parches, el
   ancho de banda en pantalla mayormente estática ya es bajo.
2. **Parches solo con JPEG**. No hay ROI para H.264; cuando se active hardware habrá
   que decidir entre parches JPEG para escritorio estático y vídeo H.264 continuo.
3. **Un solo rectángulo (caja envolvente)**: cambios muy dispersos pueden superar el
   60 % y enviarse completos.
4. **La UI sube la textura completa** en cada parche (no se usa actualización parcial
   de textura); el coste es de GPU/subida, no de decodificación ni de red.
5. **No medido con la app gráfica interactiva**: la ganancia de FPS de UI frente a
   20 fps de 1440p se infiere de las pruebas del hilo trabajador (`submit` < 2 ms) y no
   de una medición de `frame_time` de egui con clics reales.
6. **Escritorio de pruebas con actividad ambiental**: no fue posible validar «cero
   fotogramas con escritorio quieto» en esta máquina; sí que el cursor no añade
   fotogramas y que los rectángulos sucios que llegan son reales.
7. El refresco completo de 2 s sigue enviando pantalla completa cuando no hay cambios
   (resincronización intencional); se puede alargar o hacer bajo petición más adelante.
8. `RD_VIDEO=h264` (software) mantiene la latencia alta ya conocida (buffer ~17
   fotogramas); no está pensado para uso interactivo.

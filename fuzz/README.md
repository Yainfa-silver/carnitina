# Harness de fuzzing (`fuzz/`)

Crate independiente del workspace (no hereda sus lints ni se compila con el resto).
Contiene:

- `src/lib.rs`: funciones ejercitadas por todos los objetivos y semillas iniciales.
- `fuzz_targets/`: 4 objetivos de `cargo-fuzz` (libFuzzer, guiado por cobertura):
  - `channel_frame`: `ChannelFrame::decode` + ida y vuelta de codificación/decodificación.
  - `signal_message`: parseo JSON de `SignalMessage` + ida y vuelta.
  - `h264_decode`: parser puro H.264 Annex B (`sps_dimensions`, `extract_param_sets`,
    `nal_types`), el mismo que aplica el decodificador a paquetes del agente.
  - `direct_frame`: parser de tramas con prefijo de longitud del canal directo QUIC y
    decodificación de la carga como `ChannelFrame`.
  - Cualquier pánico, desbordamiento o bucle infinito cuenta como fallo.
- `src/bin/native_fuzz.rs`: runner de mutación nativo (sin libFuzzer) para poder
  ejecutar campañas en Windows, donde `cargo fuzz run` no está soportado.

## `cargo-fuzz` (Linux/macOS; CI lo ejecuta en Ubuntu)

```bash
rustup toolchain install nightly
cargo install cargo-fuzz --locked

cd fuzz
./fuzz.sh            # 1 hora por objetivo (por defecto), corpus en corpus/
                     # y artefactos de fallo en artifacts/
# O un objetivo concreto:
cargo +nightly fuzz run h264_decode -- -max_total_time=3600
```

`cargo fuzz build` compila en Windows, pero la ejecución de libFuzzer no está
soportada por `cargo-fuzz` fuera de sistemas Unix; por eso el job de CI lo ejecuta
en `ubuntu-latest`.

## Runner nativo (Windows / cualquier plataforma)

```powershell
cd fuzz
# Compila y ejecuta 120 s de mutación sobre un objetivo (con nightly o stable):
cargo run --release --bin native_fuzz -- channel_frame 120
```

- Corpus persistido: `native-corpus/<objetivo>/`; artefactos de fallo:
  `native-artifacts/<objetivo>/`.
- `RD_FUZZ_SEED=<u64>` hace reproducible la campaña.
- Es mutación dirigida por corrupción (sin cobertura): complementa a libFuzzer y
  sirve para ejecutar fuzzing real en Windows; no sustituye al job de CI.

## Pruebas del propio harness

```powershell
cargo test --manifest-path fuzz/Cargo.toml --lib
```

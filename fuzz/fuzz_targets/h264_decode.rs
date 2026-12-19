#![no_main]

use libfuzzer_sys::fuzz_target;

// Parser H.264 Annex B (SPS/cropping, extracción de SPS/PPS, tipos de NAL) que
// procesa paquetes de vídeo recibidos del agente. Entradas arbitrarias no
// pueden provocar pánico ni desbordamiento.
fuzz_target!(|data: &[u8]| {
    rd_fuzz::h264_decode(data);
});

#![no_main]

use libfuzzer_sys::fuzz_target;

// Tramas del canal directo QUIC (prefijo de longitud u32 big-endian + carga).
// Valida el parser de longitudes y el decodificador de `ChannelFrame` sobre la carga.
fuzz_target!(|data: &[u8]| {
    rd_fuzz::direct_frame(data);
});

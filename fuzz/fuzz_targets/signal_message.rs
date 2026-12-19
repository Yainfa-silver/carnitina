#![no_main]

use libfuzzer_sys::fuzz_target;

// Señalización JSON arbitraria de la red: parsear nunca debe provocar pánico y
// un mensaje válido debe sobrevivir a la ida y vuelta JSON.
fuzz_target!(|data: &[u8]| {
    rd_fuzz::signal_message(data);
});

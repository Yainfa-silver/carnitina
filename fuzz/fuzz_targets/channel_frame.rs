#![no_main]

use libfuzzer_sys::fuzz_target;

// Cualquier entrada debe decodificarse sin pánico: el agente y el cliente
// procesan frames que llegan de la red. Además, una trama válida debe sobrevivir
// a codificarse y decodificarse de nuevo.
fuzz_target!(|data: &[u8]| {
    rd_fuzz::channel_frame(data);
});

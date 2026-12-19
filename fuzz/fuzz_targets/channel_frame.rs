#![no_main]

use libfuzzer_sys::fuzz_target;
use rd_proto::ChannelFrame;

// Cualquier entrada debe decodificarse sin pánico: el agente y el cliente
// procesan frames que llegan de la red.
fuzz_target!(|data: &[u8]| {
    let _ = ChannelFrame::decode(data);
});

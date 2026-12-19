#![no_main]

use libfuzzer_sys::fuzz_target;
use rd_proto::SignalMessage;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<SignalMessage>(data);
});

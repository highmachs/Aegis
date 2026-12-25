#![no_main]

use alloy_primitives::Address;
use libfuzzer_sys::fuzz_target;
use policy_codec::compile_toml;

fuzz_target!(|data: &[u8]| {
    if let Ok(src) = std::str::from_utf8(data) {
        let _ = compile_toml(src, Address::repeat_byte(0xAA), None);
    }
});

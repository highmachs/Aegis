#![no_main]

use libfuzzer_sys::fuzz_target;
use policy_codec::{decode_policy_blob, encode_policy_blob};

fuzz_target!(|data: &[u8]| {
    if let Ok(rules) = decode_policy_blob(data) {
        let reencoded = encode_policy_blob(&rules);
        let decoded2 = decode_policy_blob(&reencoded).expect("canonical re-encode must decode");
        assert_eq!(rules, decoded2);
    }
});

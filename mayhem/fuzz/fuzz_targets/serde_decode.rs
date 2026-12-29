#![no_main]
use crypto_bigint::{BoxedUint, U256};
use crypto_bigint_fuzz::{big, big_fixed};
use libfuzzer_sys::fuzz_target;

// Arbitrary bytes fed to serde_json for the integer `Deserialize` impls (hex string via serdect);
// anything accepted must serialize and deserialize back to the same value and precision.
fuzz_target!(|data: &[u8]| {
    if let Ok(v) = serde_json::from_slice::<BoxedUint>(data) {
        let enc = serde_json::to_vec(&v).expect("serialize accepted value");
        let back: BoxedUint = serde_json::from_slice(&enc).expect("re-decode of own encoding");
        assert_eq!(back.bits_precision(), v.bits_precision());
        assert_eq!(big(&back), big(&v));
    }
    if let Ok(v) = serde_json::from_slice::<U256>(data) {
        let enc = serde_json::to_vec(&v).expect("serialize accepted value");
        let back: U256 = serde_json::from_slice(&enc).expect("re-decode of own encoding");
        assert_eq!(big_fixed(&back), big_fixed(&v));
    }
});

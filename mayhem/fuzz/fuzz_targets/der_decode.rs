#![no_main]
use crypto_bigint::{BoxedUint, U256};
use crypto_bigint_fuzz::{big, big_fixed};
use der::{Decode, Encode};
use libfuzzer_sys::fuzz_target;

// Arbitrary bytes fed to the ASN.1 DER INTEGER decoders (fixed and heap-backed); anything
// accepted must re-encode and decode back to the same value.
fuzz_target!(|data: &[u8]| {
    if let Ok(v) = U256::from_der(data) {
        let enc = v.to_der().expect("encode accepted value");
        assert_eq!(big_fixed(&U256::from_der(&enc).unwrap()), big_fixed(&v));
    }
    if let Ok(v) = BoxedUint::from_der(data) {
        let enc = v.to_der().expect("encode accepted value");
        assert_eq!(big(&BoxedUint::from_der(&enc).unwrap()), big(&v));
    }
});

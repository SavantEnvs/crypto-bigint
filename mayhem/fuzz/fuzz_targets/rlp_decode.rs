#![no_main]
use crypto_bigint::{U64, U256, U512};
use crypto_bigint_fuzz::big_fixed;
use libfuzzer_sys::fuzz_target;

// Arbitrary bytes fed to the RLP decoder for fixed-size integers (`rlp::Decodable for Uint`);
// anything accepted must re-encode and decode back to the same value.
fuzz_target!(|data: &[u8]| {
    macro_rules! go {
        ($t:ty) => {
            if let Ok(v) = rlp::decode::<$t>(data) {
                let enc = rlp::encode(&v);
                let back = rlp::decode::<$t>(&enc).expect("re-decode of own encoding");
                assert_eq!(big_fixed(&back), big_fixed(&v));
            }
        };
    }
    go!(U64);
    go!(U256);
    go!(U512);
});

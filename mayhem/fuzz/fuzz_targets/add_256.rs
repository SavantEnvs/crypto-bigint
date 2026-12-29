#![no_main]
use libfuzzer_sys::{Corpus, fuzz_target};
use crypto_bigint_fuzz::modops;

// 256-bit fixed-size integers: modular add/sub/mul/neg and square_wide against num-bigint.
fuzz_target!(|data: &[u8]| -> Corpus { modops::run::<{ 256 / crypto_bigint::Limb::BITS as usize }>(data) });

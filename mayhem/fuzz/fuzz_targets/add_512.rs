#![no_main]
use libfuzzer_sys::{Corpus, fuzz_target};
use crypto_bigint_fuzz::modops;

// 512-bit fixed-size integers: modular add/sub/mul/neg and square_wide against num-bigint.
fuzz_target!(|data: &[u8]| -> Corpus { modops::run::<{ 512 / crypto_bigint::Limb::BITS as usize }>(data) });

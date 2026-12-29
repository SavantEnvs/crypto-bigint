#![no_main]
use crypto_bigint::{BoxedUint, Limb, U256};
use crypto_bigint_fuzz::{big, big_fixed};
use libfuzzer_sys::{Corpus, fuzz_target};
use num_bigint::BigUint;

// Input: 2 bytes of precision selector, then payload. Big/little-endian slice decoders and the
// hex decoder (fixed and heap-backed), cross-checked against num-bigint.
fuzz_target!(|data: &[u8]| -> Corpus {
    if data.len() < 2 {
        return Corpus::Reject;
    }
    // bits_precision of at least 1 bit, up to 2048.
    let prec = 1 + u32::from(u16::from_le_bytes([data[0], data[1]])) % 2048;
    let bytes = &data[2..];
    let be = BigUint::from_bytes_be(bytes);
    let le = BigUint::from_bytes_le(bytes);

    // Documented: bits of the most significant byte above `bits_precision` are discarded, so the
    // expected value is the num-bigint value reduced mod 2^prec.
    let mask = (BigUint::from(1u8) << prec) - 1u8;
    let cap = prec.div_ceil(8) as usize;
    match BoxedUint::from_be_slice(bytes, prec) {
        Ok(v) => {
            assert!(bytes.len() <= cap);
            assert_eq!(big(&v), &be & &mask);
            assert!(v.bits_precision() >= prec);
        }
        Err(_) => assert!(bytes.len() > cap),
    }
    match BoxedUint::from_le_slice(bytes, prec) {
        Ok(v) => {
            assert!(bytes.len() <= cap);
            assert_eq!(big(&v), &le & &mask);
        }
        Err(_) => assert!(bytes.len() > cap),
    }
    assert_eq!(big(&BoxedUint::from_be_slice_vartime(bytes)), be);
    assert_eq!(big(&BoxedUint::from_le_slice_vartime(bytes)), le);

    // Fixed-size decoders panic on any other length (documented), so only feed exact lengths.
    if bytes.len() == 32 {
        let f = U256::from_be_slice(bytes);
        assert_eq!(big_fixed(&f), be);
        assert_eq!(big_fixed(&U256::from_le_slice(bytes)), le);
    }

    // Hex decoding of the payload interpreted as text. from_be_hex documents a panic unless the
    // text is exactly Limb::BYTES * 2 characters per limb, so the precision is derived from its
    // length and anything that is not a whole number of limbs is not offered.
    let text = core::str::from_utf8(bytes).ok().filter(|s| !s.is_empty() && s.len() % (Limb::BYTES * 2) == 0);
    if let Some(s) = text {
        let prec = (s.len() * 4) as u32;
        let oracle = if s.is_empty() || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            None
        } else {
            BigUint::parse_bytes(s.as_bytes(), 16)
        };
        match Option::<BoxedUint>::from(BoxedUint::from_be_hex(s, prec)) {
            Some(v) => assert_eq!(Some(big(&v)), oracle),
            None => assert!(oracle.is_none()),
        }
    }
    Corpus::Keep
});

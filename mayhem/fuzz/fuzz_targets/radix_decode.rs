#![no_main]
use crypto_bigint::{BoxedUint, U256};
use crypto_bigint_fuzz::{big, big_fixed};
use libfuzzer_sys::{Corpus, fuzz_target};
use num_bigint::BigUint;

// Input: first byte = radix selector, rest = UTF-8 text. Radix string decoding/encoding for
// fixed (U256) and heap-backed integers, cross-checked against num-bigint.
fuzz_target!(|data: &[u8]| -> Corpus {
    let Some((&r, rest)) = data.split_first() else {
        return Corpus::Reject;
    };
    // from_str_radix_vartime documents a panic for radix outside 2..=36.
    let radix = 2 + u32::from(r) % 35;
    let Ok(s) = core::str::from_utf8(rest) else {
        return Corpus::Reject;
    };
    // The oracle only understands plain digit strings (the library also takes `+` and `_`).
    let plain = !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric());
    let oracle = if plain { BigUint::parse_bytes(s.as_bytes(), radix) } else { None };

    let boxed = BoxedUint::from_str_radix_vartime(s, radix);
    let fixed = U256::from_str_radix_vartime(s, radix);

    if let Ok(v) = &boxed {
        let text = v.to_string_radix_vartime(radix);
        let back = BoxedUint::from_str_radix_vartime(&text, radix).expect("re-parse of own output");
        assert_eq!(big(&back), big(v));
        assert_eq!(big(v).to_str_radix(radix), text.to_ascii_lowercase());
    }
    if let Ok(v) = &fixed {
        let text = v.to_string_radix_vartime(radix);
        assert_eq!(U256::from_str_radix_vartime(&text, radix).unwrap(), *v);
    }
    if let Some(o) = oracle {
        let b = boxed.expect("valid digit string must parse into a BoxedUint");
        assert_eq!(big(&b), o);
        match fixed {
            Ok(f) => assert_eq!(big_fixed(&f), o),
            Err(_) => assert!(o.bits() > 256),
        }
    }
    Corpus::Keep
});

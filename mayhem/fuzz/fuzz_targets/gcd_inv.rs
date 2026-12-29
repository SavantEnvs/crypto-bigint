#![no_main]
use crypto_bigint::{NonZero, U256};
use crypto_bigint_fuzz::big_fixed;
use libfuzzer_sys::{Corpus, fuzz_target};
use num_bigint::BigUint;
use num_integer::Integer;

// Input: 3 x 32 big-endian bytes (a, b, m). gcd / gcd_vartime / invert_mod on U256 against num-bigint.
fuzz_target!(|data: &[u8]| -> Corpus {
    if data.len() < 96 {
        return Corpus::Reject;
    }
    let a = U256::from_be_slice(&data[..32]);
    let b = U256::from_be_slice(&data[32..64]);
    let m = U256::from_be_slice(&data[64..96]);
    let (ba, bb, bm) = (big_fixed(&a), big_fixed(&b), big_fixed(&m));

    let g = ba.gcd(&bb);
    assert_eq!(big_fixed(&a.gcd(&b)), g);
    assert_eq!(big_fixed(&a.gcd_vartime(&b)), g);

    if let Some(nz) = Option::<NonZero<U256>>::from(NonZero::new(m)) {
        let one = BigUint::from(1u8);
        match Option::<U256>::from(a.invert_mod(&nz)) {
            Some(i) => {
                let bi = big_fixed(&i);
                assert!(bi < bm);
                assert_eq!((&ba * &bi) % &bm, &one % &bm);
            }
            // m == 1 is the zero ring: the library answers Some(0) for a != 0 but None for a == 0
            // (probed: a=0,m=1 -> None; a=5,m=1 -> Some(0)), and the docs give no convention, so
            // either answer is accepted there. For m > 1 an inverse exists iff gcd(a, m) == 1.
            None => assert!(bm == one || ba.gcd(&bm) != one),
        }
    }
    Corpus::Keep
});

#![no_main]
use crypto_bigint::BoxedUint;
use crypto_bigint_fuzz::{big, split2};
use libfuzzer_sys::{Corpus, fuzz_target};
use num_bigint::BigUint;

// Input: split byte, operand a bytes, operand b bytes. Multiplication across mixed
// precisions (schoolbook and Karatsuba paths) against num-bigint.
fuzz_target!(|data: &[u8]| -> Corpus {
    let Some((a, b)) = split2(data) else {
        return Corpus::Reject;
    };
    let x = BoxedUint::from_be_slice_vartime(a);
    let y = BoxedUint::from_be_slice_vartime(b);
    let (bx, by) = (big(&x), big(&y));
    let full = &bx * &by;

    assert_eq!(big(&x.mul(&y)), full);

    let bits = x.bits_precision();
    let modulus = BigUint::from(1u8) << bits;
    assert_eq!(big(&x.wrapping_mul(&y)), &full % &modulus);
    match Option::<BoxedUint>::from(x.checked_mul(&y)) {
        Some(v) => {
            assert!(full < modulus);
            assert_eq!(big(&v), full);
        }
        None => assert!(full >= modulus),
    }
    Corpus::Keep
});

#![no_main]
use crypto_bigint::{BoxedUint, NonZero};
use crypto_bigint_fuzz::{big, split2};
use libfuzzer_sys::{Corpus, fuzz_target};

// Input: split byte, dividend bytes, divisor bytes. Variable-precision division against num-bigint.
fuzz_target!(|data: &[u8]| -> Corpus {
    let Some((a, b)) = split2(data) else {
        return Corpus::Reject;
    };
    let x = BoxedUint::from_be_slice_vartime(a);
    let y = BoxedUint::from_be_slice_vartime(b);
    // Division by zero is a documented precondition: NonZero::new rejects it.
    let Some(d) = Option::<NonZero<BoxedUint>>::from(NonZero::new(y)) else {
        return Corpus::Reject;
    };
    let (bx, bd) = (big(&x), big(d.as_ref()));
    let (q, r) = x.div_rem(&d);
    assert_eq!(big(&q), &bx / &bd);
    assert_eq!(big(&r), &bx % &bd);
    let (q, r) = x.div_rem_vartime(&d);
    assert_eq!(big(&q), &bx / &bd);
    assert_eq!(big(&r), &bx % &bd);
    assert_eq!(big(&x.rem_vartime(&d)), &bx % &bd);
    Corpus::Keep
});

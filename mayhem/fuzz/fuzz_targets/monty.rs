#![no_main]
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, NonZero, Odd};
use crypto_bigint_fuzz::big;
use libfuzzer_sys::{Corpus, fuzz_target};
use num_bigint::BigUint;
use num_integer::Integer;

// Input: split byte, odd modulus bytes, then operands/exponent bytes (len/3 each).
// Montgomery-form modular arithmetic (mul/add/sub/pow/invert) against num-bigint.
fuzz_target!(|data: &[u8]| -> Corpus {
    let Some((mb, rest)) = crypto_bigint_fuzz::split2(data) else {
        return Corpus::Reject;
    };
    let m = BoxedUint::from_be_slice_vartime(mb);
    // BoxedMontyParams::new requires an odd modulus: Odd::new rejects even values.
    let Some(odd) = Option::<Odd<BoxedUint>>::from(Odd::new(m.clone())) else {
        return Corpus::Reject;
    };
    let params = BoxedMontyParams::new(odd);
    let nz = NonZero::new(m.clone()).unwrap();
    let bm = big(&m);
    let third = rest.len() / 3;
    let (ab, rest) = rest.split_at(third);
    let (bb, eb) = rest.split_at(third);
    // Reduce operands to the modulus precision (BoxedMontyForm::new needs equal precision).
    let a = BoxedUint::from_be_slice_vartime(ab).rem_vartime(&nz);
    let b = BoxedUint::from_be_slice_vartime(bb).rem_vartime(&nz);
    let (ba, bbg) = (big(&a), big(&b));
    let fa = BoxedMontyForm::new(a.clone(), &params);
    let fb = BoxedMontyForm::new(b.clone(), &params);
    assert_eq!(big(&fa.retrieve()), &ba % &bm);

    assert_eq!(big(&(&fa * &fb).retrieve()), (&ba * &bbg) % &bm);
    assert_eq!(big(&(&fa + &fb).retrieve()), (&ba + &bbg) % &bm);
    assert_eq!(big(&(&fa - &fb).retrieve()), (&ba + &bm - &bbg % &bm) % &bm);

    // Exponent: at most 16 bytes to keep each input fast.
    let eb = &eb[..eb.len().min(16)];
    let e = BoxedUint::from_be_slice_vartime(eb);
    let be = BigUint::from_bytes_be(eb);
    assert_eq!(big(&fa.pow(&e).retrieve()), ba.modpow(&be, &bm));

    let inv = Option::<BoxedMontyForm>::from(fa.invert());
    if bm > BigUint::from(1u8) {
        match inv {
            Some(i) => assert_eq!((&ba * big(&i.retrieve())) % &bm, BigUint::from(1u8)),
            None => assert_ne!(ba.gcd(&bm), BigUint::from(1u8)),
        }
    }
    Corpus::Keep
});

#![no_main]
use core::num::NonZeroU32;
use crypto_bigint::{BoxedUint, Limb, NonZero, U64, U256};
use crypto_bigint_fuzz::{big, big_fixed};
use libfuzzer_sys::{Corpus, fuzz_target};
use num_bigint::BigUint;

// Input: exponent byte, then the base's big-endian bytes.
// Integer square root (BoxedUint and U256), integer n-th root (U256) and exponentiation
// (BoxedUint and U256, exponent < 256 so num-bigint's oracle stays cheap), checked against num-bigint.
fuzz_target!(|data: &[u8]| -> Corpus {
    let Some((&e, bytes)) = data.split_first() else {
        return Corpus::Reject;
    };
    let x = BoxedUint::from_be_slice_vartime(bytes);
    let bx = big(&x);
    let s = bx.sqrt();
    assert_eq!(big(&x.floor_sqrt()), s);
    assert_eq!(big(&x.floor_sqrt_vartime()), s);
    let exact = &s * &s == bx;
    let cs: Option<BoxedUint> = x.checked_sqrt().into();
    assert_eq!(cs.map(|v| big(&v)), exact.then(|| s.clone()));
    assert_eq!(x.checked_sqrt_vartime().map(|v| big(&v)), exact.then(|| s.clone()));

    // Pow: wrapping result is the true power mod 2^precision; checked is Some iff it fits.
    let prec = x.bits_precision();
    let p = bx.pow(u32::from(e));
    let mask = (BigUint::from(1u8) << prec) - 1u8;
    let exp = Limb::from(u32::from(e));
    assert_eq!(big(&x.wrapping_pow(exp)), &p & &mask);
    assert_eq!(big(&x.wrapping_pow_vartime(exp)), &p & &mask);
    let fits = p.bits() <= u64::from(prec);
    let cp: Option<BoxedUint> = x.checked_pow(exp).into();
    assert_eq!(cp.map(|v| big(&v)), fits.then(|| p.clone()));

    // Fixed-width U256 over the first 32 bytes.
    let mut buf = [0u8; 32];
    let n = bytes.len().min(32);
    buf[32 - n..].copy_from_slice(&bytes[..n]);
    let y = U256::from_be_slice(&buf);
    let by = big_fixed(&y);
    let sy = by.sqrt();
    assert_eq!(big_fixed(&y.floor_sqrt()), sy);
    assert_eq!(big_fixed(&y.floor_sqrt_vartime()), sy);
    let ey = U64::from_u32(u32::from(e));
    let py = by.pow(u32::from(e));
    let mask256 = (BigUint::from(1u8) << 256u32) - 1u8;
    assert_eq!(big_fixed(&y.wrapping_pow(&ey)), &py & &mask256);
    assert_eq!(big_fixed(&y.wrapping_pow_vartime(&ey)), &py & &mask256);
    let cpy: Option<U256> = y.checked_pow(&ey).into();
    assert_eq!(cpy.map(|v| big_fixed(&v)), (py.bits() <= 256).then(|| py.clone()));

    // n-th root for n = 1..=16 (n is a NonZeroU32 by contract) on a non-zero U256.
    if let (Some(k), Some(nz)) = (
        NonZeroU32::new(u32::from(e % 16) + 1),
        Option::<NonZero<U256>>::from(NonZero::new(y)),
    ) {
        let r = by.nth_root(k.get());
        assert_eq!(big_fixed(nz.floor_root_vartime(k).as_ref()), r);
        let exact = r.pow(k.get()) == by;
        assert_eq!(
            nz.checked_root_vartime(k).map(|v| big_fixed(v.as_ref())),
            exact.then(|| r.clone())
        );
    }
    Corpus::Keep
});

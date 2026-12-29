#![no_main]
use crypto_bigint::{BoxedUint, U256};
use crypto_bigint_fuzz::{big, big_fixed};
use libfuzzer_sys::{Corpus, fuzz_target};
use num_bigint::BigUint;

// Input: 2-byte big-endian shift amount, then the value's big-endian bytes.
// Shifts and bit queries on BoxedUint (precision from the value length) and on U256,
// checked against num-bigint. Only the panic-free (overflowing/unbounded/wrapping)
// variants are called: `shl`/`shr` panic on `shift >= bits_precision()` by contract.
fuzz_target!(|data: &[u8]| -> Corpus {
    if data.len() < 2 {
        return Corpus::Reject;
    }
    let shift = u32::from(u16::from_be_bytes([data[0], data[1]]));
    let bytes = &data[2..];

    let x = BoxedUint::from_be_slice_vartime(bytes);
    let bx = big(&x);
    let prec = x.bits_precision();
    let mask = (BigUint::from(1u8) << prec) - 1u8;

    let expect_shl = (&bx << shift) & &mask;
    let expect_shr = &bx >> shift;
    let in_range = shift < prec;

    match x.overflowing_shl_vartime(shift) {
        Some(v) => {
            assert!(in_range);
            assert_eq!(big(&v), expect_shl);
        }
        None => assert!(!in_range),
    }
    let ct: Option<BoxedUint> = x.overflowing_shl(shift).into();
    assert_eq!(ct.map(|v| big(&v)), in_range.then(|| expect_shl.clone()));
    match x.overflowing_shr_vartime(shift) {
        Some(v) => {
            assert!(in_range);
            assert_eq!(big(&v), expect_shr);
        }
        None => assert!(!in_range),
    }
    let ct: Option<BoxedUint> = x.overflowing_shr(shift).into();
    assert_eq!(ct.map(|v| big(&v)), in_range.then(|| expect_shr.clone()));
    assert_eq!(big(&x.unbounded_shl(shift)), expect_shl);
    assert_eq!(big(&x.unbounded_shl_vartime(shift)), expect_shl);
    assert_eq!(big(&x.unbounded_shr(shift)), expect_shr);
    assert_eq!(big(&x.unbounded_shr_vartime(shift)), expect_shr);
    let w = shift % prec;
    assert_eq!(big(&x.wrapping_shl(shift)), (&bx << w) & &mask);
    assert_eq!(big(&x.wrapping_shr_vartime(shift)), &bx >> w);

    assert_eq!(u64::from(x.bit_width()), bx.bits());
    assert_eq!(u64::from(x.bit_width_vartime()), bx.bits());
    assert_eq!(x.leading_zeros(), prec - x.bit_width());
    let tz = bx.trailing_zeros().map_or(prec, |t| t as u32);
    assert_eq!(x.trailing_zeros(), tz);
    assert_eq!(x.trailing_zeros_vartime(), tz);
    assert_eq!(x.bit_vartime(shift), bx.bit(u64::from(shift)));
    assert_eq!(bool::from(x.bit(shift)), bx.bit(u64::from(shift)));

    // Fixed-width U256 over the first 32 bytes (zero-padded on the left).
    let mut buf = [0u8; 32];
    let n = bytes.len().min(32);
    buf[32 - n..].copy_from_slice(&bytes[..n]);
    let y = U256::from_be_slice(&buf);
    let by = big_fixed(&y);
    let mask256 = (BigUint::from(1u8) << 256u32) - 1u8;
    let e_shl = (&by << shift) & &mask256;
    let e_shr = &by >> shift;
    assert_eq!(big_fixed(&y.unbounded_shl(shift)), e_shl);
    assert_eq!(big_fixed(&y.unbounded_shl_vartime(shift)), e_shl);
    assert_eq!(big_fixed(&y.unbounded_shr(shift)), e_shr);
    assert_eq!(big_fixed(&y.unbounded_shr_vartime(shift)), e_shr);
    assert_eq!(y.overflowing_shl_vartime(shift).map(|v| big_fixed(&v)), (shift < 256).then(|| e_shl.clone()));
    assert_eq!(y.overflowing_shr_vartime(shift).map(|v| big_fixed(&v)), (shift < 256).then(|| e_shr.clone()));
    assert_eq!(big_fixed(&y.wrapping_shr(shift)), &by >> (shift % 256));
    assert_eq!(u64::from(y.bit_width()), by.bits());
    Corpus::Keep
});

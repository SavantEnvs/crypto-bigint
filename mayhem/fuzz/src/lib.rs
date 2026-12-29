//! Shared helpers for the crypto-bigint fuzz targets (oracle = num-bigint).
use crypto_bigint::{BoxedUint, Uint};
use num_bigint::BigUint;

fn words_to_big(words: &[crypto_bigint::Word]) -> BigUint {
    let mut b = Vec::new();
    for w in words {
        b.extend_from_slice(&w.to_le_bytes());
    }
    BigUint::from_bytes_le(&b)
}

/// Value of a heap-backed integer as a `BigUint`.
pub fn big(x: &BoxedUint) -> BigUint {
    words_to_big(x.as_words())
}

/// Value of a fixed-size integer as a `BigUint`.
pub fn big_fixed<const L: usize>(x: &Uint<L>) -> BigUint {
    words_to_big(x.as_words())
}

/// Splits `data` into two parts; the first byte says how long the first part is.
pub fn split2(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&k, rest) = data.split_first()?;
    let k = (k as usize) % (rest.len() + 1);
    Some(rest.split_at(k))
}

pub mod modops {
    use super::big_fixed;
    use crypto_bigint::{Limb, NonZero, Uint};
    use libfuzzer_sys::Corpus;

    /// Input: `op | a | b | m`, each operand `Limb::BYTES * L` big-endian bytes.
    pub fn run<const L: usize>(data: &[u8]) -> Corpus {
        let n = Limb::BYTES * L;
        if data.len() < 1 + 3 * n {
            return Corpus::Reject;
        }
        let op = data[0] % 5;
        let a = Uint::<L>::from_be_slice(&data[1..1 + n]);
        let b = Uint::<L>::from_be_slice(&data[1 + n..1 + 2 * n]);
        let m = Uint::<L>::from_be_slice(&data[1 + 2 * n..1 + 3 * n]);
        let Some(m_nz) = Option::<NonZero<Uint<L>>>::from(NonZero::new(m)) else {
            return Corpus::Reject;
        };
        // add_mod/sub_mod/mul_mod/neg_mod require operands already reduced modulo `m`.
        let a = a.rem_vartime(&m_nz);
        let b = b.rem_vartime(&m_nz);
        let (ba, bb, bm) = (big_fixed(&a), big_fixed(&b), big_fixed(&m));
        assert_eq!(ba, big_fixed(&Uint::<L>::from_be_slice(&data[1..1 + n])) % &bm);
        match op {
            0 => assert_eq!(big_fixed(&a.add_mod(&b, &m_nz)), (&ba + &bb) % &bm),
            1 => assert_eq!(big_fixed(&a.sub_mod(&b, &m_nz)), (&ba + &bm - &bb) % &bm),
            2 => assert_eq!(big_fixed(&a.mul_mod(&b, &m_nz)), (&ba * &bb) % &bm),
            3 => assert_eq!(big_fixed(&a.neg_mod(&m_nz)), (&bm - &ba) % &bm),
            _ => {
                let (lo, hi) = a.square_wide();
                let bits = (Limb::BITS as usize) * L;
                let got = (big_fixed(&hi) << bits) | big_fixed(&lo);
                assert_eq!(got, &ba * &ba);
            }
        }
        Corpus::Keep
    }
}

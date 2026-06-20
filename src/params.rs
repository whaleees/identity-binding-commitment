//! Setup: the generators `g, h, k`, derived by hash-to-curve from fixed public
//! labels so no discrete-log relation between them is known.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use sha2::{Digest, Sha512};

pub const LABEL_G_IDEN: &[u8] = b"identity-binding-commitment/v1/generator/identity";
pub const LABEL_H_VAL: &[u8] = b"identity-binding-commitment/v1/generator/value";
pub const LABEL_K_RAN: &[u8] = b"identity-binding-commitment/v1/generator/randomness";
pub const LABEL_ID_HASH: &[u8] = b"identity-binding-commitment/v1/identity-to-scalar";

/// The three independent generators: `g` (identity), `h` (value), `k` (randomness).
#[derive(Clone, Copy, Debug)]
pub struct PublicParams {
    pub g: RistrettoPoint,
    pub h: RistrettoPoint,
    pub k: RistrettoPoint,
}

impl PublicParams {
    pub fn setup() -> Self {
        let g = RistrettoPoint::hash_from_bytes::<Sha512>(LABEL_G_IDEN);
        let h = RistrettoPoint::hash_from_bytes::<Sha512>(LABEL_H_VAL);
        let k = RistrettoPoint::hash_from_bytes::<Sha512>(LABEL_K_RAN);

        debug_assert_ne!(g, RistrettoPoint::identity());
        debug_assert_ne!(h, RistrettoPoint::identity());
        debug_assert_ne!(k, RistrettoPoint::identity());
        debug_assert!(g != h && h != k && g != k);

        PublicParams { g, h, k }
    }
}

/// Hash a raw identity (e.g. a `uid`) into a scalar.
pub fn hash_identity(identity: &[u8]) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(LABEL_ID_HASH);
    hasher.update(identity);
    Scalar::from_hash(hasher)
}

pub fn value_to_scalar(value: u64) -> Scalar {
    Scalar::from(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_is_deterministic() {
        let a = PublicParams::setup();
        let b = PublicParams::setup();
        assert_eq!(a.g, b.g);
        assert_eq!(a.h, b.h);
        assert_eq!(a.k, b.k);
    }

    #[test]
    fn generators_are_distinct_and_nonidentity() {
        let pp = PublicParams::setup();
        assert_ne!(pp.g, pp.h);
        assert_ne!(pp.h, pp.k);
        assert_ne!(pp.g, pp.k);
        assert_ne!(pp.g, RistrettoPoint::identity());
        assert_ne!(pp.h, RistrettoPoint::identity());
        assert_ne!(pp.k, RistrettoPoint::identity());
    }

    #[test]
    fn hash_identity_is_deterministic_and_separating() {
        assert_eq!(hash_identity(b"user_42"), hash_identity(b"user_42"));
        assert_ne!(hash_identity(b"user_42"), hash_identity(b"user_43"));
    }
}

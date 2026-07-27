//! A plain 2-generator Pedersen commitment to a single scalar:
//! `com(v; r) = g^r_ * h^v`... concretely `com(v; r) = h*r + g*v` (additive
//! Ristretto notation).
//!
//! Distinct from `VectorCommitment` (which commits to a whole vector under
//! `n` generators) — this is the `n=1` case with its own dedicated
//! generator pair, used internally by [`crate::shuffle::bayer_groth::scalar_product_gate`]
//! and [`crate::shuffle::bayer_groth::coordinate_link_argument`] wherever a
//! single field element needs its own fresh commitment (e.g. an extracted
//! vector coordinate, or a partial product). Also distinct from
//! [`crate::commitment::Commitment`] (3 generators — identity, value,
//! blinding); this one has only 2 (value, blinding), no identity
//! component.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

pub const LABEL_SC_GEN: &[u8] = b"identity-binding-commitment/v1/shuffle/scalar-generator";
pub const LABEL_SC_BLIND: &[u8] = b"identity-binding-commitment/v1/shuffle/scalar-blinding-generator";

fn hash_to_ristretto(input: &[u8], label: &[u8]) -> RistrettoPoint {
    let mut hasher = Sha512::new();
    hasher.update(label);
    hasher.update(input);
    RistrettoPoint::from_hash(hasher)
}

/// Public parameters for [`commit_scalar`]: one generator `g` (message) and
/// one generator `h` (blinding), independent of any other commitment key
/// in this crate.
#[derive(Clone, Copy, Debug)]
pub struct ScalarCommitParams {
    pub g: RistrettoPoint,
    pub h: RistrettoPoint,
}

impl ScalarCommitParams {
    pub fn setup() -> Self {
        let g = hash_to_ristretto(&[], LABEL_SC_GEN);
        let h = hash_to_ristretto(&[], LABEL_SC_BLIND);
        ScalarCommitParams { g, h }
    }
}

/// A scalar Pedersen commitment: `com(v; r) = h*r + g*v`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalarCommitment(pub RistrettoPoint);

pub fn commit_scalar(pp: &ScalarCommitParams, v: Scalar, r: Scalar) -> ScalarCommitment {
    ScalarCommitment(pp.h * r + pp.g * v)
}

pub fn verify_scalar(pp: &ScalarCommitParams, c: &ScalarCommitment, v: Scalar, r: Scalar) -> bool {
    commit_scalar(pp, v, r) == *c
}

impl core::ops::Add for ScalarCommitment {
    type Output = ScalarCommitment;
    fn add(self, rhs: ScalarCommitment) -> ScalarCommitment {
        ScalarCommitment(self.0 + rhs.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn setup_is_deterministic() {
        let a = ScalarCommitParams::setup();
        let b = ScalarCommitParams::setup();
        assert_eq!(a.g, b.g);
        assert_eq!(a.h, b.h);
        assert_ne!(a.g, a.h);
    }

    #[test]
    fn commit_then_verify_succeeds() {
        let pp = ScalarCommitParams::setup();
        let v = Scalar::from(42u64);
        let r = Scalar::random(&mut OsRng);
        let c = commit_scalar(&pp, v, r);
        assert!(verify_scalar(&pp, &c, v, r));
    }

    #[test]
    fn verify_rejects_wrong_opening() {
        let pp = ScalarCommitParams::setup();
        let v = Scalar::from(42u64);
        let r = Scalar::random(&mut OsRng);
        let c = commit_scalar(&pp, v, r);
        assert!(!verify_scalar(&pp, &c, Scalar::from(43u64), r));
        assert!(!verify_scalar(&pp, &c, v, Scalar::random(&mut OsRng)));
    }

    #[test]
    fn commitments_are_additively_homomorphic() {
        let pp = ScalarCommitParams::setup();
        let (v1, r1) = (Scalar::from(3u64), Scalar::from(5u64));
        let (v2, r2) = (Scalar::from(9u64), Scalar::from(7u64));
        let lhs = commit_scalar(&pp, v1, r1) + commit_scalar(&pp, v2, r2);
        let rhs = commit_scalar(&pp, v1 + v2, r1 + r2);
        assert_eq!(lhs, rhs);
    }
}

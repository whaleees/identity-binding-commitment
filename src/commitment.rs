//! Commit and Verify.

use core::ops::{Add, Sub};

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use crate::params::PublicParams;

/// An IBC commitment: `c = id·g + v·h + r·k` — 3 generators (identity,
/// value, blinding). Distinct from the 2-generator
/// [`crate::shuffle::bayer_groth::scalar_commitment::ScalarCommitment`]
/// (`h·r + g·v`, no identity component) used internally by the shuffle
/// argument's Sigma-protocol building blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment(pub RistrettoPoint);

pub fn commit(pp: &PublicParams, id: Scalar, value: Scalar, blinding: Scalar) -> Commitment {
    Commitment(id * pp.g + value * pp.h + blinding * pp.k)
}

pub fn verify(
    pp: &PublicParams,
    c: &Commitment,
    id: Scalar,
    value: Scalar,
    blinding: Scalar,
) -> bool {
    commit(pp, id, value, blinding) == *c
}

impl Commitment {
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.compress().to_bytes()
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Commitment> {
        CompressedRistretto::from_slice(bytes)
            .ok()?
            .decompress()
            .map(Commitment)
    }
}

impl Add for Commitment {
    type Output = Commitment;
    fn add(self, rhs: Commitment) -> Commitment {
        Commitment(self.0 + rhs.0)
    }
}

impl Sub for Commitment {
    type Output = Commitment;
    fn sub(self, rhs: Commitment) -> Commitment {
        Commitment(self.0 - rhs.0)
    }
}

pub fn random_blinding() -> Scalar {
    Scalar::random(&mut OsRng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{hash_identity, value_to_scalar};

    fn pp() -> PublicParams {
        PublicParams::setup()
    }

    #[test]
    fn commit_then_verify_succeeds() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);
        assert!(verify(&pp, &c, id, v, r));
    }

    #[test]
    fn verify_rejects_wrong_opening() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        assert!(!verify(&pp, &c, hash_identity(b"user_43"), v, r));
        assert!(!verify(&pp, &c, id, value_to_scalar(1_501), r));
        assert!(!verify(&pp, &c, id, v, Scalar::from(100u64)));
    }

    #[test]
    fn different_blinding_hides_value() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let c1 = commit(&pp, id, v, Scalar::from(1u64));
        let c2 = commit(&pp, id, v, Scalar::from(2u64));
        assert_ne!(c1, c2);
    }

    #[test]
    fn commitments_are_additively_homomorphic() {
        let pp = pp();
        let (id1, v1, r1) = (Scalar::from(7u64), Scalar::from(10u64), Scalar::from(3u64));
        let (id2, v2, r2) = (Scalar::from(5u64), Scalar::from(20u64), Scalar::from(8u64));
        let lhs = commit(&pp, id1, v1, r1) + commit(&pp, id2, v2, r2);
        let rhs = commit(&pp, id1 + id2, v1 + v2, r1 + r2);
        assert_eq!(lhs, rhs);
    }

    #[test]
    fn shared_identity_cancels_in_difference() {
        let pp = pp();
        let id = hash_identity(b"same-user");
        let c0 = commit(&pp, id, Scalar::from(10u64), Scalar::from(1u64));
        let c1 = commit(&pp, id, Scalar::from(4u64), Scalar::from(9u64));
        let expected = commit(
            &pp,
            Scalar::ZERO,
            Scalar::from(10u64) - Scalar::from(4u64),
            Scalar::from(1u64) - Scalar::from(9u64),
        );
        assert_eq!(c0 - c1, expected);
    }

    #[test]
    fn serialization_round_trips() {
        let pp = pp();
        let c = commit(&pp, hash_identity(b"u"), value_to_scalar(5), Scalar::from(6u64));
        let bytes = c.to_bytes();
        assert_eq!(bytes.len(), 32);
        assert_eq!(Commitment::from_bytes(&bytes), Some(c));
    }

    #[test]
    fn random_blinding_differs() {
        assert_ne!(random_blinding(), random_blinding());
    }
}

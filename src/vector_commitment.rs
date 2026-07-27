//! Vector Pedersen commitment (Fase 2): `com(m; r) = h^r * prod_i g_i^{m_i}`.
//!
//! Distinct from the 3-generator IBC `Commitment` in `commitment.rs` — this
//! commits to a whole *vector* `m = (m_1, ..., m_n)` with `n` independent
//! generators plus one blinding generator `h`, which is what the shuffle
//! argument's product/multi-exponentiation arguments need.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

fn hash_to_ristretto(input: &[u8], label: &[u8]) -> RistrettoPoint {
    let mut hasher = Sha512::new();
    hasher.update(label);
    hasher.update(input);
    RistrettoPoint::from_hash(hasher)
}

// DST or domain separation tag
pub const LABEL_VC_GEN: &[u8] = b"identity-binding-commitment/v1/shuffle/vector-generator";
pub const LABEL_VC_BLIND: &[u8] = b"identity-binding-commitment/v1/shuffle/blinding-generator";

#[derive(Clone, Debug)]
pub struct VectorCommitParams {
    pub g: Vec<RistrettoPoint>,
    pub h: RistrettoPoint,
}

impl VectorCommitParams {
    pub fn setup(n: usize) -> Self {
        let mut g = Vec::with_capacity(n);
        for i in 0..n {
            let index_bytes = (i as u64).to_le_bytes();
            g.push(hash_to_ristretto(&index_bytes, LABEL_VC_GEN));
        }

        let h = hash_to_ristretto(&[0u8; 8], LABEL_VC_BLIND);

        VectorCommitParams { g, h }
    }
}

/// A vector Pedersen commitment: `com(m; r) = h^r * prod_i g_i^{m_i}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorCommitment(pub RistrettoPoint);

/// Commit to vector `m` under blinding `r`. Panics if `m.len() !=
/// pp.g.len()`.
pub fn commit_vector(pp: &VectorCommitParams, m: &[Scalar], r: Scalar) -> VectorCommitment {
    assert_eq!(m.len(), pp.g.len(), "message length mismatch with public parameters");
    let mut acc = pp.h * r;
    for (mi, gi) in m.iter().zip(pp.g.iter()) {
        acc += gi * mi;
    }
    VectorCommitment(acc)
}

/// Open (verify) a vector commitment: recompute `commit_vector(pp, m, r)`
/// and compare against `c`.
pub fn verify_vector(pp: &VectorCommitParams, c: &VectorCommitment, m: &[Scalar], r: Scalar) -> bool {
    if m.len() != pp.g.len() {
        return false;
    }
    let cmp = commit_vector(pp, m, r);
    &cmp == c
}

impl VectorCommitment {
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.compress().to_bytes()
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Option<VectorCommitment> {
        CompressedRistretto::from_slice(bytes)
            .ok()?
            .decompress()
            .map(VectorCommitment)
    }
}

impl core::ops::Add for VectorCommitment {
    type Output = VectorCommitment;
    fn add(self, rhs: VectorCommitment) -> VectorCommitment {
        VectorCommitment(self.0 + rhs.0)
    }
}

impl core::ops::Sub for VectorCommitment {
    type Output = VectorCommitment;
    fn sub(self, rhs: VectorCommitment) -> VectorCommitment {
        VectorCommitment(self.0 - rhs.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commitment::random_blinding;
    use curve25519_dalek::traits::Identity;

    #[test]
    fn setup_is_deterministic() {
        let a = VectorCommitParams::setup(4);
        let b = VectorCommitParams::setup(4);
        assert_eq!(a.g, b.g);
        assert_eq!(a.h, b.h);
    }

    #[test]
    fn setup_generators_are_distinct_and_nonidentity() {
        let pp = VectorCommitParams::setup(4);
        assert_eq!(pp.g.len(), 4);
        assert_ne!(pp.h, RistrettoPoint::identity());
        for gi in pp.g.iter() {
            assert_ne!(*gi, RistrettoPoint::identity());
            assert_ne!(*gi, pp.h);
        }
        // No two g_i are equal to each other.
        for i in 0..pp.g.len() {
            for j in (i + 1)..pp.g.len() {
                assert_ne!(pp.g[i], pp.g[j]);
            }
        }
    }

    #[test]
    fn setup_different_n_are_independent_prefixes() {
        // g_1..g_4 under n=4 should match g_1..g_4 under n=8, so committing
        // to a shorter vector is still meaningful under a larger param set
        // (each g_i is derived from its own index, not from n).
        let small = VectorCommitParams::setup(4);
        let large = VectorCommitParams::setup(8);
        assert_eq!(small.g[..], large.g[..4]);
        assert_eq!(small.h, large.h);
    }

    #[test]
    fn commit_then_verify_succeeds() {
        let pp = VectorCommitParams::setup(3);
        let m = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let r = random_blinding();
        let c = commit_vector(&pp, &m, r);
        assert!(verify_vector(&pp, &c, &m, r));
    }

    #[test]
    fn verify_rejects_wrong_opening() {
        let pp = VectorCommitParams::setup(3);
        let m = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let r = random_blinding();
        let c = commit_vector(&pp, &m, r);

        let wrong_m = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(4u64)];
        assert!(!verify_vector(&pp, &c, &wrong_m, r));
        assert!(!verify_vector(&pp, &c, &m, random_blinding()));
    }

    #[test]
    #[should_panic]
    fn commit_vector_panics_on_length_mismatch() {
        let pp = VectorCommitParams::setup(3);
        let m = [Scalar::from(1u64), Scalar::from(2u64)]; // length 2, pp expects 3
        commit_vector(&pp, &m, random_blinding());
    }

    #[test]
    fn different_blinding_hides_message() {
        let pp = VectorCommitParams::setup(3);
        let m = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let c1 = commit_vector(&pp, &m, Scalar::from(1u64));
        let c2 = commit_vector(&pp, &m, Scalar::from(2u64));
        assert_ne!(c1, c2);
    }

    #[test]
    fn commitments_are_additively_homomorphic() {
        // com(m1;r1) * com(m2;r2) == com(m1+m2; r1+r2)
        let pp = VectorCommitParams::setup(3);
        let m1 = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let m2 = [Scalar::from(10u64), Scalar::from(20u64), Scalar::from(30u64)];
        let r1 = Scalar::from(5u64);
        let r2 = Scalar::from(9u64);

        let lhs = commit_vector(&pp, &m1, r1) + commit_vector(&pp, &m2, r2);

        let m_sum: Vec<Scalar> = m1.iter().zip(m2.iter()).map(|(a, b)| a + b).collect();
        let rhs = commit_vector(&pp, &m_sum, r1 + r2);

        assert_eq!(lhs, rhs);
    }

    #[test]
    fn serialization_round_trips() {
        let pp = VectorCommitParams::setup(3);
        let m = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let c = commit_vector(&pp, &m, Scalar::from(6u64));
        let bytes = c.to_bytes();
        assert_eq!(bytes.len(), 32);
        assert_eq!(VectorCommitment::from_bytes(&bytes), Some(c));
    }
}

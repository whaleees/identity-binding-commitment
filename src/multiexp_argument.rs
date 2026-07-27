//! Multi-Exponentiation Argument (Fase 4, interactive version first).
//!
//! Proves knowledge of an exponent vector `e` (and its commitment's
//! blinding `r`) such that simultaneously:
//!   1. `c_e = commit_vector(pp, e, r)` — `e` is consistent with an
//!      already-published vector commitment.
//!   2. `Y = sum_i X_i * e_i` (additive notation for `prod_i X_i^{e_i}`)
//!      — the *same* exponents, applied to public bases `X_1..X_n`,
//!      yield the public target `Y`.
//! without revealing `e` or `r`.
//!
//! This is a direct (non-sublinear) construction: `O(n)` communication,
//! per Fase 0's decision to skip the FFT/sqrt(N) optimization. It's a
//! straightforward generalization of the 3-generator Schnorr protocol in
//! `opening.rs` to `n+1` generators (for `c_e`) and `n` bases (for `Y`),
//! sharing the same witness `e` across both equations — both maps are
//! linear in the exponents, so a single-round Sigma protocol suffices
//! (no partial-product/Hadamard trick needed, unlike the Product
//! Argument in Fase 5, which is built on top of this one).
//!
//! Interactive for now: `prove`/`verify` take the challenge as an
//! explicit parameter rather than deriving it via Fiat-Shamir. See
//! `papers/brief/shuffle-argument-roadmap.md` for the plan to add
//! Fiat-Shamir later.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use rand_core::OsRng;

use crate::vector_commitment::{VectorCommitParams, VectorCommitment};

#[derive(Clone, Debug)]
pub struct MultiExpArgument {
    /// Mask commitment matching `c_e`'s structure: `h^s * prod_i g_i^{a_i}`.
    pub t_c: RistrettoPoint,
    /// Mask matching `Y`'s structure: `prod_i X_i^{a_i}`.
    pub t_y: RistrettoPoint,
    /// Responses `z_i = a_i + challenge * e_i`.
    pub z: Vec<Scalar>,
    /// Response for the blinding: `z_r = s + challenge * r`.
    pub z_r: Scalar,
}

impl MultiExpArgument {
    /// Prove knowledge of `(e, r)` satisfying both `c_e = commit_vector(pp,
    /// e, r)` and `Y = sum_i X_i * e_i`, for the given `challenge`.
    /// Panics if `bases.len() != e.len()` or `e.len() != pp.g.len()`.
    pub fn prove(
        pp: &VectorCommitParams,
        bases: &[RistrettoPoint],
        e: &[Scalar],
        r: Scalar,
        challenge: Scalar,
    ) -> Self {
        assert_eq!(e.len(), pp.g.len(), "e length must match pp.g length");
        assert_eq!(e.len(), bases.len(), "e length must match bases length");

        let a: Vec<Scalar> = (0..e.len()).map(|_| Scalar::random(&mut OsRng)).collect();
        let s = Scalar::random(&mut OsRng);

        let mut t_c = pp.h * s;
        for (ai, gi) in a.iter().zip(pp.g.iter()) {
            t_c += gi * ai;
        }

        let t_y: RistrettoPoint = bases.iter().zip(a.iter()).map(|(x, ai)| x * ai).sum();

        let z: Vec<Scalar> = a.iter().zip(e.iter()).map(|(ai, ei)| ai + challenge * ei).collect();
        let z_r = s + challenge * r;

        MultiExpArgument { t_c, t_y, z, z_r }
    }

    /// Verify the argument against public `c_e`, `bases`, `y`, and the
    /// same `challenge` used in `prove`.
    pub fn verify(
        &self,
        pp: &VectorCommitParams,
        bases: &[RistrettoPoint],
        c_e: &VectorCommitment,
        y: &RistrettoPoint,
        challenge: Scalar,
    ) -> bool {
        if self.z.len() != pp.g.len() || self.z.len() != bases.len() {
            return false;
        }

        // Verifier-only, all-public scalars (self.z is the prover's
        // revealed response, public once verify() runs) — vartime
        // multiscalar mul is safe here.
        let scalars_1 = std::iter::once(self.z_r).chain(self.z.iter().copied());
        let points_1 = std::iter::once(pp.h).chain(pp.g.iter().copied());
        let lhs1 = RistrettoPoint::vartime_multiscalar_mul(scalars_1, points_1);
        let rhs1 = self.t_c + c_e.0 * challenge;

        let lhs2 = RistrettoPoint::vartime_multiscalar_mul(self.z.iter().copied(), bases.iter().copied());
        let rhs2 = self.t_y + y * challenge;

        lhs1 == rhs1 && lhs2 == rhs2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vector_commitment::commit_vector;

    fn setup(n: usize) -> (VectorCommitParams, Vec<RistrettoPoint>) {
        let pp = VectorCommitParams::setup(n);
        // Reuse a second, independent VectorCommitParams purely as a
        // source of `n` more independent generators to serve as the
        // public multi-exponentiation bases X_1..X_n (distinct from
        // pp.g, so the two equations aren't accidentally the same map).
        let bases_pp = VectorCommitParams::setup(n + 1);
        let bases = bases_pp.g[1..].to_vec();
        (pp, bases)
    }

    fn compute_y(bases: &[RistrettoPoint], e: &[Scalar]) -> RistrettoPoint {
        bases.iter().zip(e.iter()).map(|(x, ei)| x * ei).sum()
    }

    #[test]
    fn honest_proof_verifies() {
        let (pp, bases) = setup(3);
        let e = [Scalar::from(2u64), Scalar::from(5u64), Scalar::from(7u64)];
        let r = Scalar::from(11u64);
        let c_e = commit_vector(&pp, &e, r);
        let y = compute_y(&bases, &e);

        let challenge = Scalar::random(&mut OsRng);
        let proof = MultiExpArgument::prove(&pp, &bases, &e, r, challenge);
        assert!(proof.verify(&pp, &bases, &c_e, &y, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let (pp, bases) = setup(3);
        let e = [Scalar::from(2u64), Scalar::from(5u64), Scalar::from(7u64)];
        let r = Scalar::from(11u64);
        let y = compute_y(&bases, &e);

        let challenge = Scalar::random(&mut OsRng);
        let proof = MultiExpArgument::prove(&pp, &bases, &e, r, challenge);

        let wrong_e = [Scalar::from(2u64), Scalar::from(5u64), Scalar::from(8u64)];
        let wrong_c_e = commit_vector(&pp, &wrong_e, r);
        assert!(!proof.verify(&pp, &bases, &wrong_c_e, &y, challenge));
    }

    #[test]
    fn wrong_target_fails() {
        let (pp, bases) = setup(3);
        let e = [Scalar::from(2u64), Scalar::from(5u64), Scalar::from(7u64)];
        let r = Scalar::from(11u64);
        let c_e = commit_vector(&pp, &e, r);

        let challenge = Scalar::random(&mut OsRng);
        let proof = MultiExpArgument::prove(&pp, &bases, &e, r, challenge);

        let wrong_e = [Scalar::from(2u64), Scalar::from(5u64), Scalar::from(8u64)];
        let wrong_y = compute_y(&bases, &wrong_e);
        assert!(!proof.verify(&pp, &bases, &c_e, &wrong_y, challenge));
    }

    #[test]
    fn tampered_response_fails() {
        let (pp, bases) = setup(3);
        let e = [Scalar::from(2u64), Scalar::from(5u64), Scalar::from(7u64)];
        let r = Scalar::from(11u64);
        let c_e = commit_vector(&pp, &e, r);
        let y = compute_y(&bases, &e);

        let challenge = Scalar::random(&mut OsRng);
        let mut proof = MultiExpArgument::prove(&pp, &bases, &e, r, challenge);
        proof.z[0] += Scalar::from(1u64);

        assert!(!proof.verify(&pp, &bases, &c_e, &y, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        // Verifier must use the SAME challenge the prover used — this is
        // the interactive protocol's analogue of Fiat-Shamir binding.
        let (pp, bases) = setup(3);
        let e = [Scalar::from(2u64), Scalar::from(5u64), Scalar::from(7u64)];
        let r = Scalar::from(11u64);
        let c_e = commit_vector(&pp, &e, r);
        let y = compute_y(&bases, &e);

        let challenge = Scalar::random(&mut OsRng);
        let proof = MultiExpArgument::prove(&pp, &bases, &e, r, challenge);

        let different_challenge = Scalar::random(&mut OsRng);
        assert!(!proof.verify(&pp, &bases, &c_e, &y, different_challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let (pp, bases) = setup(3);
        let e = [Scalar::from(2u64), Scalar::from(5u64)]; // length 2, pp/bases expect 3
        let r = Scalar::from(11u64);
        let challenge = Scalar::random(&mut OsRng);
        MultiExpArgument::prove(&pp, &bases, &e, r, challenge);
    }
}

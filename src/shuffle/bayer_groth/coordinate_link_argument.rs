//! Batched coordinate-link argument: proves, in a **single** `O(n)`-size
//! argument, that `n` fresh scalar commitments `c_zs[0..n)` each open to
//! the matching coordinate of a vector already bound in `c_d` (a
//! [`VectorCommitment`]), without revealing any coordinate of `d`.
//!
//! Earlier version of this file proved each coordinate with its own
//! separate `O(n)`-size argument, giving `O(n^2)` total for `n`
//! coordinates — impractical past a few hundred elements (see
//! `papers/brief/shuffle-argument-roadmap.md`). This version batches all
//! `n` statements into one, using the exact randomization technique from
//! Groth 2009 ("Linear Algebra with Sub-linear Zero-Knowledge
//! Arguments"), Section 3.1, "Reducing Many Equations... to a Single
//! Equation": the verifier (here, the `link_challenge` parameter) picks a
//! Vandermonde weight vector `w = (1, e, e^2, ..., e^{n-1})` and the
//! prover demonstrates a single random linear combination of the `n`
//! statements. By Schwartz-Zippel, a prover who cheats on any one
//! coordinate can only pass with probability `(n-1)/q`, negligible for
//! our field size.
//!
//! Not taken directly from either Groth 2009 or Bayer-Groth 2012 in its
//! full shape — see `coordinate_link_argument`'s original doc comment
//! history in the roadmap for why an extraction step is needed at all
//! (both papers always commit matrices row-by-row, never a single
//! compact vector commitment for the whole witness the way our
//! `VectorCommitment` does).
//!
//! Interactive for now: `prove`/`verify` take `link_challenge` (batching
//! weights) and `challenge` (the Sigma protocol's own challenge) as
//! explicit parameters.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use rand_core::OsRng;

use crate::scalar_ops::powers_of;
use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment};
use crate::vector_commitment::{VectorCommitParams, VectorCommitment};

#[derive(Clone, Debug)]
pub struct CoordinateLinkArgument {
    pub t_c: RistrettoPoint,
    pub t_y: RistrettoPoint,
    pub z: Vec<Scalar>,
    pub z_r: Scalar,
    pub z_rho: Scalar,
}

impl CoordinateLinkArgument {
    /// Wire size in bytes if every field were serialized to its
    /// canonical 32-byte encoding.
    pub fn size_bytes(&self) -> usize {
        32 * (2 + self.z.len() + 2)
    }

    /// Prove that `c_zs[i] = commit_scalar(scalar_pp, d[i], rho[i])` for
    /// every `i`, where `d` is the same vector opened by `c_d =
    /// commit_vector(pp, d, r_d)`. Panics if `d.len() != pp.g.len()` or
    /// `d.len() != rho.len()`.
    pub fn prove(
        pp: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        d: &[Scalar],
        r_d: Scalar,
        rho: &[Scalar],
        link_challenge: Scalar,
        challenge: Scalar,
    ) -> Self {
        assert_eq!(d.len(), pp.g.len(), "d length must match pp.g length");
        assert_eq!(d.len(), rho.len(), "d length must match rho length");
        let n = d.len();
        let w = powers_of(link_challenge, n);

        let a: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let s = Scalar::random(&mut OsRng);
        let s_rho = Scalar::random(&mut OsRng);

        let mut t_c = pp.h * s;
        for (ai, gi) in a.iter().zip(pp.g.iter()) {
            t_c += gi * ai;
        }

        let weighted_a: Scalar = w.iter().zip(a.iter()).map(|(wi, ai)| wi * ai).sum();
        let t_y = scalar_pp.g * weighted_a + scalar_pp.h * s_rho;

        let z: Vec<Scalar> = a.iter().zip(d.iter()).map(|(ai, di)| ai + challenge * di).collect();
        let z_r = s + challenge * r_d;

        let combined_rho: Scalar = w.iter().zip(rho.iter()).map(|(wi, ri)| wi * ri).sum();
        let z_rho = s_rho + challenge * combined_rho;

        CoordinateLinkArgument { t_c, t_y, z, z_r, z_rho }
    }

    /// Verify the batched argument against public `c_d`, `c_zs`, and the
    /// same `link_challenge`/`challenge` used in `prove`.
    pub fn verify(
        &self,
        pp: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        c_d: &VectorCommitment,
        c_zs: &[ScalarCommitment],
        link_challenge: Scalar,
        challenge: Scalar,
    ) -> bool {
        let n = pp.g.len();
        if self.z.len() != n || c_zs.len() != n {
            return false;
        }
        let w = powers_of(link_challenge, n);

        // Verifier-only, all-public scalars (self.z is the prover's
        // revealed response, public once verify() runs; w is derived
        // from the public link_challenge) — vartime multiscalar mul is
        // safe here.
        let scalars_1 = std::iter::once(self.z_r).chain(self.z.iter().copied());
        let points_1 = std::iter::once(pp.h).chain(pp.g.iter().copied());
        let lhs1 = RistrettoPoint::vartime_multiscalar_mul(scalars_1, points_1);
        let rhs1 = self.t_c + c_d.0 * challenge;

        let y = RistrettoPoint::vartime_multiscalar_mul(w.iter().copied(), c_zs.iter().map(|c| c.0));
        let weighted_z: Scalar = w.iter().zip(self.z.iter()).map(|(wi, zi)| wi * zi).sum();
        let lhs2 = scalar_pp.g * weighted_z + scalar_pp.h * self.z_rho;
        let rhs2 = self.t_y + y * challenge;

        lhs1 == rhs1 && lhs2 == rhs2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shuffle::bayer_groth::scalar_commitment::commit_scalar;
    use crate::vector_commitment::commit_vector;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn setup(n: usize) -> (VectorCommitParams, ScalarCommitParams) {
        (VectorCommitParams::setup(n), ScalarCommitParams::setup())
    }

    #[test]
    fn honest_proof_verifies() {
        let (pp, scalar_pp) = setup(4);
        let d = [Scalar::from(10u64), Scalar::from(20u64), Scalar::from(30u64), Scalar::from(40u64)];
        let r_d = rand_scalar();
        let c_d = commit_vector(&pp, &d, r_d);

        let rho: Vec<Scalar> = (0..4).map(|_| rand_scalar()).collect();
        let c_zs: Vec<ScalarCommitment> = d.iter().zip(rho.iter()).map(|(&di, &ri)| commit_scalar(&scalar_pp, di, ri)).collect();

        let (link_challenge, challenge) = (rand_scalar(), rand_scalar());
        let proof = CoordinateLinkArgument::prove(&pp, &scalar_pp, &d, r_d, &rho, link_challenge, challenge);
        assert!(proof.verify(&pp, &scalar_pp, &c_d, &c_zs, link_challenge, challenge));
    }

    #[test]
    fn one_wrong_coordinate_fails() {
        let (pp, scalar_pp) = setup(4);
        let d = [Scalar::from(10u64), Scalar::from(20u64), Scalar::from(30u64), Scalar::from(40u64)];
        let r_d = rand_scalar();
        let c_d = commit_vector(&pp, &d, r_d);

        let rho: Vec<Scalar> = (0..4).map(|_| rand_scalar()).collect();
        let mut c_zs: Vec<ScalarCommitment> = d.iter().zip(rho.iter()).map(|(&di, &ri)| commit_scalar(&scalar_pp, di, ri)).collect();
        // Corrupt c_zs[2]: commit to the wrong value, keeping rho[2] the
        // same randomness the prover will (dishonestly) claim.
        c_zs[2] = commit_scalar(&scalar_pp, Scalar::from(999u64), rho[2]);

        let (link_challenge, challenge) = (rand_scalar(), rand_scalar());
        let proof = CoordinateLinkArgument::prove(&pp, &scalar_pp, &d, r_d, &rho, link_challenge, challenge);
        assert!(!proof.verify(&pp, &scalar_pp, &c_d, &c_zs, link_challenge, challenge));
    }

    #[test]
    fn wrong_link_challenge_at_verify_fails() {
        let (pp, scalar_pp) = setup(4);
        let d = [Scalar::from(10u64), Scalar::from(20u64), Scalar::from(30u64), Scalar::from(40u64)];
        let r_d = rand_scalar();
        let c_d = commit_vector(&pp, &d, r_d);

        let rho: Vec<Scalar> = (0..4).map(|_| rand_scalar()).collect();
        let c_zs: Vec<ScalarCommitment> = d.iter().zip(rho.iter()).map(|(&di, &ri)| commit_scalar(&scalar_pp, di, ri)).collect();

        let (link_challenge, challenge) = (rand_scalar(), rand_scalar());
        let proof = CoordinateLinkArgument::prove(&pp, &scalar_pp, &d, r_d, &rho, link_challenge, challenge);

        let different_link_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c_d, &c_zs, different_link_challenge, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (pp, scalar_pp) = setup(4);
        let d = [Scalar::from(10u64), Scalar::from(20u64), Scalar::from(30u64), Scalar::from(40u64)];
        let r_d = rand_scalar();
        let c_d = commit_vector(&pp, &d, r_d);

        let rho: Vec<Scalar> = (0..4).map(|_| rand_scalar()).collect();
        let c_zs: Vec<ScalarCommitment> = d.iter().zip(rho.iter()).map(|(&di, &ri)| commit_scalar(&scalar_pp, di, ri)).collect();

        let (link_challenge, challenge) = (rand_scalar(), rand_scalar());
        let proof = CoordinateLinkArgument::prove(&pp, &scalar_pp, &d, r_d, &rho, link_challenge, challenge);

        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c_d, &c_zs, link_challenge, different_challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let (pp, scalar_pp) = setup(4);
        let d = [Scalar::from(10u64), Scalar::from(20u64), Scalar::from(30u64), Scalar::from(40u64)];
        let r_d = rand_scalar();
        let rho: Vec<Scalar> = (0..3).map(|_| rand_scalar()).collect(); // wrong length
        CoordinateLinkArgument::prove(&pp, &scalar_pp, &d, r_d, &rho, rand_scalar(), rand_scalar());
    }
}

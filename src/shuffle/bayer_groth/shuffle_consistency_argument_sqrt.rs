//! `O(sqrt(N))` Shuffle Consistency Argument: same relation as
//! [`crate::shuffle::bayer_groth::shuffle_consistency_argument::ShuffleConsistencyArgument`]
//! (`L = sum_i c_prime[i]*b[i] + pp.h*rho_prime`), but proved via
//! [`MultiExpArgumentSqrt`] over a row-decomposed `m x n` grid instead of
//! a single flat `O(n)` opening — `O(sqrt(N))` communication instead of
//! `O(N)`.
//!
//! Thin wrapper: does NOT build its own commitments to `b` — the row
//! commitments `c_b_rows` are built ONCE by the caller
//! ([`crate::shuffle::bayer_groth::shuffle_argument::ShuffleArgument`])
//! and shared with [`crate::shuffle::bayer_groth::product_argument::ProductArgument`],
//! so both sub-arguments provably talk about the SAME `b` (a
//! `ShuffleConsistencyArgumentSqrt` that built its own separate `c_b_rows`
//! would let a cheating prover use a different `b` in each sub-argument,
//! breaking the whole point of tying the permutation to real data).

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;

use crate::shuffle::bayer_groth::multiexp_argument_sqrt::MultiExpArgumentSqrt;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment};

#[derive(Clone, Debug)]
pub struct ShuffleConsistencyArgumentSqrt {
    pub multiexp: MultiExpArgumentSqrt,
}

impl ShuffleConsistencyArgumentSqrt {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        self.multiexp.size_bytes()
    }

    /// Prove knowledge of `(b_rows, rho_prime)` such that `c_b_rows[i] =
    /// commit_vector(pp_row, b_rows[i], s_b_rows[i])` for each row `i`
    /// (built by the caller, not here), and `l = sum_{i,l} c_prime_rows[i][l]
    /// * b_rows[i][l] + pp_row.h*rho_prime`.
    pub fn prove(
        pp_row: &VectorCommitParams,
        c_prime_rows: &[Vec<RistrettoPoint>],
        b_rows: &[Vec<Scalar>],
        s_b_rows: &[Scalar],
        rho_prime: Scalar,
        challenge: Scalar,
    ) -> Self {
        let multiexp = MultiExpArgumentSqrt::prove(pp_row, c_prime_rows, b_rows, s_b_rows, rho_prime, challenge);
        ShuffleConsistencyArgumentSqrt { multiexp }
    }

    /// Same statement/witness as [`Self::prove`] (verified by the exact
    /// same [`Self::verify`]) — uses
    /// [`MultiExpArgumentSqrt::prove_toomcook`] internally instead of
    /// [`MultiExpArgumentSqrt::prove`]. See that function's doc comment:
    /// this gives no measured speedup with `curve25519-dalek`'s
    /// constant-time scalar multiplication, kept for comparison.
    pub fn prove_toomcook(
        pp_row: &VectorCommitParams,
        c_prime_rows: &[Vec<RistrettoPoint>],
        b_rows: &[Vec<Scalar>],
        s_b_rows: &[Scalar],
        rho_prime: Scalar,
        challenge: Scalar,
    ) -> Self {
        let multiexp =
            MultiExpArgumentSqrt::prove_toomcook(pp_row, c_prime_rows, b_rows, s_b_rows, rho_prime, challenge);
        ShuffleConsistencyArgumentSqrt { multiexp }
    }

    /// Verify the argument against public `c_prime_rows`, `c_b_rows`
    /// (the SAME row commitments used elsewhere, e.g. by
    /// `ProductArgument`), `l`, and the same `challenge` used in
    /// `prove`.
    pub fn verify(
        &self,
        pp_row: &VectorCommitParams,
        c_prime_rows: &[Vec<RistrettoPoint>],
        c_b_rows: &[VectorCommitment],
        l: &RistrettoPoint,
        challenge: Scalar,
    ) -> bool {
        self.multiexp.verify(pp_row, c_prime_rows, c_b_rows, l, challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vector_commitment::commit_vector;
    use rand_core::OsRng;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn rand_point() -> RistrettoPoint {
        RistrettoPoint::random(&mut OsRng)
    }

    /// Build a `m x n` instance: rows of c_prime bases, rows of witness
    /// `b`, their blindings/commitments, and target `l`.
    fn build_instance(
        m: usize,
        n: usize,
    ) -> (VectorCommitParams, Vec<Vec<RistrettoPoint>>, Vec<Vec<Scalar>>, Vec<Scalar>, Vec<VectorCommitment>, Scalar, RistrettoPoint) {
        let pp_row = VectorCommitParams::setup(n);
        let c_prime_rows: Vec<Vec<RistrettoPoint>> = (0..m).map(|_| (0..n).map(|_| rand_point()).collect()).collect();
        let b_rows: Vec<Vec<Scalar>> = (0..m)
            .map(|i| (0..n).map(|l| Scalar::from((i * n + l + 1) as u64)).collect())
            .collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let c_b_rows: Vec<VectorCommitment> = (0..m).map(|i| commit_vector(&pp_row, &b_rows[i], s_b_rows[i])).collect();
        let rho_prime = rand_scalar();
        let mut l: RistrettoPoint = (0..m)
            .flat_map(|i| c_prime_rows[i].iter().zip(b_rows[i].iter()).map(|(ci, bi)| ci * bi))
            .sum();
        l += pp_row.h * rho_prime;
        (pp_row, c_prime_rows, b_rows, s_b_rows, c_b_rows, rho_prime, l)
    }

    #[test]
    fn honest_proof_verifies() {
        let (pp_row, c_prime_rows, b_rows, s_b_rows, c_b_rows, rho_prime, l) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = ShuffleConsistencyArgumentSqrt::prove(&pp_row, &c_prime_rows, &b_rows, &s_b_rows, rho_prime, challenge);
        assert!(proof.verify(&pp_row, &c_prime_rows, &c_b_rows, &l, challenge));
    }

    #[test]
    fn toomcook_honest_proof_verifies() {
        let (pp_row, c_prime_rows, b_rows, s_b_rows, c_b_rows, rho_prime, l) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof =
            ShuffleConsistencyArgumentSqrt::prove_toomcook(&pp_row, &c_prime_rows, &b_rows, &s_b_rows, rho_prime, challenge);
        assert!(proof.verify(&pp_row, &c_prime_rows, &c_b_rows, &l, challenge));
    }

    #[test]
    fn wrong_shuffle_output_fails() {
        let (pp_row, mut c_prime_rows, b_rows, s_b_rows, c_b_rows, rho_prime, l) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = ShuffleConsistencyArgumentSqrt::prove(&pp_row, &c_prime_rows, &b_rows, &s_b_rows, rho_prime, challenge);
        c_prime_rows[0][0] += RistrettoPoint::random(&mut OsRng); // corrupt AFTER proof built
        assert!(!proof.verify(&pp_row, &c_prime_rows, &c_b_rows, &l, challenge));
    }

    #[test]
    fn wrong_target_l_fails() {
        let (pp_row, c_prime_rows, b_rows, s_b_rows, c_b_rows, rho_prime, _l) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = ShuffleConsistencyArgumentSqrt::prove(&pp_row, &c_prime_rows, &b_rows, &s_b_rows, rho_prime, challenge);
        let wrong_l = rand_point();
        assert!(!proof.verify(&pp_row, &c_prime_rows, &c_b_rows, &wrong_l, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (pp_row, c_prime_rows, b_rows, s_b_rows, c_b_rows, rho_prime, l) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = ShuffleConsistencyArgumentSqrt::prove(&pp_row, &c_prime_rows, &b_rows, &s_b_rows, rho_prime, challenge);
        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp_row, &c_prime_rows, &c_b_rows, &l, different_challenge));
    }

    #[test]
    fn mismatched_c_b_rows_fails() {
        // A different (but validly-formed) c_b_rows than what was used
        // in prove() must be rejected — this is exactly the binding
        // property that lets ProductArgument and this argument safely
        // share the same c_b_rows.
        let (pp_row, c_prime_rows, b_rows, s_b_rows, _c_b_rows, rho_prime, l) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = ShuffleConsistencyArgumentSqrt::prove(&pp_row, &c_prime_rows, &b_rows, &s_b_rows, rho_prime, challenge);

        let other_b_rows: Vec<Vec<Scalar>> = (0..3).map(|_| (0..3).map(|_| rand_scalar()).collect()).collect();
        let other_c_b_rows: Vec<VectorCommitment> =
            (0..3).map(|i| commit_vector(&pp_row, &other_b_rows[i], s_b_rows[i])).collect();
        assert!(!proof.verify(&pp_row, &c_prime_rows, &other_c_b_rows, &l, challenge));
    }
}

//! ZKRP (Zero-Knowledge Range Proof): proves `0 <= x <= B` for a
//! committed `x`, without revealing it.
//!
//! Direct transcription of Persephone (`papers/range-check/Persephone.pdf`),
//! Appendix B "Full Specification of ZKRP by CKLR", Protocol 4 — the
//! Couteau-Klooß-Lin-Reichle construction Persephone itself adapts
//! `mult_nnp_gate.rs`'s `ZK-MultNNP` from, kept here as a standalone
//! primitive to build the "naive baseline" comparison (4 independent
//! `ZkrpGate` calls per timestep, no chaining — see
//! `examples/range_check/persephone_compare.rs`) that Section VII-IX of
//! the paper itself benchmarks Persephone against.
//!
//! ## Not new code: `ZkrpGate` IS `MultNnpGate`, applied to a complement
//! Protocol 4 proves `x*(B-x) >= 0` — the SAME relation family as
//! `ZK-MultNNP`'s `w1*w2 >= 0`, just with `w1 := B-x` (the complement,
//! not `x` itself) and `w2 := x`. Concretely: `y0 := B-x`, `r0 := -r_x`
//! (`Protocol 4`'s own step "Set r0=-rx and y0=B-x"), vs. `ZK-MultNNP`'s
//! `y0 := w1` directly. `c_{B-x} = g^B / c_x` (Pedersen homomorphism,
//! effective randomness `-r_x`) is exactly the same "commit to a public
//! constant minus a committed value" trick already used for `c_{B-l}`
//! in `chain_argument.rs`'s `ChainInit`. Rather than re-deriving and
//! re-testing the same Sigma-protocol algebra a third time, this module
//! is a thin wrapper that maps the ZKRP call onto the already-verified
//! `MultNnpGate`.
//!
//! Interactive for now: matches `mult_nnp_gate.rs`'s convention
//! (`challenge` as an explicit bounded `u64`).

use curve25519_dalek::scalar::Scalar;

use crate::range_check::persephone::mult_nnp_gate::{MultNnpGate, MultNnpParams};
use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment};

#[derive(Clone, Debug)]
pub struct ZkrpGate {
    pub gate: MultNnpGate,
}

impl ZkrpGate {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        self.gate.size_bytes()
    }

    /// Prove `0 <= x <= bound_b` for `c_x = commit_u64(scalar_pp, x, r_x)`.
    /// Panics if `x > bound_b` (caller error, not a soundness issue).
    pub fn prove(
        scalar_pp: &ScalarCommitParams,
        params: &MultNnpParams,
        bound_b: u64,
        x: u64,
        r_x: Scalar,
        c_x: &ScalarCommitment,
        challenge: u64,
    ) -> Self {
        assert!(x <= bound_b, "x must be within [0, bound_b]");
        let r_complement = Scalar::ZERO - r_x;
        let gate = MultNnpGate::prove(scalar_pp, params, bound_b - x, r_complement, x, r_x, c_x, challenge);
        ZkrpGate { gate }
    }

    /// Verify against public `c_x`, `bound_b`, and the same `challenge`
    /// used in `prove`.
    pub fn verify(
        &self,
        scalar_pp: &ScalarCommitParams,
        params: &MultNnpParams,
        bound_b: u64,
        c_x: &ScalarCommitment,
        challenge: u64,
    ) -> bool {
        let c_complement = ScalarCommitment(scalar_pp.g * Scalar::from(bound_b) - c_x.0);
        self.gate.verify(scalar_pp, params, &c_complement, c_x, challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shuffle::bayer_groth::scalar_commitment::commit_scalar;
    use rand_core::OsRng;

    fn setup() -> (ScalarCommitParams, MultNnpParams) {
        (ScalarCommitParams::setup(), MultNnpParams::demo_scale())
    }

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn commit(pp: &ScalarCommitParams, x: u64, r: Scalar) -> ScalarCommitment {
        commit_scalar(pp, Scalar::from(x), r)
    }

    #[test]
    fn honest_proof_verifies_mid_range() {
        let (pp, params) = setup();
        let bound_b = 500_000u64;
        let (x, r_x) = (123_456u64, rand_scalar());
        let c_x = commit(&pp, x, r_x);
        let challenge = 77u64;

        let proof = ZkrpGate::prove(&pp, &params, bound_b, x, r_x, &c_x, challenge);
        assert!(proof.verify(&pp, &params, bound_b, &c_x, challenge));
    }

    #[test]
    fn honest_proof_verifies_zero() {
        let (pp, params) = setup();
        let bound_b = 500_000u64;
        let (x, r_x) = (0u64, rand_scalar());
        let c_x = commit(&pp, x, r_x);
        let challenge = 3u64;

        let proof = ZkrpGate::prove(&pp, &params, bound_b, x, r_x, &c_x, challenge);
        assert!(proof.verify(&pp, &params, bound_b, &c_x, challenge));
    }

    #[test]
    fn honest_proof_verifies_at_bound() {
        let (pp, params) = setup();
        let bound_b = 500_000u64;
        let (x, r_x) = (bound_b, rand_scalar());
        let c_x = commit(&pp, x, r_x);
        let challenge = 5u64;

        let proof = ZkrpGate::prove(&pp, &params, bound_b, x, r_x, &c_x, challenge);
        assert!(proof.verify(&pp, &params, bound_b, &c_x, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let (pp, params) = setup();
        let bound_b = 500_000u64;
        let (x, r_x) = (100u64, rand_scalar());
        let c_x = commit(&pp, x, r_x);
        let challenge = 9u64;

        let proof = ZkrpGate::prove(&pp, &params, bound_b, x, r_x, &c_x, challenge);
        let other_c_x = commit(&pp, x + 1, r_x);
        assert!(!proof.verify(&pp, &params, bound_b, &other_c_x, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (pp, params) = setup();
        let bound_b = 500_000u64;
        let (x, r_x) = (100u64, rand_scalar());
        let c_x = commit(&pp, x, r_x);
        let challenge = 9u64;

        let proof = ZkrpGate::prove(&pp, &params, bound_b, x, r_x, &c_x, challenge);
        assert!(!proof.verify(&pp, &params, bound_b, &c_x, challenge + 1));
    }

    #[test]
    fn tampered_response_fails() {
        let (pp, params) = setup();
        let bound_b = 500_000u64;
        let (x, r_x) = (100u64, rand_scalar());
        let c_x = commit(&pp, x, r_x);
        let challenge = 9u64;

        let mut proof = ZkrpGate::prove(&pp, &params, bound_b, x, r_x, &c_x, challenge);
        proof.gate.z[1] += Scalar::ONE;
        assert!(!proof.verify(&pp, &params, bound_b, &c_x, challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_when_x_exceeds_bound() {
        let (pp, params) = setup();
        let bound_b = 100u64;
        let (x, r_x) = (200u64, rand_scalar());
        let c_x = commit(&pp, x, r_x);
        ZkrpGate::prove(&pp, &params, bound_b, x, r_x, &c_x, 1);
    }
}

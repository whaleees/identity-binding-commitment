//! Commitment Refresh: proves two Pedersen commitments `c`, `c'` open to
//! the SAME value (possibly different randomness), without revealing
//! the value.
//!
//! Direct transcription of Persephone (`papers/range-check/Persephone.pdf`),
//! Appendix A "Commitment Refresh for Pedersen Commitment", Protocol 3.
//! Used by [`crate::range_check::persephone::chain_argument`]'s
//! `VerifyRanges` to let the prover replace a homomorphically-derived
//! commitment (whose randomness otherwise accumulates across rounds)
//! with a freshly re-randomized one, while proving it still opens to
//! the same value — "refreshing" it.
//!
//! Standard Schnorr proof of equal discrete log on generator `h`: since
//! `c/c' = h^(r-r')` whenever both commit to the same value (the
//! `g^value` parts cancel), proving knowledge of that ratio's discrete
//! log (base `h`) is exactly proving `c`, `c'` commit to the same value.
//! Hand-verified before implementing: substituting `c/c' = h^(r-r')`
//! into the check `h^gamma =? t*(c/c')^beta` with `t=h^alpha` and
//! `gamma=beta*(r-r')+alpha` gives `h^(alpha+beta*(r-r'))` on both
//! sides — an exact match, no missing terms (unlike `mult_nnp_gate.rs`'s
//! Protocol 2, this one checked out on the first pass).
//!
//! Interactive for now: `prove`/`verify` take `challenge` as an explicit
//! bounded integer (`u64`), matching this whole module family's
//! small-integer convention (see `mult_nnp_gate.rs`'s doc comment).
//! `r` (the OLD commitment's randomness) is a full `Scalar` — same
//! reasoning as `mult_nnp_gate.rs`'s `r_w1`/`r_w2`: `chain_argument.rs`
//! refreshes homomorphically-derived commitments whose effective
//! randomness isn't a small non-negative integer. `r_new` (the FRESH
//! mask for the re-randomized commitment) genuinely is small, so it
//! stays `u64`.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::{OsRng, RngCore};

use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment};

#[derive(Clone, Copy, Debug)]
pub struct CommitmentRefreshParams {
    pub mask_bound: u64,      // S
    pub challenge_bound: u64, // L
}

impl CommitmentRefreshParams {
    pub fn demo_scale() -> Self {
        CommitmentRefreshParams { mask_bound: 1 << 40, challenge_bound: 1 << 16 }
    }
}

fn rand_below(bound: u64) -> u64 {
    if bound <= 1 {
        return 0;
    }
    OsRng.next_u64() % bound
}

#[derive(Clone, Debug)]
pub struct CommitmentRefresh {
    pub t: RistrettoPoint,
    pub gamma: Scalar,
}

impl CommitmentRefresh {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 + 32
    }

    /// Prove that `c` (opening randomness `r`, a full `Scalar` — `c` may
    /// be homomorphically derived elsewhere, e.g. `chain_argument.rs`'s
    /// running commitments, so `r` isn't necessarily a small integer)
    /// and `c_new = commit_u64(scalar_pp, v, r_new)` (`r_new` IS a fresh
    /// small mask, per the paper's `r'_lt, r'_ut <- [0,S]`) open to the
    /// same value `v`.
    pub fn prove(
        scalar_pp: &ScalarCommitParams,
        params: &CommitmentRefreshParams,
        r: Scalar,
        r_new: u64,
        challenge: u64,
    ) -> Self {
        let alpha_bound = 2u64.saturating_mul(params.mask_bound).saturating_mul(params.challenge_bound);
        let alpha = rand_below(alpha_bound);
        let t = scalar_pp.h * Scalar::from(alpha);

        let beta = challenge;
        let gamma = Scalar::from(beta) * (r - Scalar::from(r_new)) + Scalar::from(alpha);

        CommitmentRefresh { t, gamma }
    }

    /// Verify against public `c` (old commitment), `c_new` (candidate
    /// refreshed commitment), and the same `challenge` used in `prove`.
    /// Accepts iff `c` and `c_new` commit to the same value.
    pub fn verify(
        &self,
        scalar_pp: &ScalarCommitParams,
        c: &ScalarCommitment,
        c_new: &ScalarCommitment,
        challenge: u64,
    ) -> bool {
        let beta = challenge;
        let lhs = scalar_pp.h * self.gamma;
        let rhs = self.t + (c.0 - c_new.0) * Scalar::from(beta);
        lhs == rhs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shuffle::bayer_groth::scalar_commitment::commit_scalar;

    fn setup() -> (ScalarCommitParams, CommitmentRefreshParams) {
        (ScalarCommitParams::setup(), CommitmentRefreshParams::demo_scale())
    }

    fn commit(pp: &ScalarCommitParams, v: u64, r: Scalar) -> ScalarCommitment {
        commit_scalar(pp, Scalar::from(v), r)
    }

    #[test]
    fn honest_refresh_verifies() {
        let (pp, params) = setup();
        let (v, r, r_new) = (777u64, Scalar::from(111u64), 222u64);
        let c = commit(&pp, v, r);
        let c_new = commit(&pp, v, Scalar::from(r_new));
        let challenge = 55u64;

        let proof = CommitmentRefresh::prove(&pp, &params, r, r_new, challenge);
        assert!(proof.verify(&pp, &c, &c_new, challenge));
    }

    #[test]
    fn honest_refresh_verifies_when_r_new_smaller_than_r() {
        // Exercises r - r_new going "negative" as an integer (must be
        // handled correctly via Scalar's modular arithmetic).
        let (pp, params) = setup();
        let (v, r, r_new) = (100u64, Scalar::from(999_999u64), 1u64);
        let c = commit(&pp, v, r);
        let c_new = commit(&pp, v, Scalar::from(r_new));
        let challenge = 3u64;

        let proof = CommitmentRefresh::prove(&pp, &params, r, r_new, challenge);
        assert!(proof.verify(&pp, &c, &c_new, challenge));
    }

    #[test]
    fn honest_refresh_verifies_with_negative_derived_r() {
        // r itself is a "negative" (large, via modular wraparound)
        // Scalar — the exact scenario chain_argument.rs hits when
        // refreshing a homomorphically-derived commitment.
        let (pp, params) = setup();
        let (v, r_new) = (42u64, 5u64);
        let r = Scalar::ZERO - Scalar::from(1234u64);
        let c = commit(&pp, v, r);
        let c_new = commit(&pp, v, Scalar::from(r_new));
        let challenge = 11u64;

        let proof = CommitmentRefresh::prove(&pp, &params, r, r_new, challenge);
        assert!(proof.verify(&pp, &c, &c_new, challenge));
    }

    #[test]
    fn different_value_fails() {
        let (pp, params) = setup();
        let (v, r, r_new) = (777u64, Scalar::from(111u64), 222u64);
        let c = commit(&pp, v, r);
        let c_new = commit(&pp, v + 1, Scalar::from(r_new)); // different value
        let challenge = 55u64;

        let proof = CommitmentRefresh::prove(&pp, &params, r, r_new, challenge);
        assert!(!proof.verify(&pp, &c, &c_new, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (pp, params) = setup();
        let (v, r, r_new) = (777u64, Scalar::from(111u64), 222u64);
        let c = commit(&pp, v, r);
        let c_new = commit(&pp, v, Scalar::from(r_new));
        let challenge = 55u64;

        let proof = CommitmentRefresh::prove(&pp, &params, r, r_new, challenge);
        assert!(!proof.verify(&pp, &c, &c_new, challenge + 1));
    }

    #[test]
    fn tampered_gamma_fails() {
        let (pp, params) = setup();
        let (v, r, r_new) = (777u64, Scalar::from(111u64), 222u64);
        let c = commit(&pp, v, r);
        let c_new = commit(&pp, v, Scalar::from(r_new));
        let challenge = 55u64;

        let mut proof = CommitmentRefresh::prove(&pp, &params, r, r_new, challenge);
        proof.gamma += Scalar::ONE;
        assert!(!proof.verify(&pp, &c, &c_new, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let (pp, params) = setup();
        let (v, r, r_new) = (777u64, Scalar::from(111u64), 222u64);
        let c_new = commit(&pp, v, Scalar::from(r_new));
        let challenge = 55u64;

        let proof = CommitmentRefresh::prove(&pp, &params, r, r_new, challenge);
        let other_c = commit(&pp, v, r + Scalar::ONE);
        assert!(!proof.verify(&pp, &other_c, &c_new, challenge));
    }
}

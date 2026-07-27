//! Stage 3 — Sum Verification: aggregate the "active" per-transaction
//! value commitments in the current sliding window into one sum
//! commitment `c_S^T`, for Stage 4 ([`crate::range_check::persephone`])
//! to range-check against a threshold.
//!
//! ## Why no new ZK protocol (confirmed, not assumed)
//! Each transaction's value is committed via
//! [`crate::shuffle::bayer_groth::scalar_commitment::ScalarCommitment`]
//! (`c_i = g^v_i h^r_i`) — additively homomorphic, so
//! `c_1 + c_2 + ... + c_n = g^(sum v_i) h^(sum r_i)` is a **mathematical
//! identity**, not a claim that needs proving. Any verifier can compute
//! `c_S^T = sum_i c_i` directly from the public per-transaction
//! commitments and trust the result — the binding property of each
//! individual `c_i` already guarantees nothing else could open `c_S^T`.
//! [`sum_commitments`] is therefore pure arithmetic, exposed as a named
//! function (not a `prove`/`verify` pair) for exactly that reason.
//!
//! ## Why `ScalarCommitment`, not the 3-generator `Commitment`
//! [`crate::commitment::Commitment`] binds `(identity, value,
//! blinding)` together — summing several of THOSE would also sum the
//! identity component, which has no sensible meaning here (this stage
//! sums *values* across a user's own transaction history, not
//! identities). It would also use different generators than
//! [`crate::range_check::persephone`]'s machinery, which is hardwired
//! to `ScalarCommitParams` — using `ScalarCommitment` for the
//! per-transaction value keeps the whole Stage 3 -> Stage 4 pipeline on
//! ONE set of generators, so the sum commitment computed here is
//! directly usable as Persephone's `c_xt` with no conversion step.
//!
//! ## Integration with Stage 4 (deliberately NOT baked into `chain_argument.rs`)
//! `VerifyRangesStep::prove` takes `(x_t, r_xt)` as an opaque witness —
//! it doesn't know or care where they came from. The prover computes
//! `(S^T, r_sum)` via [`sum_witness`] from their own private
//! `(value_i, randomness_i)` pairs and passes THAT straight in as
//! `(x_t, r_xt)`. The verifier's extra obligation — checking that the
//! resulting `step.c_xt` actually equals the independently-computed
//! `sum_commitments(&active_commitments)`, not just an arbitrary value
//! the prover made up — is an APPLICATION-level check layered on top of
//! (not inside) `VerifyRangesStep::verify`, mirroring how `f_update` is
//! also kept external to `chain_argument.rs` (see that module's doc
//! comment): the cryptographic core stays generic; this module supplies
//! the one Stage-3-specific semantic check. See
//! `examples/sum_verification/demo.rs` for the full wiring.
//!
//! ## What's still open (Stage 2 dependency)
//! "Active" here means whatever Stage 2 (Oblivious Verified Update,
//! not yet built) ends up defining as the current window membership.
//! This module takes the active set as a plain `&[ScalarCommitment]`
//! input rather than solving that tracking problem itself — same
//! "pluggable hook, not our problem to solve here" scoping already used
//! for Persephone's `f_update`.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;

use crate::shuffle::bayer_groth::scalar_commitment::ScalarCommitment;

/// Verifier-side: `c_S^T = sum_i c_i`, homomorphically, from the public
/// per-transaction value commitments currently active in the window.
/// Returns the identity commitment (`Com(0;0)`) for an empty slice.
pub fn sum_commitments(commitments: &[ScalarCommitment]) -> ScalarCommitment {
    commitments.iter().fold(ScalarCommitment(RistrettoPoint::identity()), |acc, &c| acc + c)
}

/// Prover-side: `S^T = sum_i value_i`, `r_sum = sum_i randomness_i` —
/// the opening `sum_commitments` is guaranteed to match when
/// `commitments[i] == commit_scalar(pp, values[i], randomness[i])` for
/// every `i`. Panics if `values.len() != randomness.len()`.
pub fn sum_witness(values: &[u64], randomness: &[Scalar]) -> (u64, Scalar) {
    assert_eq!(values.len(), randomness.len(), "values and randomness must have the same length");
    let sum_v = values.iter().sum();
    let sum_r = randomness.iter().fold(Scalar::ZERO, |acc, &r| acc + r);
    (sum_v, sum_r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, commit_scalar};
    use rand_core::OsRng;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    #[test]
    fn sum_matches_individually_summed_witness() {
        let pp = ScalarCommitParams::setup();
        let values = [100u64, 250, 30, 1000, 7];
        let randomness: Vec<Scalar> = values.iter().map(|_| rand_scalar()).collect();
        let commitments: Vec<ScalarCommitment> =
            values.iter().zip(randomness.iter()).map(|(&v, &r)| commit_scalar(&pp, Scalar::from(v), r)).collect();

        let c_sum = sum_commitments(&commitments);
        let (sum_v, sum_r) = sum_witness(&values, &randomness);

        assert_eq!(c_sum, commit_scalar(&pp, Scalar::from(sum_v), sum_r));
        assert_eq!(sum_v, values.iter().sum::<u64>());
    }

    #[test]
    fn sum_of_empty_set_is_identity_commitment() {
        let pp = ScalarCommitParams::setup();
        let c_sum = sum_commitments(&[]);
        assert_eq!(c_sum, commit_scalar(&pp, Scalar::ZERO, Scalar::ZERO));
    }

    #[test]
    fn sum_of_single_commitment_is_itself() {
        let pp = ScalarCommitParams::setup();
        let (v, r) = (42u64, rand_scalar());
        let c = commit_scalar(&pp, Scalar::from(v), r);
        assert_eq!(sum_commitments(&[c]), c);
    }

    #[test]
    fn tampered_commitment_breaks_the_match() {
        let pp = ScalarCommitParams::setup();
        let values = [10u64, 20, 30];
        let randomness: Vec<Scalar> = values.iter().map(|_| rand_scalar()).collect();
        let mut commitments: Vec<ScalarCommitment> =
            values.iter().zip(randomness.iter()).map(|(&v, &r)| commit_scalar(&pp, Scalar::from(v), r)).collect();

        let honest_sum = sum_commitments(&commitments);
        commitments[0] = commit_scalar(&pp, Scalar::from(999u64), randomness[0]); // swap in a different value
        let tampered_sum = sum_commitments(&commitments);

        assert_ne!(honest_sum, tampered_sum);
        let (sum_v, sum_r) = sum_witness(&values, &randomness);
        // The prover's honest witness no longer matches the tampered public sum.
        assert_ne!(tampered_sum, commit_scalar(&pp, Scalar::from(sum_v), sum_r));
    }

    #[test]
    #[should_panic]
    fn sum_witness_panics_on_length_mismatch() {
        sum_witness(&[1, 2, 3], &[Scalar::ONE, Scalar::ONE]);
    }
}

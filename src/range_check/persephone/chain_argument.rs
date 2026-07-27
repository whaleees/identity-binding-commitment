//! Chain of Verified Commitments: proves a sequence `x_1, x_2, ..., x_T`
//! each lie within an evolving bound `[l_{t-1}, u_{t-1}]`, at the cost of
//! ONE [`MultNnpGate`] per step after a one-time initialization (instead
//! of THREE per step, the naive per-timestep-independent baseline —
//! see this module's doc comment for the counting argument).
//!
//! Direct transcription of Persephone (`papers/range-check/Persephone.pdf`),
//! Section V "Chain of Verified Commitments", Protocol 1
//! (`ChainInitialization` + `VerifyRanges`).
//!
//! ## Why 3 ZK-MultNNP -> 1 per step (Lemma 1 / Corollary 1-2, Section IV-A/B)
//! `0 <= l <= x <= u <= B` naively needs 4 range checks (`0<=l`,
//! `0<=x-l`, `0<=u-x`, `0<=u<=B`), each itself needing a ZKRP; via
//! `Lemma 1` (`x<=z<=y <=> (z-x)(y-z)>=0`) this collapses to exactly 3
//! non-negativity PRODUCTS: `l(B-l)>=0`, `(u-l)(B-u)>=0` (bound
//! validity, eq. 13), and `(u-x)(x-l)>=0` (membership, eq. 14) — each a
//! single [`MultNnpGate`] call. `ChainInitialization` proves eq. 13 ONCE
//! (2 gates); every subsequent `VerifyRanges` step only re-proves eq. 14
//! (1 gate), because the chain CARRIES FORWARD the already-verified
//! `0<=l_{t-1}<=u_{t-1}<=B` invariant from the previous round's success
//! instead of re-deriving it — that's the entire complexity win.
//!
//! ## `f_update`/`gupdate` are application-specific BY THE PAPER'S OWN design
//! Persephone Section III defines the update as `(l_t, u_t) =
//! f_update(l_{t-1}, x_t, u_{t-1})` (eq. 4), where `f_update` is — in the
//! paper's own words — "a publicly known function that returns a LINEAR
//! COMBINATION of the prover's current value and bounds", constrained
//! only to preserve `0 <= l_t <= u_t <= B` (eq. 5). The paper gives NO
//! single numeric formula for `f_update`; eq. 4 is literally just
//! `(l_t,u_t)=f_update(...)`, and the text states "Without loss of
//! generality, we use the same update function at every timestamp."
//! Protocol 1 then applies that SAME `f_update` three ways: to the values
//! (line 8), to the randomness (line 9, `(r_{l_t},r_{u_t}) =
//! f_update(r_{l_{t-1}}, r_{x_t}, r_{u_{t-1}})`), and homomorphically to
//! the commitments via `g_update` (line 10).
//!
//! `VerifyRangesStep` therefore takes the caller's already-computed next
//! bounds as a [`BoundUpdate`] (new value + its homomorphically-derived
//! commitment + derived randomness) — this is NOT a gap or a
//! simplification: it is exactly the paper's `f_update`(value) /
//! `f_update`(randomness) / `g_update`(commitment) split, with the
//! specific linear combination left pluggable precisely as eq. 4
//! prescribes. See `examples/range_check/persephone_demo.rs` for a
//! concrete valid choice (`l_t=0` fixed, `u_t=u_{t-1}-x_t` — a linear
//! combination preserving eq. 5, i.e. a shrinking spending limit,
//! matching the paper's core motivating use case in Section I: "the
//! payment is done and the user's balance is updated").
//!
//! Interactive for now: every `challenge` parameter is an explicit
//! bounded integer (`u64`), matching this whole module family's
//! convention (see `mult_nnp_gate.rs`'s doc comment).

use curve25519_dalek::scalar::Scalar;
use rand_core::{OsRng, RngCore};

use crate::range_check::persephone::commitment_refresh::{CommitmentRefresh, CommitmentRefreshParams};
use crate::range_check::persephone::mult_nnp_gate::{MultNnpGate, MultNnpParams, commit_u64};
use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};

fn rand_below(bound: u64) -> u64 {
    if bound <= 1 {
        return 0;
    }
    OsRng.next_u64() % bound
}

/// The verifier's currently-trusted chain state after a successful
/// `ChainInitialization` or `VerifyRanges` step: bounds `l, u` with
/// `0 <= l <= u <= B` already established, their commitments, and (for
/// the PROVER's copy only) the opening randomness needed to continue
/// the chain.
#[derive(Clone, Copy, Debug)]
pub struct ChainState {
    pub l: u64,
    pub r_l: Scalar,
    pub c_l: ScalarCommitment,
    pub u: u64,
    pub r_u: Scalar,
    pub c_u: ScalarCommitment,
}

/// The application-supplied result of `f_update`/`gupdate`: the next
/// round's bound value, together with the homomorphically-DERIVED
/// commitment to it (computed from public commitments via Pedersen's
/// additive homomorphism) and that derived commitment's effective
/// randomness (needed to drive [`CommitmentRefresh`]). See this
/// module's doc comment.
#[derive(Clone, Copy, Debug)]
pub struct BoundUpdate {
    pub value: u64,
    pub derived_randomness: Scalar,
    pub derived_commitment: ScalarCommitment,
}

#[derive(Clone, Debug)]
pub struct ChainInit {
    pub c_l0: ScalarCommitment,
    pub c_u0_minus_l0: ScalarCommitment,
    /// Proves `l0 * (B - l0) >= 0` (eq. 13, first term).
    pub gate_l: MultNnpGate,
    /// Proves `(u0 - l0) * (B - u0) >= 0` (eq. 13, second term).
    pub gate_u: MultNnpGate,
}

impl ChainInit {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 + 32 + self.gate_l.size_bytes() + self.gate_u.size_bytes()
    }

    /// Prove `0 <= l0 <= u0 <= bound_b`, establishing the chain's
    /// starting invariant. Panics if that ordering doesn't hold (caller
    /// error, not a soundness issue).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        scalar_pp: &ScalarCommitParams,
        mult_params: &MultNnpParams,
        bound_b: u64,
        l0: u64,
        r_l0: u64,
        u0: u64,
        r_u0_minus_l0: u64,
        challenge_l: u64,
        challenge_u: u64,
    ) -> (Self, ChainState) {
        assert!(l0 <= u0 && u0 <= bound_b, "must have 0 <= l0 <= u0 <= B");

        let c_l0 = commit_u64(scalar_pp, l0, r_l0);
        let u0_minus_l0 = u0 - l0;
        let c_u0_minus_l0 = commit_u64(scalar_pp, u0_minus_l0, r_u0_minus_l0);

        // c_{B-l0} = g^B / c_l0 (homomorphic), effective randomness -r_l0.
        let c_b_minus_l0 = ScalarCommitment(scalar_pp.g * Scalar::from(bound_b) - c_l0.0);
        let r_b_minus_l0 = Scalar::ZERO - Scalar::from(r_l0);
        let gate_l =
            MultNnpGate::prove(scalar_pp, mult_params, l0, Scalar::from(r_l0), bound_b - l0, r_b_minus_l0, &c_b_minus_l0, challenge_l);

        // c_{B-u0} = c_{B-l0} / c_{u0-l0} (homomorphic), effective randomness -(r_l0+r_{u0-l0}).
        let c_b_minus_u0 = ScalarCommitment(c_b_minus_l0.0 - c_u0_minus_l0.0);
        let r_b_minus_u0 = r_b_minus_l0 - Scalar::from(r_u0_minus_l0);
        let gate_u = MultNnpGate::prove(
            scalar_pp, mult_params, u0_minus_l0, Scalar::from(r_u0_minus_l0), bound_b - u0, r_b_minus_u0,
            &c_b_minus_u0, challenge_u,
        );

        let r_u0 = Scalar::from(r_l0) + Scalar::from(r_u0_minus_l0);
        let c_u0 = ScalarCommitment(c_l0.0 + c_u0_minus_l0.0);

        let state = ChainState { l: l0, r_l: Scalar::from(r_l0), c_l: c_l0, u: u0, r_u: r_u0, c_u: c_u0 };
        (ChainInit { c_l0, c_u0_minus_l0, gate_l, gate_u }, state)
    }

    /// Verify against public `bound_b` and the same challenges used in
    /// `prove`. On success, returns the verified `(c_l0, c_u0)` — the
    /// verifier's new trusted state.
    pub fn verify(
        &self,
        scalar_pp: &ScalarCommitParams,
        mult_params: &MultNnpParams,
        bound_b: u64,
        challenge_l: u64,
        challenge_u: u64,
    ) -> Option<(ScalarCommitment, ScalarCommitment)> {
        let c_b_minus_l0 = ScalarCommitment(scalar_pp.g * Scalar::from(bound_b) - self.c_l0.0);
        if !self.gate_l.verify(scalar_pp, mult_params, &self.c_l0, &c_b_minus_l0, challenge_l) {
            return None;
        }
        let c_b_minus_u0 = ScalarCommitment(c_b_minus_l0.0 - self.c_u0_minus_l0.0);
        if !self.gate_u.verify(scalar_pp, mult_params, &self.c_u0_minus_l0, &c_b_minus_u0, challenge_u) {
            return None;
        }
        let c_u0 = ScalarCommitment(self.c_l0.0 + self.c_u0_minus_l0.0);
        Some((self.c_l0, c_u0))
    }
}

#[derive(Clone, Debug)]
pub struct VerifyRangesStep {
    pub c_xt: ScalarCommitment,
    /// Proves `(u_{t-1} - x_t) * (x_t - l_{t-1}) >= 0` (eq. 14).
    pub gate: MultNnpGate,
    pub c_l_new: ScalarCommitment,
    pub c_u_new: ScalarCommitment,
    pub refresh_l: CommitmentRefresh,
    pub refresh_u: CommitmentRefresh,
}

impl VerifyRangesStep {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 + self.gate.size_bytes() + 32 + 32 + self.refresh_l.size_bytes() + self.refresh_u.size_bytes()
    }

    /// Prove `x_t` lies within the PREVIOUSLY VERIFIED `[state.l,
    /// state.u]`, and that the caller's proposed next bounds (`new_l`,
    /// `new_u` — the `f_update`/`gupdate` output, see this module's doc
    /// comment) are consistently carried forward. Panics if `x_t` is
    /// not within `[state.l, state.u]` (caller error, not a soundness
    /// issue — an honest prover never calls this with an out-of-range
    /// value).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        scalar_pp: &ScalarCommitParams,
        mult_params: &MultNnpParams,
        refresh_params: &CommitmentRefreshParams,
        state: &ChainState,
        x_t: u64,
        r_xt: Scalar,
        new_l: &BoundUpdate,
        new_u: &BoundUpdate,
        mult_challenge: u64,
        refresh_challenge_l: u64,
        refresh_challenge_u: u64,
    ) -> (Self, ChainState) {
        assert!(state.l <= x_t && x_t <= state.u, "x_t must lie within the previously verified [l_(t-1), u_(t-1)]");

        let c_xt = commit_scalar(scalar_pp, Scalar::from(x_t), r_xt);

        let y = x_t - state.l; // x_t - l_(t-1)
        let z = state.u - x_t; // u_(t-1) - x_t
        let r_y = r_xt - state.r_l;
        let r_z = state.r_u - r_xt;
        let c_y = ScalarCommitment(c_xt.0 - state.c_l.0);

        let gate = MultNnpGate::prove(scalar_pp, mult_params, z, r_z, y, r_y, &c_y, mult_challenge);

        let r_l_fresh = rand_below(refresh_params.mask_bound);
        let r_u_fresh = rand_below(refresh_params.mask_bound);
        let c_l_new = commit_u64(scalar_pp, new_l.value, r_l_fresh);
        let c_u_new = commit_u64(scalar_pp, new_u.value, r_u_fresh);

        let refresh_l =
            CommitmentRefresh::prove(scalar_pp, refresh_params, new_l.derived_randomness, r_l_fresh, refresh_challenge_l);
        let refresh_u =
            CommitmentRefresh::prove(scalar_pp, refresh_params, new_u.derived_randomness, r_u_fresh, refresh_challenge_u);

        let new_state = ChainState {
            l: new_l.value,
            r_l: Scalar::from(r_l_fresh),
            c_l: c_l_new,
            u: new_u.value,
            r_u: Scalar::from(r_u_fresh),
            c_u: c_u_new,
        };

        (VerifyRangesStep { c_xt, gate, c_l_new, c_u_new, refresh_l, refresh_u }, new_state)
    }

    /// Verify against the previously-verified `prev_c_l`/`prev_c_u`,
    /// the verifier's independently-computed `derived_c_l`/`derived_c_u`
    /// (the public `gupdate` homomorphic combination — see this
    /// module's doc comment), and the same challenges used in `prove`.
    /// On success, `(self.c_l_new, self.c_u_new)` become the verifier's
    /// new trusted state.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        scalar_pp: &ScalarCommitParams,
        mult_params: &MultNnpParams,
        prev_c_l: &ScalarCommitment,
        prev_c_u: &ScalarCommitment,
        derived_c_l: &ScalarCommitment,
        derived_c_u: &ScalarCommitment,
        mult_challenge: u64,
        refresh_challenge_l: u64,
        refresh_challenge_u: u64,
    ) -> bool {
        let c_y = ScalarCommitment(self.c_xt.0 - prev_c_l.0);
        let c_z = ScalarCommitment(prev_c_u.0 - self.c_xt.0);
        if !self.gate.verify(scalar_pp, mult_params, &c_z, &c_y, mult_challenge) {
            return false;
        }
        if !self.refresh_l.verify(scalar_pp, derived_c_l, &self.c_l_new, refresh_challenge_l) {
            return false;
        }
        if !self.refresh_u.verify(scalar_pp, derived_c_u, &self.c_u_new, refresh_challenge_u) {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (ScalarCommitParams, MultNnpParams, CommitmentRefreshParams) {
        (ScalarCommitParams::setup(), MultNnpParams::demo_scale(), CommitmentRefreshParams::demo_scale())
    }

    /// `f_update` used throughout these tests: `l` fixed at 0, `u`
    /// shrinks by the verified amount each round (a spending limit) —
    /// see this module's doc comment on why this is a chosen example,
    /// not a paper-transcribed formula.
    fn next_bounds(state: &ChainState, x_t: u64, r_xt: Scalar) -> (BoundUpdate, BoundUpdate) {
        let new_l = BoundUpdate { value: 0, derived_randomness: Scalar::ZERO, derived_commitment: commit_u64(&ScalarCommitParams::setup(), 0, 0) };
        // NOTE: derived_commitment for l isn't actually used by
        // VerifyRangesStep::verify's caller in these tests directly —
        // callers pass their own recomputation; kept here for symmetry.
        let new_u_value = state.u - x_t;
        let derived_c_u = ScalarCommitment(state.c_u.0 - commit_scalar(&ScalarCommitParams::setup(), Scalar::from(x_t), r_xt).0);
        let new_u = BoundUpdate { value: new_u_value, derived_randomness: state.r_u - r_xt, derived_commitment: derived_c_u };
        (new_l, new_u)
    }

    #[test]
    fn chain_init_verifies() {
        let (pp, mult_params, _refresh_params) = setup();
        let bound_b = 1_000_000u64;
        let (l0, u0) = (0u64, 500_000u64);
        let (r_l0, r_u0_l0) = (111u64, 222u64);
        let (ch_l, ch_u) = (10u64, 20u64);

        let (init, state) = ChainInit::prove(&pp, &mult_params, bound_b, l0, r_l0, u0, r_u0_l0, ch_l, ch_u);
        let verified = init.verify(&pp, &mult_params, bound_b, ch_l, ch_u);
        assert!(verified.is_some());
        let (c_l0, c_u0) = verified.unwrap();
        assert_eq!(c_l0.0, state.c_l.0);
        assert_eq!(c_u0.0, state.c_u.0);
    }

    #[test]
    fn chain_init_rejects_l_greater_than_u() {
        // l0 > u0 is asserted against at prove-time (caller error).
        let (pp, mult_params, _refresh_params) = setup();
        let result = std::panic::catch_unwind(|| {
            ChainInit::prove(&pp, &mult_params, 1000u64, 600u64, 1u64, 500u64, 2u64, 3u64, 4u64)
        });
        assert!(result.is_err());
    }

    #[test]
    fn chain_init_rejects_u_greater_than_bound() {
        let (pp, mult_params, _refresh_params) = setup();
        let result = std::panic::catch_unwind(|| {
            ChainInit::prove(&pp, &mult_params, 1000u64, 0u64, 1u64, 2000u64, 2u64, 3u64, 4u64)
        });
        assert!(result.is_err());
    }

    #[test]
    fn multi_step_chain_verifies() {
        let (pp, mult_params, refresh_params) = setup();
        let bound_b = 1_000_000u64;
        let (l0, u0) = (0u64, 1_000_000u64);
        let (r_l0, r_u0_l0) = (0u64, 999u64);
        let (ch_l, ch_u) = (10u64, 20u64);

        let (init, mut state) = ChainInit::prove(&pp, &mult_params, bound_b, l0, r_l0, u0, r_u0_l0, ch_l, ch_u);
        let (verified_l, verified_u) = init.verify(&pp, &mult_params, bound_b, ch_l, ch_u).unwrap();
        let mut verifier_c_l = verified_l;
        let mut verifier_c_u = verified_u;

        let payments = [100_000u64, 250_000u64, 400_000u64];
        for (i, &x_t) in payments.iter().enumerate() {
            let r_xt = Scalar::from(1000 + i as u64);
            let (new_l, new_u) = next_bounds(&state, x_t, r_xt);

            let mult_challenge = 50 + i as u64;
            let refresh_challenge_l = 60 + i as u64;
            let refresh_challenge_u = 70 + i as u64;

            let (step, next_state) = VerifyRangesStep::prove(
                &pp, &mult_params, &refresh_params, &state, x_t, r_xt, &new_l, &new_u, mult_challenge,
                refresh_challenge_l, refresh_challenge_u,
            );

            let derived_c_l = ScalarCommitment(commit_u64(&pp, 0, 0).0); // l fixed at 0
            let derived_c_u = ScalarCommitment(verifier_c_u.0 - step.c_xt.0);

            assert!(step.verify(
                &pp, &mult_params, &verifier_c_l, &verifier_c_u, &derived_c_l, &derived_c_u, mult_challenge,
                refresh_challenge_l, refresh_challenge_u,
            ));

            verifier_c_l = step.c_l_new;
            verifier_c_u = step.c_u_new;
            state = next_state;
        }

        assert_eq!(state.u, 1_000_000u64 - 100_000 - 250_000 - 400_000);
    }

    #[test]
    #[should_panic]
    fn step_panics_when_x_out_of_range() {
        let (pp, mult_params, refresh_params) = setup();
        let bound_b = 1000u64;
        let (l0, u0) = (0u64, 500u64);
        let (init, state) = ChainInit::prove(&pp, &mult_params, bound_b, l0, 1u64, u0, 2u64, 10u64, 20u64);
        let _ = init;

        let x_t = 600u64; // out of [0,500]
        let r_xt = Scalar::from(5u64);
        let (new_l, new_u) = next_bounds(&state, x_t, r_xt);
        VerifyRangesStep::prove(&pp, &mult_params, &refresh_params, &state, x_t, r_xt, &new_l, &new_u, 1, 2, 3);
    }

    #[test]
    fn step_rejects_when_derived_target_tampered() {
        let (pp, mult_params, refresh_params) = setup();
        let bound_b = 1000u64;
        let (l0, u0) = (0u64, 500u64);
        let (init, state) = ChainInit::prove(&pp, &mult_params, bound_b, l0, 1u64, u0, 2u64, 10u64, 20u64);
        let (verifier_c_l, verifier_c_u) = init.verify(&pp, &mult_params, bound_b, 10, 20).unwrap();

        let x_t = 200u64;
        let r_xt = Scalar::from(7u64);
        let (new_l, new_u) = next_bounds(&state, x_t, r_xt);
        let (step, _) =
            VerifyRangesStep::prove(&pp, &mult_params, &refresh_params, &state, x_t, r_xt, &new_l, &new_u, 1, 2, 3);

        let derived_c_l = ScalarCommitment(commit_u64(&pp, 0, 0).0);
        // Correct derived c_u would be verifier_c_u - c_xt; tamper it.
        let wrong_derived_c_u = ScalarCommitment(verifier_c_u.0 - step.c_xt.0 + commit_u64(&pp, 1, 0).0);

        assert!(!step.verify(
            &pp, &mult_params, &verifier_c_l, &verifier_c_u, &derived_c_l, &wrong_derived_c_u, 1, 2, 3
        ));
    }

    #[test]
    fn step_rejects_wrong_challenge() {
        let (pp, mult_params, refresh_params) = setup();
        let bound_b = 1000u64;
        let (l0, u0) = (0u64, 500u64);
        let (init, state) = ChainInit::prove(&pp, &mult_params, bound_b, l0, 1u64, u0, 2u64, 10u64, 20u64);
        let (verifier_c_l, verifier_c_u) = init.verify(&pp, &mult_params, bound_b, 10, 20).unwrap();

        let x_t = 200u64;
        let r_xt = Scalar::from(7u64);
        let (new_l, new_u) = next_bounds(&state, x_t, r_xt);
        let (step, _) =
            VerifyRangesStep::prove(&pp, &mult_params, &refresh_params, &state, x_t, r_xt, &new_l, &new_u, 1, 2, 3);

        let derived_c_l = ScalarCommitment(commit_u64(&pp, 0, 0).0);
        let derived_c_u = ScalarCommitment(verifier_c_u.0 - step.c_xt.0);

        assert!(!step.verify(
            &pp, &mult_params, &verifier_c_l, &verifier_c_u, &derived_c_l, &derived_c_u, 999, 2, 3
        ));
    }

    #[test]
    fn init_rejects_tampered_gate() {
        let (pp, mult_params, _refresh_params) = setup();
        let bound_b = 1000u64;
        let (mut init, _state) = ChainInit::prove(&pp, &mult_params, bound_b, 0u64, 1u64, 500u64, 2u64, 10u64, 20u64);
        init.gate_l.tau += Scalar::ONE;
        assert!(init.verify(&pp, &mult_params, bound_b, 10, 20).is_none());
    }
}

//! Oblivious Verified Update: update ONE account's balance in a
//! tracked set of `N` accounts, by a secret delta, without revealing
//! WHICH account changed — reusing Stage 1's
//! [`ShuffleArgument`](crate::shuffle::bayer_groth::shuffle_argument::ShuffleArgument)
//! unchanged instead of building a separate ORAM system (see
//! `papers/brief/oblivious-update-implementation-notes.md` for why: the
//! natural paper reference, PVORM/Solidus, cites its core "double swap"
//! ZK proof to a DIFFERENT, unavailable paper — the same situation as
//! Bayer-Groth's Product Argument).
//!
//! ## The idea, precisely
//! The prover picks a fresh secret permutation `π` such that `π(N-1) =
//! k`, where `k` is the real account they want to update — i.e. "the
//! account being updated always ends up at position `N-1` after
//! shuffling." Since `π` is fresh, secret, and uniformly random each
//! round (exactly as in [`ShuffleArgument`]), "always position `N-1`"
//! leaks nothing about `k`: an observer who doesn't know `π` cannot
//! recover which original index maps there. Concretely:
//!
//! 1. Run [`ShuffleArgument::prove`]/`verify` UNCHANGED to prove
//!    `c_prime` is a valid shuffle+re-randomization of the baseline `c`
//!    (no value changes anywhere — this half is pure Stage 1 reuse).
//! 2. Publish a fresh commitment `c_delta` to the (hidden) balance
//!    change, and let the verifier homomorphically compute `c_final =
//!    c_prime[N-1] + c_delta` — a public, verifier-computable point
//!    addition, not a new claim.
//! 3. [`ValueSwitchGate`] links `c_final` (opened under
//!    `VectorCommitParams`' generators, matching `ShuffleArgument`'s
//!    convention) to a fresh `ScalarCommitment` `c_new_balance` (opened
//!    under `ScalarCommitParams`' generators, matching Persephone's).
//! 4. [`ZkrpGate`] (Stage 4, reused unchanged) proves `0 <= new_balance
//!    <= bound_b` on `c_new_balance` — the "valid update" check.
//!
//! Every sub-proof here is either reused verbatim (`ShuffleArgument`,
//! `ZkrpGate`) or a small standalone gate verified in isolation
//! (`ValueSwitchGate`) — this file is pure orchestration, no new
//! algebra beyond what's already been hand-verified in those pieces.
//!
//! Interactive for now, matching this crate's general convention
//! (`ShuffleArgument`'s own challenges are full-range `Scalar`s;
//! `ZkrpGate`'s `range_challenge` is a bounded `u64`, per
//! `mult_nnp_gate.rs`'s convention).

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use crate::oblivious_update::value_switch_gate::ValueSwitchGate;
use crate::range_check::persephone::mult_nnp_gate::MultNnpParams;
use crate::range_check::persephone::zkrp_gate::ZkrpGate;
use crate::scalar_ops::powers_of;
use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use crate::shuffle::bayer_groth::shuffle_argument::ShuffleArgument;
use crate::vector_commitment::VectorCommitParams;

#[derive(Clone, Debug)]
pub struct ObliviousUpdateArgument {
    pub shuffle_proof: ShuffleArgument,
    pub c_delta: RistrettoPoint,
    pub c_new_balance: ScalarCommitment,
    pub switch_proof: ValueSwitchGate,
    pub range_proof: ZkrpGate,
}

impl ObliviousUpdateArgument {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        self.shuffle_proof.size_bytes() + 32 + 32 + self.switch_proof.size_bytes() + self.range_proof.size_bytes()
    }

    /// Prove that `c_prime` (returned alongside the proof, to be
    /// published) is `c` shuffled under a secret permutation with
    /// `permutation[N-1] = k` for the caller's chosen target index `k`,
    /// AND that the account at position `N-1` has had `delta` applied
    /// to its balance, with the result verified to lie in `[0,
    /// bound_b]` — without revealing `k`, `delta`, or the resulting
    /// balance.
    ///
    /// `c[i]` must equal `values[i]*pp_row.g[0] + value_randomness[i]*pp_row.h`.
    /// Panics if length mismatches, or if `values[permutation[N-1]] +
    /// delta` is not in `[0, bound_b]` (caller error, not a soundness
    /// issue — an honest prover never attempts an invalid update).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        mult_params: &MultNnpParams,
        permutation: &[usize],
        values: &[u64],
        value_randomness: &[Scalar],
        r_a_rows: &[Scalar],
        s_b_rows: &[Scalar],
        c: &[RistrettoPoint],
        delta: i64,
        bound_b: u64,
        x: Scalar,
        y: Scalar,
        z: Scalar,
        link_challenge: Scalar,
        gate_batch_challenge: Scalar,
        gate_round_challenges: &[Scalar],
        challenge: Scalar,
        switch_challenge: Scalar,
        range_challenge: u64,
    ) -> (Self, Vec<RistrettoPoint>) {
        let n = permutation.len();
        assert_eq!(c.len(), n, "c length must match permutation length");
        assert_eq!(values.len(), n, "values length must match permutation length");
        assert_eq!(value_randomness.len(), n, "value_randomness length must match permutation length");
        assert!(n >= 1, "need at least one account");

        let target_idx = n - 1; // convention: last position in shuffled order is the update slot
        let target_orig = permutation[target_idx];

        let old_value = values[target_orig];
        let new_value_signed = old_value as i64 + delta;
        assert!(
            new_value_signed >= 0 && (new_value_signed as u64) <= bound_b,
            "resulting balance must lie in [0, bound_b]"
        );
        let new_value = new_value_signed as u64;

        // --- Step 1: shuffle, unchanged (pure Stage 1 reuse). ---
        let rho: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let c_prime: Vec<RistrettoPoint> = (0..n).map(|i| c[permutation[i]] + pp_row.h * rho[i]).collect();

        let x_powers = powers_of(x, n + 1);
        let b: Vec<Scalar> = permutation.iter().map(|&pi| x_powers[pi + 1]).collect();
        let rho_prime: Scalar = -rho.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();

        let shuffle_proof = ShuffleArgument::prove(
            pp_row, scalar_pp, permutation, r_a_rows, s_b_rows, c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, gate_round_challenges, challenge,
        );

        // --- Step 2: delta commitment, applied at the update slot. ---
        let delta_scalar =
            if delta >= 0 { Scalar::from(delta as u64) } else { Scalar::ZERO - Scalar::from((-delta) as u64) };
        let r_delta = Scalar::random(&mut OsRng);
        let c_delta = pp_row.g[0] * delta_scalar + pp_row.h * r_delta;

        // Opening of c_final := c_prime[target_idx] + c_delta, under (pp_row.g[0], pp_row.h).
        let r_final_target = value_randomness[target_orig] + rho[target_idx] + r_delta;

        // --- Step 3: link to a fresh ScalarCommitment (Persephone's generators). ---
        let r_new_balance = Scalar::random(&mut OsRng);
        let c_new_balance = commit_scalar(scalar_pp, Scalar::from(new_value), r_new_balance);

        let switch_proof = ValueSwitchGate::prove(
            pp_row.g[0], pp_row.h, scalar_pp.g, scalar_pp.h, Scalar::from(new_value), r_final_target, r_new_balance,
            switch_challenge,
        );

        // --- Step 4: range check, unchanged (pure Stage 4 reuse). ---
        let range_proof = ZkrpGate::prove(
            scalar_pp, mult_params, bound_b, new_value, r_new_balance, &c_new_balance, range_challenge,
        );

        (ObliviousUpdateArgument { shuffle_proof, c_delta, c_new_balance, switch_proof, range_proof }, c_prime)
    }

    /// Verify against public `c` (baseline), `c_prime` (shuffle output,
    /// published by the prover alongside this proof), `bound_b`, and
    /// the same challenges used in `prove`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        mult_params: &MultNnpParams,
        c: &[RistrettoPoint],
        c_prime: &[RistrettoPoint],
        bound_b: u64,
        x: Scalar,
        y: Scalar,
        z: Scalar,
        link_challenge: Scalar,
        gate_batch_challenge: Scalar,
        gate_round_challenges: &[Scalar],
        challenge: Scalar,
        switch_challenge: Scalar,
        range_challenge: u64,
    ) -> bool {
        let n = c.len();
        if c_prime.len() != n || n == 0 {
            return false;
        }
        let target_idx = n - 1;

        if !self.shuffle_proof.verify(
            pp_row, scalar_pp, c, c_prime, x, y, z, link_challenge, gate_batch_challenge, gate_round_challenges,
            challenge,
        ) {
            return false;
        }

        let c_final = c_prime[target_idx] + self.c_delta;

        if !self.switch_proof.verify(
            pp_row.g[0],
            pp_row.h,
            c_final,
            scalar_pp.g,
            scalar_pp.h,
            self.c_new_balance.0,
            switch_challenge,
        ) {
            return false;
        }

        self.range_proof.verify(scalar_pp, mult_params, bound_b, &self.c_new_balance, range_challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shuffle::bayer_groth::product_argument::gate_round_count;
    use crate::shuffle::bayer_groth::shuffle_argument::choose_grid;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    struct Setup {
        pp_row: VectorCommitParams,
        scalar_pp: ScalarCommitParams,
        mult_params: MultNnpParams,
    }

    fn setup(row_n: usize) -> Setup {
        Setup { pp_row: VectorCommitParams::setup(row_n), scalar_pp: ScalarCommitParams::setup(), mult_params: MultNnpParams::demo_scale() }
    }

    /// Build `n` baseline accounts with given `values`, random
    /// per-account randomness, committed under `(pp.g[0], pp.h)`.
    fn build_accounts(pp: &VectorCommitParams, values: &[u64]) -> (Vec<RistrettoPoint>, Vec<Scalar>) {
        let randomness: Vec<Scalar> = values.iter().map(|_| rand_scalar()).collect();
        let c: Vec<RistrettoPoint> =
            values.iter().zip(randomness.iter()).map(|(&v, &r)| pp.g[0] * Scalar::from(v) + pp.h * r).collect();
        (c, randomness)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_prove(
        s: &Setup,
        permutation: &[usize],
        values: &[u64],
        value_randomness: &[Scalar],
        c: &[RistrettoPoint],
        delta: i64,
        bound_b: u64,
    ) -> (ObliviousUpdateArgument, Vec<RistrettoPoint>, [Scalar; 3], Scalar, Scalar, Vec<Scalar>, Scalar, Scalar, u64) {
        let n = permutation.len();
        let (m, _) = choose_grid(n);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z) = (rand_scalar(), rand_scalar(), rand_scalar());
        let link_challenge = rand_scalar();
        let gate_batch_challenge = rand_scalar();
        let gate_round_challenges: Vec<Scalar> = (0..gate_round_count(m * choose_grid(n).1)).map(|_| rand_scalar()).collect();
        let challenge = rand_scalar();
        let switch_challenge = rand_scalar();
        let range_challenge = 42u64;

        let (proof, c_prime) = ObliviousUpdateArgument::prove(
            &s.pp_row, &s.scalar_pp, &s.mult_params, permutation, values, value_randomness, &r_a_rows, &s_b_rows, c,
            delta, bound_b, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges, challenge,
            switch_challenge, range_challenge,
        );
        (proof, c_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, range_challenge)
    }

    #[test]
    fn honest_update_verifies() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let permutation = [2usize, 0, 3, 1]; // permutation[3] = 1 -> account index 1 (value 250) is updated
        let bound_b = 10_000u64;
        let delta = 500i64;

        let (proof, c_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, range_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, delta, bound_b);

        assert!(proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, bound_b, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, range_challenge,
        ));
    }

    #[test]
    fn honest_update_verifies_negative_delta() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let permutation = [2usize, 0, 3, 1];
        let bound_b = 10_000u64;
        let delta = -50i64; // withdrawal from account 1 (value 250 -> 200)

        let (proof, c_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, range_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, delta, bound_b);

        assert!(proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, bound_b, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, range_challenge,
        ));
    }

    #[test]
    #[should_panic]
    fn prove_panics_when_result_would_be_negative() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let permutation = [2usize, 0, 3, 1]; // target account value = 250
        run_prove(&s, &permutation, &values, &value_randomness, &c, -1000i64, 10_000u64);
    }

    #[test]
    #[should_panic]
    fn prove_panics_when_result_exceeds_bound() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let permutation = [2usize, 0, 3, 1]; // target account value = 250
        run_prove(&s, &permutation, &values, &value_randomness, &c, 10_000i64, 10_000u64);
    }

    #[test]
    fn tampered_delta_fails() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let permutation = [2usize, 0, 3, 1];
        let bound_b = 10_000u64;

        let (mut proof, c_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, range_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, 500i64, bound_b);

        proof.c_delta += RistrettoPoint::random(&mut OsRng); // corrupt the delta commitment
        assert!(!proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, bound_b, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, range_challenge,
        ));
    }

    #[test]
    fn tampered_shuffle_output_fails() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let permutation = [2usize, 0, 3, 1];
        let bound_b = 10_000u64;

        let (proof, mut c_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, range_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, 500i64, bound_b);

        c_prime[0] += RistrettoPoint::random(&mut OsRng); // corrupt an unrelated shuffled position
        assert!(!proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, bound_b, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, range_challenge,
        ));
    }

    #[test]
    fn wrong_range_challenge_fails() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let permutation = [2usize, 0, 3, 1];
        let bound_b = 10_000u64;

        let (proof, c_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, range_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, 500i64, bound_b);

        assert!(!proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, bound_b, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, range_challenge + 1,
        ));
    }
}

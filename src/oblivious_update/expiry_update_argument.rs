//! Verified Expiry Update: zero out ONE transaction's value in a
//! tracked set of `N` transactions belonging to a SINGLE user's own
//! sliding-window history — without revealing WHICH transaction — but,
//! unlike
//! [`crate::oblivious_update::oblivious_update_argument::ObliviousUpdateArgument`]
//! (kept unchanged, see that module — this file does NOT replace it,
//! it's a second, parallel construction for a stricter statement, same
//! convention as [`crate::shuffle::bayer_groth::hadamard_product_gate::HadamardProductGate`]
//! being left in place after [`crate::shuffle::bayer_groth::hadamard_product_argument::HadamardProductArgument`]
//! superseded it for `ShuffleArgumentPure`), the delta here is **not
//! prover-chosen** — it is forced to `-old_balance` (the transaction
//! must end at exactly `0`), and that forced zeroing is only valid
//! together with a proof that the transaction's committed **age**
//! (months since it entered the user's sliding window — NOT anyone's
//! personal age) is `>= 12` months. This is the "Verified" half of the
//! "Verified To-Do List" expiry mechanism noted as outstanding in
//! `papers/brief/context.md`'s "Belum dikerjakan" list for Stage 2.
//!
//! All `N` entries belong to the SAME user by construction (this is
//! that user's own transaction history, not N different people's data)
//! — see `examples/oblivious_update/expiry_demo.rs` for a concrete
//! instantiation. The struct/protocol itself is generic over what one
//! "entry" represents; comments below use "transaction"/"entry" for the
//! intended application, but nothing here is specific to money.
//!
//! ## Architecture: one shuffle, two parallel consistency checks
//! Every entry has a `(value, age)` pair that must stay bound to the
//! SAME entry through the shuffle — otherwise a value and an age from
//! DIFFERENT entries could be paired up undetected. Verified directly
//! from `shuffle_argument.rs` before writing this file (not assumed):
//! [`ProductArgument`](crate::shuffle::bayer_groth::product_argument::ProductArgument)
//! (permutation-binding: ties `a=π(i)+1` to `b=x^π(i)+1`) never
//! references the real baseline/output commitments at all — only
//! [`ShuffleConsistencyArgumentSqrt`](crate::shuffle::bayer_groth::shuffle_consistency_argument_sqrt::ShuffleConsistencyArgumentSqrt)
//! does, and it takes `b_rows`/`s_b_rows`/`c_b_rows` as an independent
//! witness/public input to its OWN `prove`/`verify` (not bundled inside
//! `ShuffleArgument`'s wrapper). `ShuffleArgument`'s own
//! `mismatched_permutations_between_a_and_b_fails` test already
//! exercises calling both pieces separately. So: build `a`, `b`,
//! `c_a_rows`, `c_b_rows` ONCE from the secret permutation, run
//! `ProductArgument` ONCE, then run `ShuffleConsistencyArgumentSqrt`
//! **twice** — once tying `b_rows` to the value array's shuffle, once
//! tying the SAME `b_rows` to the age array's shuffle. Reusing the
//! identical `c_b_rows`/`b_rows`/`s_b_rows` in both calls is what binds
//! value and age to the same hidden permutation — no merged-commitment
//! redesign needed.
//!
//! ## Age check: reuses `MultNnpGate` directly, not `ZkrpGate`
//! `age >= 12` is a one-sided bound (no upper limit), so this uses
//! [`MultNnpGate`] directly with `w1 := age - 12`, `w2 := 1`, `c_w2 :=
//! commit_u64(scalar_pp, 1, 0)` (a fixed, public commitment to the
//! constant `1`, zero blinding) — proving `(age-12)*1 >= 0`. `c_w1` is
//! derived homomorphically as `c_age_scalar - 12*scalar_pp.g`, the same
//! "commitment minus a public constant times the generator" trick
//! `ZkrpGate`/`chain_argument.rs` already use for `c_{B-x}`/`c_{B-l}`
//! (see `mult_nnp_gate.rs`'s own doc comment on `c_w2` being accepted
//! pre-derived for exactly this reason).
//!
//! ## Getting `age` from the shuffle's generator domain to `MultNnpGate`'s
//! Both `value` and `age` live in `VectorCommitParams`' domain inside
//! the shuffle grid (same convention as `ObliviousUpdateArgument`'s
//! `value`). `MultNnpGate` needs a `ScalarCommitParams`-domain
//! commitment. `ValueSwitchGate` already bridges exactly this gap for
//! `value` — reused unchanged here, and reused a SECOND time for `age`
//! (`age_switch_proof`), since the two are independent bridging
//! statements about independent values.
//!
//! ## Why the forced-zero balance doesn't need its own range/equality gate
//! The final balance is a PUBLIC constant (`0`) for this statement, not
//! a hidden threshold — unlike `ObliviousUpdateArgument`'s free-form
//! delta, there's nothing sensitive about "an expiry update zeroes the
//! transaction" (that's the definition of the operation). So instead of
//! adding a third cryptographic gate, `r_new_balance` (the blinding of
//! `c_new_balance = commit_scalar(scalar_pp, 0, r_new_balance)`) is
//! simply revealed, and the verifier checks `c_new_balance ==
//! scalar_pp.h * r_new_balance` directly. `switch_proof` still does the
//! real work of tying this public `c_new_balance` to the HIDDEN
//! `c_value_final` (which transaction, and its prior value, stay secret).
//!
//! Interactive for now, matching every other gate in this crate:
//! `prove`/`verify` take every inner challenge as an explicit parameter.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use crate::oblivious_update::value_switch_gate::ValueSwitchGate;
use crate::range_check::persephone::mult_nnp_gate::{MultNnpGate, MultNnpParams, commit_u64};
use crate::scalar_ops::powers_of;
use crate::shuffle::bayer_groth::product_argument::ProductArgument;
use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use crate::shuffle::bayer_groth::shuffle_argument::{choose_grid, compute_l, pad_instance, public_target, reshape};
use crate::shuffle::bayer_groth::shuffle_consistency_argument_sqrt::ShuffleConsistencyArgumentSqrt;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

/// Minimum age (in months since a transaction entered the user's
/// sliding window) required for that transaction to become eligible
/// for expiry — matches the brief's "≥ 12 bulan" exactly (inclusive).
pub const EXPIRY_THRESHOLD_MONTHS: u64 = 12;

#[derive(Clone, Debug)]
pub struct ExpiryUpdateArgument {
    /// `m` row commitments to `a_i = pi(i)+1` — shared permutation-binding input.
    pub c_a_rows: Vec<VectorCommitment>,
    /// `m` row commitments to `b_i = x^{pi(i)+1}` — shared by BOTH consistency checks below.
    pub c_b_rows: Vec<VectorCommitment>,
    /// Proves `a`/`b` share the same permutation (run ONCE).
    pub product_proof: ProductArgument,
    /// Proves the VALUE array's shuffle output is consistent with `b_rows` (hence the shared permutation).
    pub value_consistency_proof: ShuffleConsistencyArgumentSqrt,
    /// Proves the AGE array's shuffle output is consistent with the SAME `b_rows`.
    pub age_consistency_proof: ShuffleConsistencyArgumentSqrt,
    /// Commitment to `-old_value`, applied at the shuffled target slot.
    pub c_delta: RistrettoPoint,
    /// `commit_scalar(scalar_pp, 0, r_new_balance)` — the forced-zero result.
    pub c_new_balance: ScalarCommitment,
    /// Revealed opening of `c_new_balance` (see module doc: not sensitive).
    pub r_new_balance: Scalar,
    /// Ties `c_value_final` (hidden transaction, VectorCommitParams domain) to `c_new_balance`.
    pub switch_proof: ValueSwitchGate,
    /// `commit_scalar(scalar_pp, old_age, r_age_scalar)` — the target transaction's age, in ScalarCommitParams domain.
    pub c_age_scalar: ScalarCommitment,
    /// Ties `c_age_final` (hidden transaction, VectorCommitParams domain) to `c_age_scalar`.
    pub age_switch_proof: ValueSwitchGate,
    /// Proves `age - EXPIRY_THRESHOLD_MONTHS >= 0` for the value inside `c_age_scalar`.
    pub age_proof: MultNnpGate,
}

impl ExpiryUpdateArgument {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        (self.c_a_rows.len() + self.c_b_rows.len()) * 32
            + self.product_proof.size_bytes()
            + self.value_consistency_proof.size_bytes()
            + self.age_consistency_proof.size_bytes()
            + 32 // c_delta
            + 32 // c_new_balance
            + 32 // r_new_balance
            + self.switch_proof.size_bytes()
            + 32 // c_age_scalar
            + self.age_switch_proof.size_bytes()
            + self.age_proof.size_bytes()
    }

    /// Prove that `c_prime`/`c_age_prime` (returned alongside the proof,
    /// to be published) are `c`/`c_age` shuffled under a SHARED secret
    /// permutation with `permutation[N-1] = k`, that the transaction at
    /// position `N-1` has its value forced to exactly `0`, and that
    /// its age (from `c_age`, same transaction) is `>= 12` — without
    /// revealing `k`, the prior value, or the exact age.
    ///
    /// `c[i]`/`c_age[i]` must equal `values[i]*pp_row.g[0] +
    /// value_randomness[i]*pp_row.h` / `ages[i]*pp_row.g[0] +
    /// age_randomness[i]*pp_row.h`. Panics on length mismatch, or if
    /// `ages[permutation[N-1]] < EXPIRY_THRESHOLD_MONTHS` (caller error —
    /// an honest prover never attempts a premature expiry; see this
    /// module's tests for how a cheating prover's attempt is rejected at
    /// the protocol level instead).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        mult_params: &MultNnpParams,
        permutation: &[usize],
        values: &[u64],
        value_randomness: &[Scalar],
        ages: &[u64],
        age_randomness: &[Scalar],
        r_a_rows: &[Scalar],
        s_b_rows: &[Scalar],
        c: &[RistrettoPoint],
        c_age: &[RistrettoPoint],
        x: Scalar,
        y: Scalar,
        z: Scalar,
        link_challenge: Scalar,
        gate_batch_challenge: Scalar,
        gate_round_challenges: &[Scalar],
        challenge: Scalar,
        switch_challenge: Scalar,
        age_switch_challenge: Scalar,
        age_challenge: u64,
    ) -> (Self, Vec<RistrettoPoint>, Vec<RistrettoPoint>) {
        let n = permutation.len();
        assert_eq!(c.len(), n, "c length must match permutation length");
        assert_eq!(c_age.len(), n, "c_age length must match permutation length");
        assert_eq!(values.len(), n, "values length must match permutation length");
        assert_eq!(value_randomness.len(), n, "value_randomness length must match permutation length");
        assert_eq!(ages.len(), n, "ages length must match permutation length");
        assert_eq!(age_randomness.len(), n, "age_randomness length must match permutation length");
        assert!(n >= 1, "need at least one transaction");

        let target_idx = n - 1;
        let target_orig = permutation[target_idx];

        let old_value = values[target_orig];
        let old_age = ages[target_orig];
        assert!(old_age >= EXPIRY_THRESHOLD_MONTHS, "age must be >= EXPIRY_THRESHOLD_MONTHS for an honest expiry");

        // --- Shared permutation encoding (built ONCE). ---
        let (m, row_n) = choose_grid(n);
        assert_eq!(pp_row.g.len(), row_n, "pp_row must have choose_grid(n).1 generators");
        assert_eq!(r_a_rows.len(), m, "r_a_rows length must match choose_grid(n).0");
        assert_eq!(s_b_rows.len(), m, "s_b_rows length must match choose_grid(n).0");
        let big_n = m * row_n;

        let (padded_perm, _, _) = pad_instance(permutation, c, c, big_n);

        let a: Vec<Scalar> = padded_perm.iter().map(|&pi| Scalar::from((pi + 1) as u64)).collect();
        let x_powers = powers_of(x, big_n + 1);
        let b: Vec<Scalar> = padded_perm.iter().map(|&pi| x_powers[pi + 1]).collect();

        let a_rows = reshape(&a, m, row_n);
        let b_rows = reshape(&b, m, row_n);

        let c_a_rows: Vec<VectorCommitment> = (0..m).map(|i| commit_vector(pp_row, &a_rows[i], r_a_rows[i])).collect();
        let c_b_rows: Vec<VectorCommitment> = (0..m).map(|i| commit_vector(pp_row, &b_rows[i], s_b_rows[i])).collect();

        // --- Permutation-binding, ONCE. ---
        let d_minus_z: Vec<Scalar> = a.iter().zip(b.iter()).map(|(ai, bi)| y * ai + bi - z).collect();
        let d_rows = reshape(&d_minus_z, m, row_n);
        let t_rows: Vec<Scalar> = (0..m).map(|i| y * r_a_rows[i] + s_b_rows[i]).collect();
        let target = public_target(x, y, z, big_n);
        let product_proof = ProductArgument::prove(
            pp_row, scalar_pp, &d_rows, &t_rows, target, link_challenge, gate_batch_challenge, gate_round_challenges,
            challenge,
        );

        // --- Value array: shuffle + consistency. ---
        let rho_value: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let c_prime: Vec<RistrettoPoint> = (0..n).map(|i| c[permutation[i]] + pp_row.h * rho_value[i]).collect();
        let rho_prime_value: Scalar = -rho_value.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();
        let (_, _, padded_c_prime) = pad_instance(permutation, c, &c_prime, big_n);
        let c_prime_rows = reshape(&padded_c_prime, m, row_n);
        let value_consistency_proof =
            ShuffleConsistencyArgumentSqrt::prove(pp_row, &c_prime_rows, &b_rows, s_b_rows, rho_prime_value, challenge);

        // --- Age array: shuffle + consistency (SAME b_rows/s_b_rows/challenge). ---
        let rho_age: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let c_age_prime: Vec<RistrettoPoint> =
            (0..n).map(|i| c_age[permutation[i]] + pp_row.h * rho_age[i]).collect();
        let rho_prime_age: Scalar = -rho_age.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();
        let (_, _, padded_c_age_prime) = pad_instance(permutation, c_age, &c_age_prime, big_n);
        let c_age_prime_rows = reshape(&padded_c_age_prime, m, row_n);
        let age_consistency_proof = ShuffleConsistencyArgumentSqrt::prove(
            pp_row, &c_age_prime_rows, &b_rows, s_b_rows, rho_prime_age, challenge,
        );

        // --- Forced delta = -old_value, applied at the target slot. ---
        let delta_scalar = Scalar::ZERO - Scalar::from(old_value);
        let r_delta = Scalar::random(&mut OsRng);
        let c_delta = pp_row.g[0] * delta_scalar + pp_row.h * r_delta;
        let r_value_final = value_randomness[target_orig] + rho_value[target_idx] + r_delta;

        let r_new_balance = Scalar::random(&mut OsRng);
        let c_new_balance = commit_scalar(scalar_pp, Scalar::ZERO, r_new_balance);
        let switch_proof = ValueSwitchGate::prove(
            pp_row.g[0], pp_row.h, scalar_pp.g, scalar_pp.h, Scalar::ZERO, r_value_final, r_new_balance,
            switch_challenge,
        );

        // --- Age: read (not modified) at the target slot, bridged + range-checked. ---
        let r_age_final = age_randomness[target_orig] + rho_age[target_idx];
        let r_age_scalar = Scalar::random(&mut OsRng);
        let c_age_scalar = commit_scalar(scalar_pp, Scalar::from(old_age), r_age_scalar);
        let age_switch_proof = ValueSwitchGate::prove(
            pp_row.g[0], pp_row.h, scalar_pp.g, scalar_pp.h, Scalar::from(old_age), r_age_final, r_age_scalar,
            age_switch_challenge,
        );

        let w1 = old_age - EXPIRY_THRESHOLD_MONTHS;
        let c_w2 = commit_u64(scalar_pp, 1, 0);
        let age_proof =
            MultNnpGate::prove(scalar_pp, mult_params, w1, r_age_scalar, 1, Scalar::ZERO, &c_w2, age_challenge);

        (
            ExpiryUpdateArgument {
                c_a_rows,
                c_b_rows,
                product_proof,
                value_consistency_proof,
                age_consistency_proof,
                c_delta,
                c_new_balance,
                r_new_balance,
                switch_proof,
                c_age_scalar,
                age_switch_proof,
                age_proof,
            },
            c_prime,
            c_age_prime,
        )
    }

    /// Verify against public `c` (value baseline), `c_prime` (value
    /// shuffle output), `c_age` (age baseline), `c_age_prime` (age
    /// shuffle output), and the same challenges used in `prove`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        mult_params: &MultNnpParams,
        c: &[RistrettoPoint],
        c_prime: &[RistrettoPoint],
        c_age: &[RistrettoPoint],
        c_age_prime: &[RistrettoPoint],
        x: Scalar,
        y: Scalar,
        z: Scalar,
        link_challenge: Scalar,
        gate_batch_challenge: Scalar,
        gate_round_challenges: &[Scalar],
        challenge: Scalar,
        switch_challenge: Scalar,
        age_switch_challenge: Scalar,
        age_challenge: u64,
    ) -> bool {
        let n = c.len();
        if c_prime.len() != n || c_age.len() != n || c_age_prime.len() != n || n == 0 {
            return false;
        }
        let target_idx = n - 1;
        let (m, row_n) = choose_grid(n);
        if pp_row.g.len() != row_n || self.c_a_rows.len() != m || self.c_b_rows.len() != m {
            return false;
        }
        let big_n = m * row_n;

        let dummy_perm: Vec<usize> = (0..n).collect();
        let (_, padded_c, padded_c_prime) = pad_instance(&dummy_perm, c, c_prime, big_n);
        let (_, padded_c_age, padded_c_age_prime) = pad_instance(&dummy_perm, c_age, c_age_prime, big_n);
        let c_prime_rows = reshape(&padded_c_prime, m, row_n);
        let c_age_prime_rows = reshape(&padded_c_age_prime, m, row_n);

        let target = public_target(x, y, z, big_n);
        let neg_z_row = vec![-z; row_n];
        let c_negz = commit_vector(pp_row, &neg_z_row, Scalar::ZERO);
        let c_dz_rows: Vec<VectorCommitment> = (0..m)
            .map(|i| VectorCommitment(self.c_a_rows[i].0 * y + self.c_b_rows[i].0 + c_negz.0))
            .collect();

        if !self.product_proof.verify(
            pp_row, scalar_pp, &c_dz_rows, target, link_challenge, gate_batch_challenge, gate_round_challenges,
            challenge,
        ) {
            return false;
        }

        let l_value = compute_l(&padded_c, x);
        if !self.value_consistency_proof.verify(pp_row, &c_prime_rows, &self.c_b_rows, &l_value, challenge) {
            return false;
        }

        let l_age = compute_l(&padded_c_age, x);
        if !self.age_consistency_proof.verify(pp_row, &c_age_prime_rows, &self.c_b_rows, &l_age, challenge) {
            return false;
        }

        let c_value_final = c_prime[target_idx] + self.c_delta;
        if !self.switch_proof.verify(
            pp_row.g[0], pp_row.h, c_value_final, scalar_pp.g, scalar_pp.h, self.c_new_balance.0, switch_challenge,
        ) {
            return false;
        }
        if self.c_new_balance.0 != scalar_pp.h * self.r_new_balance {
            return false; // c_new_balance must open to exactly 0
        }

        let c_age_final = c_age_prime[target_idx];
        if !self.age_switch_proof.verify(
            pp_row.g[0], pp_row.h, c_age_final, scalar_pp.g, scalar_pp.h, self.c_age_scalar.0, age_switch_challenge,
        ) {
            return false;
        }

        let c_w1 = ScalarCommitment(self.c_age_scalar.0 - scalar_pp.g * Scalar::from(EXPIRY_THRESHOLD_MONTHS));
        let c_w2 = commit_u64(scalar_pp, 1, 0);
        self.age_proof.verify(scalar_pp, mult_params, &c_w1, &c_w2, age_challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shuffle::bayer_groth::product_argument::gate_round_count;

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

    fn build_accounts(pp: &VectorCommitParams, xs: &[u64]) -> (Vec<RistrettoPoint>, Vec<Scalar>) {
        let randomness: Vec<Scalar> = xs.iter().map(|_| rand_scalar()).collect();
        let c: Vec<RistrettoPoint> =
            xs.iter().zip(randomness.iter()).map(|(&v, &r)| pp.g[0] * Scalar::from(v) + pp.h * r).collect();
        (c, randomness)
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    fn run_prove(
        s: &Setup,
        permutation: &[usize],
        values: &[u64],
        value_randomness: &[Scalar],
        c: &[RistrettoPoint],
        ages: &[u64],
        age_randomness: &[Scalar],
        c_age: &[RistrettoPoint],
    ) -> (ExpiryUpdateArgument, Vec<RistrettoPoint>, Vec<RistrettoPoint>, [Scalar; 3], Scalar, Scalar, Vec<Scalar>, Scalar, Scalar, Scalar, u64) {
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
        let age_switch_challenge = rand_scalar();
        let age_challenge = 42u64;

        let (proof, c_prime, c_age_prime) = ExpiryUpdateArgument::prove(
            &s.pp_row, &s.scalar_pp, &s.mult_params, permutation, values, value_randomness, ages, age_randomness,
            &r_a_rows, &s_b_rows, c, c_age, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
            challenge, switch_challenge, age_switch_challenge, age_challenge,
        );
        (
            proof, c_prime, c_age_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges,
            challenge, switch_challenge, age_switch_challenge, age_challenge,
        )
    }

    #[test]
    fn honest_expiry_verifies() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let ages = [3u64, 15, 20, 1]; // account 1 (value 250) is 15 months old -> eligible
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let (c_age, age_randomness) = build_accounts(&s.pp_row, &ages);
        let permutation = [2usize, 0, 3, 1]; // permutation[3] = 1 -> account 1 is the target

        let (proof, c_prime, c_age_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, age_switch_challenge, age_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, &ages, &age_randomness, &c_age);

        assert!(proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, &c_age, &c_age_prime, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, age_switch_challenge,
            age_challenge,
        ));
    }

    #[test]
    fn honest_expiry_verifies_at_exact_boundary_12_months() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let ages = [3u64, 12, 20, 1]; // exactly 12 months -> eligible (inclusive)
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let (c_age, age_randomness) = build_accounts(&s.pp_row, &ages);
        let permutation = [2usize, 0, 3, 1];

        let (proof, c_prime, c_age_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, age_switch_challenge, age_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, &ages, &age_randomness, &c_age);

        assert!(proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, &c_age, &c_age_prime, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, age_switch_challenge,
            age_challenge,
        ));
    }

    #[test]
    #[should_panic]
    fn prove_panics_when_age_below_threshold() {
        // Honest API refuses to even construct a premature expiry — an
        // honest prover never attempts this. See
        // `premature_expiry_rejected_at_protocol_level` for what happens
        // when a CHEATING prover tries anyway (protocol rejection, not
        // just this panic).
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let ages = [3u64, 9, 20, 1]; // account 1 is only 9 months old
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let (c_age, age_randomness) = build_accounts(&s.pp_row, &ages);
        let permutation = [2usize, 0, 3, 1];
        run_prove(&s, &permutation, &values, &value_randomness, &c, &ages, &age_randomness, &c_age);
    }

    #[test]
    fn premature_expiry_rejected_at_protocol_level() {
        // Simulates a cheating prover who tries to claim age>=12 for an
        // account that's honestly committed to age=9 — bypassing
        // ExpiryUpdateArgument::prove's own caller-error guard to show
        // MultNnpGate's VERIFICATION (not a Rust panic) is what actually
        // stops this. The account's REAL c_age_scalar (age=9) is
        // BINDING: c_w1 := c_age_scalar - 12*g commits to the modular
        // wraparound of (9-12), which has no valid small non-negative
        // u64 opening. A cheating prover can still produce a
        // syntactically valid MultNnpGate object by lying about w1 (e.g.
        // claiming w1=0) — this test confirms verify() rejects it
        // because the lie doesn't match the real, already-fixed c_w1.
        let (pp, params) = (ScalarCommitParams::setup(), MultNnpParams::demo_scale());
        let real_age = 9u64;
        let r_age_scalar = rand_scalar();
        let c_age_scalar = commit_scalar(&pp, Scalar::from(real_age), r_age_scalar);
        let c_w1_real = ScalarCommitment(c_age_scalar.0 - pp.g * Scalar::from(EXPIRY_THRESHOLD_MONTHS));
        let c_w2 = commit_u64(&pp, 1, 0);
        let age_challenge = 7u64;

        // Cheating prover fabricates w1=0 (a fake "age>=12" claim) with
        // an arbitrary r_w1 that does NOT match the real c_age_scalar's
        // binding.
        let fake_proof =
            MultNnpGate::prove(&pp, &params, 0u64, rand_scalar(), 1, Scalar::ZERO, &c_w2, age_challenge);
        assert!(!fake_proof.verify(&pp, &params, &c_w1_real, &c_w2, age_challenge));
    }

    #[test]
    fn tampered_age_proof_fails() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let ages = [3u64, 15, 20, 1];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let (c_age, age_randomness) = build_accounts(&s.pp_row, &ages);
        let permutation = [2usize, 0, 3, 1];

        let (mut proof, c_prime, c_age_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, age_switch_challenge, age_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, &ages, &age_randomness, &c_age);

        proof.age_proof.tau += Scalar::ONE; // corrupt the age_proof's response
        assert!(!proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, &c_age, &c_age_prime, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, age_switch_challenge,
            age_challenge,
        ));
    }

    #[test]
    fn non_target_accounts_stay_unchanged() {
        // Mirrors ObliviousUpdateArgument's tampered_shuffle_output_fails:
        // corrupting ANY shuffled position (not just the target) must be
        // caught by the consistency checks, confirming the other
        // accounts' values/ages aren't silently permitted to drift.
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let ages = [3u64, 15, 20, 1];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let (c_age, age_randomness) = build_accounts(&s.pp_row, &ages);
        let permutation = [2usize, 0, 3, 1];

        let (proof, mut c_prime, c_age_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, age_switch_challenge, age_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, &ages, &age_randomness, &c_age);

        c_prime[0] += RistrettoPoint::random(&mut OsRng); // corrupt an unrelated shuffled position
        assert!(!proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, &c_age, &c_age_prime, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, age_switch_challenge,
            age_challenge,
        ));
    }

    #[test]
    fn tampered_age_shuffle_output_fails() {
        // Same as above but corrupts the AGE array's shuffle output
        // instead of the value array's — confirms age_consistency_proof
        // independently protects the age side.
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let ages = [3u64, 15, 20, 1];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let (c_age, age_randomness) = build_accounts(&s.pp_row, &ages);
        let permutation = [2usize, 0, 3, 1];

        let (proof, c_prime, mut c_age_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, age_switch_challenge, age_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, &ages, &age_randomness, &c_age);

        c_age_prime[0] += RistrettoPoint::random(&mut OsRng);
        assert!(!proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, &c_age, &c_age_prime, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, age_switch_challenge,
            age_challenge,
        ));
    }

    #[test]
    fn tampered_c_delta_fails() {
        let n = 4;
        let s = setup(choose_grid(n).1);
        let values = [100u64, 250, 30, 900];
        let ages = [3u64, 15, 20, 1];
        let (c, value_randomness) = build_accounts(&s.pp_row, &values);
        let (c_age, age_randomness) = build_accounts(&s.pp_row, &ages);
        let permutation = [2usize, 0, 3, 1];

        let (mut proof, c_prime, c_age_prime, [x, y, z], link_challenge, gate_batch_challenge, gate_round_challenges, challenge, switch_challenge, age_switch_challenge, age_challenge) =
            run_prove(&s, &permutation, &values, &value_randomness, &c, &ages, &age_randomness, &c_age);

        proof.c_delta += RistrettoPoint::random(&mut OsRng);
        assert!(!proof.verify(
            &s.pp_row, &s.scalar_pp, &s.mult_params, &c, &c_prime, &c_age, &c_age_prime, x, y, z, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, age_switch_challenge,
            age_challenge,
        ));
    }
}

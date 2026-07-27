//! "Pure paper" Shuffle Argument — the end-to-end counterpart to
//! [`crate::shuffle::bayer_groth::shuffle_argument::ShuffleArgument`],
//! built entirely from paper-derived permutation-binding and consistency
//! pieces instead of the ad-hoc `coordinate_link_argument.rs` bridge:
//!
//! - **Permutation-binding**: [`ProductArgumentPure`] — genuinely
//!   paper-pure as of "Tahap 11" (`papers/brief/complexity-analysis-notes.md`):
//!   Bayer-Groth 2012's Section 5 (Product Argument, Theorem 8),
//!   transcribed from the extended/full version of the paper
//!   (`papers/shuffle/Groth2012_MinimalShuffle.pdf`), which the
//!   EUROCRYPT proceedings version already in this repo only cites as
//!   `[13]`/`[14]` without including. Earlier sessions of this project
//!   only had that abridged version, so this file used to be an honest
//!   HYBRID (paper-pure row-fold via `HadamardProductGate` [Groth 2009],
//!   this crate's own ad-hoc machinery for the "finish" step) — see
//!   `product_argument_pure.rs`'s module doc for the full story.
//! - **Consistency with real baseline/output commitments**:
//!   [`ShuffleConsistencyArgumentSqrt`] — already a clean Pedersen-adapted
//!   transcription of Bayer-Groth 2012 §4 (`MultiExpArgumentSqrt`), no
//!   hybrid pieces, reused as-is.
//!
//! Same Round 1-3 orchestration, same `m x n` grid padding, and same
//! public-input bookkeeping as `ShuffleArgument` — this module reuses
//! `choose_grid`/`reshape`/`public_target`/`compute_l`/`pad_instance`
//! from `shuffle_argument.rs` verbatim (they are pure public-input
//! computation with no ad-hoc machinery inside, so duplicating them here
//! would just be copy-paste risk). The only real differences from
//! `ShuffleArgument` are (1) which permutation-binding argument is used
//! (`ProductArgumentPure` vs `ProductArgument`) and (2) the extra
//! `fold_challenge`/`bilinear_challenge`/`zero_challenge`/`single_challenge`
//! that requires, forwarded to `ProductArgumentPure`'s two sub-arguments
//! — note there's no `gate_round_challenges` vector here at all (unlike
//! `ShuffleArgument`'s coordinate-link chain), since
//! [`crate::shuffle::bayer_groth::zero_argument::ZeroArgument`] is a
//! single-round protocol.
//!
//! Exists for comparison against `ShuffleArgument` — see
//! `examples/shuffle/compare_full_shuffle/`.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;

use crate::scalar_ops::powers_of;
use crate::shuffle::bayer_groth::product_argument_pure::ProductArgumentPure;
use crate::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use crate::shuffle::bayer_groth::shuffle_argument::{choose_grid, compute_l, pad_instance, public_target, reshape};
use crate::shuffle::bayer_groth::shuffle_consistency_argument_sqrt::ShuffleConsistencyArgumentSqrt;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

#[derive(Clone, Debug)]
pub struct ShuffleArgumentPure {
    /// `m` row commitments to `a_i = pi(i) + 1` (values `1..=M`, permuted,
    /// `M = m*n >= N` after identity padding).
    pub c_a_rows: Vec<VectorCommitment>,
    /// `m` row commitments to `b_i = x^{pi(i)+1}`.
    pub c_b_rows: Vec<VectorCommitment>,
    /// Proves `prod(d_i - z) = prod(y*i + x^i - z)` for `d = y*a + b`, via
    /// the fully paper-pure construction (Section 5, Theorem 8).
    pub product_proof: ProductArgumentPure,
    /// Proves `c_b_rows`' permutation is consistent with the real
    /// baseline `C_1..C_N` and shuffled output `C'_1..C'_N`.
    pub consistency_proof: ShuffleConsistencyArgumentSqrt,
}

impl ShuffleArgumentPure {
    /// Wire size in bytes: `c_a_rows` + `c_b_rows` (32 bytes each) + both
    /// inner arguments' sizes.
    pub fn size_bytes(&self) -> usize {
        (self.c_a_rows.len() + self.c_b_rows.len()) * 32
            + self.product_proof.size_bytes()
            + self.consistency_proof.size_bytes()
    }

    /// Prove that `permutation` (a bijection of `0..n`) is the same
    /// permutation underlying both `c_a_rows` and `c_b_rows`, **and**
    /// that `c_prime` is a valid re-randomized shuffle of `c` under that
    /// same permutation. Same statement, witness, and padding scheme as
    /// [`crate::shuffle::bayer_groth::shuffle_argument::ShuffleArgument::prove`]
    /// — see that function's doc comment for the full parameter
    /// contract. `fold_challenge`/`bilinear_challenge`/`zero_challenge`/
    /// `single_challenge` are the additions, forwarded to
    /// [`ProductArgumentPure`].
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        permutation: &[usize],
        r_a_rows: &[Scalar],
        s_b_rows: &[Scalar],
        c: &[RistrettoPoint],
        c_prime: &[RistrettoPoint],
        rho_prime: Scalar,
        x: Scalar,
        y: Scalar,
        z: Scalar,
        fold_challenge: Scalar,
        bilinear_challenge: Scalar,
        zero_challenge: Scalar,
        single_challenge: Scalar,
        challenge: Scalar,
    ) -> Self {
        let n_total = permutation.len();
        assert_eq!(c.len(), n_total, "permutation length must match c length");
        assert_eq!(c_prime.len(), n_total, "permutation length must match c_prime length");
        let (m, n) = choose_grid(n_total);
        assert_eq!(pp_row.g.len(), n, "pp_row must have n = choose_grid(permutation.len()).1 generators");
        assert_eq!(r_a_rows.len(), m, "r_a_rows length must match m = choose_grid(permutation.len()).0");
        assert_eq!(s_b_rows.len(), m, "s_b_rows length must match m = choose_grid(permutation.len()).0");
        let big_n = m * n;

        let (padded_perm, _padded_c, padded_c_prime) = pad_instance(permutation, c, c_prime, big_n);

        let a: Vec<Scalar> = padded_perm.iter().map(|&pi| Scalar::from((pi + 1) as u64)).collect();
        let x_powers = powers_of(x, big_n + 1); // [x^0, x^1, ..., x^{big_n}]
        let b: Vec<Scalar> = padded_perm.iter().map(|&pi| x_powers[pi + 1]).collect();

        let a_rows = reshape(&a, m, n);
        let b_rows = reshape(&b, m, n);
        let c_prime_rows = reshape(&padded_c_prime, m, n);

        let c_a_rows: Vec<VectorCommitment> =
            (0..m).map(|i| commit_vector(pp_row, &a_rows[i], r_a_rows[i])).collect();
        let c_b_rows: Vec<VectorCommitment> =
            (0..m).map(|i| commit_vector(pp_row, &b_rows[i], s_b_rows[i])).collect();

        let d_minus_z: Vec<Scalar> = a.iter().zip(b.iter()).map(|(ai, bi)| y * ai + bi - z).collect();
        let d_rows = reshape(&d_minus_z, m, n);
        let t_rows: Vec<Scalar> = (0..m).map(|i| y * r_a_rows[i] + s_b_rows[i]).collect();

        let target = public_target(x, y, z, big_n);
        let product_proof = ProductArgumentPure::prove(
            pp_row, scalar_pp, &d_rows, &t_rows, target, fold_challenge, bilinear_challenge, zero_challenge,
            single_challenge,
        );

        let consistency_proof =
            ShuffleConsistencyArgumentSqrt::prove(pp_row, &c_prime_rows, &b_rows, s_b_rows, rho_prime, challenge);

        ShuffleArgumentPure { c_a_rows, c_b_rows, product_proof, consistency_proof }
    }

    /// Verify the argument against public `c`, `c_prime`, and the same
    /// challenges used in `prove`. Accepts only if **both** the
    /// permutation-binding check (`product_proof`) and the
    /// baseline/output consistency check (`consistency_proof`) pass.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        c: &[RistrettoPoint],
        c_prime: &[RistrettoPoint],
        x: Scalar,
        y: Scalar,
        z: Scalar,
        fold_challenge: Scalar,
        bilinear_challenge: Scalar,
        zero_challenge: Scalar,
        single_challenge: Scalar,
        challenge: Scalar,
    ) -> bool {
        let n_total = c.len();
        if n_total == 0 || c_prime.len() != n_total {
            return false;
        }
        let (m, n) = choose_grid(n_total);
        if pp_row.g.len() != n || self.c_a_rows.len() != m || self.c_b_rows.len() != m {
            return false;
        }
        let big_n = m * n;

        // permutation is unknown to the verifier, but the padding of
        // c/c_prime only depends on public data (n_total, big_n).
        let dummy_perm: Vec<usize> = (0..n_total).collect(); // not used, only c/c_prime padding matters here
        let (_, padded_c, padded_c_prime) = pad_instance(&dummy_perm, c, c_prime, big_n);
        let c_prime_rows = reshape(&padded_c_prime, m, n);

        let target = public_target(x, y, z, big_n);

        // c_Dz_rows = y*c_a_rows[i] + c_b_rows[i] + com(-z,...,-z; 0) per row.
        let neg_z_row = vec![-z; n];
        let c_negz = commit_vector(pp_row, &neg_z_row, Scalar::ZERO);
        let c_dz_rows: Vec<VectorCommitment> = (0..m)
            .map(|i| VectorCommitment(self.c_a_rows[i].0 * y + self.c_b_rows[i].0 + c_negz.0))
            .collect();

        let l = compute_l(&padded_c, x);

        self.product_proof.verify(
            pp_row, scalar_pp, &c_dz_rows, target, fold_challenge, bilinear_challenge, zero_challenge,
            single_challenge,
        ) && self.consistency_proof.verify(pp_row, &c_prime_rows, &self.c_b_rows, &l, challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn rand_point() -> RistrettoPoint {
        RistrettoPoint::random(&mut OsRng)
    }

    fn setup(n_total: usize) -> (VectorCommitParams, ScalarCommitParams, usize, usize) {
        let (m, n) = choose_grid(n_total);
        (VectorCommitParams::setup(n), ScalarCommitParams::setup(), m, n)
    }

    #[allow(clippy::type_complexity)]
    fn all_challenges() -> (Scalar, Scalar, Scalar, Scalar, Scalar, Scalar, Scalar) {
        (
            rand_scalar(), rand_scalar(), rand_scalar(), // x, y, z
            rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), // fold, bilinear, zero, single
        )
    }

    /// Build a valid (c, c_prime, rho_prime) scenario matching
    /// `permutation` and challenge `x`.
    fn build_shuffle(
        permutation: &[usize],
        h: RistrettoPoint,
        x: Scalar,
    ) -> (Vec<RistrettoPoint>, Vec<RistrettoPoint>, Scalar) {
        let n = permutation.len();
        let c: Vec<RistrettoPoint> = (0..n).map(|_| rand_point()).collect();

        let x_powers = powers_of(x, n + 1);
        let b: Vec<Scalar> = permutation.iter().map(|&pi| x_powers[pi + 1]).collect();

        let rho: Vec<Scalar> = (0..n).map(|_| rand_scalar()).collect();
        let c_prime: Vec<RistrettoPoint> = (0..n).map(|i| c[permutation[i]] + h * rho[i]).collect();
        let rho_prime: Scalar = -rho.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();

        (c, c_prime, rho_prime)
    }

    #[test]
    fn honest_proof_verifies() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );
        assert!(proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_c, bilinear_c, zero_c, single_c, challenge
        ));
    }

    #[test]
    fn identity_permutation_verifies() {
        let permutation = [0usize, 1, 2, 3, 4];
        let (pp, scalar_pp, m, _n) = setup(5);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );
        assert!(proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_c, bilinear_c, zero_c, single_c, challenge
        ));
    }

    #[test]
    fn non_square_n_verifies() {
        // N=5 doesn't factor as a perfect square: choose_grid pads it.
        let permutation = [4usize, 2, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(5);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );
        assert!(proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_c, bilinear_c, zero_c, single_c, challenge
        ));
    }

    #[test]
    fn wrong_shuffle_output_fails() {
        // Permutation-binding half is honest, but c_prime is NOT a valid
        // re-randomized shuffle of c — consistency_proof must catch this.
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, mut c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);
        c_prime[0] += RistrettoPoint::random(&mut OsRng); // corrupt output

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_c, bilinear_c, zero_c, single_c, challenge
        ));
    }

    #[test]
    fn wrong_challenge_x_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );

        let different_x = rand_scalar();
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, different_x, y, z, fold_c, bilinear_c, zero_c, single_c, challenge
        ));
    }

    #[test]
    fn wrong_inner_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );

        let different_challenge = rand_scalar();
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_c, bilinear_c, zero_c, single_c, different_challenge
        ));
    }

    #[test]
    fn wrong_fold_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );

        let different_fold = rand_scalar();
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, different_fold, bilinear_c, zero_c, single_c, challenge
        ));
    }

    #[test]
    fn wrong_bilinear_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );

        let different_bilinear = rand_scalar();
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_c, different_bilinear, zero_c, single_c, challenge
        ));
    }

    #[test]
    fn wrong_zero_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );

        let different_zero = rand_scalar();
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_c, bilinear_c, different_zero, single_c, challenge
        ));
    }

    #[test]
    fn wrong_single_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let challenge = rand_scalar();
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_c,
            bilinear_c, zero_c, single_c, challenge,
        );

        let different_single = rand_scalar();
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_c, bilinear_c, zero_c, different_single, challenge
        ));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let (pp, scalar_pp, m, _n) = setup(4);
        let permutation = [1usize, 0]; // length 2, doesn't match c/c_prime below (length 4)
        let c: Vec<RistrettoPoint> = (0..4).map(|_| rand_point()).collect();
        let c_prime: Vec<RistrettoPoint> = (0..4).map(|_| rand_point()).collect();
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        ShuffleArgumentPure::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rand_scalar(), rand_scalar(),
            rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(),
        );
    }
}

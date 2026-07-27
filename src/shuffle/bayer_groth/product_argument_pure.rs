//! "Pure paper" Product Argument: proves `d_1 * ... * d_N = b` for a
//! vector `d` bound in `m` row commitments `c_d_rows` (`N = m*n`),
//! following Bayer-Groth 2012 Section 5's actual construction — Theorem
//! 8's two-argument combination, now fully specified after obtaining the
//! extended version of the paper
//! (`papers/shuffle/Groth2012_MinimalShuffle.pdf`, which the EUROCRYPT
//! proceedings version already in this repo only cites as `[13]`/`[14]`
//! without including; see `papers/brief/complexity-analysis-notes.md`,
//! "Tahap 11"). Superseded the earlier hybrid version of this file (fold
//! via [`crate::shuffle::bayer_groth::hadamard_product_gate::HadamardProductGate`],
//! Groth-2009-derived, plus this crate's own ad-hoc "finish" — kept
//! historically distinct at `hadamard_product_gate.rs`, no longer wired
//! into `ShuffleArgumentPure`).
//!
//! 1. **Fold**: [`HadamardProductArgument`] (Section 5.1) proves the
//!    entrywise product across all `m` rows, `P = D_1 (.) D_2 (.) ... (.)
//!    D_m`, is correctly committed — `O(m)` communication, ONE call to
//!    [`crate::shuffle::bayer_groth::zero_argument::ZeroArgument`]
//!    instead of an `(m-1)`-gate chain.
//! 2. **Finish**: [`SingleValueProductArgument`] (Section 5.3, "restated
//!    for completeness" from Groth 2010 in the extended paper) proves
//!    `b` is the product of `P`'s `n` entries — `O(n)` communication, one
//!    round, instead of reusing this crate's own ad-hoc `ProductArgument`
//!    (coordinate-link + chain).
//!
//! `product(D) = product(P's entries)` because multiplication is
//! commutative/associative: folding row-wise first and then taking the
//! product of the fold's entries covers every one of the `m*n` cells
//! exactly once, same as any other grouping.
//!
//! At `m=1` there's nothing to fold (`P := D_1` directly, no
//! [`HadamardProductArgument`] call) — matches the file's previous
//! convention. [`SingleValueProductArgument`] itself requires `n >= 2`
//! (see its doc comment); this file does not special-case `n=1`.
//!
//! Interactive for now: `prove`/`verify` take `fold_challenge`/
//! `bilinear_challenge`/`zero_challenge` (forwarded to
//! [`HadamardProductArgument`]) and `single_challenge` (forwarded to
//! [`SingleValueProductArgument`]) as explicit parameters.

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use crate::shuffle::bayer_groth::hadamard_product_argument::HadamardProductArgument;
use crate::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use crate::shuffle::bayer_groth::single_value_product_argument::SingleValueProductArgument;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

#[derive(Clone, Debug)]
pub struct ProductArgumentPure {
    /// Fresh commitment to `P = D_1 (.) ... (.) D_m`. `None` when `m=1`
    /// (`P := D_1` directly, reusing the caller's `c_d_rows[0]`).
    pub c_p: Option<VectorCommitment>,
    /// `None` when `m=1` (nothing to fold).
    pub hadamard_proof: Option<HadamardProductArgument>,
    /// Proves `b` is the product of `P`'s (or, at `m=1`, `D_1`'s) `n`
    /// entries.
    pub single_value_proof: SingleValueProductArgument,
}

impl ProductArgumentPure {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        let c_p = if self.c_p.is_some() { 32 } else { 0 };
        let hadamard = self.hadamard_proof.as_ref().map_or(0, |h| h.size_bytes());
        c_p + hadamard + self.single_value_proof.size_bytes()
    }

    /// Prove that `d_1 * ... * d_N = b` for `d` bound in `m` row
    /// commitments `commit_vector(pp_row, d_rows[i], r_d_rows[i])`.
    /// Panics if `d_rows`/`r_d_rows` don't share length `m >= 1`, if any
    /// row doesn't have length `n = pp_row.g.len()`, or if `n < 2` and
    /// `m >= 2` (see [`SingleValueProductArgument`]'s `n >= 2`
    /// requirement).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        d_rows: &[Vec<Scalar>],
        r_d_rows: &[Scalar],
        b: Scalar,
        fold_challenge: Scalar,
        bilinear_challenge: Scalar,
        zero_challenge: Scalar,
        single_challenge: Scalar,
    ) -> Self {
        let m = d_rows.len();
        assert!(m > 0, "d_rows must be non-empty");
        assert_eq!(r_d_rows.len(), m, "r_d_rows length must match d_rows length (m)");
        let n = pp_row.g.len();
        for row in d_rows {
            assert_eq!(row.len(), n, "every d_rows row must have length n = pp_row.g.len()");
        }

        if m == 1 {
            let single_value_proof = SingleValueProductArgument::prove(pp_row, &d_rows[0], r_d_rows[0], b, single_challenge);
            return ProductArgumentPure { c_p: None, hadamard_proof: None, single_value_proof };
        }

        let mut p = d_rows[0].clone();
        for row in d_rows.iter().skip(1) {
            for (pi, di) in p.iter_mut().zip(row.iter()) {
                *pi *= di;
            }
        }
        let s_p = Scalar::random(&mut OsRng);
        let c_p = commit_vector(pp_row, &p, s_p);

        let hadamard_proof = HadamardProductArgument::prove(
            pp_row, scalar_pp, d_rows, r_d_rows, &p, s_p, fold_challenge, bilinear_challenge, zero_challenge,
        );
        let single_value_proof = SingleValueProductArgument::prove(pp_row, &p, s_p, b, single_challenge);

        ProductArgumentPure { c_p: Some(c_p), hadamard_proof: Some(hadamard_proof), single_value_proof }
    }

    /// Verify against public `c_d_rows` (`m` row commitments), `b`, and
    /// the same challenges used in `prove`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        c_d_rows: &[VectorCommitment],
        b: Scalar,
        fold_challenge: Scalar,
        bilinear_challenge: Scalar,
        zero_challenge: Scalar,
        single_challenge: Scalar,
    ) -> bool {
        let m = c_d_rows.len();
        if m == 0 {
            return false;
        }

        if m == 1 {
            return self.c_p.is_none()
                && self.hadamard_proof.is_none()
                && self.single_value_proof.verify(pp_row, &c_d_rows[0], b, single_challenge);
        }

        let Some(c_p) = self.c_p else { return false };
        let Some(hadamard_proof) = &self.hadamard_proof else { return false };

        hadamard_proof.verify(pp_row, scalar_pp, c_d_rows, &c_p, fold_challenge, bilinear_challenge, zero_challenge)
            && self.single_value_proof.verify(pp_row, &c_p, b, single_challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn setup(n: usize) -> (VectorCommitParams, ScalarCommitParams) {
        (VectorCommitParams::setup(n), ScalarCommitParams::setup())
    }

    fn commit_rows(pp: &VectorCommitParams, rows: &[Vec<Scalar>], r: &[Scalar]) -> Vec<VectorCommitment> {
        rows.iter().zip(r.iter()).map(|(row, &ri)| commit_vector(pp, row, ri)).collect()
    }

    fn all_challenges() -> (Scalar, Scalar, Scalar, Scalar) {
        (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar())
    }

    #[test]
    fn honest_proof_verifies_2x2() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7);

        let (fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let proof = ProductArgumentPure::prove(&pp, &scalar_pp, &d_rows, &r_d_rows, b, fold_c, bilinear_c, zero_c, single_c);
        assert!(proof.verify(&pp, &scalar_pp, &c_d_rows, b, fold_c, bilinear_c, zero_c, single_c));
    }

    #[test]
    fn honest_proof_verifies_1x3_single_row() {
        // m=1: no HadamardProductArgument needed at all, P=D_1 directly.
        let (pp, scalar_pp) = setup(3);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64)]];
        let r_d_rows = vec![rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5);

        let (fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let proof = ProductArgumentPure::prove(&pp, &scalar_pp, &d_rows, &r_d_rows, b, fold_c, bilinear_c, zero_c, single_c);
        assert!(proof.verify(&pp, &scalar_pp, &c_d_rows, b, fold_c, bilinear_c, zero_c, single_c));
        assert!(proof.hadamard_proof.is_none());
        assert!(proof.c_p.is_none());
    }

    #[test]
    fn honest_proof_verifies_4x3_grid() {
        let (pp, scalar_pp) = setup(3);
        let d_rows = vec![
            vec![Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64)],
            vec![Scalar::from(7u64), Scalar::from(11u64), Scalar::from(13u64)],
            vec![Scalar::from(1u64), Scalar::from(1u64), Scalar::from(2u64)],
            vec![Scalar::from(1u64), Scalar::from(1u64), Scalar::from(1u64)],
        ];
        let r_d_rows: Vec<Scalar> = (0..4).map(|_| rand_scalar()).collect();
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7 * 11 * 13 * 2);

        let (fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let proof = ProductArgumentPure::prove(&pp, &scalar_pp, &d_rows, &r_d_rows, b, fold_c, bilinear_c, zero_c, single_c);
        assert!(proof.verify(&pp, &scalar_pp, &c_d_rows, b, fold_c, bilinear_c, zero_c, single_c));
    }

    #[test]
    fn wrong_target_fails() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7);
        let wrong_b = Scalar::from(999u64);

        let (fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let proof = ProductArgumentPure::prove(&pp, &scalar_pp, &d_rows, &r_d_rows, b, fold_c, bilinear_c, zero_c, single_c);
        assert!(!proof.verify(&pp, &scalar_pp, &c_d_rows, wrong_b, fold_c, bilinear_c, zero_c, single_c));
    }

    #[test]
    fn wrong_row_commitment_fails() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let b = Scalar::from(2u64 * 3 * 5 * 7);

        let (fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let proof = ProductArgumentPure::prove(&pp, &scalar_pp, &d_rows, &r_d_rows, b, fold_c, bilinear_c, zero_c, single_c);

        let other_d_rows =
            vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(8u64)]];
        let other_c_d_rows = commit_rows(&pp, &other_d_rows, &r_d_rows);
        assert!(!proof.verify(&pp, &scalar_pp, &other_c_d_rows, b, fold_c, bilinear_c, zero_c, single_c));
    }

    #[test]
    fn wrong_fold_challenge_at_verify_fails() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7);

        let (fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let proof = ProductArgumentPure::prove(&pp, &scalar_pp, &d_rows, &r_d_rows, b, fold_c, bilinear_c, zero_c, single_c);

        let different = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c_d_rows, b, different, bilinear_c, zero_c, single_c));
    }

    #[test]
    fn wrong_single_challenge_at_verify_fails() {
        let (pp, scalar_pp) = setup(3);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64)]];
        let r_d_rows = vec![rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5);

        let (fold_c, bilinear_c, zero_c, single_c) = all_challenges();
        let proof = ProductArgumentPure::prove(&pp, &scalar_pp, &d_rows, &r_d_rows, b, fold_c, bilinear_c, zero_c, single_c);

        let different = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c_d_rows, b, fold_c, bilinear_c, zero_c, different));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let (pp, scalar_pp) = setup(4);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)]]; // length 2, pp expects 4
        let r_d_rows = vec![rand_scalar()];
        ProductArgumentPure::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, Scalar::from(6u64), rand_scalar(), rand_scalar(), rand_scalar(),
            rand_scalar(),
        );
    }
}

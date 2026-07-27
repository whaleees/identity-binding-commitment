//! Hadamard Product Argument — Bayer-Groth 2012 (full/extended version,
//! `papers/shuffle/Groth2012_MinimalShuffle.pdf`, Section 5.1). Proves
//! `b = a_1 (.) a_2 (.) ... (.) a_m` (entrywise/Hadamard product across
//! `m` committed columns), reducing the `m-1` pairwise chain equations
//! `b_{i+1} = a_{i+1} (.) b_i` (`b_1 := a_1`, `b_i` the running partial
//! Hadamard product) to a SINGLE call to [`ZeroArgument`] via two
//! challenges: `fold_challenge` (`x`, batches the `m-1` chain equations
//! into one vector equation via powers of `x`) and `bilinear_challenge`
//! (`y`, collapses that vector equation into one scalar equation via
//! [`crate::shuffle::bayer_groth::zero_argument::phi_y`]).
//!
//! Distinct from [`crate::shuffle::bayer_groth::hadamard_product_gate::HadamardProductGate`]
//! (Tahap 8, `(m-1)` separate gates, re-derived from Groth 2009 because
//! this Section 5.1 wasn't available yet) — this is a direct
//! transcription of the paper's actual construction, `O(m)` total
//! instead of `O(m)` gates each carrying their own `O(n)` response
//! (i.e. this version's total communication is `O(m+n)`, not `O(m*n)`).
//!
//! Index mapping onto [`ZeroArgument`]'s generic `a_1..a_m', b_0..b_{m'-1}`
//! (re-derived and verified by hand, then cross-checked by the tests
//! below, since the paper states it tersely as "witness consists of
//! openings of `cA2,...,cAm,c_{-1}` and `cD1,...,cDm-1,cD`"): with
//! `m' = m`, `ZA_a[k] = a_{k+2}` for `k=0..m-2` (i.e. `a_2..a_m`) and
//! `ZA_a[m-1] = ` the fixed all-`(-1)` vector; `ZA_b[k] = d_{k+1} :=
//! x^{k+1} b_{k+2}` for `k=0..m-2` (i.e. `d_1..d_{m-1}`) and `ZA_b[m-1]
//! = d := sum_{i=1}^{m-1} x^i b_{i+1}`. This makes
//! `sum_k phi_y(ZA_a[k],ZA_b[k]) = sum_{i=1}^{m-1} phi_y(a_{i+1},d_i) -
//! phi_y(1,d)`, which the paper's own Schwartz-Zippel argument (over
//! `y` then `x`) shows is zero with overwhelming probability iff every
//! chain equation holds.
//!
//! Requires `m >= 2` (at `m=1` there is nothing to fold — the paper's
//! own construction has zero chain equations in that case; callers
//! should special-case `m=1` themselves, same convention already used
//! by `HadamardProductGate`'s `m.saturating_sub(1)`-gate loop).
//!
//! Interactive for now: `prove`/`verify` take `fold_challenge`,
//! `bilinear_challenge`, and `zero_challenge` (forwarded to the inner
//! [`ZeroArgument`]) as explicit parameters.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use rand_core::OsRng;

use crate::scalar_ops::powers_of;
use crate::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use crate::shuffle::bayer_groth::zero_argument::ZeroArgument;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

#[derive(Clone, Debug)]
pub struct HadamardProductArgument {
    /// Fresh commitments to the running partial products `b_2..b_{m-1}`
    /// (`b_1 = a_1` reuses `c_a[0]`, `b_m = b` reuses the target
    /// commitment — neither needs a fresh commitment here). Length
    /// `m-2` (empty when `m=2`).
    pub c_b_mid: Vec<VectorCommitment>,
    pub zero_proof: ZeroArgument,
}

impl HadamardProductArgument {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        self.c_b_mid.len() * 32 + self.zero_proof.size_bytes()
    }

    /// Prove knowledge of `a_cols` (`m >= 2` columns, each length `n`,
    /// opening `c_a[i] = commit_vector(pp_row, a_cols[i], r_cols[i])`)
    /// and `b` (opening the target commitment via `s_b`) such that `b =
    /// a_cols[0] (.) a_cols[1] (.) ... (.) a_cols[m-1]` (entrywise).
    /// Panics if `m < 2`, on length mismatch, or if `b` doesn't
    /// actually equal the Hadamard product of `a_cols` (debug builds
    /// only).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        a_cols: &[Vec<Scalar>],
        r_cols: &[Scalar],
        b: &[Scalar],
        s_b: Scalar,
        fold_challenge: Scalar,
        bilinear_challenge: Scalar,
        zero_challenge: Scalar,
    ) -> Self {
        let m = a_cols.len();
        assert!(m >= 2, "HadamardProductArgument needs m >= 2 (m=1 has no chain equations; skip it entirely)");
        assert_eq!(r_cols.len(), m, "r_cols length must match a_cols length (m)");
        let n = pp_row.g.len();
        for v in a_cols {
            assert_eq!(v.len(), n, "every a_cols entry must have length n = pp_row.g.len()");
        }
        assert_eq!(b.len(), n, "b must have length n = pp_row.g.len()");

        // Running partial Hadamard products: partial[0]=a_1, partial[i]=partial[i-1] (.) a_cols[i].
        let mut partial: Vec<Vec<Scalar>> = Vec::with_capacity(m);
        partial.push(a_cols[0].clone());
        for i in 1..m {
            let next: Vec<Scalar> = partial[i - 1].iter().zip(a_cols[i].iter()).map(|(p, a)| p * a).collect();
            partial.push(next);
        }
        debug_assert_eq!(&partial[m - 1], b, "b must equal the Hadamard product of a_cols");

        // s_full[i] is partial[i]'s randomness: s_full[0]=r_cols[0] (reuses c_a[0]), s_full[m-1]=s_b
        // (reuses the target commitment), s_full[1..m-2] fresh (mid commitments).
        let mut s_full = vec![Scalar::ZERO; m];
        s_full[0] = r_cols[0];
        s_full[m - 1] = s_b;
        let mut c_b_mid = Vec::with_capacity(m.saturating_sub(2));
        for item in s_full.iter_mut().take(m - 1).skip(1) {
            let si = Scalar::random(&mut OsRng);
            *item = si;
        }
        for i in 1..m - 1 {
            c_b_mid.push(commit_vector(pp_row, &partial[i], s_full[i]));
        }

        let x_pow = powers_of(fold_challenge, m); // x^0..x^{m-1}

        // ZeroArgument's a-side: a_2..a_m, then the fixed all-(-1) vector.
        let mut za_a: Vec<Vec<Scalar>> = Vec::with_capacity(m);
        let mut za_r: Vec<Scalar> = Vec::with_capacity(m);
        for k in 0..m - 1 {
            za_a.push(a_cols[k + 1].clone());
            za_r.push(r_cols[k + 1]);
        }
        za_a.push(vec![-Scalar::ONE; n]);
        za_r.push(Scalar::ZERO);

        // ZeroArgument's b-side: d_1..d_{m-1} where d_i = x^i * b_i =
        // x^i * partial[i-1] (0-indexed: za_b[k] = d_{k+1} = x^{k+1} *
        // partial[k]), then d_end = sum_{i=1}^{m-1} x^i * b_{i+1} =
        // sum x^i * partial[i] — a DIFFERENT sum (uses partial[i], not
        // partial[i-1]).
        let mut za_b: Vec<Vec<Scalar>> = Vec::with_capacity(m);
        let mut za_s: Vec<Scalar> = Vec::with_capacity(m);
        for k in 0..m - 1 {
            let w = x_pow[k + 1];
            let dk: Vec<Scalar> = partial[k].iter().map(|v| v * w).collect();
            za_s.push(w * s_full[k]);
            za_b.push(dk);
        }

        let mut d_end = vec![Scalar::ZERO; n];
        let mut t_end = Scalar::ZERO;
        for i in 1..m {
            let w = x_pow[i];
            for l in 0..n {
                d_end[l] += w * partial[i][l];
            }
            t_end += w * s_full[i];
        }
        za_b.push(d_end);
        za_s.push(t_end);

        let zero_proof = ZeroArgument::prove(pp_row, scalar_pp, bilinear_challenge, &za_a, &za_r, &za_b, &za_s, zero_challenge);

        HadamardProductArgument { c_b_mid, zero_proof }
    }

    /// Verify against public `c_a` (`c_A1..c_Am`, `m >= 2` commitments),
    /// the target commitment `c_b`, and the same
    /// `fold_challenge`/`bilinear_challenge`/`zero_challenge` used in
    /// `prove`.
    pub fn verify(
        &self,
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        c_a: &[VectorCommitment],
        c_b: &VectorCommitment,
        fold_challenge: Scalar,
        bilinear_challenge: Scalar,
        zero_challenge: Scalar,
    ) -> bool {
        let m = c_a.len();
        if m < 2 || self.c_b_mid.len() != m - 2 {
            return false;
        }
        let n = pp_row.g.len();

        let mut c_b_full: Vec<VectorCommitment> = Vec::with_capacity(m);
        c_b_full.push(c_a[0]);
        c_b_full.extend(self.c_b_mid.iter().copied());
        c_b_full.push(*c_b);

        let x_pow = powers_of(fold_challenge, m);

        let mut za_c_a: Vec<VectorCommitment> = Vec::with_capacity(m);
        for k in 0..m - 1 {
            za_c_a.push(c_a[k + 1]);
        }
        za_c_a.push(commit_vector(pp_row, &vec![-Scalar::ONE; n], Scalar::ZERO));

        // za_c_b[k] = commitment to d_{k+1} = x^{k+1} * b_{k+1}, i.e.
        // c_b_full[k] (== c_{B,k+1}) raised to x^{k+1} — mirrors
        // prove()'s za_b construction exactly.
        let mut za_c_b: Vec<VectorCommitment> = Vec::with_capacity(m);
        for k in 0..m - 1 {
            za_c_b.push(VectorCommitment(c_b_full[k].0 * x_pow[k + 1]));
        }
        // Verifier-only, all-public scalars (x_pow, from the public
        // fold_challenge) — vartime multiscalar mul is safe here.
        let c_d_end = RistrettoPoint::vartime_multiscalar_mul(
            x_pow[1..m].iter().copied(),
            c_b_full[1..m].iter().map(|c| c.0),
        );
        za_c_b.push(VectorCommitment(c_d_end));

        self.zero_proof.verify(pp_row, scalar_pp, bilinear_challenge, &za_c_a, &za_c_b, zero_challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn hadamard(a: &[Scalar], b: &[Scalar]) -> Vec<Scalar> {
        a.iter().zip(b.iter()).map(|(x, y)| x * y).collect()
    }

    /// Build a valid `m`-column, length-`n` Hadamard product instance.
    fn build_instance(
        m: usize,
        n: usize,
    ) -> (VectorCommitParams, ScalarCommitParams, Vec<Vec<Scalar>>, Vec<Scalar>, Vec<VectorCommitment>, Vec<Scalar>, Scalar, VectorCommitment) {
        let pp_row = VectorCommitParams::setup(n);
        let scalar_pp = ScalarCommitParams::setup();
        let a_cols: Vec<Vec<Scalar>> =
            (0..m).map(|i| (0..n).map(|l| Scalar::from((i * n + l + 1) as u64)).collect()).collect();
        let r_cols: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let c_a: Vec<VectorCommitment> = a_cols.iter().zip(r_cols.iter()).map(|(v, &r)| commit_vector(&pp_row, v, r)).collect();
        let mut b = a_cols[0].clone();
        for col in a_cols.iter().skip(1) {
            b = hadamard(&b, col);
        }
        let s_b = rand_scalar();
        let c_b = commit_vector(&pp_row, &b, s_b);
        (pp_row, scalar_pp, a_cols, r_cols, c_a, b, s_b, c_b)
    }

    #[test]
    fn honest_proof_verifies_m2() {
        let (pp_row, scalar_pp, a_cols, r_cols, c_a, b, s_b, c_b) = build_instance(2, 3);
        let (fold_c, bilinear_c, zero_c) = (rand_scalar(), rand_scalar(), rand_scalar());
        let proof = HadamardProductArgument::prove(&pp_row, &scalar_pp, &a_cols, &r_cols, &b, s_b, fold_c, bilinear_c, zero_c);
        assert!(proof.verify(&pp_row, &scalar_pp, &c_a, &c_b, fold_c, bilinear_c, zero_c));
    }

    #[test]
    fn honest_proof_verifies_m5() {
        let (pp_row, scalar_pp, a_cols, r_cols, c_a, b, s_b, c_b) = build_instance(5, 3);
        let (fold_c, bilinear_c, zero_c) = (rand_scalar(), rand_scalar(), rand_scalar());
        let proof = HadamardProductArgument::prove(&pp_row, &scalar_pp, &a_cols, &r_cols, &b, s_b, fold_c, bilinear_c, zero_c);
        assert!(proof.verify(&pp_row, &scalar_pp, &c_a, &c_b, fold_c, bilinear_c, zero_c));
    }

    #[test]
    fn wrong_target_fails() {
        let (pp_row, scalar_pp, a_cols, r_cols, c_a, b, s_b, _c_b) = build_instance(4, 3);
        let (fold_c, bilinear_c, zero_c) = (rand_scalar(), rand_scalar(), rand_scalar());
        let proof = HadamardProductArgument::prove(&pp_row, &scalar_pp, &a_cols, &r_cols, &b, s_b, fold_c, bilinear_c, zero_c);
        let wrong_b: Vec<Scalar> = (0..3).map(|_| rand_scalar()).collect();
        let wrong_c_b = commit_vector(&pp_row, &wrong_b, rand_scalar());
        assert!(!proof.verify(&pp_row, &scalar_pp, &c_a, &wrong_c_b, fold_c, bilinear_c, zero_c));
    }

    #[test]
    fn wrong_column_fails() {
        let (pp_row, scalar_pp, a_cols, r_cols, mut c_a, b, s_b, c_b) = build_instance(4, 3);
        let (fold_c, bilinear_c, zero_c) = (rand_scalar(), rand_scalar(), rand_scalar());
        let proof = HadamardProductArgument::prove(&pp_row, &scalar_pp, &a_cols, &r_cols, &b, s_b, fold_c, bilinear_c, zero_c);
        c_a[2] = commit_vector(&pp_row, &vec![Scalar::from(999u64); 3], r_cols[2]);
        assert!(!proof.verify(&pp_row, &scalar_pp, &c_a, &c_b, fold_c, bilinear_c, zero_c));
    }

    #[test]
    fn wrong_fold_challenge_at_verify_fails() {
        let (pp_row, scalar_pp, a_cols, r_cols, c_a, b, s_b, c_b) = build_instance(4, 3);
        let (fold_c, bilinear_c, zero_c) = (rand_scalar(), rand_scalar(), rand_scalar());
        let proof = HadamardProductArgument::prove(&pp_row, &scalar_pp, &a_cols, &r_cols, &b, s_b, fold_c, bilinear_c, zero_c);
        let different_fold = rand_scalar();
        assert!(!proof.verify(&pp_row, &scalar_pp, &c_a, &c_b, different_fold, bilinear_c, zero_c));
    }

    #[test]
    fn wrong_bilinear_challenge_at_verify_fails() {
        let (pp_row, scalar_pp, a_cols, r_cols, c_a, b, s_b, c_b) = build_instance(4, 3);
        let (fold_c, bilinear_c, zero_c) = (rand_scalar(), rand_scalar(), rand_scalar());
        let proof = HadamardProductArgument::prove(&pp_row, &scalar_pp, &a_cols, &r_cols, &b, s_b, fold_c, bilinear_c, zero_c);
        let different_bilinear = rand_scalar();
        assert!(!proof.verify(&pp_row, &scalar_pp, &c_a, &c_b, fold_c, different_bilinear, zero_c));
    }

    #[test]
    fn wrong_zero_challenge_at_verify_fails() {
        let (pp_row, scalar_pp, a_cols, r_cols, c_a, b, s_b, c_b) = build_instance(4, 3);
        let (fold_c, bilinear_c, zero_c) = (rand_scalar(), rand_scalar(), rand_scalar());
        let proof = HadamardProductArgument::prove(&pp_row, &scalar_pp, &a_cols, &r_cols, &b, s_b, fold_c, bilinear_c, zero_c);
        let different_zero = rand_scalar();
        assert!(!proof.verify(&pp_row, &scalar_pp, &c_a, &c_b, fold_c, bilinear_c, different_zero));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_m_below_2() {
        let (pp_row, scalar_pp, a_cols, r_cols, _c_a, b, s_b, _c_b) = build_instance(1, 3);
        HadamardProductArgument::prove(&pp_row, &scalar_pp, &a_cols, &r_cols, &b, s_b, Scalar::ZERO, Scalar::ZERO, Scalar::ZERO);
    }
}

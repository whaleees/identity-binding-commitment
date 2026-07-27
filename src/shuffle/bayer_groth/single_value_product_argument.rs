//! Single Value Product Argument — Bayer-Groth 2012 (full/extended
//! version, `papers/shuffle/Groth2012_MinimalShuffle.pdf`, Section 5.3).
//! The paper explicitly "restates for completeness" this 3-move
//! argument of knowledge, credited there to Groth 2010 — proves `b =
//! prod(a_1..a_n)` for a single committed vector `a`, in one round with
//! `O(n)` communication (no chain of `n-1` separate gates).
//!
//! Distinct from this crate's existing ad-hoc `ProductArgument`
//! (`coordinate_link_argument.rs` + `sum_product_argument.rs` chain,
//! built because this construction wasn't available) — this is a direct
//! transcription, re-derived by hand from the paper's (partially
//! OCR-garbled) protocol box, then CROSS-CHECKED term-by-term against
//! its own completeness proof text (which survived OCR extraction
//! cleanly) before implementation, per this crate's standing rigor norm.
//!
//! Sketch: mask `a` with fresh `d`, and the running partial products
//! `b_1=a_1, b_i=b_{i-1}a_i` with `delta_1:=d_1` (forced, so the FIRST
//! opened pair matches automatically), `delta_n:=0` (forced, so the
//! LAST opened value is exactly `x*b`), `delta_2..delta_{n-1}` random.
//! Two length-`(n-1)` commitments `c_delta`/`c_gamma` linearize the
//! bilinear relations `b_i=b_{i-1}a_i` (i=2..n) the same way a
//! Schnorr-style opening linearizes `z=xy`: after folding with
//! challenge `x`, `x*btilde_i - btilde_{i-1}*atilde_i` collapses to a
//! term the verifier can check against `c_gamma^x * c_delta` without
//! ever learning `a`, `b_2..b_{n-1}`, or `delta_2..delta_{n-1}`.
//!
//! `c_delta`/`c_gamma` use the same blinding generator `h` as `c_a`/`c_d`
//! but only the first `n-1` of `pp_row`'s `n` message generators
//! (`VectorCommitParams`'s generators are deterministic prefixes by
//! construction — using a sub-prefix keeps this a valid, independent
//! generator set, exactly like reusing a shorter `pp` elsewhere in this
//! crate). Degenerates cleanly at `n=1` (no `i=2..n` terms at all —
//! `c_delta`/`c_gamma` become empty-vector, pure-blinding commitments).
//!
//! Interactive for now: `prove`/`verify` take `challenge` as an explicit
//! parameter, matching this crate's convention throughout
//! `shuffle/bayer_groth/*.rs`.

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

/// The same blinding generator `h`, but only the first `n-1` message
/// generators of `pp_row` — used for `c_delta`/`c_gamma`, which commit
/// to length-`(n-1)` vectors.
fn sub_params(pp_row: &VectorCommitParams, n_minus_1: usize) -> VectorCommitParams {
    VectorCommitParams { g: pp_row.g[..n_minus_1].to_vec(), h: pp_row.h }
}

#[derive(Clone, Debug)]
pub struct SingleValueProductArgument {
    pub c_d: VectorCommitment,
    pub c_delta: VectorCommitment,
    pub c_gamma: VectorCommitment,
    pub a_tilde: Vec<Scalar>,
    pub b_tilde: Vec<Scalar>,
    pub r_tilde: Scalar,
    pub s_tilde: Scalar,
}

impl SingleValueProductArgument {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 * 3 + self.a_tilde.len() * 32 + self.b_tilde.len() * 32 + 32 + 32
    }

    /// Prove knowledge of `a` (length `n = pp_row.g.len()`, `n >= 2`),
    /// `r` such that `c_a = commit_vector(pp_row, a, r)` and `b =
    /// product(a[0]..a[n-1])`. Panics if `n < 2` — at `n=1` the paper's
    /// two boundary constraints (`b_tilde_1 = a_tilde_1` from `delta_1
    /// := d_1`, and `b_tilde_n = x*b` from `delta_n := 0`) collide on
    /// the same index and can't both hold for a random `d_1`; callers
    /// with `n=1` should check `b == a[0]` directly instead (same
    /// convention as [`crate::shuffle::bayer_groth::hadamard_product_argument::HadamardProductArgument`]'s
    /// `m >= 2` requirement). Also panics if `b` doesn't actually equal
    /// the product of `a` (debug builds only).
    pub fn prove(pp_row: &VectorCommitParams, a: &[Scalar], r: Scalar, b: Scalar, challenge: Scalar) -> Self {
        let n = a.len();
        assert!(n >= 2, "SingleValueProductArgument needs n >= 2 (n=1 is a degenerate case, see doc comment)");
        assert_eq!(pp_row.g.len(), n, "a length must match pp_row.g length");

        let mut partial = Vec::with_capacity(n);
        partial.push(a[0]);
        for i in 1..n {
            partial.push(partial[i - 1] * a[i]);
        }
        debug_assert_eq!(partial[n - 1], b, "b must equal the product of a");

        let d: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let r_d = Scalar::random(&mut OsRng);
        let c_d = commit_vector(pp_row, &d, r_d);

        let mut delta = vec![Scalar::ZERO; n];
        delta[0] = d[0];
        for item in delta.iter_mut().take(n.saturating_sub(1)).skip(1) {
            *item = Scalar::random(&mut OsRng);
        }
        // delta[n-1] stays Scalar::ZERO (forced), already the case for n=1 too.

        let nm1 = n - 1;
        let pp_sub = sub_params(pp_row, nm1);
        let delta_vec: Vec<Scalar> = (0..nm1).map(|j| -delta[j] * d[j + 1]).collect();
        let gamma_vec: Vec<Scalar> =
            (0..nm1).map(|j| delta[j + 1] - a[j + 1] * delta[j] - partial[j] * d[j + 1]).collect();

        let s1 = Scalar::random(&mut OsRng);
        let sx = Scalar::random(&mut OsRng);
        let c_delta = commit_vector(&pp_sub, &delta_vec, s1);
        let c_gamma = commit_vector(&pp_sub, &gamma_vec, sx);

        let a_tilde: Vec<Scalar> = (0..n).map(|i| challenge * a[i] + d[i]).collect();
        let r_tilde = challenge * r + r_d;
        let b_tilde: Vec<Scalar> = (0..n).map(|i| challenge * partial[i] + delta[i]).collect();
        let s_tilde = challenge * sx + s1;

        SingleValueProductArgument { c_d, c_delta, c_gamma, a_tilde, b_tilde, r_tilde, s_tilde }
    }

    /// Verify against public `c_a`, the target product `b`, and the
    /// same `challenge` used in `prove`.
    pub fn verify(&self, pp_row: &VectorCommitParams, c_a: &VectorCommitment, b: Scalar, challenge: Scalar) -> bool {
        let n = pp_row.g.len();
        if n < 2 || self.a_tilde.len() != n || self.b_tilde.len() != n {
            return false;
        }

        // Check 1: c_a^x * c_d == commit(a_tilde; r_tilde).
        let lhs1 = c_a.0 * challenge + self.c_d.0;
        if lhs1 != commit_vector(pp_row, &self.a_tilde, self.r_tilde).0 {
            return false;
        }

        // Check 2: c_gamma^x * c_delta == commit(response; s_tilde),
        // response[j] = x*b_tilde[j+1] - b_tilde[j]*a_tilde[j+1].
        let nm1 = n - 1;
        let pp_sub = sub_params(pp_row, nm1);
        let response: Vec<Scalar> =
            (0..nm1).map(|j| challenge * self.b_tilde[j + 1] - self.b_tilde[j] * self.a_tilde[j + 1]).collect();
        let lhs2 = self.c_gamma.0 * challenge + self.c_delta.0;
        if lhs2 != commit_vector(&pp_sub, &response, self.s_tilde).0 {
            return false;
        }

        // Boundary checks: b_tilde[0] == a_tilde[0], b_tilde[n-1] == x*b.
        self.b_tilde[0] == self.a_tilde[0] && self.b_tilde[n - 1] == challenge * b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn build_instance(n: usize) -> (VectorCommitParams, Vec<Scalar>, Scalar, VectorCommitment, Scalar) {
        let pp_row = VectorCommitParams::setup(n);
        let a: Vec<Scalar> = (0..n).map(|i| Scalar::from((i + 2) as u64)).collect();
        let r = rand_scalar();
        let c_a = commit_vector(&pp_row, &a, r);
        let b: Scalar = a.iter().product();
        (pp_row, a, r, c_a, b)
    }

    #[test]
    fn honest_proof_verifies_n2() {
        let (pp_row, a, r, c_a, b) = build_instance(2);
        let challenge = rand_scalar();
        let proof = SingleValueProductArgument::prove(&pp_row, &a, r, b, challenge);
        assert!(proof.verify(&pp_row, &c_a, b, challenge));
    }

    #[test]
    fn honest_proof_verifies_n6() {
        let (pp_row, a, r, c_a, b) = build_instance(6);
        let challenge = rand_scalar();
        let proof = SingleValueProductArgument::prove(&pp_row, &a, r, b, challenge);
        assert!(proof.verify(&pp_row, &c_a, b, challenge));
    }

    #[test]
    fn wrong_target_fails() {
        let (pp_row, a, r, c_a, b) = build_instance(5);
        let challenge = rand_scalar();
        let proof = SingleValueProductArgument::prove(&pp_row, &a, r, b, challenge);
        assert!(!proof.verify(&pp_row, &c_a, b + Scalar::ONE, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let (pp_row, a, r, _c_a, b) = build_instance(5);
        let challenge = rand_scalar();
        let proof = SingleValueProductArgument::prove(&pp_row, &a, r, b, challenge);
        let wrong_a: Vec<Scalar> = (0..5).map(|_| rand_scalar()).collect();
        let wrong_c_a = commit_vector(&pp_row, &wrong_a, r);
        assert!(!proof.verify(&pp_row, &wrong_c_a, b, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (pp_row, a, r, c_a, b) = build_instance(5);
        let challenge = rand_scalar();
        let proof = SingleValueProductArgument::prove(&pp_row, &a, r, b, challenge);
        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp_row, &c_a, b, different_challenge));
    }

    #[test]
    fn tampered_c_delta_fails() {
        let (pp_row, a, r, c_a, b) = build_instance(5);
        let challenge = rand_scalar();
        let mut proof = SingleValueProductArgument::prove(&pp_row, &a, r, b, challenge);
        proof.c_delta = commit_vector(&sub_params(&pp_row, 4), &vec![Scalar::from(7u64); 4], rand_scalar());
        assert!(!proof.verify(&pp_row, &c_a, b, challenge));
    }

    #[test]
    fn tampered_c_gamma_fails() {
        let (pp_row, a, r, c_a, b) = build_instance(5);
        let challenge = rand_scalar();
        let mut proof = SingleValueProductArgument::prove(&pp_row, &a, r, b, challenge);
        proof.c_gamma = commit_vector(&sub_params(&pp_row, 4), &vec![Scalar::from(7u64); 4], rand_scalar());
        assert!(!proof.verify(&pp_row, &c_a, b, challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_n_below_2() {
        let pp_row = VectorCommitParams::setup(1);
        SingleValueProductArgument::prove(&pp_row, &[Scalar::from(5u64)], Scalar::ZERO, Scalar::from(5u64), Scalar::ZERO);
    }
}

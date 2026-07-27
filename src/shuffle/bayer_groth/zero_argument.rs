//! Zero Argument — Bayer-Groth 2012 (full/extended version,
//! `papers/shuffle/Groth2012_MinimalShuffle.pdf`, Section 5.2). This
//! specific sub-protocol is what the EUROCRYPT proceedings version
//! already in this repo (`papers/shuffle/Groth2012_Efficient_Zero-Knowledge-Argument.pdf`)
//! only cites (as `[13]`/`[14]`) without including — this extended
//! version gives the full protocol and proof, closing the gap that's
//! been open since "Tahap 3" (see `papers/brief/complexity-analysis-notes.md`).
//!
//! Given a bilinear map `phi: Z_q^n x Z_q^n -> Z_q` and commitments to
//! `a_1..a_m` and `b_0..b_{m-1}` (each in `Z_q^n`), proves knowledge of
//! openings such that `0 = sum_{i=1}^m phi(a_i, b_{i-1})`, in `O(m)`
//! group elements (`2m` scalar commitments plus two vector commitments)
//! and a single round — the same "diagonal-sum, fold-with-one-challenge"
//! family of trick already used by
//! [`crate::shuffle::bayer_groth::multiexp_argument_sqrt::MultiExpArgumentSqrt`]
//! (Tahap 6), here applied to a general bilinear map between two
//! committed vector sequences instead of one committed side against
//! public bases.
//!
//! Direct transcription: prover picks fresh padding `a_0, b_m` (so the
//! "diagonal" `d_k = sum_{i+j=...} phi(a_i,b_j)` is well-defined for
//! `k=0..2m`), and observes `d_{m+1} = sum_{i=1}^m phi(a_i,b_{i-1})` —
//! exactly the target statement, forced to be the zero commitment
//! `d_{m+1} = commit(0;0)` and never sent (both parties compute it).
//! Verifier's challenge `x` folds everything into one equation checked
//! via the commitment scheme's homomorphism.
//!
//! `phi_y(u,v) = sum_j u_j * v_j * y^j` — the specific bilinear map
//! [`crate::shuffle::bayer_groth::hadamard_product_argument::HadamardProductArgument`]
//! (Section 5.1) needs; `y` is a fixed *parameter* here, not negotiated
//! by this protocol itself (Section 5.2's own protocol box takes a
//! single challenge `x`, not `x,y` — `y` only appears in 5.1's use of
//! it).
//!
//! Interactive for now: `prove`/`verify` take `challenge` as an explicit
//! parameter, matching this crate's convention throughout
//! `shuffle/bayer_groth/*.rs`.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use rand_core::OsRng;

use crate::scalar_ops::powers_of;
use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

/// `phi_y(u,v) = sum_j u_j * v_j * y^j`.
pub(crate) fn phi_y(y: Scalar, u: &[Scalar], v: &[Scalar]) -> Scalar {
    let y_pow = powers_of(y, u.len());
    u.iter().zip(v.iter()).zip(y_pow.iter()).map(|((ui, vi), yj)| ui * vi * yj).sum()
}

#[derive(Clone, Debug)]
pub struct ZeroArgument {
    /// Fresh padding commitment to `a_0`.
    pub c_a0: VectorCommitment,
    /// Fresh padding commitment to `b_m`.
    pub c_bm: VectorCommitment,
    /// `cD_0..cD_2m` EXCEPT `cD_{m+1}` (fixed/public = `commit_scalar(0;0)`,
    /// so it's never sent) — length `2m`.
    pub c_d: Vec<ScalarCommitment>,
    /// Combined opened `a = sum_i x^i * a_i`.
    pub a: Vec<Scalar>,
    pub r: Scalar,
    /// Combined opened `b = sum_j x^{m-j} * b_j`.
    pub b: Vec<Scalar>,
    pub s: Scalar,
    /// Combined opened `t = sum_k x^k * t_k`.
    pub t: Scalar,
}

impl ZeroArgument {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 * 2 + self.c_d.len() * 32 + self.a.len() * 32 + 32 + self.b.len() * 32 + 32 + 32
    }

    /// Prove knowledge of `a_1..a_m` (opening `c_a[i-1]`, each length
    /// `n = pp_row.g.len()`) and `b_0..b_{m-1}` (opening `c_b[j]`) such
    /// that `0 = sum_{i=1}^m phi_y(a_i, b_{i-1})`. Panics on length
    /// mismatch.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        y: Scalar,
        a_vecs: &[Vec<Scalar>],
        r_vecs: &[Scalar],
        b_vecs: &[Vec<Scalar>],
        s_vecs: &[Scalar],
        challenge: Scalar,
    ) -> Self {
        let m = a_vecs.len();
        assert!(m > 0, "m must be positive");
        assert_eq!(r_vecs.len(), m, "r_vecs length must match a_vecs length (m)");
        assert_eq!(b_vecs.len(), m, "b_vecs length must match a_vecs length (m)");
        assert_eq!(s_vecs.len(), m, "s_vecs length must match a_vecs length (m)");
        let n = pp_row.g.len();
        for v in a_vecs {
            assert_eq!(v.len(), n, "every a_vecs entry must have length n = pp_row.g.len()");
        }
        for v in b_vecs {
            assert_eq!(v.len(), n, "every b_vecs entry must have length n = pp_row.g.len()");
        }

        let a0: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let r0 = Scalar::random(&mut OsRng);
        let c_a0 = commit_vector(pp_row, &a0, r0);

        let bm: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let sm = Scalar::random(&mut OsRng);
        let c_bm = commit_vector(pp_row, &bm, sm);

        // a_full[0]=a0 (fresh), a_full[1..=m]=a_vecs. b_full[0..m]=b_vecs, b_full[m]=bm (fresh).
        let mut a_full: Vec<&[Scalar]> = Vec::with_capacity(m + 1);
        a_full.push(&a0);
        a_full.extend(a_vecs.iter().map(|v| v.as_slice()));
        let mut r_full: Vec<Scalar> = Vec::with_capacity(m + 1);
        r_full.push(r0);
        r_full.extend(r_vecs.iter().copied());

        let mut b_full: Vec<&[Scalar]> = Vec::with_capacity(m + 1);
        b_full.extend(b_vecs.iter().map(|v| v.as_slice()));
        b_full.push(&bm);
        let mut s_full: Vec<Scalar> = Vec::with_capacity(m + 1);
        s_full.extend(s_vecs.iter().copied());
        s_full.push(sm);

        // d_k = sum_{i,j in 0..=m, j=(m-k)+i} phi_y(a_i, b_j), k=0..2m.
        let mut d = vec![Scalar::ZERO; 2 * m + 1];
        for i in 0..=m {
            for j in 0..=m {
                let k = (m as i64 + i as i64 - j as i64) as usize;
                d[k] += phi_y(y, a_full[i], b_full[j]);
            }
        }
        debug_assert_eq!(d[m + 1], Scalar::ZERO, "d[m+1] must equal the (honest) zero statement");

        let mut t = vec![Scalar::ZERO; 2 * m + 1];
        for (k, tk) in t.iter_mut().enumerate() {
            if k != m + 1 {
                *tk = Scalar::random(&mut OsRng);
            }
        }
        let c_d: Vec<ScalarCommitment> = (0..=2 * m)
            .filter(|&k| k != m + 1)
            .map(|k| commit_scalar(scalar_pp, d[k], t[k]))
            .collect();

        let x_pow = powers_of(challenge, 2 * m + 1); // x^0 .. x^2m

        let mut a = vec![Scalar::ZERO; n];
        let mut r = Scalar::ZERO;
        for i in 0..=m {
            let w = x_pow[i];
            for l in 0..n {
                a[l] += w * a_full[i][l];
            }
            r += w * r_full[i];
        }

        let mut b = vec![Scalar::ZERO; n];
        let mut s = Scalar::ZERO;
        for j in 0..=m {
            let w = x_pow[m - j];
            for l in 0..n {
                b[l] += w * b_full[j][l];
            }
            s += w * s_full[j];
        }

        let t_combined: Scalar = (0..=2 * m).map(|k| x_pow[k] * t[k]).sum();

        ZeroArgument { c_a0, c_bm, c_d, a, r, b, s, t: t_combined }
    }

    /// Verify against public `c_a` (`c_A1..c_Am`, `m` commitments),
    /// `c_b` (`c_B0..c_B,m-1`, `m` commitments), the bilinear map's `y`,
    /// and the same `challenge` used in `prove`.
    pub fn verify(
        &self,
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        y: Scalar,
        c_a: &[VectorCommitment],
        c_b: &[VectorCommitment],
        challenge: Scalar,
    ) -> bool {
        let m = c_a.len();
        if m == 0 || c_b.len() != m {
            return false;
        }
        let n = pp_row.g.len();
        if self.a.len() != n || self.b.len() != n || self.c_d.len() != 2 * m {
            return false;
        }

        let x_pow = powers_of(challenge, 2 * m + 1);

        // Check 1: combined a matches c_a0 + sum_{i=1}^m x^i * c_a[i-1].
        // Verifier-only, all-public scalars (x_pow, from the public
        // challenge) — vartime multiscalar mul is safe (see this
        // module's `verify` doc comment convention elsewhere in the
        // crate: no secret is ever multiplied here).
        let scalars_a = std::iter::once(Scalar::ONE).chain(x_pow[1..=m].iter().copied());
        let points_a = std::iter::once(self.c_a0.0).chain(c_a.iter().map(|c| c.0));
        let lhs_a = RistrettoPoint::vartime_multiscalar_mul(scalars_a, points_a);
        if lhs_a != commit_vector(pp_row, &self.a, self.r).0 {
            return false;
        }

        // Check 2: combined b matches sum_{j=0}^{m-1} x^{m-j} * c_b[j] + x^0 * c_bm.
        let scalars_b = (0..m).map(|j| x_pow[m - j]).chain(std::iter::once(Scalar::ONE));
        let points_b = c_b.iter().map(|c| c.0).chain(std::iter::once(self.c_bm.0));
        let lhs_b = RistrettoPoint::vartime_multiscalar_mul(scalars_b, points_b);
        if lhs_b != commit_vector(pp_row, &self.b, self.s).0 {
            return false;
        }

        // Check 3: combined d matches phi_y(a,b) — cD_{m+1} contributes
        // the identity (it's the fixed commit_scalar(0;0)), so it's
        // simply skipped rather than added.
        // `.filter()` doesn't give an exact `size_hint`, which
        // `vartime_multiscalar_mul` requires (it asserts scalar/point
        // iterator lengths match) — collect first so the iterator
        // passed in is exact-size.
        let scalars_d: Vec<Scalar> = (0..=2 * m).filter(|&k| k != m + 1).map(|k| x_pow[k]).collect();
        let points_d = self.c_d.iter().map(|c| c.0);
        let lhs_d = RistrettoPoint::vartime_multiscalar_mul(scalars_d, points_d);
        let phi_ab = phi_y(y, &self.a, &self.b);
        lhs_d == commit_scalar(scalar_pp, phi_ab, self.t).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    /// Build a valid `(a_vecs, b_vecs)` instance for `m` pairs of
    /// length-`n` vectors satisfying `sum_{i=1}^m phi_y(a_i,b_{i-1}) =
    /// 0`. In the 0-indexed arrays passed to `prove` (`a_vecs[k]` ==
    /// paper's `a_{k+1}`, `b_vecs[k]` == paper's `b_k`), the statement
    /// is the SAME-INDEX sum `sum_k phi_y(a_vecs[k], b_vecs[k]) = 0`
    /// (paper's `b_{i-1}` for `i=k+1` is exactly `b_vecs[k]`). Pick
    /// `a_vecs[1..]` and all of `b_vecs` at random, then solve for
    /// `a_vecs[0]` (concentrated on coordinate 0, since
    /// `phi_y(a_vecs[0],b_vecs[0]) = a_vecs[0][0]*b_vecs[0][0]*y^0` when
    /// every other coordinate is zero) so the whole sum cancels exactly.
    fn build_zero_instance(
        m: usize,
        n: usize,
        y: Scalar,
    ) -> (Vec<Vec<Scalar>>, Vec<Scalar>, Vec<Vec<Scalar>>, Vec<Scalar>) {
        let mut a_vecs: Vec<Vec<Scalar>> = (0..m).map(|_| (0..n).map(|_| rand_scalar()).collect()).collect();
        let b_vecs: Vec<Vec<Scalar>> = (0..m).map(|_| (0..n).map(|_| rand_scalar()).collect()).collect();

        let mut rest = Scalar::ZERO;
        for k in 1..m {
            rest += phi_y(y, &a_vecs[k], &b_vecs[k]);
        }
        let mut a0 = vec![Scalar::ZERO; n];
        a0[0] = -rest * b_vecs[0][0].invert();
        a_vecs[0] = a0;
        debug_assert_eq!((0..m).map(|k| phi_y(y, &a_vecs[k], &b_vecs[k])).sum::<Scalar>(), Scalar::ZERO);

        let r_vecs: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_vecs: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        (a_vecs, r_vecs, b_vecs, s_vecs)
    }

    fn setup(_m: usize, n: usize) -> (VectorCommitParams, ScalarCommitParams) {
        (VectorCommitParams::setup(n), ScalarCommitParams::setup())
    }

    #[test]
    fn honest_proof_verifies_m1() {
        let (m, n) = (1, 3);
        let y = rand_scalar();
        let (a_vecs, r_vecs, b_vecs, s_vecs) = build_zero_instance(m, n, y);
        // m=1: statement is phi_y(a_1, b_0) = 0; a_1 is forced to 0 above.
        let (pp_row, scalar_pp) = setup(m, n);
        let c_a: Vec<VectorCommitment> = a_vecs.iter().zip(r_vecs.iter()).map(|(v, &r)| commit_vector(&pp_row, v, r)).collect();
        let c_b: Vec<VectorCommitment> = b_vecs.iter().zip(s_vecs.iter()).map(|(v, &s)| commit_vector(&pp_row, v, s)).collect();
        let challenge = rand_scalar();
        let proof = ZeroArgument::prove(&pp_row, &scalar_pp, y, &a_vecs, &r_vecs, &b_vecs, &s_vecs, challenge);
        assert!(proof.verify(&pp_row, &scalar_pp, y, &c_a, &c_b, challenge));
    }

    #[test]
    fn honest_proof_verifies_m4() {
        let (m, n) = (4, 3);
        let y = rand_scalar();
        let (a_vecs, r_vecs, b_vecs, s_vecs) = build_zero_instance(m, n, y);
        let (pp_row, scalar_pp) = setup(m, n);
        let c_a: Vec<VectorCommitment> = a_vecs.iter().zip(r_vecs.iter()).map(|(v, &r)| commit_vector(&pp_row, v, r)).collect();
        let c_b: Vec<VectorCommitment> = b_vecs.iter().zip(s_vecs.iter()).map(|(v, &s)| commit_vector(&pp_row, v, s)).collect();
        let challenge = rand_scalar();
        let proof = ZeroArgument::prove(&pp_row, &scalar_pp, y, &a_vecs, &r_vecs, &b_vecs, &s_vecs, challenge);
        assert!(proof.verify(&pp_row, &scalar_pp, y, &c_a, &c_b, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let (m, n) = (3, 3);
        let y = rand_scalar();
        let (a_vecs, r_vecs, b_vecs, s_vecs) = build_zero_instance(m, n, y);
        let (pp_row, scalar_pp) = setup(m, n);
        let mut c_a: Vec<VectorCommitment> = a_vecs.iter().zip(r_vecs.iter()).map(|(v, &r)| commit_vector(&pp_row, v, r)).collect();
        let c_b: Vec<VectorCommitment> = b_vecs.iter().zip(s_vecs.iter()).map(|(v, &s)| commit_vector(&pp_row, v, s)).collect();
        let challenge = rand_scalar();
        let proof = ZeroArgument::prove(&pp_row, &scalar_pp, y, &a_vecs, &r_vecs, &b_vecs, &s_vecs, challenge);
        c_a[1] = commit_vector(&pp_row, &vec![Scalar::from(999u64); n], r_vecs[1]);
        assert!(!proof.verify(&pp_row, &scalar_pp, y, &c_a, &c_b, challenge));
    }

    #[test]
    fn wrong_y_at_verify_fails() {
        let (m, n) = (3, 3);
        let y = rand_scalar();
        let (a_vecs, r_vecs, b_vecs, s_vecs) = build_zero_instance(m, n, y);
        let (pp_row, scalar_pp) = setup(m, n);
        let c_a: Vec<VectorCommitment> = a_vecs.iter().zip(r_vecs.iter()).map(|(v, &r)| commit_vector(&pp_row, v, r)).collect();
        let c_b: Vec<VectorCommitment> = b_vecs.iter().zip(s_vecs.iter()).map(|(v, &s)| commit_vector(&pp_row, v, s)).collect();
        let challenge = rand_scalar();
        let proof = ZeroArgument::prove(&pp_row, &scalar_pp, y, &a_vecs, &r_vecs, &b_vecs, &s_vecs, challenge);
        let different_y = rand_scalar();
        assert!(!proof.verify(&pp_row, &scalar_pp, different_y, &c_a, &c_b, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (m, n) = (3, 3);
        let y = rand_scalar();
        let (a_vecs, r_vecs, b_vecs, s_vecs) = build_zero_instance(m, n, y);
        let (pp_row, scalar_pp) = setup(m, n);
        let c_a: Vec<VectorCommitment> = a_vecs.iter().zip(r_vecs.iter()).map(|(v, &r)| commit_vector(&pp_row, v, r)).collect();
        let c_b: Vec<VectorCommitment> = b_vecs.iter().zip(s_vecs.iter()).map(|(v, &s)| commit_vector(&pp_row, v, s)).collect();
        let challenge = rand_scalar();
        let proof = ZeroArgument::prove(&pp_row, &scalar_pp, y, &a_vecs, &r_vecs, &b_vecs, &s_vecs, challenge);
        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp_row, &scalar_pp, y, &c_a, &c_b, different_challenge));
    }

    #[test]
    fn tampered_c_d_fails() {
        let (m, n) = (3, 3);
        let y = rand_scalar();
        let (a_vecs, r_vecs, b_vecs, s_vecs) = build_zero_instance(m, n, y);
        let (pp_row, scalar_pp) = setup(m, n);
        let c_a: Vec<VectorCommitment> = a_vecs.iter().zip(r_vecs.iter()).map(|(v, &r)| commit_vector(&pp_row, v, r)).collect();
        let c_b: Vec<VectorCommitment> = b_vecs.iter().zip(s_vecs.iter()).map(|(v, &s)| commit_vector(&pp_row, v, s)).collect();
        let challenge = rand_scalar();
        let mut proof = ZeroArgument::prove(&pp_row, &scalar_pp, y, &a_vecs, &r_vecs, &b_vecs, &s_vecs, challenge);
        proof.c_d[0] = commit_scalar(&scalar_pp, Scalar::from(123u64), rand_scalar());
        assert!(!proof.verify(&pp_row, &scalar_pp, y, &c_a, &c_b, challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let (pp_row, scalar_pp) = setup(2, 3);
        let a_vecs = vec![vec![Scalar::ZERO; 3], vec![Scalar::ZERO; 3]];
        let r_vecs = vec![Scalar::ZERO; 2];
        let b_vecs = vec![vec![Scalar::ZERO; 3]]; // wrong length (1, not 2)
        let s_vecs = vec![Scalar::ZERO; 1];
        ZeroArgument::prove(&pp_row, &scalar_pp, Scalar::ZERO, &a_vecs, &r_vecs, &b_vecs, &s_vecs, Scalar::ZERO);
    }
}

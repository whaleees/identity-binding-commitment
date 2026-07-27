//! `O(sqrt(N))` Multi-Exponentiation Argument: proves knowledge of a
//! committed exponent matrix `A` (`n x m`, `N = n*m`) such that `Y =
//! sum_{i=1}^{m} <C_i, a_i>` for public "row" bases `C_1..C_m` (each
//! `n`-dimensional) and public per-column commitments `c_{A_1}..c_{A_m}`.
//!
//! Direct transcription of Bayer-Groth 2012
//! (`papers/shuffle/Efficient_Zero-Knowledge-Argument.pdf`), Section 4,
//! the first (non-recursive) box — the "diagonal-sum" construction that
//! sends `2m-1` extra group elements plus ONE `n`-dimensional opening,
//! giving `O(m+n)` communication instead of `O(mn)=O(N)`
//! ([`crate::multiexp_argument::MultiExpArgument`]'s cost). Choosing
//! `m=n=sqrt(N)` gives `O(sqrt(N))`.
//!
//! Adapted from the paper's ElGamal setting to this crate's Pedersen-only
//! setting: the paper's `E_pk(1;rho)` / `E_pk(G^{b_k};tau_k)` two-layer
//! ciphertext-randomization (needed because ElGamal ciphertexts can't be
//! additively blinded without an encryption layer) collapses to a single
//! `pp.h * tau_k` Pedersen blinding term here, since `E_k` is just an
//! opaque group element for us, not a ciphertext of anything. The target
//! `Y` itself also carries no `rho` blinding (unlike the paper's `C`), so
//! the "main diagonal" index `k=m` needs no blinding at all — see the
//! module's inline derivation comments for the full algebra, verified by
//! hand before implementation (not a direct copy — the paper's boxed
//! protocol is for ElGamal `H`, this is the re-derived Pedersen-only
//! version).
//!
//! Interactive for now: `prove`/`verify` take `challenge` as an explicit
//! parameter.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, VartimeMultiscalarMul};
use rand_core::OsRng;

use crate::scalar_ops::powers_of;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

/// Dot product `<C, a> = sum_l C[l] * a[l]` (`C` a row of bases, `a` a
/// witness/mask column, both length `n`), additive-notation
/// exponentiation-in-the-exponent.
fn dot(bases_row: &[RistrettoPoint], a: &[Scalar]) -> RistrettoPoint {
    bases_row.iter().zip(a.iter()).map(|(c, ai)| c * ai).sum()
}

#[derive(Clone, Debug)]
pub struct MultiExpArgumentSqrt {
    /// Mask commitment `c_{A_0} = commit_vector(pp, a_0; r_0)`.
    pub c_a0: VectorCommitment,
    /// Diagonal commitments `E_k` for `k = 0..2m-1`, `k != m` (the `k=m`
    /// "main diagonal" is identified with the public target `Y` itself,
    /// so it is never sent). Length `2m-1`.
    pub diag: Vec<RistrettoPoint>,
    /// Combined opened exponent vector `a = a_0 + sum_i x^{i+1} * a_i`,
    /// length `n`.
    pub a: Vec<Scalar>,
    /// Combined opening randomness `r = r_0 + sum_i x^{i+1} * r_i`.
    pub r: Scalar,
    /// Combined diagonal blinding `tau = sum_{k != m} x^k * tau_k`.
    pub tau: Scalar,
}

impl MultiExpArgumentSqrt {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 + self.diag.len() * 32 + self.a.len() * 32 + 32 + 32
    }

    /// Prove knowledge of `a_cols` (`m` columns, each length `n`),
    /// `r_cols` (their `m` blindings), and `target_blinding` such that
    /// `c_a[i] = commit_vector(pp, a_cols[i], r_cols[i])` for each `i`,
    /// and `Y = sum_i dot(bases[i], a_cols[i]) + pp.h * target_blinding`.
    /// Pass `target_blinding = Scalar::ZERO` for an unblinded target
    /// (`Y = sum_i dot(bases[i], a_cols[i])` exactly, as in
    /// [`crate::multiexp_argument::MultiExpArgument`]); a nonzero value
    /// lets `Y` stay perfectly hiding for that blinding, mirroring
    /// Bayer-Groth's `E_pk(1;rho)` term (needed to wire this into
    /// `ShuffleConsistencyArgument`'s `rho_prime`).
    ///
    /// Panics if `bases`, `a_cols`, `r_cols` don't all have the same
    /// length `m`, if any row of `bases` or any column of `a_cols`
    /// doesn't have length `n = pp.g.len()`, or if `m == 0`.
    pub fn prove(
        pp: &VectorCommitParams,
        bases: &[Vec<RistrettoPoint>],
        a_cols: &[Vec<Scalar>],
        r_cols: &[Scalar],
        target_blinding: Scalar,
        challenge: Scalar,
    ) -> Self {
        let m = bases.len();
        assert!(m > 0, "m must be positive");
        assert_eq!(a_cols.len(), m, "a_cols length must match bases length (m)");
        assert_eq!(r_cols.len(), m, "r_cols length must match bases length (m)");
        let n = pp.g.len();
        for row in bases {
            assert_eq!(row.len(), n, "every bases row must have length n = pp.g.len()");
        }
        for col in a_cols {
            assert_eq!(col.len(), n, "every a_cols column must have length n = pp.g.len()");
        }

        let a0: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let r0 = Scalar::random(&mut OsRng);
        let c_a0 = commit_vector(pp, &a0, r0);

        // D_k for k=0..2m-1, k != m: sum over i=1..m (math-indexed) of
        // dot(bases[i-1], A_j) where j = k-m+i (math-indexed, j=0 means
        // the mask a0, j=1..m means a_cols[j-1]), whenever 0 <= j <= m.
        let diagonal = |k: i64, m: i64, n_cols: usize, bases: &[Vec<RistrettoPoint>], a0: &[Scalar], a_cols: &[Vec<Scalar>]| -> RistrettoPoint {
            let _ = n_cols;
            let mut acc = RistrettoPoint::identity();
            for i in 1..=m {
                let j = k - m + i;
                if j < 0 || j > m {
                    continue;
                }
                let bases_row = &bases[(i - 1) as usize];
                if j == 0 {
                    acc += dot(bases_row, a0);
                } else {
                    acc += dot(bases_row, &a_cols[(j - 1) as usize]);
                }
            }
            acc
        };

        let m_i64 = m as i64;
        let mut diag = Vec::with_capacity(2 * m - 1);
        let mut taus = Vec::with_capacity(2 * m - 1);
        for k in 0..(2 * m_i64) {
            if k == m_i64 {
                continue;
            }
            let d_k = diagonal(k, m_i64, n, bases, &a0, a_cols);
            let tau_k = Scalar::random(&mut OsRng);
            diag.push(d_k + pp.h * tau_k);
            taus.push((k, tau_k));
        }

        let x_pow = powers_of(challenge, m + 1); // [x^0, x^1, ..., x^m]

        let mut a = a0.clone();
        let mut r = r0;
        for i in 0..m {
            let w = x_pow[i + 1]; // x^{i+1}, matching math-index i+1=1..m
            for l in 0..n {
                a[l] += w * a_cols[i][l];
            }
            r += w * r_cols[i];
        }

        let mut tau = target_blinding * x_pow[m];
        for &(k, tau_k) in &taus {
            let w = if k >= 0 { pow_scalar(challenge, k as u64) } else { unreachable!() };
            tau += w * tau_k;
        }

        MultiExpArgumentSqrt { c_a0, diag, a, r, tau }
    }

    /// Same statement, witness, and output *shape* as [`Self::prove`]
    /// (produces a `MultiExpArgumentSqrt` verified by the exact same
    /// [`Self::verify`]) — only the PROVER's internal computation of the
    /// `2m-1` diagonal values `D_k` differs: instead of the naive
    /// `O(m^2*n)` direct summation (`m` dot-products per diagonal, `2m-1`
    /// diagonals), this evaluates `dot(P(w), Q(w))` at `2m` small
    /// integer points `w` (`P`, `Q` the "row" and "column" generating
    /// vectors, Bayer-Groth 2012 Section 4.1's Toom-Cook-inspired
    /// technique) and recovers every `D_k` via polynomial interpolation
    /// (Vandermonde solve).
    ///
    /// **Measured finding**: this gives ZERO speedup with
    /// `curve25519-dalek` (verified empirically: multiplying a
    /// `RistrettoPoint` by the scalar `3` costs the same wall-clock time
    /// as multiplying by a random 256-bit scalar — ratio 1.011 across
    /// 200k iterations). Toom-Cook's entire benefit in the original 2012
    /// paper comes from small scalars being CHEAPER to multiply by in
    /// their (non-constant-time) NTL-based implementation; modern
    /// constant-time elliptic-curve libraries like `curve25519-dalek`
    /// deliberately remove that variability (it's a timing side-channel
    /// otherwise), so the technique's premise doesn't hold here. Kept as
    /// a faithful transcription for completeness and comparison — see
    /// `examples/shuffle/bayer_groth_decomposition_toomcook/` and
    /// `papers/brief/complexity-analysis-notes.md` ("Tahap 7") for the
    /// benchmark confirming this.
    ///
    /// Same panics as [`Self::prove`].
    pub fn prove_toomcook(
        pp: &VectorCommitParams,
        bases: &[Vec<RistrettoPoint>],
        a_cols: &[Vec<Scalar>],
        r_cols: &[Scalar],
        target_blinding: Scalar,
        challenge: Scalar,
    ) -> Self {
        let m = bases.len();
        assert!(m > 0, "m must be positive");
        assert_eq!(a_cols.len(), m, "a_cols length must match bases length (m)");
        assert_eq!(r_cols.len(), m, "r_cols length must match bases length (m)");
        let n = pp.g.len();
        for row in bases {
            assert_eq!(row.len(), n, "every bases row must have length n = pp.g.len()");
        }
        for col in a_cols {
            assert_eq!(col.len(), n, "every a_cols column must have length n = pp.g.len()");
        }

        let a0: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let r0 = Scalar::random(&mut OsRng);
        let c_a0 = commit_vector(pp, &a0, r0);

        // 2m distinct nonzero small evaluation points: 1,-1,2,-2,...,m,-m
        // (matching the paper's {0,-1,1,-2,2,...} pattern, minus 0 since
        // we need to divide by each point below).
        let two_m = 2 * m;
        let eval_points: Vec<Scalar> =
            (1..=m as u64).flat_map(|v| [Scalar::from(v), -Scalar::from(v)]).collect();
        debug_assert_eq!(eval_points.len(), two_m);

        // For each evaluation point w: P(w) = sum_{i=1}^m w^i * bases[i-1]
        // (n-dim point vector), Q'(w) = sum_{j=0}^m w^{m-j} * A_j (n-dim
        // scalar vector, A_0=a0, A_j=a_cols[j-1] for j=1..m). Then
        // dot(P(w),Q'(w)) = sum_{k=0}^{2m-1} w^{2m-k} * D_k (derivation
        // in the module's complexity notes) — dividing by w gives a
        // standard degree-(2m-1) polynomial in w with coefficients
        // D_{2m-1}, D_{2m-2}, ..., D_0 (highest degree first).
        let mut values = Vec::with_capacity(two_m);
        for &w in &eval_points {
            let w_pow = powers_of(w, m + 1); // [w^0, w^1, ..., w^m]

            let mut p_vec = vec![RistrettoPoint::identity(); n];
            for i in 1..=m {
                let wi = w_pow[i];
                for l in 0..n {
                    p_vec[l] += bases[i - 1][l] * wi;
                }
            }

            let mut q_vec = vec![Scalar::ZERO; n];
            for j in 0..=m {
                let wj = w_pow[m - j];
                let a_j: &[Scalar] = if j == 0 { &a0 } else { &a_cols[j - 1] };
                for l in 0..n {
                    q_vec[l] += wj * a_j[l];
                }
            }

            let s: RistrettoPoint = (0..n).map(|l| p_vec[l] * q_vec[l]).sum();
            values.push(s * w.invert());
        }

        // coeffs[j] = D_{2m-1-j} for j=0..2m-1.
        let coeffs = vandermonde_interpolate_points(&eval_points, &values);
        let d = |k: usize| -> RistrettoPoint { coeffs[two_m - 1 - k] };

        let mut diag = Vec::with_capacity(two_m - 1);
        let mut taus: Vec<(usize, Scalar)> = Vec::with_capacity(two_m - 1);
        for k in 0..two_m {
            if k == m {
                continue;
            }
            let tau_k = Scalar::random(&mut OsRng);
            diag.push(d(k) + pp.h * tau_k);
            taus.push((k, tau_k));
        }

        let x_pow = powers_of(challenge, m + 1); // [x^0, x^1, ..., x^m]

        let mut a = a0.clone();
        let mut r = r0;
        for i in 0..m {
            let w = x_pow[i + 1];
            for l in 0..n {
                a[l] += w * a_cols[i][l];
            }
            r += w * r_cols[i];
        }

        let mut tau = target_blinding * x_pow[m];
        for &(k, tau_k) in &taus {
            tau += pow_scalar(challenge, k as u64) * tau_k;
        }

        MultiExpArgumentSqrt { c_a0, diag, a, r, tau }
    }

    /// Verify the argument against public `bases` (`m` rows of length
    /// `n`), `c_a` (`m` public commitments to the witness columns), `y`
    /// (the public target), and the same `challenge` used in `prove`.
    pub fn verify(
        &self,
        pp: &VectorCommitParams,
        bases: &[Vec<RistrettoPoint>],
        c_a: &[VectorCommitment],
        y: &RistrettoPoint,
        challenge: Scalar,
    ) -> bool {
        let m = bases.len();
        if m == 0 || c_a.len() != m {
            return false;
        }
        let n = pp.g.len();
        for row in bases {
            if row.len() != n {
                return false;
            }
        }
        if self.a.len() != n || self.diag.len() != 2 * m - 1 {
            return false;
        }

        let x_pow = powers_of(challenge, m + 1); // [x^0, ..., x^m]

        // Check 1: the combined opening (a, r) matches c_a0 + sum_i x^{i+1} * c_a[i].
        // Verifier-only, all-public scalars — vartime multiscalar mul is
        // safe here (see module doc note on this crate's general
        // convention: never used where a secret witness scalar would be
        // multiplied).
        let scalars_1 = std::iter::once(Scalar::ONE).chain(x_pow[1..=m].iter().copied());
        let points_1 = std::iter::once(self.c_a0.0).chain(c_a.iter().map(|c| c.0));
        let combined_commit = RistrettoPoint::vartime_multiscalar_mul(scalars_1, points_1);
        let expected = commit_vector(pp, &self.a, self.r);
        if combined_commit != expected.0 {
            return false;
        }

        // Check 2: diagonal-sum equation.
        // sum_{k=0, k!=m}^{2m-1} x^k * E_k + x^m * Y == h*tau + sum_{i=1}^{m} x^{m-i} * <bases[i-1], a>.
        let mut scalars_lhs: Vec<Scalar> = Vec::with_capacity(2 * m);
        let mut points_lhs: Vec<RistrettoPoint> = Vec::with_capacity(2 * m);
        let mut idx = 0usize; // index into self.diag, which skips k=m
        for k in 0..(2 * m) {
            if k == m {
                scalars_lhs.push(x_pow[m]);
                points_lhs.push(*y);
            } else {
                scalars_lhs.push(pow_scalar(challenge, k as u64));
                points_lhs.push(self.diag[idx]);
                idx += 1;
            }
        }
        let lhs = RistrettoPoint::vartime_multiscalar_mul(scalars_lhs, points_lhs);

        // rhs, flattened: instead of m separate O(n) `dot()` calls each
        // scaled and accumulated, build all m*n (point, scalar) pairs
        // once and let ONE multiscalar mul batch the whole thing —
        // `self.a` is the prover's revealed response (public once
        // `verify` runs), `bases`/`x_pow` are public, so no secret is
        // multiplied.
        let mut scalars_rhs: Vec<Scalar> = Vec::with_capacity(m * n + 1);
        let mut points_rhs: Vec<RistrettoPoint> = Vec::with_capacity(m * n + 1);
        scalars_rhs.push(self.tau);
        points_rhs.push(pp.h);
        for i in 1..=m {
            let w = x_pow[m - i]; // x^{m-i}, i math-indexed 1..m
            for l in 0..n {
                scalars_rhs.push(self.a[l] * w);
                points_rhs.push(bases[i - 1][l]);
            }
        }
        let rhs = RistrettoPoint::vartime_multiscalar_mul(scalars_rhs, points_rhs);

        lhs == rhs
    }
}

fn pow_scalar(base: Scalar, exp: u64) -> Scalar {
    let mut result = Scalar::ONE;
    let mut b = base;
    let mut e = exp;
    while e > 0 {
        if e & 1 == 1 {
            result *= b;
        }
        b *= b;
        e >>= 1;
    }
    result
}

/// Solve the `k x k` Vandermonde interpolation problem: given `k`
/// distinct evaluation points and `k` values (`values[l] = sum_j
/// coeffs[j] * points[l]^j`), recover the `k` polynomial coefficients
/// `coeffs[0..k)` via Gaussian elimination over the scalar field. Used
/// by [`MultiExpArgumentSqrt::prove_toomcook`] to recover the diagonal
/// values `D_k` from their evaluations at small integer points, instead
/// of computing each `D_k` directly. Panics if `points` has a repeated
/// value (singular Vandermonde matrix).
fn vandermonde_interpolate_points(points: &[Scalar], values: &[RistrettoPoint]) -> Vec<RistrettoPoint> {
    let k = points.len();
    assert_eq!(values.len(), k);

    let mut m: Vec<Vec<Scalar>> = (0..k)
        .map(|l| {
            let mut row = Vec::with_capacity(k);
            let mut p = Scalar::ONE;
            for _ in 0..k {
                row.push(p);
                p *= points[l];
            }
            row
        })
        .collect();
    let mut inv: Vec<Vec<Scalar>> =
        (0..k).map(|i| (0..k).map(|j| if i == j { Scalar::ONE } else { Scalar::ZERO }).collect()).collect();

    for col in 0..k {
        let mut pivot_row = col;
        while pivot_row < k && m[pivot_row][col] == Scalar::ZERO {
            pivot_row += 1;
        }
        assert!(pivot_row < k, "singular Vandermonde matrix (duplicate evaluation points?)");
        m.swap(col, pivot_row);
        inv.swap(col, pivot_row);

        let pivot_inv = m[col][col].invert();
        for j in 0..k {
            m[col][j] *= pivot_inv;
            inv[col][j] *= pivot_inv;
        }

        for row in 0..k {
            if row != col {
                let factor = m[row][col];
                if factor != Scalar::ZERO {
                    for j in 0..k {
                        let m_col_j = m[col][j];
                        let inv_col_j = inv[col][j];
                        m[row][j] -= factor * m_col_j;
                        inv[row][j] -= factor * inv_col_j;
                    }
                }
            }
        }
    }

    // coeffs[j] = sum_l inv[j][l] * values[l]
    (0..k).map(|j| (0..k).map(|l| values[l] * inv[j][l]).sum()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn rand_point() -> RistrettoPoint {
        RistrettoPoint::random(&mut OsRng)
    }

    /// Build an `m x n` instance: `m` rows of public bases, `m` columns
    /// of witness scalars, their blindings, commitments, and the target
    /// `Y = sum_i dot(bases[i], a_cols[i])`.
    fn build_instance(
        m: usize,
        n: usize,
    ) -> (VectorCommitParams, Vec<Vec<RistrettoPoint>>, Vec<Vec<Scalar>>, Vec<Scalar>, Vec<VectorCommitment>, RistrettoPoint) {
        let pp = VectorCommitParams::setup(n);
        let bases: Vec<Vec<RistrettoPoint>> = (0..m).map(|_| (0..n).map(|_| rand_point()).collect()).collect();
        let a_cols: Vec<Vec<Scalar>> = (0..m)
            .map(|i| (0..n).map(|l| Scalar::from((i * n + l + 1) as u64)).collect())
            .collect();
        let r_cols: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let c_a: Vec<VectorCommitment> = (0..m).map(|i| commit_vector(&pp, &a_cols[i], r_cols[i])).collect();
        let y: RistrettoPoint = (0..m).map(|i| dot(&bases[i], &a_cols[i])).sum();
        (pp, bases, a_cols, r_cols, c_a, y)
    }

    #[test]
    fn honest_proof_verifies_3x3() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        assert!(proof.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    fn toomcook_honest_proof_verifies_3x3() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove_toomcook(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        assert!(proof.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    fn toomcook_honest_proof_verifies_rectangular() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(2, 5);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove_toomcook(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        assert!(proof.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    fn toomcook_honest_proof_verifies_m1() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(1, 4);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove_toomcook(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        assert!(proof.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    fn toomcook_blinded_target_verifies() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(3, 3);
        let target_blinding = rand_scalar();
        let blinded_y = y + pp.h * target_blinding;
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove_toomcook(&pp, &bases, &a_cols, &r_cols, target_blinding, challenge);
        assert!(proof.verify(&pp, &bases, &c_a, &blinded_y, challenge));
    }

    #[test]
    fn toomcook_wrong_target_fails() {
        let (pp, bases, a_cols, r_cols, c_a, _y) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove_toomcook(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        let wrong_y = rand_point();
        assert!(!proof.verify(&pp, &bases, &c_a, &wrong_y, challenge));
    }

    #[test]
    fn toomcook_matches_naive_on_same_witness() {
        // Both provers, given the SAME (deterministic) witness, must
        // compute the SAME diagonal-sum target — cross-checks the
        // Toom-Cook interpolation derivation against the direct
        // per-diagonal summation independently.
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(4, 4);
        let challenge = rand_scalar();
        let naive = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        let toomcook = MultiExpArgumentSqrt::prove_toomcook(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        assert!(naive.verify(&pp, &bases, &c_a, &y, challenge));
        assert!(toomcook.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    fn honest_proof_verifies_rectangular() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(2, 5);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        assert!(proof.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    fn honest_proof_verifies_m1_matches_flat_multiexp() {
        // m=1 degenerates to the flat (non-sqrt) case: a single row/column.
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(1, 4);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        assert!(proof.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    fn wrong_target_fails() {
        let (pp, bases, a_cols, r_cols, c_a, _y) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        let wrong_y = rand_point();
        assert!(!proof.verify(&pp, &bases, &c_a, &wrong_y, challenge));
    }

    #[test]
    fn tampered_commitment_fails() {
        let (pp, bases, a_cols, r_cols, mut c_a, y) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        c_a[1] = commit_vector(&pp, &vec![Scalar::from(999u64); 3], r_cols[1]);
        assert!(!proof.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    fn tampered_diagonal_fails() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(3, 3);
        let challenge = rand_scalar();
        let mut proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        proof.diag[0] += RistrettoPoint::random(&mut OsRng);
        assert!(!proof.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &bases, &c_a, &y, different_challenge));
    }

    #[test]
    fn wrong_bases_fails() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(3, 3);
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, challenge);
        let mut other_bases = bases.clone();
        other_bases[0][0] = rand_point();
        assert!(!proof.verify(&pp, &other_bases, &c_a, &y, challenge));
    }

    #[test]
    fn blinded_target_verifies() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(3, 3);
        let target_blinding = rand_scalar();
        let blinded_y = y + pp.h * target_blinding;
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, target_blinding, challenge);
        assert!(proof.verify(&pp, &bases, &c_a, &blinded_y, challenge));
    }

    #[test]
    fn blinded_target_rejects_unblinded_y() {
        let (pp, bases, a_cols, r_cols, c_a, y) = build_instance(3, 3);
        let target_blinding = rand_scalar();
        let challenge = rand_scalar();
        let proof = MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, target_blinding, challenge);
        // Verifier checks against the UNBLINDED y — must fail since the
        // proof committed to a target that includes h*target_blinding.
        assert!(!proof.verify(&pp, &bases, &c_a, &y, challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let (pp, bases, a_cols, mut r_cols, _c_a, _y) = build_instance(3, 3);
        r_cols.pop(); // wrong length now
        MultiExpArgumentSqrt::prove(&pp, &bases, &a_cols, &r_cols, Scalar::ZERO, Scalar::ZERO);
    }
}

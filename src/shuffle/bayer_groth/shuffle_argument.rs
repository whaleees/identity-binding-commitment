//! Shuffle Argument (Fase 6) — permutation-binding core **plus**
//! consistency with real baseline/output commitments ("Bagian 2"), now
//! row-decomposed into an `m x n` grid (`N` padded up to `M=m*n`) so
//! that the consistency check can use [`ShuffleConsistencyArgumentSqrt`]
//! (`O(sqrt(N))` instead of `O(N)` — see "Tahap 6" in
//! `papers/brief/complexity-analysis-notes.md`).
//!
//! Implements the Round 1-3 orchestration from Bayer-Groth 2012, Section 3:
//! 1. Prove the same secret permutation `π` was used to build both a
//!    commitment to `π(1)..π(N)` and a commitment to `x^π(1)..x^π(N)`
//!    (`x` a verifier challenge), via the Schwartz-Zippel technique —
//!    `d_i = y·π(i) + x^π(i)` for challenge `y`, and
//!    `∏(d_i - z) = ∏(y·i + x^i - z)` for challenge `z` (two degree-N
//!    polynomials in `z` identical iff the roots on the left are a
//!    permutation of the roots on the right). Delegates to
//!    [`ProductArgument`].
//! 2. Tie that permutation to real baseline commitments `C_1..C_N` and
//!    their shuffled+re-randomized output `C'_1..C'_N`, via
//!    [`ShuffleConsistencyArgumentSqrt`] — the Pedersen-only translation
//!    of Bayer-Groth's multi-exponentiation check (`Epk`-based
//!    re-encryption replaced by `h`-blinded re-randomization, since this
//!    project has no ElGamal module). Without this half, `ShuffleArgument`
//!    would only prove `c_a`/`c_b` are internally consistent with each
//!    other — never that they relate to any real data. See
//!    `papers/brief/shuffle-argument-roadmap.md` for the derivation.
//!
//! **Padding**: `N` (`permutation.len()`) is padded up to `M = m*n`
//! (`choose_grid(N)`) with an *identity* sub-permutation on the extra
//! `M-N` positions (`π(i)=i`, `rho_i=0`, `c[i]=c_prime[i]=identity`).
//! This is provably sound with no extra machinery: the padding factors
//! `y*(i+1)+x^{i+1}-z` are identical on both sides of the Schwartz-Zippel
//! product check (LHS from `d`, RHS from `public_target`), so they
//! cancel and the check reduces exactly to the original `N`-sized
//! statement; the padding terms contribute the identity element (`0` in
//! additive notation) to every sum used by `ShuffleConsistencyArgumentSqrt`
//! (`c[i]*anything = identity`), so `L` and `rho_prime` are unaffected.
//!
//! Interactive for now: `prove`/`verify` take `x`, `y`, `z` (the
//! Schwartz-Zippel challenges), `link_challenge` (forwarded to
//! `ProductArgument`'s coordinate-link batching), `gate_batch_challenge`/
//! `gate_round_challenges` (forwarded to `ProductArgument`'s gate-chain
//! compression), and a separate `challenge` (for every inner Sigma
//! protocol's own challenge, reused across `ProductArgument` and
//! `ShuffleConsistencyArgumentSqrt` as a standard AND composition) as
//! explicit parameters, rather than deriving them via Fiat-Shamir.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, VartimeMultiscalarMul};

use crate::scalar_ops::powers_of;
#[cfg(test)]
use crate::shuffle::bayer_groth::product_argument::gate_round_count;
use crate::shuffle::bayer_groth::product_argument::ProductArgument;
use crate::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use crate::shuffle::bayer_groth::shuffle_consistency_argument_sqrt::ShuffleConsistencyArgumentSqrt;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

/// Pick `(m, n)` with `m*n >= len` and `m,n` as close to `sqrt(len)` as
/// possible (`m = ceil(sqrt(len))`, `n = ceil(len/m)`), for `len > 0`.
pub fn choose_grid(len: usize) -> (usize, usize) {
    assert!(len > 0, "len must be positive");
    let m = (len as f64).sqrt().ceil() as usize;
    let m = m.max(1);
    let n = len.div_ceil(m);
    (m, n)
}

/// Reshape a length-`m*n` flat array into `m` rows of `n` each. Panics
/// if `flat.len() != m*n`.
pub(crate) fn reshape<T: Clone>(flat: &[T], m: usize, n: usize) -> Vec<Vec<T>> {
    assert_eq!(flat.len(), m * n, "flat length must equal m*n");
    (0..m).map(|i| flat[i * n..(i + 1) * n].to_vec()).collect()
}

#[derive(Clone, Debug)]
pub struct ShuffleArgument {
    /// `m` row commitments to `a_i = π(i) + 1` (values `1..=M`, permuted,
    /// `M = m*n >= N` after identity padding).
    pub c_a_rows: Vec<VectorCommitment>,
    /// `m` row commitments to `b_i = x^{π(i)+1}`.
    pub c_b_rows: Vec<VectorCommitment>,
    /// Proves `∏(d_i - z) = ∏(y·i + x^i - z)` for `d = y·a + b`.
    pub product_proof: ProductArgument,
    /// Proves `c_b_rows`' permutation is consistent with the real
    /// baseline `C_1..C_N` and shuffled output `C'_1..C'_N`.
    pub consistency_proof: ShuffleConsistencyArgumentSqrt,
}

impl ShuffleArgument {
    /// Wire size in bytes: `c_a_rows` + `c_b_rows` (32 bytes each) + both
    /// inner arguments' sizes.
    pub fn size_bytes(&self) -> usize {
        (self.c_a_rows.len() + self.c_b_rows.len()) * 32
            + self.product_proof.size_bytes()
            + self.consistency_proof.size_bytes()
    }
}

/// Compute `∏_{i=1}^n (y*i + x^i - z)`, the public target both prover and
/// verifier can compute independently (`x`, `y`, `z` are all public
/// challenges, `i` ranges over the un-permuted indices).
pub(crate) fn public_target(x: Scalar, y: Scalar, z: Scalar, n: usize) -> Scalar {
    let x_powers = powers_of(x, n + 1); // [x^0, x^1, ..., x^n]
    let mut target = Scalar::ONE;
    for i in 1..=n {
        let term = y * Scalar::from(i as u64) + x_powers[i] - z;
        target *= term;
    }
    target
}

/// Compute `L = sum_i c[i] * x^i` (`i = 1..=n`), the public target for
/// `ShuffleConsistencyArgumentSqrt`. Padding entries (`identity` point)
/// contribute nothing regardless of length, so this can be computed
/// over either the padded or unpadded `c` with the same result.
pub(crate) fn compute_l(c: &[RistrettoPoint], x: Scalar) -> RistrettoPoint {
    let x_powers = powers_of(x, c.len() + 1); // [x^0, x^1, ..., x^n]
    // Verifier-only, all-public inputs (c is the public baseline, x is a
    // public challenge) — vartime multiscalar mul (Pippenger) is safe
    // here since there is no secret to leak via timing.
    RistrettoPoint::vartime_multiscalar_mul(x_powers[1..].iter().copied(), c.iter().copied())
}

/// Pad `permutation` (bijection of `0..n_total`) to a bijection of
/// `0..m*n` via the identity map on the extra positions, and pad `c`/
/// `c_prime` to the same length with the identity point.
pub(crate) fn pad_instance(
    permutation: &[usize],
    c: &[RistrettoPoint],
    c_prime: &[RistrettoPoint],
    big_n: usize,
) -> (Vec<usize>, Vec<RistrettoPoint>, Vec<RistrettoPoint>) {
    let n_total = permutation.len();
    let mut padded_perm = permutation.to_vec();
    let mut padded_c = c.to_vec();
    let mut padded_c_prime = c_prime.to_vec();
    for i in n_total..big_n {
        padded_perm.push(i);
        padded_c.push(RistrettoPoint::identity());
        padded_c_prime.push(RistrettoPoint::identity());
    }
    (padded_perm, padded_c, padded_c_prime)
}

impl ShuffleArgument {
    /// Prove that `permutation` (a bijection of `0..n`) is the same
    /// permutation underlying both `c_a_rows` and `c_b_rows`, **and**
    /// that `c_prime` is a valid re-randomized shuffle of `c` under that
    /// same permutation (`c_prime[i] = c[permutation[i]] + pp.h *
    /// rho[i]` for some per-element `rho`, with `rho_prime = -sum_i
    /// rho[i]*b[i]` where `b[i] = x^{permutation[i]+1}`).
    ///
    /// `pp_row` must have `n = choose_grid(permutation.len()).1`
    /// generators. `r_a_rows`/`s_b_rows` must have length `m =
    /// choose_grid(permutation.len()).0`. Panics if `c.len()` /
    /// `c_prime.len()` don't match `permutation.len()`, or if
    /// `pp_row`/`r_a_rows`/`s_b_rows` don't match the expected grid.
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
        link_challenge: Scalar,
        gate_batch_challenge: Scalar,
        gate_round_challenges: &[Scalar],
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
        let product_proof = ProductArgument::prove(
            pp_row, scalar_pp, &d_rows, &t_rows, target, link_challenge, gate_batch_challenge, gate_round_challenges,
            challenge,
        );

        let consistency_proof =
            ShuffleConsistencyArgumentSqrt::prove(pp_row, &c_prime_rows, &b_rows, s_b_rows, rho_prime, challenge);

        ShuffleArgument { c_a_rows, c_b_rows, product_proof, consistency_proof }
    }

    /// Identical to [`Self::prove`] (same statement, witness, and output
    /// type — verified by the exact same [`Self::verify`]) except the
    /// consistency sub-argument is built with
    /// [`ShuffleConsistencyArgumentSqrt::prove_toomcook`] instead of
    /// [`ShuffleConsistencyArgumentSqrt::prove`]. See
    /// `MultiExpArgumentSqrt::prove_toomcook`'s doc comment: this gives
    /// no measured speedup with `curve25519-dalek`, kept for comparison
    /// (`examples/shuffle/bayer_groth_decomposition_toomcook/`). Same
    /// panics as `Self::prove`.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_toomcook(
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
        link_challenge: Scalar,
        gate_batch_challenge: Scalar,
        gate_round_challenges: &[Scalar],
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
        let x_powers = powers_of(x, big_n + 1);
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
        let product_proof = ProductArgument::prove(
            pp_row, scalar_pp, &d_rows, &t_rows, target, link_challenge, gate_batch_challenge, gate_round_challenges,
            challenge,
        );

        let consistency_proof = ShuffleConsistencyArgumentSqrt::prove_toomcook(
            pp_row, &c_prime_rows, &b_rows, s_b_rows, rho_prime, challenge,
        );

        ShuffleArgument { c_a_rows, c_b_rows, product_proof, consistency_proof }
    }

    /// Verify the argument against public `c`, `c_prime`, challenges
    /// `x`, `y`, `z`, `link_challenge`, and the same
    /// `gate_batch_challenge`/`gate_round_challenges`/`challenge` used
    /// in `prove`. Accepts only if **both** the permutation-binding
    /// check (`product_proof`) and the baseline/output consistency
    /// check (`consistency_proof`) pass.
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
        link_challenge: Scalar,
        gate_batch_challenge: Scalar,
        gate_round_challenges: &[Scalar],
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
            pp_row, scalar_pp, &c_dz_rows, target, link_challenge, gate_batch_challenge, gate_round_challenges,
            challenge,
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

    fn rand_rounds(big_n: usize) -> Vec<Scalar> {
        (0..gate_round_count(big_n)).map(|_| rand_scalar()).collect()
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
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = rand_rounds(choose_grid(4).0 * choose_grid(4).1);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgument::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, &rounds, challenge,
        );
        assert!(proof.verify(&pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn toomcook_honest_proof_verifies() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = rand_rounds(choose_grid(4).0 * choose_grid(4).1);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgument::prove_toomcook(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, &rounds, challenge,
        );
        assert!(proof.verify(&pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn identity_permutation_verifies() {
        let permutation = [0usize, 1, 2, 3, 4];
        let (pp, scalar_pp, m, _n) = setup(5);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let (mg, ng) = choose_grid(5);
        let rounds = rand_rounds(mg * ng);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgument::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, &rounds, challenge,
        );
        assert!(proof.verify(&pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn non_square_n_verifies() {
        // N=5 doesn't factor as a perfect square: choose_grid pads it.
        let permutation = [4usize, 2, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(5);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let (mg, ng) = choose_grid(5);
        let rounds = rand_rounds(mg * ng);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgument::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, &rounds, challenge,
        );
        assert!(proof.verify(&pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn wrong_shuffle_output_fails() {
        // Permutation-binding half is honest, but c_prime is NOT a valid
        // re-randomized shuffle of c — consistency_proof must catch this.
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = rand_rounds(choose_grid(4).0 * choose_grid(4).1);
        let (c, mut c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);
        c_prime[0] += RistrettoPoint::random(&mut OsRng); // corrupt output

        let proof = ShuffleArgument::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, &rounds, challenge,
        );
        assert!(!proof.verify(&pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn wrong_challenge_x_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = rand_rounds(choose_grid(4).0 * choose_grid(4).1);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgument::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, &rounds, challenge,
        );

        let different_x = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c, &c_prime, different_x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn wrong_inner_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = rand_rounds(choose_grid(4).0 * choose_grid(4).1);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgument::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, &rounds, challenge,
        );

        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, different_challenge));
    }

    #[test]
    fn wrong_link_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = rand_rounds(choose_grid(4).0 * choose_grid(4).1);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgument::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, &rounds, challenge,
        );

        let different_link_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c, &c_prime, x, y, z, different_link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn wrong_gate_batch_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, m, _n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = rand_rounds(choose_grid(4).0 * choose_grid(4).1);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgument::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
            gate_batch_challenge, &rounds, challenge,
        );

        let different_gate_batch_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, different_gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn mismatched_permutations_between_a_and_b_fails() {
        // Cheat: commit a genuine permutation for `a`, but build `b`
        // using a DIFFERENT permutation. The Schwartz-Zippel check must
        // catch this.
        let perm_a = [2usize, 0, 3, 1];
        let perm_b = [1usize, 2, 0, 3]; // different permutation
        let (pp, scalar_pp, m, n) = setup(4);
        let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let (x, y, z, link_challenge, gate_batch_challenge, challenge) =
            (rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = rand_rounds(m * n);

        let big_n = m * n;
        let a: Vec<Scalar> = perm_a.iter().map(|&pi| Scalar::from((pi + 1) as u64)).collect();
        let a_rows = reshape(&a, m, n);
        let c_a_rows: Vec<VectorCommitment> = (0..m).map(|i| commit_vector(&pp, &a_rows[i], r_a_rows[i])).collect();

        let x_powers = powers_of(x, big_n + 1);
        let b: Vec<Scalar> = perm_b.iter().map(|&pi| x_powers[pi + 1]).collect();
        let b_rows = reshape(&b, m, n);
        let c_b_rows: Vec<VectorCommitment> = (0..m).map(|i| commit_vector(&pp, &b_rows[i], s_b_rows[i])).collect();

        let d_minus_z: Vec<Scalar> = a.iter().zip(b.iter()).map(|(ai, bi)| y * ai + bi - z).collect();
        let d_rows = reshape(&d_minus_z, m, n);
        let t_rows: Vec<Scalar> = (0..m).map(|i| y * r_a_rows[i] + s_b_rows[i]).collect();
        let target = public_target(x, y, z, big_n);
        let product_proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &t_rows, target, link_challenge, gate_batch_challenge, &rounds, challenge,
        );

        let (c, c_prime, rho_prime) = build_shuffle(&perm_b, pp.h, x);
        let c_prime_rows = reshape(&c_prime, m, n);
        let consistency_proof =
            ShuffleConsistencyArgumentSqrt::prove(&pp, &c_prime_rows, &b_rows, &s_b_rows, rho_prime, challenge);

        let proof = ShuffleArgument { c_a_rows, c_b_rows, product_proof, consistency_proof };
        assert!(!proof.verify(&pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge));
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
        let rounds = rand_rounds(4);
        ShuffleArgument::prove(
            &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rand_scalar(), rand_scalar(),
            rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), &rounds, rand_scalar(),
        );
    }
}

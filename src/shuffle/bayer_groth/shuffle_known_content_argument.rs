//! "Pure paper" comparison baseline: direct transcription of Groth 2010
//! ("A Verifiable Secret Shuffle of Homomorphic Encryptions", J.
//! Cryptology 23(4), `papers/shuffle/Groth2010_JournalShuffle.pdf`),
//! Section 3, "SHVZK Argument for Shuffle of Known Contents" (Figure 1)
//! — the reference `[14]` inside Bayer-Groth 2012's Product Argument
//! sketch (Section 5) that was missing for most of this project. The
//! user supplied the paper directly; formulas below were transcribed
//! from a screenshot of Figure 1 (not OCR — `pdftotext` mangled the
//! math notation badly enough that a text-only transcription was judged
//! too risky to trust without visual confirmation).
//!
//! Proves knowledge of a permutation `pi` and randomizer `r` such that
//! `c = commit_vector(pp, (m[pi(1)], ..., m[pi(n)]); r)` for PUBLIC
//! messages `m_1..m_n` — exactly the sub-problem
//! [`crate::shuffle::bayer_groth::product_argument::ProductArgument`] +
//! [`crate::shuffle::bayer_groth::coordinate_link_argument::CoordinateLinkArgument`]
//! solve together for `ShuffleArgument`'s `c_a` (commitment to
//! `pi(1)+1, ..., pi(n)+1`), but via a completely different, SELF-CONTAINED
//! technique (Neff's polynomial-identity idea + a telescoping recursion
//! `F_1..F_n`, not coordinate-extraction + a multiplication-gate chain).
//! Unlike our `coordinate_link_argument.rs` (explicitly ad-hoc — see its
//! doc comment), this file needs NO bridge at all: `c` is already a
//! direct commitment to the witness, exactly matching what the paper
//! assumes, so this is a genuine, non-adapted transcription (this
//! section of the paper doesn't even involve ElGamal/encryption — it's
//! pure commitment-only math, so no Pedersen-adaptation was needed
//! either).
//!
//! Kept SEPARATE from `product_argument.rs`/`coordinate_link_argument.rs`
//! deliberately, for side-by-side comparison (see
//! `papers/brief/complexity-analysis-notes.md`) rather than as a
//! replacement — the two constructions are not wired together anywhere.
//!
//! Interactive for now: `prove`/`verify` take `x` (the evaluation-point
//! challenge) and `challenge` (`e` in the paper) as explicit parameters.

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

#[derive(Clone, Debug)]
pub struct ShuffleKnownContentArgument {
    pub c_d: VectorCommitment,
    pub c_delta: VectorCommitment,
    pub c_a: VectorCommitment,
    pub f: Vec<Scalar>,
    pub z: Scalar,
    pub f_delta: Vec<Scalar>,
    pub z_delta: Scalar,
}

/// Commit to `v` (length `pp.g.len() - 1`) using only `pp`'s first `n-1`
/// generators — used for the `n-1`-dimensional `c_delta`/`c_a`.
fn commit_vector_nm1(pp: &VectorCommitParams, v: &[Scalar], r: Scalar) -> VectorCommitment {
    let n = pp.g.len();
    assert_eq!(v.len(), n - 1, "v length must be pp.g.len() - 1");
    let mut acc = pp.h * r;
    for (vi, gi) in v.iter().zip(pp.g[..n - 1].iter()) {
        acc += gi * vi;
    }
    VectorCommitment(acc)
}

impl ShuffleKnownContentArgument {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 * 3 + self.f.len() * 32 + 32 + self.f_delta.len() * 32 + 32
    }

    /// Prove that `permutation` (bijection of `0..n`) and `r` satisfy
    /// `c = commit_vector(pp, mu, r)` where `mu[i] = m[permutation[i]]`,
    /// for public `m` (length `n = pp.g.len()`). Panics if
    /// `permutation.len() != n`, `m.len() != n`, or `n < 2`.
    pub fn prove(
        pp: &VectorCommitParams,
        permutation: &[usize],
        m: &[Scalar],
        r: Scalar,
        x: Scalar,
        challenge: Scalar,
    ) -> Self {
        let n = pp.g.len();
        assert!(n >= 2, "n must be at least 2");
        assert_eq!(permutation.len(), n, "permutation length must match pp.g length");
        assert_eq!(m.len(), n, "m length must match pp.g length");

        let mu: Vec<Scalar> = permutation.iter().map(|&pi| m[pi]).collect();

        let d: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let r_d = Scalar::random(&mut OsRng);
        let r_delta = Scalar::random(&mut OsRng);
        let r_a = Scalar::random(&mut OsRng);

        // Delta[0] = d[0]; Delta[1..n-2] random; Delta[n-1] = 0.
        let mut delta = vec![Scalar::ZERO; n];
        delta[0] = d[0];
        for item in delta.iter_mut().take(n - 1).skip(1) {
            *item = Scalar::random(&mut OsRng);
        }
        // delta[n-1] stays ZERO.

        // a[i] = product_{j=0}^{i} (mu[j] - x), for i = 0..n-1.
        let mut a = Vec::with_capacity(n);
        let mut running = Scalar::ONE;
        for &mu_j in mu.iter() {
            running *= mu_j - x;
            a.push(running);
        }

        let c_d = commit_vector(pp, &d, r_d);

        let delta_vec: Vec<Scalar> = (0..n - 1).map(|i| -delta[i] * d[i + 1]).collect();
        let c_delta = commit_vector_nm1(pp, &delta_vec, r_delta);

        let a_vec: Vec<Scalar> = (0..n - 1)
            .map(|i| delta[i + 1] - (mu[i + 1] - x) * delta[i] - a[i] * d[i + 1])
            .collect();
        let c_a = commit_vector_nm1(pp, &a_vec, r_a);

        let f: Vec<Scalar> = (0..n).map(|i| challenge * mu[i] + d[i]).collect();
        let z = challenge * r + r_d;

        let f_delta: Vec<Scalar> = (0..n - 1).map(|i| challenge * a_vec[i] - delta[i] * d[i + 1]).collect();
        let z_delta = challenge * r_a + r_delta;

        ShuffleKnownContentArgument { c_d, c_delta, c_a, f, z, f_delta, z_delta }
    }

    /// Verify the argument against public `c` (commitment to the
    /// permuted messages), `m` (public messages), `x`, and the same
    /// `challenge` used in `prove`.
    pub fn verify(&self, pp: &VectorCommitParams, c: &VectorCommitment, m: &[Scalar], x: Scalar, challenge: Scalar) -> bool {
        let n = pp.g.len();
        if n < 2 || m.len() != n || self.f.len() != n || self.f_delta.len() != n - 1 {
            return false;
        }

        let lhs1 = c.0 * challenge + self.c_d.0;
        let rhs1 = commit_vector(pp, &self.f, self.z);
        if lhs1 != rhs1.0 {
            return false;
        }

        let lhs2 = self.c_a.0 * challenge + self.c_delta.0;
        let rhs2 = commit_vector_nm1(pp, &self.f_delta, self.z_delta);
        if lhs2 != rhs2.0 {
            return false;
        }

        let e_inv = challenge.invert();
        let mut f_big = self.f[0] - challenge * x;
        for i in 0..n - 1 {
            f_big = (f_big * (self.f[i + 1] - challenge * x) + self.f_delta[i]) * e_inv;
        }

        let mut target = challenge;
        for &mi in m.iter() {
            target *= mi - x;
        }

        f_big == target
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn setup(n: usize) -> VectorCommitParams {
        VectorCommitParams::setup(n)
    }

    fn random_permutation(n: usize) -> Vec<usize> {
        use rand_core::RngCore;
        let mut perm: Vec<usize> = (0..n).collect();
        let mut rng = OsRng;
        for i in (1..n).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            perm.swap(i, j);
        }
        perm
    }

    #[test]
    fn honest_proof_verifies_small() {
        let n = 4;
        let pp = setup(n);
        let m: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
        let permutation = [2usize, 0, 3, 1];
        let mu: Vec<Scalar> = permutation.iter().map(|&pi| m[pi]).collect();
        let r = rand_scalar();
        let c = commit_vector(&pp, &mu, r);

        let (x, challenge) = (rand_scalar(), rand_scalar());
        let proof = ShuffleKnownContentArgument::prove(&pp, &permutation, &m, r, x, challenge);
        assert!(proof.verify(&pp, &c, &m, x, challenge));
    }

    #[test]
    fn honest_proof_verifies_identity_permutation() {
        let n = 5;
        let pp = setup(n);
        let m: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
        let permutation: Vec<usize> = (0..n).collect();
        let mu: Vec<Scalar> = permutation.iter().map(|&pi| m[pi]).collect();
        let r = rand_scalar();
        let c = commit_vector(&pp, &mu, r);

        let (x, challenge) = (rand_scalar(), rand_scalar());
        let proof = ShuffleKnownContentArgument::prove(&pp, &permutation, &m, r, x, challenge);
        assert!(proof.verify(&pp, &c, &m, x, challenge));
    }

    #[test]
    fn honest_proof_verifies_larger_random_permutation() {
        let n = 12;
        let pp = setup(n);
        let m: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
        let permutation = random_permutation(n);
        let mu: Vec<Scalar> = permutation.iter().map(|&pi| m[pi]).collect();
        let r = rand_scalar();
        let c = commit_vector(&pp, &mu, r);

        let (x, challenge) = (rand_scalar(), rand_scalar());
        let proof = ShuffleKnownContentArgument::prove(&pp, &permutation, &m, r, x, challenge);
        assert!(proof.verify(&pp, &c, &m, x, challenge));
    }

    #[test]
    fn not_a_permutation_fails() {
        // c commits to values that are NOT a permutation of m (a repeat
        // instead of the missing value) — must be rejected.
        let n = 4;
        let pp = setup(n);
        let m: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
        let permutation = [2usize, 0, 3, 1];
        let mut mu: Vec<Scalar> = permutation.iter().map(|&pi| m[pi]).collect();
        mu[0] = mu[1]; // corrupt: duplicate a value instead of a genuine permutation
        let r = rand_scalar();
        let c = commit_vector(&pp, &mu, r);

        let (x, challenge) = (rand_scalar(), rand_scalar());
        // Prover follows the honest algorithm structurally, but its
        // internal `mu` (from `permutation`) no longer matches what `c`
        // actually opens to (`c` was built from the corrupted `mu`
        // above), so the proof must fail verification.
        let proof = ShuffleKnownContentArgument::prove(&pp, &permutation, &m, r, x, challenge);
        assert!(!proof.verify(&pp, &c, &m, x, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let n = 4;
        let pp = setup(n);
        let m: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
        let permutation = [2usize, 0, 3, 1];
        let mu: Vec<Scalar> = permutation.iter().map(|&pi| m[pi]).collect();
        let r = rand_scalar();

        let (x, challenge) = (rand_scalar(), rand_scalar());
        let proof = ShuffleKnownContentArgument::prove(&pp, &permutation, &m, r, x, challenge);

        let other_c = commit_vector(&pp, &mu, rand_scalar()); // different randomness -> different commitment
        assert!(!proof.verify(&pp, &other_c, &m, x, challenge));
    }

    #[test]
    fn tampered_response_fails() {
        let n = 4;
        let pp = setup(n);
        let m: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
        let permutation = [2usize, 0, 3, 1];
        let mu: Vec<Scalar> = permutation.iter().map(|&pi| m[pi]).collect();
        let r = rand_scalar();
        let c = commit_vector(&pp, &mu, r);

        let (x, challenge) = (rand_scalar(), rand_scalar());
        let mut proof = ShuffleKnownContentArgument::prove(&pp, &permutation, &m, r, x, challenge);
        proof.f[0] += Scalar::ONE;
        assert!(!proof.verify(&pp, &c, &m, x, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let n = 4;
        let pp = setup(n);
        let m: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
        let permutation = [2usize, 0, 3, 1];
        let mu: Vec<Scalar> = permutation.iter().map(|&pi| m[pi]).collect();
        let r = rand_scalar();
        let c = commit_vector(&pp, &mu, r);

        let (x, challenge) = (rand_scalar(), rand_scalar());
        let proof = ShuffleKnownContentArgument::prove(&pp, &permutation, &m, r, x, challenge);

        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &c, &m, x, different_challenge));
    }

    #[test]
    fn wrong_x_at_verify_fails() {
        let n = 4;
        let pp = setup(n);
        let m: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
        let permutation = [2usize, 0, 3, 1];
        let mu: Vec<Scalar> = permutation.iter().map(|&pi| m[pi]).collect();
        let r = rand_scalar();
        let c = commit_vector(&pp, &mu, r);

        let (x, challenge) = (rand_scalar(), rand_scalar());
        let proof = ShuffleKnownContentArgument::prove(&pp, &permutation, &m, r, x, challenge);

        let different_x = rand_scalar();
        assert!(!proof.verify(&pp, &c, &m, different_x, challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let n = 4;
        let pp = setup(n);
        let m: Vec<Scalar> = (1..=3u64).map(Scalar::from).collect(); // wrong length
        let permutation = [2usize, 0, 3, 1];
        ShuffleKnownContentArgument::prove(&pp, &permutation, &m, rand_scalar(), rand_scalar(), rand_scalar());
    }
}

//! Product Argument (Fase 5): proves `d_1 * d_2 * ... * d_N = b` for a
//! vector `d` bound in `m` row commitments `c_d_rows` (an `m x n` grid,
//! `N = m*n`, matching [`crate::shuffle::bayer_groth::shuffle_argument::ShuffleArgument`]'s
//! row-decomposed `c_a`/`c_b`), for public `b`, without revealing `d`.
//!
//! Bayer-Groth 2012 (Section 5) only *sketches* this argument and defers
//! the actual sub-protocols to two other papers we don't have (Groth
//! 2009's linear-algebra paper for the "B is true" step, Groth 2010's
//! shuffle paper for the "b is the product of B" step). This
//! implementation is built directly from what Groth 2009 DOES specify in
//! full (`papers/shuffle/Groth2009_LinearAlgebra_SublinearZK.pdf`,
//! Section 4.1's scalar multiplication gate, and Section 3.1's
//! equation-batching technique) plus a coordinate-extraction step of our
//! own design (see `coordinate_link_argument.rs`). See
//! `papers/brief/shuffle-argument-roadmap.md` for the full derivation.
//!
//! Strategy: extract every `d_i` into its own fresh scalar commitment
//! via `m` batched `CoordinateLinkArgument`s (one per row — Groth 2009
//! Section 3.1's randomized-equation-batching technique batches all `n`
//! coordinates *within* a row into one `O(n)` proof; the `m` row-proofs
//! are NOT further batched across rows in this version), then chain
//! `N-1` partial products `p_1=d_1, p_i=p_{i-1}*d_i` (flattened,
//! row-major order), and finally reveal the blinding of the last partial
//! product's commitment so the verifier can check it against the public
//! `b`.
//!
//! The `N-1` chain *equations* (`p_i = p_{i-1} * d_i`) are proved with
//! **one** [`SumProductArgument`] instead of `N-1` separate
//! `ScalarProductGate`s: Groth 2009 Section 3.1's equation-batching
//! technique combines the `N-1` equations `z_i = x_i * y_i` into a single
//! `combined_z = sum_i (w_i * x_i) * y_i` using Vandermonde weights `w`
//! from `gate_batch_challenge`, then `SumProductArgument` (Section 4.3)
//! proves that combined sum in `O(log N)` commitments instead of
//! `O(N)`. See "Tahap 5" in `papers/brief/complexity-analysis-notes.md`.
//!
//! The intermediate value commitments (`b_commits`, `partial_commits`)
//! remain `O(N)` regardless — proving a degree-`N` product via any
//! chain/tree of pairwise (degree-2) multiplications structurally needs
//! `N-1` intermediate value commitments, no matter how the *proofs* for
//! each pairwise step are compressed. The `m` `coord_links` are each
//! `O(n)` (`m*n=N` total, unbatched across rows in this version) — see
//! "Tahap 6" in `papers/brief/complexity-analysis-notes.md` for why this
//! row-decomposition exists at all (needed for
//! `ShuffleConsistencyArgumentSqrt`'s `O(sqrt(N))` win, not to shrink
//! this file's own complexity).
//!
//! Interactive for now: `prove`/`verify` take `link_challenge` (for the
//! per-row coordinate-link batching), `gate_batch_challenge` and
//! `gate_round_challenges` (for the chain-equation batching above), and
//! `challenge` (for every Sigma protocol's own challenge, reused across
//! all sub-arguments as a standard AND composition) as explicit
//! parameters.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use rand_core::OsRng;

use crate::scalar_ops::powers_of;
use crate::shuffle::bayer_groth::coordinate_link_argument::CoordinateLinkArgument;
use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use crate::shuffle::bayer_groth::sum_product_argument::SumProductArgument;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment};

/// Next power of two `>= n` (returns 1 for `n == 0`).
fn next_pow2(n: usize) -> usize {
    if n <= 1 { 1 } else { n.next_power_of_two() }
}

/// Number of `gate_round_challenges` a [`ProductArgument`] over `n_total`
/// (`= m*n`) total elements needs: `log2(next_pow2(n_total-1))`.
pub fn gate_round_count(n_total: usize) -> usize {
    let q_padded = next_pow2(n_total.saturating_sub(1));
    if q_padded <= 1 { 0 } else { q_padded.trailing_zeros() as usize }
}

#[derive(Clone, Debug)]
pub struct ProductArgument {
    /// `m` batched proofs (one per row) that every `b_commits[i]` opens
    /// to the matching coordinate of `d`.
    pub coord_links: Vec<CoordinateLinkArgument>,
    /// Fresh scalar commitments to each `d_i` (flattened, row-major,
    /// length `N = m*n`), extracted from `c_d_rows`.
    pub b_commits: Vec<ScalarCommitment>,
    /// Fresh scalar commitments to the partial products `p_2..p_N`
    /// (`p_1` is `b_commits[0]` itself, no separate commitment needed).
    pub partial_commits: Vec<ScalarCommitment>,
    /// One batched proof (Groth 2009 Sec. 3.1 + Sec. 4.3) for all `N-1`
    /// chain equations `p_i = p_{i-1} * d_i`, `O(log N)` size instead of
    /// `O(N)`. `None` when `N == 1` (no chain equations at all).
    pub gate_proof: Option<SumProductArgument>,
    /// Blinding of the last partial product's commitment, revealed so the
    /// verifier can check it opens to the public target `b`.
    pub tau_n: Scalar,
}

impl ProductArgument {
    /// Wire size in bytes of the whole argument (sum of every
    /// sub-argument's `size_bytes()`, plus the 32-byte `tau_n`).
    pub fn size_bytes(&self) -> usize {
        let coord_links: usize = self.coord_links.iter().map(|c| c.size_bytes()).sum();
        let b_commits = self.b_commits.len() * 32;
        let partial_commits = self.partial_commits.len() * 32;
        let gate_proof = self.gate_proof.as_ref().map_or(0, |g| g.size_bytes());
        coord_links + b_commits + partial_commits + gate_proof + 32
    }

    /// Prove that `d_1 * ... * d_N = b` for the vector opened by `m` row
    /// commitments `c_d_rows[i] = commit_vector(pp_row, d_rows[i],
    /// r_d_rows[i])` (`d` flattened row-major, `N = m*n`). Panics if
    /// `d_rows`, `r_d_rows` don't share length `m`, if any row doesn't
    /// have length `n = pp_row.g.len()`, or if `d_rows` is empty or all
    /// rows are empty.
    ///
    /// `b` itself is never read below — the partial-product chain is
    /// derived purely from `d`, and the caller is responsible for passing
    /// a `b` that actually equals `d`'s product (mirroring
    /// `ScalarProductGate::prove`'s `_z` parameter).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        d_rows: &[Vec<Scalar>],
        r_d_rows: &[Scalar],
        _b: Scalar,
        link_challenge: Scalar,
        gate_batch_challenge: Scalar,
        gate_round_challenges: &[Scalar],
        challenge: Scalar,
    ) -> Self {
        let m = d_rows.len();
        assert!(m > 0, "d_rows must be non-empty");
        assert_eq!(r_d_rows.len(), m, "r_d_rows length must match d_rows length (m)");
        let n = pp_row.g.len();
        for row in d_rows {
            assert_eq!(row.len(), n, "every d_rows row must have length n = pp_row.g.len()");
        }
        let d: Vec<Scalar> = d_rows.iter().flatten().copied().collect();
        let n_total = d.len();
        assert!(n_total > 0, "d must be non-empty");

        // Partial products p[0..n_total), p[0] = d[0], p[i] = p[i-1] * d[i].
        let mut p = Vec::with_capacity(n_total);
        p.push(d[0]);
        for i in 1..n_total {
            p.push(p[i - 1] * d[i]);
        }

        // Extract every d_i into a fresh scalar commitment, linked to
        // c_d_rows via m batched proofs (one per row, O(n) each).
        let rho: Vec<Scalar> = (0..n_total).map(|_| Scalar::random(&mut OsRng)).collect();
        let b_commits: Vec<ScalarCommitment> = (0..n_total)
            .map(|i| commit_scalar(scalar_pp, d[i], rho[i]))
            .collect();

        let mut coord_links = Vec::with_capacity(m);
        for i in 0..m {
            let row_rho = &rho[i * n..(i + 1) * n];
            coord_links.push(CoordinateLinkArgument::prove(
                pp_row, scalar_pp, &d_rows[i], r_d_rows[i], row_rho, link_challenge, challenge,
            ));
        }

        // Partial-product chain values. tau[0] aliases rho[0] since
        // p[0] == d[0] and its commitment is b_commits[0].
        let mut tau = Vec::with_capacity(n_total);
        tau.push(rho[0]);
        let mut partial_commits = Vec::with_capacity(n_total.saturating_sub(1));

        for i in 1..n_total {
            let tau_i = Scalar::random(&mut OsRng);
            partial_commits.push(commit_scalar(scalar_pp, p[i], tau_i));
            tau.push(tau_i);
        }

        // One batched proof for all n_total-1 chain equations p[i] =
        // p[i-1] * d[i] (Groth 2009 Sec. 3.1 batching into a Sec. 4.3
        // sum-product argument), instead of n_total-1 separate
        // ScalarProductGates.
        let q = n_total - 1; // number of chain equations
        let gate_proof = if q == 0 {
            None
        } else {
            let w = powers_of(gate_batch_challenge, q);
            let q_padded = next_pow2(q);

            let mut x_prime = Vec::with_capacity(q_padded);
            let mut r_prime = Vec::with_capacity(q_padded);
            let mut y_prime = Vec::with_capacity(q_padded);
            let mut s_prime = Vec::with_capacity(q_padded);
            let mut combined_z = Scalar::ZERO;
            let mut combined_t = Scalar::ZERO;
            for i in 0..q {
                x_prime.push(w[i] * p[i]);
                r_prime.push(w[i] * tau[i]);
                y_prime.push(d[i + 1]);
                s_prime.push(rho[i + 1]);
                combined_z += w[i] * p[i + 1];
                combined_t += w[i] * tau[i + 1];
            }
            for _ in q..q_padded {
                x_prime.push(Scalar::ZERO);
                r_prime.push(Scalar::ZERO);
                y_prime.push(Scalar::ZERO);
                s_prime.push(Scalar::ZERO);
            }

            Some(SumProductArgument::prove(
                scalar_pp, &x_prime, &r_prime, &y_prime, &s_prime, combined_z, combined_t,
                gate_round_challenges, challenge,
            ))
        };

        ProductArgument {
            coord_links,
            b_commits,
            partial_commits,
            gate_proof,
            tau_n: tau[n_total - 1],
        }
    }

    /// Verify the argument against public `c_d_rows` (`m` row
    /// commitments, `n = pp_row.g.len()` each), `b`, and the same
    /// `link_challenge`/`gate_batch_challenge`/`gate_round_challenges`/
    /// `challenge` used in `prove`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        pp_row: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        c_d_rows: &[VectorCommitment],
        b: Scalar,
        link_challenge: Scalar,
        gate_batch_challenge: Scalar,
        gate_round_challenges: &[Scalar],
        challenge: Scalar,
    ) -> bool {
        let m = c_d_rows.len();
        let n = pp_row.g.len();
        let n_total = self.b_commits.len();
        if m == 0 || n_total == 0 || m * n != n_total {
            return false;
        }
        if self.partial_commits.len() != n_total - 1 || self.coord_links.len() != m {
            return false;
        }

        for i in 0..m {
            let row_commits = &self.b_commits[i * n..(i + 1) * n];
            if !self.coord_links[i].verify(pp_row, scalar_pp, &c_d_rows[i], row_commits, link_challenge, challenge) {
                return false;
            }
        }

        // p_commit[0] = b_commits[0]; p_commit[i] = partial_commits[i-1] for i=1..n_total-1.
        let mut p_commit = Vec::with_capacity(n_total);
        p_commit.push(self.b_commits[0]);
        for c in self.partial_commits.iter() {
            p_commit.push(*c);
        }

        let q = n_total - 1;
        match (&self.gate_proof, q) {
            (None, 0) => {}
            (Some(gate_proof), q) if q > 0 => {
                let w = powers_of(gate_batch_challenge, q);
                let q_padded = next_pow2(q);
                let trivial = commit_scalar(scalar_pp, Scalar::ZERO, Scalar::ZERO);

                let mut a_side = Vec::with_capacity(q_padded);
                let mut b_side = Vec::with_capacity(q_padded);
                let mut c_target_points = Vec::with_capacity(q);
                for i in 0..q {
                    a_side.push(ScalarCommitment(p_commit[i].0 * w[i]));
                    b_side.push(self.b_commits[i + 1]);
                    c_target_points.push(p_commit[i + 1].0);
                }
                for _ in q..q_padded {
                    a_side.push(trivial);
                    b_side.push(trivial);
                }
                // Verifier-only, all-public scalars (w, from the public
                // gate_batch_challenge) and public points (p_commit is
                // built from the prover's already-sent b_commits/
                // partial_commits) — vartime multiscalar mul is safe.
                let c_target = ScalarCommitment(RistrettoPoint::vartime_multiscalar_mul(w[..q].iter().copied(), c_target_points));

                if !gate_proof.verify(scalar_pp, &a_side, &b_side, &c_target, gate_round_challenges, challenge) {
                    return false;
                }
            }
            _ => return false,
        }

        let expected_last = commit_scalar(scalar_pp, b, self.tau_n);
        p_commit[n_total - 1] == expected_last
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vector_commitment::commit_vector;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn setup(n: usize) -> (VectorCommitParams, ScalarCommitParams) {
        (VectorCommitParams::setup(n), ScalarCommitParams::setup())
    }

    /// Round challenges for a chain of `n_total-1` gate equations, padded
    /// to the next power of two: `log2(next_pow2(n_total-1))` challenges.
    fn round_challenges_for(n_total: usize) -> Vec<Scalar> {
        let q = n_total.saturating_sub(1);
        let q_padded = next_pow2(q);
        let log_q = if q_padded <= 1 { 0 } else { q_padded.trailing_zeros() as usize };
        (0..log_q).map(|_| rand_scalar()).collect()
    }

    fn commit_rows(pp: &VectorCommitParams, rows: &[Vec<Scalar>], r: &[Scalar]) -> Vec<VectorCommitment> {
        rows.iter().zip(r.iter()).map(|(row, &ri)| commit_vector(pp, row, ri)).collect()
    }

    #[test]
    fn honest_proof_verifies_2x2() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7);

        let (link_challenge, gate_batch_challenge, challenge) = (rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = round_challenges_for(4);
        let proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge,
        );
        assert!(proof.verify(&pp, &scalar_pp, &c_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn honest_proof_verifies_1x1() {
        let (pp, scalar_pp) = setup(1);
        let d_rows = vec![vec![Scalar::from(9u64)]];
        let r_d_rows = vec![rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(9u64);

        let (link_challenge, gate_batch_challenge, challenge) = (rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = round_challenges_for(1);
        let proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge,
        );
        assert!(proof.verify(&pp, &scalar_pp, &c_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn honest_proof_verifies_rectangular_rows() {
        let (pp, scalar_pp) = setup(3);
        let d_rows = vec![
            vec![Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64)],
            vec![Scalar::from(7u64), Scalar::from(11u64), Scalar::from(13u64)],
        ];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7 * 11 * 13);

        let (link_challenge, gate_batch_challenge, challenge) = (rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = round_challenges_for(6);
        let proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge,
        );
        assert!(proof.verify(&pp, &scalar_pp, &c_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn wrong_target_product_fails() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7);
        let wrong_b = Scalar::from(999u64);

        let (link_challenge, gate_batch_challenge, challenge) = (rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = round_challenges_for(4);
        let proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge,
        );
        assert!(!proof.verify(&pp, &scalar_pp, &c_d_rows, wrong_b, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let b = Scalar::from(2u64 * 3 * 5 * 7);

        let (link_challenge, gate_batch_challenge, challenge) = (rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = round_challenges_for(4);
        let proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge,
        );

        let other_d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(8u64)]];
        let other_c_d_rows = commit_rows(&pp, &other_d_rows, &r_d_rows);
        assert!(!proof.verify(&pp, &scalar_pp, &other_c_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn tampered_gate_fails() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7);

        let (link_challenge, gate_batch_challenge, challenge) = (rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = round_challenges_for(4);
        let mut proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge,
        );
        proof.gate_proof.as_mut().unwrap().final_gate.fx += Scalar::from(1u64);

        assert!(!proof.verify(&pp, &scalar_pp, &c_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7);

        let (link_challenge, gate_batch_challenge, challenge) = (rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = round_challenges_for(4);
        let proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge,
        );

        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c_d_rows, b, link_challenge, gate_batch_challenge, &rounds, different_challenge));
    }

    #[test]
    fn wrong_link_challenge_at_verify_fails() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7);

        let (link_challenge, gate_batch_challenge, challenge) = (rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = round_challenges_for(4);
        let proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge,
        );

        let different_link_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c_d_rows, b, different_link_challenge, gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    fn wrong_gate_batch_challenge_at_verify_fails() {
        let (pp, scalar_pp) = setup(2);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)], vec![Scalar::from(5u64), Scalar::from(7u64)]];
        let r_d_rows = vec![rand_scalar(), rand_scalar()];
        let c_d_rows = commit_rows(&pp, &d_rows, &r_d_rows);
        let b = Scalar::from(2u64 * 3 * 5 * 7);

        let (link_challenge, gate_batch_challenge, challenge) = (rand_scalar(), rand_scalar(), rand_scalar());
        let rounds = round_challenges_for(4);
        let proof = ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, b, link_challenge, gate_batch_challenge, &rounds, challenge,
        );

        let different_gate_batch_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c_d_rows, b, link_challenge, different_gate_batch_challenge, &rounds, challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let (pp, scalar_pp) = setup(4);
        let d_rows = vec![vec![Scalar::from(2u64), Scalar::from(3u64)]]; // length 2, pp expects 4
        let r_d_rows = vec![rand_scalar()];
        let rounds = round_challenges_for(2);
        ProductArgument::prove(
            &pp, &scalar_pp, &d_rows, &r_d_rows, Scalar::from(6u64), rand_scalar(), rand_scalar(), &rounds, rand_scalar(),
        );
    }
}

//! `O(log N)` Shuffle Consistency Argument: same relation as
//! [`crate::shuffle::bayer_groth::shuffle_consistency_argument::ShuffleConsistencyArgument`]
//! (`l = sum_i c_prime[i]*b[i] + pp.h*rho_prime`), but proved via
//! [`InnerProductArgument`] over the flat length-`N` vector instead of
//! either a flat `O(N)` opening or the `O(sqrt(N))` row-decomposed
//! [`crate::shuffle::bayer_groth::multiexp_argument_sqrt::MultiExpArgumentSqrt`]
//! — `2*ceil(log2(N))` group elements instead of `O(N)` or `O(sqrt(N))`.
//! Instantiates the "Bulletproofs-style, O(log N)" row of this project's
//! shuffle-method literature table using [`InnerProductArgument`], the
//! faithful (specialized) transcription of Bünz et al. 2018's Protocol 2.
//!
//! **Reduction, this crate's own design (not from any paper)**: the
//! target relation is TWO separate multi-exponentiations of the same
//! secret `b` — `c_b = commit_vector(pp, b, s_b)` (against fixed setup
//! generators `pp.g`) and `l = sum_i c_prime[i]*b[i] + h*rho_prime`
//! (against the instance-specific public points `c_prime`) — but
//! [`InnerProductArgument`] only proves a single multi-exponentiation
//! `t = <a,k>` against ONE generator vector. This module reduces the two
//! to the one `InnerProductArgument` can consume, the same way Bulletproofs'
//! own Protocol 1 reduces "opening `P` AND `<a,b>=c`" to a single
//! statement: fold `pp.g` and `c_prime` into one combined generator
//! vector `k_i = pp.g[i] + w*c_prime[i]` under a fresh random challenge
//! `w`, and prove the single combined statement `c_b + w*l = k^b +
//! h^{combined_blind}` (`combined_blind = s_b + w*rho_prime`, revealed
//! in the clear — a single scalar, so this costs `O(1)`, not `O(N)`; see
//! below for why revealing it is fine here). Soundness: since `pp.g` are
//! genuinely independent generators (no known discrete-log relation,
//! `VectorCommitParams::setup`), the only way a cheating `b* != b` could
//! satisfy the combined equation for RANDOM, POST-COMMITMENT `w` is by
//! also satisfying `pp.g^{b*-b} = 0` — a nontrivial discrete-log
//! relation among independent generators, assumed infeasible to find
//! (the same assumption every Pedersen commitment in this crate already
//! relies on for binding).
//!
//! **Important**: this module must NOT be handed the row-decomposed
//! `pp_row`/`c_b_rows` used by [`ShuffleConsistencyArgumentSqrt`] and
//! `ProductArgument`/`ShuffleArgument` — using several rows that repeat
//! the same `n` generators (`pp_row.g[l]` reused once per row) makes
//! `k`'s entries within a column scalar multiples of each other, which
//! opens a real forgery: a prover can shift values between two rows of
//! the same column without changing either side's combined sum (an
//! actual bug caught during design, not a hypothetical — see the
//! implementation notes for the worked-out counterexample). The fix used
//! here is architectural, not a patch: [`ShuffleArgumentBulletproof`]
//! commits `b` (and `a`) as ONE flat vector under ONE set of `N`
//! (padded to a power of two) genuinely independent generators — no
//! grid, no repeats — so this module never needs to combine multiple
//! row-commitments in the first place.
//!
//! **Not zero-knowledge**: per [`InnerProductArgument`]'s own doc
//! comment (mirroring the Bulletproofs paper's own statement about its
//! raw IPA), the folded `a_final` reveals a specific public linear
//! combination of `b`. `combined_blind` is also sent in the clear. This
//! is a real, reportable difference from
//! [`ShuffleConsistencyArgument`]/[`ShuffleConsistencyArgumentSqrt`],
//! both of which are standard Schnorr-style Sigma protocols (mask,
//! challenge, response) and so keep `b`/`rho_prime` honest-verifier
//! zero-knowledge. This variant trades that hiding margin for `O(log
//! N)` proof size — see `papers/brief/context.md` for the write-up.
//!
//! Interactive for now: `prove`/`verify` take `combination_challenge`
//! and `ipa_challenges` as explicit parameters, matching this crate's
//! convention throughout `shuffle/bayer_groth/*.rs`.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;

use crate::shuffle::bayer_groth::inner_product_argument::InnerProductArgument;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment};

#[derive(Clone, Debug)]
pub struct ShuffleConsistencyArgumentIpa {
    /// `s_b + combination_challenge * rho_prime`, revealed in the clear
    /// (see module doc comment for why this is fine here).
    pub combined_blind: Scalar,
    pub ipa: InnerProductArgument,
}

impl ShuffleConsistencyArgumentIpa {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 + self.ipa.size_bytes()
    }

    /// Prove knowledge of `(b, s_b, rho_prime)` such that `c_b =
    /// commit_vector(pp_flat, b, s_b)` and `l = sum_i c_prime[i]*b[i] +
    /// pp_flat.h*rho_prime`. `pp_flat`, `c_prime`, and `b` must all have
    /// length `n = pp_flat.g.len()`, a power of two (pad with identity
    /// points / zero witness entries beforehand, same convention as
    /// [`InnerProductArgument`]). Panics on length mismatch.
    pub fn prove(
        pp_flat: &VectorCommitParams,
        c_prime: &[RistrettoPoint],
        b: &[Scalar],
        s_b: Scalar,
        rho_prime: Scalar,
        combination_challenge: Scalar,
        ipa_challenges: &[Scalar],
    ) -> Self {
        let n = pp_flat.g.len();
        assert_eq!(c_prime.len(), n, "c_prime length must match pp_flat.g length");
        assert_eq!(b.len(), n, "b length must match pp_flat.g length");

        let combined_blind = s_b + combination_challenge * rho_prime;
        let k: Vec<RistrettoPoint> =
            pp_flat.g.iter().zip(c_prime.iter()).map(|(gi, ci)| gi + ci * combination_challenge).collect();

        let ipa = InnerProductArgument::prove(&k, b, ipa_challenges);
        ShuffleConsistencyArgumentIpa { combined_blind, ipa }
    }

    /// Verify the argument against public `c_prime` (length `n`), `c_b`
    /// (the same flat commitment `ShuffleArgumentBulletproof` uses for
    /// its permutation-binding half), `l`, and the same
    /// `combination_challenge`/`ipa_challenges` used in `prove`.
    pub fn verify(
        &self,
        pp_flat: &VectorCommitParams,
        c_prime: &[RistrettoPoint],
        c_b: &VectorCommitment,
        l: &RistrettoPoint,
        combination_challenge: Scalar,
        ipa_challenges: &[Scalar],
    ) -> bool {
        let n = pp_flat.g.len();
        if c_prime.len() != n {
            return false;
        }

        let k: Vec<RistrettoPoint> =
            pp_flat.g.iter().zip(c_prime.iter()).map(|(gi, ci)| gi + ci * combination_challenge).collect();

        let t = c_b.0 + l * combination_challenge;
        let t_prime = t - pp_flat.h * self.combined_blind;

        self.ipa.verify(&k, &t_prime, ipa_challenges)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vector_commitment::commit_vector;
    use rand_core::OsRng;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn rand_point() -> RistrettoPoint {
        RistrettoPoint::random(&mut OsRng)
    }

    fn rand_challenges(log_n: usize) -> Vec<Scalar> {
        (0..log_n).map(|_| rand_scalar()).collect()
    }

    /// Build a length-`n` (`n` a power of two) instance: public `c_prime`,
    /// witness `b`, its commitment, and target `l`.
    fn build_instance(
        n: usize,
    ) -> (VectorCommitParams, Vec<RistrettoPoint>, Vec<Scalar>, Scalar, VectorCommitment, Scalar, RistrettoPoint) {
        let pp_flat = VectorCommitParams::setup(n);
        let c_prime: Vec<RistrettoPoint> = (0..n).map(|_| rand_point()).collect();
        let b: Vec<Scalar> = (0..n).map(|i| Scalar::from((i + 1) as u64)).collect();
        let s_b = rand_scalar();
        let c_b = commit_vector(&pp_flat, &b, s_b);
        let rho_prime = rand_scalar();
        let l: RistrettoPoint =
            c_prime.iter().zip(b.iter()).map(|(ci, bi)| ci * bi).sum::<RistrettoPoint>() + pp_flat.h * rho_prime;
        (pp_flat, c_prime, b, s_b, c_b, rho_prime, l)
    }

    #[test]
    fn honest_proof_verifies() {
        let (pp_flat, c_prime, b, s_b, c_b, rho_prime, l) = build_instance(8);
        let w = rand_scalar();
        let challenges = rand_challenges(3);
        let proof = ShuffleConsistencyArgumentIpa::prove(&pp_flat, &c_prime, &b, s_b, rho_prime, w, &challenges);
        assert!(proof.verify(&pp_flat, &c_prime, &c_b, &l, w, &challenges));
    }

    #[test]
    fn honest_proof_verifies_n1() {
        let (pp_flat, c_prime, b, s_b, c_b, rho_prime, l) = build_instance(1);
        let w = rand_scalar();
        let challenges = rand_challenges(0);
        let proof = ShuffleConsistencyArgumentIpa::prove(&pp_flat, &c_prime, &b, s_b, rho_prime, w, &challenges);
        assert!(proof.verify(&pp_flat, &c_prime, &c_b, &l, w, &challenges));
    }

    #[test]
    fn wrong_shuffle_output_fails() {
        let (pp_flat, mut c_prime, b, s_b, c_b, rho_prime, l) = build_instance(8);
        let w = rand_scalar();
        let challenges = rand_challenges(3);
        let proof = ShuffleConsistencyArgumentIpa::prove(&pp_flat, &c_prime, &b, s_b, rho_prime, w, &challenges);
        c_prime[0] += RistrettoPoint::random(&mut OsRng); // corrupt AFTER proof built
        assert!(!proof.verify(&pp_flat, &c_prime, &c_b, &l, w, &challenges));
    }

    #[test]
    fn wrong_target_l_fails() {
        let (pp_flat, c_prime, b, s_b, c_b, rho_prime, _l) = build_instance(8);
        let w = rand_scalar();
        let challenges = rand_challenges(3);
        let proof = ShuffleConsistencyArgumentIpa::prove(&pp_flat, &c_prime, &b, s_b, rho_prime, w, &challenges);
        let wrong_l = rand_point();
        assert!(!proof.verify(&pp_flat, &c_prime, &c_b, &wrong_l, w, &challenges));
    }

    #[test]
    fn mismatched_c_b_fails() {
        // A different (but validly-formed) c_b than what prove() used
        // must be rejected — the binding property that lets this and
        // ShuffleArgumentBulletproof's permutation-binding half safely
        // share the same c_b.
        let (pp_flat, c_prime, b, s_b, _c_b, rho_prime, l) = build_instance(8);
        let w = rand_scalar();
        let challenges = rand_challenges(3);
        let proof = ShuffleConsistencyArgumentIpa::prove(&pp_flat, &c_prime, &b, s_b, rho_prime, w, &challenges);

        let other_b: Vec<Scalar> = (0..8).map(|_| rand_scalar()).collect();
        let other_c_b = commit_vector(&pp_flat, &other_b, s_b);
        assert!(!proof.verify(&pp_flat, &c_prime, &other_c_b, &l, w, &challenges));
    }

    #[test]
    fn wrong_combination_challenge_at_verify_fails() {
        let (pp_flat, c_prime, b, s_b, c_b, rho_prime, l) = build_instance(8);
        let w = rand_scalar();
        let challenges = rand_challenges(3);
        let proof = ShuffleConsistencyArgumentIpa::prove(&pp_flat, &c_prime, &b, s_b, rho_prime, w, &challenges);
        let different_w = rand_scalar();
        assert!(!proof.verify(&pp_flat, &c_prime, &c_b, &l, different_w, &challenges));
    }

    #[test]
    fn wrong_ipa_challenges_at_verify_fails() {
        let (pp_flat, c_prime, b, s_b, c_b, rho_prime, l) = build_instance(8);
        let w = rand_scalar();
        let challenges = rand_challenges(3);
        let proof = ShuffleConsistencyArgumentIpa::prove(&pp_flat, &c_prime, &b, s_b, rho_prime, w, &challenges);
        let different_challenges = rand_challenges(3);
        assert!(!proof.verify(&pp_flat, &c_prime, &c_b, &l, w, &different_challenges));
    }

    #[test]
    fn tampered_combined_blind_fails() {
        let (pp_flat, c_prime, b, s_b, c_b, rho_prime, l) = build_instance(8);
        let w = rand_scalar();
        let challenges = rand_challenges(3);
        let mut proof = ShuffleConsistencyArgumentIpa::prove(&pp_flat, &c_prime, &b, s_b, rho_prime, w, &challenges);
        proof.combined_blind += Scalar::ONE;
        assert!(!proof.verify(&pp_flat, &c_prime, &c_b, &l, w, &challenges));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let (pp_flat, c_prime, mut b, s_b, _c_b, rho_prime, _l) = build_instance(8);
        b.pop();
        ShuffleConsistencyArgumentIpa::prove(&pp_flat, &c_prime, &b, s_b, rho_prime, rand_scalar(), &rand_challenges(3));
    }
}

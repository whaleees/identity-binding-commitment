//! Inner Product Argument — Bünz, Bootle, Boneh, Poelstra, Wuille, Maxwell,
//! "Bulletproofs: Short Proofs for Confidential Transactions and More"
//! (2018), Section 3, Protocol 2 ("Improved Inner-Product Argument"),
//! `papers/shuffle/Bulletproofs-Short-Proofs-for-Confidential-Transactions-and-More.pdf`.
//!
//! This is Protocol 2 **specialized** to the case where the paper's
//! second witness vector (`b` in their notation) is identically zero —
//! i.e. a recursive `O(log n)` argument of knowledge for
//!
//! ```text
//! t = <a, k> = sum_i a_i * k_i
//! ```
//!
//! (single secret vector `a`, single public generator vector `k`)
//! instead of the paper's full two-vector relation `P = g^a h^b, c =
//! <a,b>`. Setting their second vector to `0` collapses every `h^{b_*}`
//! / `u^{c_*}` term to the identity (any inner product touching an
//! all-zero vector is `0`), leaving exactly the recursion below. This is
//! a re-derivation from that specialization, not a line-by-line
//! transcription — completeness was independently re-verified by hand
//! before implementation (`K'^{a'} = T' + x^2*L + x^{-2}*R`, matching
//! the paper's own equation (4)/(5) restricted to `b=0`), the same
//! standard this crate applies to every other paper adaptation (see
//! `shuffle_consistency_argument.rs`'s doc comment for the analogous
//! Bayer-Groth adaptation).
//!
//! `k.len()` must be a power of two (the paper's own convention: "one
//! can easily pad the inputs to ensure this holds", Section 3).
//!
//! **Communication is `O(log n)`, verifier COMPUTATION here is `O(n)`**:
//! [`Self::verify`] below is the direct/naive recursive verifier — it
//! recomputes the folded generator vector `k` at every round, `n/2 +
//! n/4 + ... + 1 ~ n` point operations total (this matches what the
//! paper itself reports for the *unoptimized* Protocol 2 verifier,
//! Section 3: "This requires a total of 4n exponentiations"). The paper's
//! own Section 3.1 ("Inner-Product Verification through Multi-
//! Exponentiation") shows how to collapse this to a *single*
//! `O(n)`-sized multi-exponentiation by deriving the final folded
//! generator directly from the challenges — a real constant-factor
//! speedup (Straus/Pippenger-style multi-exponentiation beats `n`
//! separate scalar multiplications), but NOT an asymptotic one: verifier
//! computation stays `O(n)` either way, only the proof (the `2*log2(n)`
//! group elements sent over the wire) is `O(log n)`. Not implemented
//! here — see `papers/brief/context.md` for how this shows up in this
//! project's own measured numbers (`ShuffleArgumentBulletproof`'s
//! verify time does NOT beat the `O(sqrt(N))` sqrt variant's at N=10000,
//! precisely because of this unoptimized `O(N)` fold).
//!
//! Per the paper's own Section 3 ("Our argument is sound, but is not
//! zero-knowledge"): this raw recursive argument reveals a specific
//! linear combination of `a` (the final folded scalar) determined by the
//! public challenges. It is a sound argument of knowledge, not a
//! zero-knowledge one — callers that need to hide `a` must blind it
//! first (see `shuffle_consistency_argument_ipa.rs`'s doc comment for
//! how this plays out in this crate's use of it).
//!
//! Interactive for now: `prove`/`verify` take one challenge per round as
//! an explicit parameter, matching this crate's convention throughout
//! `shuffle/bayer_groth/*.rs`.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;

#[derive(Clone, Debug)]
pub struct InnerProductArgument {
    /// `L_j` for round `j = 0..log2(n)`.
    pub l_vec: Vec<RistrettoPoint>,
    /// `R_j` for round `j = 0..log2(n)`.
    pub r_vec: Vec<RistrettoPoint>,
    /// The fully-folded final scalar (what remains of `a` after every
    /// round has halved its length down to 1).
    pub a_final: Scalar,
}

impl InnerProductArgument {
    /// Wire size in bytes: `2` group elements per round plus the final
    /// scalar.
    pub fn size_bytes(&self) -> usize {
        (self.l_vec.len() + self.r_vec.len()) * 32 + 32
    }

    /// Prove knowledge of `a` (length `n`, a power of two) such that `t =
    /// <a, k>` for public generator vector `k` (same length). `challenges`
    /// supplies one fresh scalar per recursive round, first round first
    /// (length must be exactly `log2(n)`). Panics if `k.len() != a.len()`,
    /// `k.len()` isn't a power of two, or `challenges.len()` doesn't match
    /// `log2(k.len())`.
    pub fn prove(k: &[RistrettoPoint], a: &[Scalar], challenges: &[Scalar]) -> Self {
        let n = k.len();
        assert_eq!(a.len(), n, "a length must match k length");
        assert!(n.is_power_of_two() && n > 0, "k length must be a positive power of two");
        assert_eq!(challenges.len(), n.trailing_zeros() as usize, "need exactly log2(n) challenges");

        let mut k = k.to_vec();
        let mut a = a.to_vec();
        let mut l_vec = Vec::with_capacity(challenges.len());
        let mut r_vec = Vec::with_capacity(challenges.len());

        for &x in challenges {
            let half = k.len() / 2;
            let (k_l, k_r) = k.split_at(half);
            let (a_l, a_r) = a.split_at(half);

            let l: RistrettoPoint = k_r.iter().zip(a_l.iter()).map(|(ki, ai)| ki * ai).sum();
            let r: RistrettoPoint = k_l.iter().zip(a_r.iter()).map(|(ki, ai)| ki * ai).sum();

            let x_inv = x.invert();
            let k_new: Vec<RistrettoPoint> =
                k_l.iter().zip(k_r.iter()).map(|(kl, kr)| kl * x_inv + kr * x).collect();
            let a_new: Vec<Scalar> = a_l.iter().zip(a_r.iter()).map(|(al, ar)| al * x + ar * x_inv).collect();

            l_vec.push(l);
            r_vec.push(r);
            k = k_new;
            a = a_new;
        }

        InnerProductArgument { l_vec, r_vec, a_final: a[0] }
    }

    /// Verify against public `k` (length `n`, a power of two), target `t`
    /// (the claimed `<a,k>`), and the same `challenges` used in `prove`.
    pub fn verify(&self, k: &[RistrettoPoint], t: &RistrettoPoint, challenges: &[Scalar]) -> bool {
        let n = k.len();
        if !(n.is_power_of_two() && n > 0) || challenges.len() != n.trailing_zeros() as usize {
            return false;
        }
        if self.l_vec.len() != challenges.len() || self.r_vec.len() != challenges.len() {
            return false;
        }

        let mut k = k.to_vec();
        let mut t_acc = *t;

        for (round, &x) in challenges.iter().enumerate() {
            let half = k.len() / 2;
            let (k_l, k_r) = k.split_at(half);
            let x_inv = x.invert();
            let k_new: Vec<RistrettoPoint> =
                k_l.iter().zip(k_r.iter()).map(|(kl, kr)| kl * x_inv + kr * x).collect();

            t_acc = self.l_vec[round] * (x * x) + t_acc + self.r_vec[round] * (x_inv * x_inv);
            k = k_new;
        }

        k.len() == 1 && k[0] * self.a_final == t_acc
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

    fn rand_challenges(log_n: usize) -> Vec<Scalar> {
        (0..log_n).map(|_| rand_scalar()).collect()
    }

    /// Build an `n`-length instance: random public generators `k`, random
    /// secret `a`, and the target `t = <a,k>`.
    fn build_instance(n: usize) -> (Vec<RistrettoPoint>, Vec<Scalar>, RistrettoPoint) {
        let k: Vec<RistrettoPoint> = (0..n).map(|_| rand_point()).collect();
        let a: Vec<Scalar> = (0..n).map(|i| Scalar::from((i + 1) as u64)).collect();
        let t: RistrettoPoint = k.iter().zip(a.iter()).map(|(ki, ai)| ki * ai).sum();
        (k, a, t)
    }

    #[test]
    fn honest_proof_verifies_n1() {
        let (k, a, t) = build_instance(1);
        let challenges = rand_challenges(0);
        let proof = InnerProductArgument::prove(&k, &a, &challenges);
        assert!(proof.verify(&k, &t, &challenges));
    }

    #[test]
    fn honest_proof_verifies_n2() {
        let (k, a, t) = build_instance(2);
        let challenges = rand_challenges(1);
        let proof = InnerProductArgument::prove(&k, &a, &challenges);
        assert!(proof.verify(&k, &t, &challenges));
    }

    #[test]
    fn honest_proof_verifies_n4() {
        let (k, a, t) = build_instance(4);
        let challenges = rand_challenges(2);
        let proof = InnerProductArgument::prove(&k, &a, &challenges);
        assert!(proof.verify(&k, &t, &challenges));
    }

    #[test]
    fn honest_proof_verifies_n64() {
        let (k, a, t) = build_instance(64);
        let challenges = rand_challenges(6);
        let proof = InnerProductArgument::prove(&k, &a, &challenges);
        assert!(proof.verify(&k, &t, &challenges));
    }

    #[test]
    fn wrong_target_fails() {
        let (k, a, _t) = build_instance(8);
        let challenges = rand_challenges(3);
        let proof = InnerProductArgument::prove(&k, &a, &challenges);
        let wrong_t = rand_point();
        assert!(!proof.verify(&k, &wrong_t, &challenges));
    }

    #[test]
    fn tampered_l_fails() {
        let (k, a, t) = build_instance(8);
        let challenges = rand_challenges(3);
        let mut proof = InnerProductArgument::prove(&k, &a, &challenges);
        proof.l_vec[0] += RistrettoPoint::random(&mut OsRng);
        assert!(!proof.verify(&k, &t, &challenges));
    }

    #[test]
    fn tampered_r_fails() {
        let (k, a, t) = build_instance(8);
        let challenges = rand_challenges(3);
        let mut proof = InnerProductArgument::prove(&k, &a, &challenges);
        proof.r_vec[1] += RistrettoPoint::random(&mut OsRng);
        assert!(!proof.verify(&k, &t, &challenges));
    }

    #[test]
    fn tampered_final_scalar_fails() {
        let (k, a, t) = build_instance(8);
        let challenges = rand_challenges(3);
        let mut proof = InnerProductArgument::prove(&k, &a, &challenges);
        proof.a_final += Scalar::ONE;
        assert!(!proof.verify(&k, &t, &challenges));
    }

    #[test]
    fn wrong_challenges_at_verify_fails() {
        let (k, a, t) = build_instance(8);
        let challenges = rand_challenges(3);
        let proof = InnerProductArgument::prove(&k, &a, &challenges);
        let different_challenges = rand_challenges(3);
        assert!(!proof.verify(&k, &t, &different_challenges));
    }

    #[test]
    fn wrong_k_at_verify_fails() {
        let (k, a, t) = build_instance(8);
        let challenges = rand_challenges(3);
        let proof = InnerProductArgument::prove(&k, &a, &challenges);
        let mut other_k = k.clone();
        other_k[0] = rand_point();
        assert!(!proof.verify(&other_k, &t, &challenges));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_non_power_of_two() {
        let (k, mut a, _t) = build_instance(3);
        a.truncate(3);
        InnerProductArgument::prove(&k, &a, &rand_challenges(2));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_wrong_challenge_count() {
        let (k, a, _t) = build_instance(4);
        InnerProductArgument::prove(&k, &a, &rand_challenges(1)); // needs 2, not 1
    }
}

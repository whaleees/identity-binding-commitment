//! Shuffle Argument — Bulletproofs-style comparison variant. Same
//! statement as
//! [`crate::shuffle::bayer_groth::shuffle_argument::ShuffleArgument`]/[`crate::shuffle::bayer_groth::shuffle_argument_pure::ShuffleArgumentPure`]
//! (`c_prime` is a valid re-randomized shuffle of `c` under a secret
//! permutation), reusing [`ProductArgument`] **unchanged** for the
//! permutation-binding half, but swapping
//! [`crate::shuffle::bayer_groth::shuffle_consistency_argument_sqrt::ShuffleConsistencyArgumentSqrt`]'s
//! `O(sqrt(N))` consistency check for
//! [`ShuffleConsistencyArgumentIpa`]'s `O(log N)` one — instantiating
//! this project's own shuffle-method literature table's "Bulletproofs-style
//! (Bünz et al., 2018)... `O(log N)`" row (`papers/brief/context.md`).
//!
//! **Grid shape differs from `ShuffleArgument`/`ShuffleArgumentPure`**:
//! those two decompose `N` into an `m x n` grid (`choose_grid`,
//! `m,n ~ sqrt(N)`) because `ShuffleConsistencyArgumentSqrt` needs that
//! shape to hit `O(sqrt(N))`. `ShuffleConsistencyArgumentIpa` needs the
//! OPPOSITE: one flat vector of independent generators (see its doc
//! comment for why folding grid rows together is actually unsound, not
//! just unnecessary). So this variant treats the whole instance as a
//! trivial `1 x ipa_n` grid (`ipa_n = N` padded up to the next power of
//! two) — i.e. `ProductArgument` runs on a single row of length
//! `ipa_n` instead of `m` rows of length `~sqrt(N)`. Its own proof size
//! is `O(N)` either way (see its doc comment: the row split only exists
//! to help the sqrt consistency argument, not to shrink
//! `ProductArgument` itself), so this reshaping doesn't change the
//! permutation-binding half's asymptotic cost — but it DOES mean
//! `product_proof`'s exact byte count differs slightly from
//! `ShuffleArgument`'s at the same `N` (different `m`), so `size_bytes()`
//! comparisons between the two should be read as "consistency argument
//! dominates" rather than "permutation-binding is identical down to the
//! byte."
//!
//! Interactive for now: `prove`/`verify` take `x`, `y`, `z` (the
//! Schwartz-Zippel challenges, same role as `ShuffleArgument`),
//! `link_challenge`/`gate_batch_challenge`/`gate_round_challenges`/
//! `challenge` (forwarded to `ProductArgument`, same role as
//! `ShuffleArgument`), and `combination_challenge`/`ipa_challenges`
//! (forwarded to `ShuffleConsistencyArgumentIpa`) as explicit parameters.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;

use crate::scalar_ops::powers_of;
use crate::shuffle::bayer_groth::product_argument::ProductArgument;
use crate::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use crate::shuffle::bayer_groth::shuffle_argument::{compute_l, pad_instance, public_target};
use crate::shuffle::bayer_groth::shuffle_consistency_argument_ipa::ShuffleConsistencyArgumentIpa;
use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

#[derive(Clone, Debug)]
pub struct ShuffleArgumentBulletproof {
    /// Flat commitment to `a_i = pi(i) + 1` (length `ipa_n =
    /// next_power_of_two(N)`, identity-padded).
    pub c_a: VectorCommitment,
    /// Flat commitment to `b_i = x^{pi(i)+1}`.
    pub c_b: VectorCommitment,
    /// Proves `prod(d_i - z) = prod(y*i + x^i - z)` for `d = y*a + b`.
    pub product_proof: ProductArgument,
    /// Proves `c_b`'s permutation is consistent with the real baseline
    /// `C_1..C_N` and shuffled output `C'_1..C'_N`, via the `O(log N)`
    /// inner-product argument.
    pub consistency_proof: ShuffleConsistencyArgumentIpa,
}

impl ShuffleArgumentBulletproof {
    /// Wire size in bytes: `c_a` + `c_b` (32 bytes each) + both inner
    /// arguments' sizes.
    pub fn size_bytes(&self) -> usize {
        64 + self.product_proof.size_bytes() + self.consistency_proof.size_bytes()
    }

    /// `next_power_of_two(n_total)` — the flat dimension every generator
    /// vector / padded instance in this module uses. Exposed so callers
    /// can size `pp_flat` and `gate_round_challenges`/`ipa_challenges`
    /// correctly before calling [`Self::prove`].
    pub fn ipa_len(n_total: usize) -> usize {
        assert!(n_total > 0, "n_total must be positive");
        n_total.next_power_of_two()
    }

    /// Prove that `permutation` (a bijection of `0..n`) is the same
    /// permutation underlying both `c_a` and `c_b`, **and** that
    /// `c_prime` is a valid re-randomized shuffle of `c` under that same
    /// permutation — identical statement to `ShuffleArgument::prove`,
    /// see its doc comment for the full relation.
    ///
    /// `pp_flat` must have `Self::ipa_len(permutation.len())` generators.
    /// `gate_round_challenges` must have `gate_round_count(ipa_len)`
    /// entries (see `product_argument::gate_round_count`);
    /// `ipa_challenges` must have `ipa_len.trailing_zeros()` entries.
    /// Panics if `c.len()`/`c_prime.len()` don't match
    /// `permutation.len()`, or if `pp_flat` doesn't match the expected
    /// length.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        pp_flat: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        permutation: &[usize],
        r_a: Scalar,
        s_b: Scalar,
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
        combination_challenge: Scalar,
        ipa_challenges: &[Scalar],
    ) -> Self {
        let n_total = permutation.len();
        assert_eq!(c.len(), n_total, "permutation length must match c length");
        assert_eq!(c_prime.len(), n_total, "permutation length must match c_prime length");
        let ipa_n = Self::ipa_len(n_total);
        assert_eq!(pp_flat.g.len(), ipa_n, "pp_flat must have Self::ipa_len(permutation.len()) generators");

        let (padded_perm, _padded_c, padded_c_prime) = pad_instance(permutation, c, c_prime, ipa_n);

        let a: Vec<Scalar> = padded_perm.iter().map(|&pi| Scalar::from((pi + 1) as u64)).collect();
        let x_powers = powers_of(x, ipa_n + 1);
        let b: Vec<Scalar> = padded_perm.iter().map(|&pi| x_powers[pi + 1]).collect();

        let c_a = commit_vector(pp_flat, &a, r_a);
        let c_b = commit_vector(pp_flat, &b, s_b);

        let d: Vec<Scalar> = a.iter().zip(b.iter()).map(|(ai, bi)| y * ai + bi - z).collect();
        let t = y * r_a + s_b;

        let target = public_target(x, y, z, ipa_n);
        let product_proof = ProductArgument::prove(
            pp_flat, scalar_pp, &[d], &[t], target, link_challenge, gate_batch_challenge, gate_round_challenges,
            challenge,
        );

        let consistency_proof = ShuffleConsistencyArgumentIpa::prove(
            pp_flat, &padded_c_prime, &b, s_b, rho_prime, combination_challenge, ipa_challenges,
        );

        ShuffleArgumentBulletproof { c_a, c_b, product_proof, consistency_proof }
    }

    /// Verify the argument against public `c`, `c_prime`, and the same
    /// challenges used in `prove`. Accepts only if **both** the
    /// permutation-binding check (`product_proof`) and the
    /// baseline/output consistency check (`consistency_proof`) pass.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        pp_flat: &VectorCommitParams,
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
        combination_challenge: Scalar,
        ipa_challenges: &[Scalar],
    ) -> bool {
        let n_total = c.len();
        if n_total == 0 || c_prime.len() != n_total {
            return false;
        }
        let ipa_n = Self::ipa_len(n_total);
        if pp_flat.g.len() != ipa_n {
            return false;
        }

        let dummy_perm: Vec<usize> = (0..n_total).collect();
        let (_, padded_c, padded_c_prime) = pad_instance(&dummy_perm, c, c_prime, ipa_n);

        let target = public_target(x, y, z, ipa_n);

        let neg_z_flat = vec![-z; ipa_n];
        let c_negz = commit_vector(pp_flat, &neg_z_flat, Scalar::ZERO);
        let c_dz = VectorCommitment(self.c_a.0 * y + self.c_b.0 + c_negz.0);

        let l = compute_l(&padded_c, x);

        self.product_proof.verify(
            pp_flat, scalar_pp, &[c_dz], target, link_challenge, gate_batch_challenge, gate_round_challenges,
            challenge,
        ) && self.consistency_proof.verify(
            pp_flat, &padded_c_prime, &self.c_b, &l, combination_challenge, ipa_challenges,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shuffle::bayer_groth::product_argument::gate_round_count;
    use rand_core::OsRng;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn rand_point() -> RistrettoPoint {
        RistrettoPoint::random(&mut OsRng)
    }

    fn setup(n_total: usize) -> (VectorCommitParams, ScalarCommitParams, usize) {
        let ipa_n = ShuffleArgumentBulletproof::ipa_len(n_total);
        (VectorCommitParams::setup(ipa_n), ScalarCommitParams::setup(), ipa_n)
    }

    fn rand_gate_rounds(ipa_n: usize) -> Vec<Scalar> {
        (0..gate_round_count(ipa_n)).map(|_| rand_scalar()).collect()
    }

    fn rand_ipa_challenges(ipa_n: usize) -> Vec<Scalar> {
        (0..ipa_n.trailing_zeros()).map(|_| rand_scalar()).collect()
    }

    /// Build a valid (c, c_prime, rho_prime) scenario matching
    /// `permutation` and challenge `x` — same construction as
    /// `ShuffleArgument`'s test helper.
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

    #[allow(clippy::type_complexity)]
    fn all_challenges(ipa_n: usize) -> (Scalar, Scalar, Scalar, Scalar, Scalar, Scalar, Scalar, Vec<Scalar>, Vec<Scalar>) {
        (
            rand_scalar(), // x
            rand_scalar(), // y
            rand_scalar(), // z
            rand_scalar(), // link_challenge
            rand_scalar(), // gate_batch_challenge
            rand_scalar(), // challenge
            rand_scalar(), // combination_challenge
            rand_gate_rounds(ipa_n),
            rand_ipa_challenges(ipa_n),
        )
    }

    #[test]
    fn honest_proof_verifies() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, ipa_n) = setup(4);
        let (x, y, z, link_challenge, gate_batch_challenge, challenge, combination_challenge, rounds, ipa_ch) =
            all_challenges(ipa_n);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentBulletproof::prove(
            &pp, &scalar_pp, &permutation, rand_scalar(), rand_scalar(), &c, &c_prime, rho_prime, x, y, z,
            link_challenge, gate_batch_challenge, &rounds, challenge, combination_challenge, &ipa_ch,
        );
        assert!(proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge,
            combination_challenge, &ipa_ch,
        ));
    }

    #[test]
    fn identity_permutation_verifies() {
        let permutation = [0usize, 1, 2, 3, 4];
        let (pp, scalar_pp, ipa_n) = setup(5);
        let (x, y, z, link_challenge, gate_batch_challenge, challenge, combination_challenge, rounds, ipa_ch) =
            all_challenges(ipa_n);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentBulletproof::prove(
            &pp, &scalar_pp, &permutation, rand_scalar(), rand_scalar(), &c, &c_prime, rho_prime, x, y, z,
            link_challenge, gate_batch_challenge, &rounds, challenge, combination_challenge, &ipa_ch,
        );
        assert!(proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge,
            combination_challenge, &ipa_ch,
        ));
    }

    #[test]
    fn non_power_of_two_n_verifies() {
        // N=5 isn't a power of two: ipa_len pads it to 8.
        let permutation = [4usize, 2, 0, 3, 1];
        let (pp, scalar_pp, ipa_n) = setup(5);
        assert_eq!(ipa_n, 8);
        let (x, y, z, link_challenge, gate_batch_challenge, challenge, combination_challenge, rounds, ipa_ch) =
            all_challenges(ipa_n);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentBulletproof::prove(
            &pp, &scalar_pp, &permutation, rand_scalar(), rand_scalar(), &c, &c_prime, rho_prime, x, y, z,
            link_challenge, gate_batch_challenge, &rounds, challenge, combination_challenge, &ipa_ch,
        );
        assert!(proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge,
            combination_challenge, &ipa_ch,
        ));
    }

    #[test]
    fn wrong_shuffle_output_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, ipa_n) = setup(4);
        let (x, y, z, link_challenge, gate_batch_challenge, challenge, combination_challenge, rounds, ipa_ch) =
            all_challenges(ipa_n);
        let (c, mut c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);
        c_prime[0] += RistrettoPoint::random(&mut OsRng);

        let proof = ShuffleArgumentBulletproof::prove(
            &pp, &scalar_pp, &permutation, rand_scalar(), rand_scalar(), &c, &c_prime, rho_prime, x, y, z,
            link_challenge, gate_batch_challenge, &rounds, challenge, combination_challenge, &ipa_ch,
        );
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge,
            combination_challenge, &ipa_ch,
        ));
    }

    #[test]
    fn wrong_challenge_x_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, ipa_n) = setup(4);
        let (x, y, z, link_challenge, gate_batch_challenge, challenge, combination_challenge, rounds, ipa_ch) =
            all_challenges(ipa_n);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentBulletproof::prove(
            &pp, &scalar_pp, &permutation, rand_scalar(), rand_scalar(), &c, &c_prime, rho_prime, x, y, z,
            link_challenge, gate_batch_challenge, &rounds, challenge, combination_challenge, &ipa_ch,
        );
        let different_x = rand_scalar();
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, different_x, y, z, link_challenge, gate_batch_challenge, &rounds,
            challenge, combination_challenge, &ipa_ch,
        ));
    }

    #[test]
    fn wrong_inner_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, ipa_n) = setup(4);
        let (x, y, z, link_challenge, gate_batch_challenge, challenge, combination_challenge, rounds, ipa_ch) =
            all_challenges(ipa_n);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentBulletproof::prove(
            &pp, &scalar_pp, &permutation, rand_scalar(), rand_scalar(), &c, &c_prime, rho_prime, x, y, z,
            link_challenge, gate_batch_challenge, &rounds, challenge, combination_challenge, &ipa_ch,
        );
        let different_challenge = rand_scalar();
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds,
            different_challenge, combination_challenge, &ipa_ch,
        ));
    }

    #[test]
    fn wrong_combination_challenge_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, ipa_n) = setup(4);
        let (x, y, z, link_challenge, gate_batch_challenge, challenge, combination_challenge, rounds, ipa_ch) =
            all_challenges(ipa_n);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentBulletproof::prove(
            &pp, &scalar_pp, &permutation, rand_scalar(), rand_scalar(), &c, &c_prime, rho_prime, x, y, z,
            link_challenge, gate_batch_challenge, &rounds, challenge, combination_challenge, &ipa_ch,
        );
        let different_w = rand_scalar();
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge,
            different_w, &ipa_ch,
        ));
    }

    #[test]
    fn wrong_ipa_challenges_at_verify_fails() {
        let permutation = [2usize, 0, 3, 1];
        let (pp, scalar_pp, ipa_n) = setup(4);
        let (x, y, z, link_challenge, gate_batch_challenge, challenge, combination_challenge, rounds, ipa_ch) =
            all_challenges(ipa_n);
        let (c, c_prime, rho_prime) = build_shuffle(&permutation, pp.h, x);

        let proof = ShuffleArgumentBulletproof::prove(
            &pp, &scalar_pp, &permutation, rand_scalar(), rand_scalar(), &c, &c_prime, rho_prime, x, y, z,
            link_challenge, gate_batch_challenge, &rounds, challenge, combination_challenge, &ipa_ch,
        );
        let different_ipa_ch = rand_ipa_challenges(ipa_n);
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge,
            combination_challenge, &different_ipa_ch,
        ));
    }

    #[test]
    fn mismatched_permutations_between_a_and_b_fails() {
        // Cheat: commit a genuine permutation for `a`, but build `b`
        // using a DIFFERENT permutation. The Schwartz-Zippel check must
        // catch this — mirrors ShuffleArgument's equivalent test.
        let perm_a = [2usize, 0, 3, 1];
        let perm_b = [1usize, 2, 0, 3];
        let (pp, scalar_pp, ipa_n) = setup(4);
        let (x, y, z, link_challenge, gate_batch_challenge, challenge, combination_challenge, rounds, ipa_ch) =
            all_challenges(ipa_n);

        let (padded_perm_a, _, _) = pad_instance(&perm_a, &vec![RistrettoPoint::default(); 4], &vec![RistrettoPoint::default(); 4], ipa_n);
        let a: Vec<Scalar> = padded_perm_a.iter().map(|&pi| Scalar::from((pi + 1) as u64)).collect();
        let r_a = rand_scalar();
        let c_a = commit_vector(&pp, &a, r_a);

        let x_powers = powers_of(x, ipa_n + 1);
        let (padded_perm_b, _, _) = pad_instance(&perm_b, &vec![RistrettoPoint::default(); 4], &vec![RistrettoPoint::default(); 4], ipa_n);
        let b: Vec<Scalar> = padded_perm_b.iter().map(|&pi| x_powers[pi + 1]).collect();
        let s_b = rand_scalar();
        let c_b = commit_vector(&pp, &b, s_b);

        let d: Vec<Scalar> = a.iter().zip(b.iter()).map(|(ai, bi)| y * ai + bi - z).collect();
        let t = y * r_a + s_b;
        let target = public_target(x, y, z, ipa_n);
        let product_proof = ProductArgument::prove(
            &pp, &scalar_pp, &[d], &[t], target, link_challenge, gate_batch_challenge, &rounds, challenge,
        );

        let (c, c_prime, rho_prime) = build_shuffle(&perm_b, pp.h, x);
        let consistency_proof = ShuffleConsistencyArgumentIpa::prove(
            &pp,
            &pad_instance(&perm_b, &c, &c_prime, ipa_n).2,
            &b,
            s_b,
            rho_prime,
            combination_challenge,
            &ipa_ch,
        );

        let proof = ShuffleArgumentBulletproof { c_a, c_b, product_proof, consistency_proof };
        assert!(!proof.verify(
            &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &rounds, challenge,
            combination_challenge, &ipa_ch,
        ));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let (pp, scalar_pp, ipa_n) = setup(4);
        let permutation = [1usize, 0]; // length 2, doesn't match c/c_prime below (length 4)
        let c: Vec<RistrettoPoint> = (0..4).map(|_| rand_point()).collect();
        let c_prime: Vec<RistrettoPoint> = (0..4).map(|_| rand_point()).collect();
        let rounds = rand_gate_rounds(ipa_n);
        let ipa_ch = rand_ipa_challenges(ipa_n);
        ShuffleArgumentBulletproof::prove(
            &pp, &scalar_pp, &permutation, rand_scalar(), rand_scalar(), &c, &c_prime, rand_scalar(), rand_scalar(),
            rand_scalar(), rand_scalar(), rand_scalar(), rand_scalar(), &rounds, rand_scalar(), rand_scalar(),
            &ipa_ch,
        );
    }
}

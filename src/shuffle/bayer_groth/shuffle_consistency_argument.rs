//! Shuffle Consistency Argument — the "Bagian 2" that was missing: ties
//! the permutation committed in `c_B` (from `ShuffleArgument`) to actual
//! baseline commitments `C_1..C_N` and their shuffled+re-randomized
//! output `C'_1..C'_N`, closing the soundness gap where `ShuffleArgument`
//! alone only proves internal consistency between `c_A`/`c_B` without
//! ever referencing real data.
//!
//! Pedersen-only translation of Bayer-Groth 2012 Section 3's
//! multi-exponentiation check `C^x = Epk(1;ρ')·C'^b`. With re-encryption
//! replaced by re-randomization `C'_i = C_π(i) + h·ρ_i` (same blinding
//! generator `h` as the vector commitment scheme, `h·ρ_i` playing the
//! role of `Epk(1;ρ_i)`), the target relation becomes
//!
//!   L = sum_i C'_i * b_i + h * rho_prime,  rho_prime = -sum_i rho_i*b_i
//!
//! where `L = sum_i C_i * x^i` (public, verifier-computed) and `b =
//! (x^π(1), ..., x^π(N))` is the SAME vector already bound in `c_B`. See
//! `papers/brief/shuffle-argument-roadmap.md` for the full derivation
//! (verified algebraically via the reindexing `j=π(i)`, since π is a
//! bijection).
//!
//! Structurally this is `MultiExpArgument` (Fase 4) with one extra
//! blinded term on the target side, so `L`'s equation stays perfectly
//! hiding for `rho_prime` (not just computationally hiding).
//!
//! Interactive for now: `prove`/`verify` take `challenge` as an explicit
//! parameter.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use rand_core::OsRng;

use crate::vector_commitment::{VectorCommitParams, VectorCommitment};

#[derive(Clone, Debug)]
pub struct ShuffleConsistencyArgument {
    /// Mask commitment matching `c_b`'s structure.
    pub t_c: RistrettoPoint,
    /// Mask matching `L`'s structure (bases `c_prime`, plus `h`-blinding).
    pub t_l: RistrettoPoint,
    /// Responses `z_i = a_i + challenge * b_i`.
    pub z: Vec<Scalar>,
    /// Response for `c_b`'s blinding: `z_s = s + challenge * s_b`.
    pub z_s: Scalar,
    /// Response for the rerandomization blinding: `z_rho = s_rho +
    /// challenge * rho_prime`.
    pub z_rho: Scalar,
}

impl ShuffleConsistencyArgument {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 * (2 + self.z.len() + 2)
    }

    /// Prove knowledge of `(b, s_b, rho_prime)` such that `c_b =
    /// commit_vector(pp, b, s_b)` and `l = sum_i c_prime[i]*b[i] +
    /// pp.h*rho_prime`. Panics if `b.len() != pp.g.len()` or `b.len() !=
    /// c_prime.len()`.
    pub fn prove(
        pp: &VectorCommitParams,
        c_prime: &[RistrettoPoint],
        b: &[Scalar],
        s_b: Scalar,
        rho_prime: Scalar,
        challenge: Scalar,
    ) -> Self {
        assert_eq!(b.len(), pp.g.len(), "b length must match pp.g length");
        assert_eq!(b.len(), c_prime.len(), "b length must match c_prime length");

        let a: Vec<Scalar> = (0..b.len()).map(|_| Scalar::random(&mut OsRng)).collect();
        let s = Scalar::random(&mut OsRng);
        let s_rho = Scalar::random(&mut OsRng);

        let mut t_c = pp.h * s;
        for (ai, gi) in a.iter().zip(pp.g.iter()) {
            t_c += gi * ai;
        }

        let mut t_l = pp.h * s_rho;
        for (ai, ci) in a.iter().zip(c_prime.iter()) {
            t_l += ci * ai;
        }

        let z: Vec<Scalar> = a.iter().zip(b.iter()).map(|(ai, bi)| ai + challenge * bi).collect();
        let z_s = s + challenge * s_b;
        let z_rho = s_rho + challenge * rho_prime;

        ShuffleConsistencyArgument { t_c, t_l, z, z_s, z_rho }
    }

    /// Verify the argument against public `c_b`, `c_prime`, `l`, and the
    /// same `challenge` used in `prove`.
    pub fn verify(
        &self,
        pp: &VectorCommitParams,
        c_prime: &[RistrettoPoint],
        c_b: &VectorCommitment,
        l: &RistrettoPoint,
        challenge: Scalar,
    ) -> bool {
        let n = pp.g.len();
        if self.z.len() != n || c_prime.len() != n {
            return false;
        }

        // Verifier-only, all-public scalars (self.z is the prover's
        // revealed response, public once verify() runs) — vartime
        // multiscalar mul is safe here.
        let scalars_1 = std::iter::once(self.z_s).chain(self.z.iter().copied());
        let points_1 = std::iter::once(pp.h).chain(pp.g.iter().copied());
        let lhs1 = RistrettoPoint::vartime_multiscalar_mul(scalars_1, points_1);
        let rhs1 = self.t_c + c_b.0 * challenge;

        let scalars_2 = std::iter::once(self.z_rho).chain(self.z.iter().copied());
        let points_2 = std::iter::once(pp.h).chain(c_prime.iter().copied());
        let lhs2 = RistrettoPoint::vartime_multiscalar_mul(scalars_2, points_2);
        let rhs2 = self.t_l + l * challenge;

        lhs1 == rhs1 && lhs2 == rhs2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vector_commitment::commit_vector;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn rand_point() -> RistrettoPoint {
        RistrettoPoint::random(&mut OsRng)
    }

    /// Build a consistent (c, c_prime, b, s_b, rho_prime) scenario for a
    /// permutation `perm` (0-indexed bijection of 0..n) and challenge `x`.
    fn build_scenario(
        pp: &VectorCommitParams,
        perm: &[usize],
        x: Scalar,
    ) -> (Vec<RistrettoPoint>, Vec<RistrettoPoint>, Vec<Scalar>, Scalar, Scalar) {
        let n = perm.len();
        let c: Vec<RistrettoPoint> = (0..n).map(|_| rand_point()).collect();

        let mut x_pow = Scalar::ONE;
        let mut x_powers_1indexed = Vec::with_capacity(n + 1);
        x_powers_1indexed.push(Scalar::ONE); // placeholder for index 0, unused
        for _ in 0..n {
            x_pow *= x;
            x_powers_1indexed.push(x_pow);
        }

        let b: Vec<Scalar> = perm.iter().map(|&pi| x_powers_1indexed[pi + 1]).collect();

        let rho: Vec<Scalar> = (0..n).map(|_| rand_scalar()).collect();
        let c_prime: Vec<RistrettoPoint> = (0..n).map(|i| c[perm[i]] + pp.h * rho[i]).collect();

        let rho_prime: Scalar = -rho.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();

        let s_b = rand_scalar();
        (c, c_prime, b, s_b, rho_prime)
    }

    fn compute_l(c: &[RistrettoPoint], x: Scalar) -> RistrettoPoint {
        use curve25519_dalek::traits::Identity;
        let mut x_pow = Scalar::ONE;
        let mut l = RistrettoPoint::identity();
        for ci in c.iter() {
            x_pow *= x;
            l += ci * x_pow;
        }
        l
    }

    #[test]
    fn honest_proof_verifies() {
        let pp = VectorCommitParams::setup(4);
        let perm = [2usize, 0, 3, 1];
        let x = rand_scalar();
        let (c, c_prime, b, s_b, rho_prime) = build_scenario(&pp, &perm, x);
        let c_b = commit_vector(&pp, &b, s_b);
        let l = compute_l(&c, x);

        let challenge = rand_scalar();
        let proof = ShuffleConsistencyArgument::prove(&pp, &c_prime, &b, s_b, rho_prime, challenge);
        assert!(proof.verify(&pp, &c_prime, &c_b, &l, challenge));
    }

    #[test]
    fn wrong_shuffle_output_fails() {
        let pp = VectorCommitParams::setup(4);
        let perm = [2usize, 0, 3, 1];
        let x = rand_scalar();
        let (c, mut c_prime, b, s_b, rho_prime) = build_scenario(&pp, &perm, x);
        // Corrupt one output commitment — no longer a valid re-randomized
        // permutation of `c`.
        c_prime[1] += RistrettoPoint::random(&mut OsRng);
        let c_b = commit_vector(&pp, &b, s_b);
        let l = compute_l(&c, x);

        let challenge = rand_scalar();
        let proof = ShuffleConsistencyArgument::prove(&pp, &c_prime, &b, s_b, rho_prime, challenge);
        assert!(!proof.verify(&pp, &c_prime, &c_b, &l, challenge));
    }

    #[test]
    fn wrong_permutation_used_in_c_prime_fails() {
        // c_prime built from a DIFFERENT permutation than b/rho_prime
        // claim — must be rejected.
        let pp = VectorCommitParams::setup(4);
        let perm_committed = [2usize, 0, 3, 1];
        let perm_actual_output = [1usize, 2, 0, 3];
        let x = rand_scalar();

        let n = 4;
        let c: Vec<RistrettoPoint> = (0..n).map(|_| rand_point()).collect();
        let mut x_pow = Scalar::ONE;
        let mut x_powers_1indexed = vec![Scalar::ONE];
        for _ in 0..n {
            x_pow *= x;
            x_powers_1indexed.push(x_pow);
        }
        let b: Vec<Scalar> = perm_committed.iter().map(|&pi| x_powers_1indexed[pi + 1]).collect();
        let rho: Vec<Scalar> = (0..n).map(|_| rand_scalar()).collect();
        // c_prime uses perm_actual_output, mismatched with b's perm_committed.
        let c_prime: Vec<RistrettoPoint> =
            (0..n).map(|i| c[perm_actual_output[i]] + pp.h * rho[i]).collect();
        let rho_prime: Scalar = -rho.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();
        let s_b = rand_scalar();

        let c_b = commit_vector(&pp, &b, s_b);
        let l = compute_l(&c, x);

        let challenge = rand_scalar();
        let proof = ShuffleConsistencyArgument::prove(&pp, &c_prime, &b, s_b, rho_prime, challenge);
        assert!(!proof.verify(&pp, &c_prime, &c_b, &l, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let pp = VectorCommitParams::setup(4);
        let perm = [2usize, 0, 3, 1];
        let x = rand_scalar();
        let (c, c_prime, b, s_b, rho_prime) = build_scenario(&pp, &perm, x);
        let c_b = commit_vector(&pp, &b, s_b);
        let l = compute_l(&c, x);

        let challenge = rand_scalar();
        let proof = ShuffleConsistencyArgument::prove(&pp, &c_prime, &b, s_b, rho_prime, challenge);

        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &c_prime, &c_b, &l, different_challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_length_mismatch() {
        let pp = VectorCommitParams::setup(4);
        let b = [Scalar::from(1u64), Scalar::from(2u64)]; // length 2, pp expects 4
        let c_prime: Vec<RistrettoPoint> = (0..2).map(|_| rand_point()).collect();
        ShuffleConsistencyArgument::prove(&pp, &c_prime, &b, rand_scalar(), rand_scalar(), rand_scalar());
    }
}

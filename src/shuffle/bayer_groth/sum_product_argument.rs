//! Log-round reduction of `z = sum_{i=1}^m x_i * y_i` (`m` committed
//! scalar pairs) to the minimal case, from Groth 2009
//! ("Linear Algebra with Sub-linear Zero-Knowledge Arguments"), Section
//! 4.3, "Trading Computation for Interaction" — specialized to scalars
//! (`n=1` in the paper's notation), since that is exactly the shape of
//! our `ScalarProductGate` chain.
//!
//! Unlike Section 4.2's constant-round reduction (`2m-2` commitments,
//! `O(m)` size), this recursively halves the `m` pairs `log2(m)` times,
//! sending only 2 commitments per round: `O(log m)` commitments total
//! instead of `O(m)`. See `papers/shuffle/Groth2009_LinearAlgebra_SublinearZK.pdf`,
//! Section 4.3, for the exact construction this transcribes.
//!
//! `m` must be a power of two; callers pad with `(0, 0)` pairs (which
//! contribute `0` to the sum) to reach the next power of two.
//!
//! Interactive for now: `prove`/`verify` take one challenge per round
//! (`round_challenges`, length `log2(m)`) as explicit parameters, plus
//! the final minimal-case `challenge`.

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use crate::shuffle::bayer_groth::scalar_product_gate::ScalarProductGate;

#[derive(Clone, Debug)]
pub struct SumProductRound {
    pub c_l: ScalarCommitment,
    pub c_u: ScalarCommitment,
}

#[derive(Clone, Debug)]
pub struct SumProductArgument {
    pub rounds: Vec<SumProductRound>,
    pub final_gate: ScalarProductGate,
}

fn is_power_of_two(n: usize) -> bool {
    n != 0 && (n & (n - 1)) == 0
}

impl SumProductArgument {
    /// Wire size in bytes: 2 scalar commitments per round, plus the final
    /// minimal-case gate.
    pub fn size_bytes(&self) -> usize {
        self.rounds.len() * 32 * 2 + self.final_gate.size_bytes()
    }

    /// Prove knowledge of openings `x, rx, y, sy` of `a, b` (length `m`,
    /// `m` a power of two) and `z, t` of `c`, such that `z = sum_i x_i *
    /// y_i`. Panics if `x`, `rx`, `y`, `sy` don't all share the same
    /// power-of-two length.
    pub fn prove(
        pp: &ScalarCommitParams,
        x: &[Scalar],
        rx: &[Scalar],
        y: &[Scalar],
        sy: &[Scalar],
        z: Scalar,
        t: Scalar,
        round_challenges: &[Scalar],
        challenge: Scalar,
    ) -> Self {
        let m = x.len();
        assert!(is_power_of_two(m), "m must be a power of two");
        assert_eq!(rx.len(), m);
        assert_eq!(y.len(), m);
        assert_eq!(sy.len(), m);
        let log_m = m.trailing_zeros() as usize;
        assert_eq!(round_challenges.len(), log_m, "need one challenge per round");

        let mut cur_x = x.to_vec();
        let mut cur_rx = rx.to_vec();
        let mut cur_y = y.to_vec();
        let mut cur_sy = sy.to_vec();
        let mut cur_z = z;
        let mut cur_t = t;

        let mut rounds = Vec::with_capacity(log_m);

        while cur_x.len() > 1 {
            let m2 = cur_x.len() / 2;
            let mut zl = Scalar::ZERO;
            let mut zu = Scalar::ZERO;
            for j in 0..m2 {
                zl += cur_x[2 * j + 1] * cur_y[2 * j];
                zu += cur_x[2 * j] * cur_y[2 * j + 1];
            }
            let tl = Scalar::random(&mut OsRng);
            let tu = Scalar::random(&mut OsRng);
            let c_l = commit_scalar(pp, zl, tl);
            let c_u = commit_scalar(pp, zu, tu);
            rounds.push(SumProductRound { c_l, c_u });

            let e = round_challenges[rounds.len() - 1];

            let mut next_x = Vec::with_capacity(m2);
            let mut next_rx = Vec::with_capacity(m2);
            let mut next_y = Vec::with_capacity(m2);
            let mut next_sy = Vec::with_capacity(m2);
            for j in 0..m2 {
                next_x.push(cur_x[2 * j] + e * cur_x[2 * j + 1]);
                next_rx.push(cur_rx[2 * j] + e * cur_rx[2 * j + 1]);
                next_y.push(e * cur_y[2 * j] + cur_y[2 * j + 1]);
                next_sy.push(e * cur_sy[2 * j] + cur_sy[2 * j + 1]);
            }
            cur_z = e * e * zl + e * cur_z + zu;
            cur_t = e * e * tl + e * cur_t + tu;

            cur_x = next_x;
            cur_rx = next_rx;
            cur_y = next_y;
            cur_sy = next_sy;
        }

        let final_gate = ScalarProductGate::prove(
            pp, cur_x[0], cur_rx[0], cur_y[0], cur_sy[0], cur_z, cur_t, challenge,
        );

        SumProductArgument { rounds, final_gate }
    }

    /// Verify the argument against public commitments `a, b` (length `m`,
    /// a power of two matching `self.rounds.len()`) and `c`, using the
    /// same `round_challenges`/`challenge` used in `prove`.
    pub fn verify(
        &self,
        pp: &ScalarCommitParams,
        a: &[ScalarCommitment],
        b: &[ScalarCommitment],
        c: &ScalarCommitment,
        round_challenges: &[Scalar],
        challenge: Scalar,
    ) -> bool {
        let m = a.len();
        if !is_power_of_two(m) || b.len() != m {
            return false;
        }
        let log_m = m.trailing_zeros() as usize;
        if self.rounds.len() != log_m || round_challenges.len() != log_m {
            return false;
        }

        let mut cur_a = a.to_vec();
        let mut cur_b = b.to_vec();
        let mut cur_c = *c;

        for (round, &e) in self.rounds.iter().zip(round_challenges.iter()) {
            let m2 = cur_a.len() / 2;
            let mut next_a = Vec::with_capacity(m2);
            let mut next_b = Vec::with_capacity(m2);
            for j in 0..m2 {
                next_a.push(ScalarCommitment(cur_a[2 * j].0 + cur_a[2 * j + 1].0 * e));
                next_b.push(ScalarCommitment(cur_b[2 * j].0 * e + cur_b[2 * j + 1].0));
            }
            cur_c = ScalarCommitment(round.c_l.0 * (e * e) + cur_c.0 * e + round.c_u.0);
            cur_a = next_a;
            cur_b = next_b;
        }

        self.final_gate.verify(pp, &cur_a[0], &cur_b[0], &cur_c, challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn setup_instance(m: usize) -> (ScalarCommitParams, Vec<Scalar>, Vec<Scalar>, Vec<Scalar>, Vec<Scalar>, Scalar, Scalar) {
        let pp = ScalarCommitParams::setup();
        let x: Vec<Scalar> = (0..m).map(|i| Scalar::from((i + 2) as u64)).collect();
        let y: Vec<Scalar> = (0..m).map(|i| Scalar::from((i + 3) as u64)).collect();
        let rx: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let sy: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
        let z: Scalar = x.iter().zip(y.iter()).map(|(xi, yi)| xi * yi).sum();
        let t = rand_scalar();
        (pp, x, y, rx, sy, z, t)
    }

    fn commits(pp: &ScalarCommitParams, v: &[Scalar], r: &[Scalar]) -> Vec<ScalarCommitment> {
        v.iter().zip(r.iter()).map(|(&vi, &ri)| commit_scalar(pp, vi, ri)).collect()
    }

    #[test]
    fn honest_proof_verifies_m4() {
        let (pp, x, y, rx, sy, z, t) = setup_instance(4);
        let a = commits(&pp, &x, &rx);
        let b = commits(&pp, &y, &sy);
        let c = commit_scalar(&pp, z, t);

        let round_challenges: Vec<Scalar> = (0..2).map(|_| rand_scalar()).collect();
        let challenge = rand_scalar();
        let proof = SumProductArgument::prove(&pp, &x, &rx, &y, &sy, z, t, &round_challenges, challenge);
        assert!(proof.verify(&pp, &a, &b, &c, &round_challenges, challenge));
    }

    #[test]
    fn honest_proof_verifies_m8() {
        let (pp, x, y, rx, sy, z, t) = setup_instance(8);
        let a = commits(&pp, &x, &rx);
        let b = commits(&pp, &y, &sy);
        let c = commit_scalar(&pp, z, t);

        let round_challenges: Vec<Scalar> = (0..3).map(|_| rand_scalar()).collect();
        let challenge = rand_scalar();
        let proof = SumProductArgument::prove(&pp, &x, &rx, &y, &sy, z, t, &round_challenges, challenge);
        assert!(proof.verify(&pp, &a, &b, &c, &round_challenges, challenge));
    }

    #[test]
    fn minimal_case_m1_works() {
        let (pp, x, y, rx, sy, z, t) = setup_instance(1);
        let a = commits(&pp, &x, &rx);
        let b = commits(&pp, &y, &sy);
        let c = commit_scalar(&pp, z, t);

        let round_challenges: Vec<Scalar> = vec![];
        let challenge = rand_scalar();
        let proof = SumProductArgument::prove(&pp, &x, &rx, &y, &sy, z, t, &round_challenges, challenge);
        assert!(proof.verify(&pp, &a, &b, &c, &round_challenges, challenge));
    }

    #[test]
    fn wrong_target_sum_fails() {
        let (pp, x, y, rx, sy, z, t) = setup_instance(4);
        let a = commits(&pp, &x, &rx);
        let b = commits(&pp, &y, &sy);
        let wrong_z = z + Scalar::ONE;
        let c = commit_scalar(&pp, wrong_z, t);

        let round_challenges: Vec<Scalar> = (0..2).map(|_| rand_scalar()).collect();
        let challenge = rand_scalar();
        let proof = SumProductArgument::prove(&pp, &x, &rx, &y, &sy, z, t, &round_challenges, challenge);
        assert!(!proof.verify(&pp, &a, &b, &c, &round_challenges, challenge));
    }

    #[test]
    fn tampered_commitment_fails() {
        let (pp, x, y, rx, sy, z, t) = setup_instance(4);
        let mut a = commits(&pp, &x, &rx);
        let b = commits(&pp, &y, &sy);
        let c = commit_scalar(&pp, z, t);
        a[1] = commit_scalar(&pp, Scalar::from(999u64), rx[1]);

        let round_challenges: Vec<Scalar> = (0..2).map(|_| rand_scalar()).collect();
        let challenge = rand_scalar();
        let proof = SumProductArgument::prove(&pp, &x, &rx, &y, &sy, z, t, &round_challenges, challenge);
        assert!(!proof.verify(&pp, &a, &b, &c, &round_challenges, challenge));
    }

    #[test]
    fn wrong_round_challenge_at_verify_fails() {
        let (pp, x, y, rx, sy, z, t) = setup_instance(4);
        let a = commits(&pp, &x, &rx);
        let b = commits(&pp, &y, &sy);
        let c = commit_scalar(&pp, z, t);

        let round_challenges: Vec<Scalar> = (0..2).map(|_| rand_scalar()).collect();
        let challenge = rand_scalar();
        let proof = SumProductArgument::prove(&pp, &x, &rx, &y, &sy, z, t, &round_challenges, challenge);

        let mut different = round_challenges.clone();
        different[0] += Scalar::ONE;
        assert!(!proof.verify(&pp, &a, &b, &c, &different, challenge));
    }

    #[test]
    #[should_panic]
    fn prove_panics_on_non_power_of_two() {
        let (pp, x, y, rx, sy, z, t) = setup_instance(3);
        let round_challenges: Vec<Scalar> = vec![];
        SumProductArgument::prove(&pp, &x, &rx, &y, &sy, z, t, &round_challenges, Scalar::ZERO);
    }
}

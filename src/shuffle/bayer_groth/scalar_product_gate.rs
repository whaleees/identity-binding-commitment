//! Scalar multiplication gate: proves `z = x * y` for three committed
//! scalars, without revealing `x`, `y`, or `z`.
//!
//! This is the `n=1` specialization of the "minimal case" SHVZK argument
//! from Groth, "Linear Algebra with Sub-linear Zero-Knowledge Arguments"
//! (CRYPTO 2009), Section 4.1 — see `papers/shuffle/Groth2009_LinearAlgebra_SublinearZK.pdf`.
//! The paper's protocol proves `z = x . y^T` for `n`-dimensional vectors
//! `x, y`; setting `n=1` turns the dot product into plain scalar
//! multiplication, which is exactly what the Product Argument's
//! partial-product chain needs (Fase 5).
//!
//! Interactive for now: `prove`/`verify` take the challenge as an
//! explicit parameter (see `papers/brief/shuffle-argument-roadmap.md`).

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};

#[derive(Clone, Debug)]
pub struct ScalarProductGate {
    pub a_d: RistrettoPoint,
    pub b_d: RistrettoPoint,
    pub c1: RistrettoPoint,
    pub c0: RistrettoPoint,
    pub fx: Scalar,
    pub fy: Scalar,
    pub rx: Scalar,
    pub sy: Scalar,
    pub tz: Scalar,
}

impl ScalarProductGate {
    /// Wire size in bytes: 4 points + 5 scalars, all 32 bytes each.
    pub const fn size_bytes(&self) -> usize {
        32 * 9
    }

    /// Prove knowledge of `(x, r, y, s, z, t)` such that `a = com(x; r)`,
    /// `b = com(y; s)`, `c = com(z; t)`, and `z = x * y`.
    ///
    /// `z` itself never appears in the response formulas below (only its
    /// commitment randomness `t` does) — the caller is still required to
    /// pass a `z` that opens `c` correctly, since the whole point of the
    /// gate is to prove `z = x * y` holds for `c`'s committed value.
    pub fn prove(
        pp: &ScalarCommitParams,
        x: Scalar,
        r: Scalar,
        y: Scalar,
        s: Scalar,
        _z: Scalar,
        t: Scalar,
        challenge: Scalar,
    ) -> Self {
        let dx = Scalar::random(&mut OsRng);
        let dy = Scalar::random(&mut OsRng);
        let rd = Scalar::random(&mut OsRng);
        let sd = Scalar::random(&mut OsRng);
        let t1 = Scalar::random(&mut OsRng);
        let t0 = Scalar::random(&mut OsRng);

        let a_d = (commit_scalar(pp, dx, rd)).0;
        let b_d = (commit_scalar(pp, dy, sd)).0;
        let c1 = (commit_scalar(pp, x * dy + dx * y, t1)).0;
        let c0 = (commit_scalar(pp, dx * dy, t0)).0;

        let e = challenge;
        let fx = e * x + dx;
        let fy = e * y + dy;
        let rx = e * r + rd;
        let sy = e * s + sd;
        let tz = e * e * t + e * t1 + t0;

        ScalarProductGate { a_d, b_d, c1, c0, fx, fy, rx, sy, tz }
    }

    /// Verify the argument against public commitments `a`, `b`, `c` (to
    /// `x`, `y`, `z` respectively) and the same `challenge` used in
    /// `prove`.
    pub fn verify(
        &self,
        pp: &ScalarCommitParams,
        a: &ScalarCommitment,
        b: &ScalarCommitment,
        c: &ScalarCommitment,
        challenge: Scalar,
    ) -> bool {
        let e = challenge;

        let lhs1 = a.0 * e + self.a_d;
        let rhs1 = (commit_scalar(pp, self.fx, self.rx)).0;

        let lhs2 = b.0 * e + self.b_d;
        let rhs2 = (commit_scalar(pp, self.fy, self.sy)).0;

        let lhs3 = c.0 * (e * e) + self.c1 * e + self.c0;
        let rhs3 = (commit_scalar(pp, self.fx * self.fy, self.tz)).0;

        lhs1 == rhs1 && lhs2 == rhs2 && lhs3 == rhs3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    #[test]
    fn honest_proof_verifies() {
        let pp = ScalarCommitParams::setup();
        let x = Scalar::from(6u64);
        let y = Scalar::from(7u64);
        let z = x * y;
        let (r, s, t) = (rand_scalar(), rand_scalar(), rand_scalar());

        let a = commit_scalar(&pp, x, r);
        let b = commit_scalar(&pp, y, s);
        let c = commit_scalar(&pp, z, t);

        let challenge = rand_scalar();
        let proof = ScalarProductGate::prove(&pp, x, r, y, s, z, t, challenge);
        assert!(proof.verify(&pp, &a, &b, &c, challenge));
    }

    #[test]
    fn wrong_product_fails() {
        let pp = ScalarCommitParams::setup();
        let x = Scalar::from(6u64);
        let y = Scalar::from(7u64);
        let wrong_z = Scalar::from(43u64); // should be 42
        let (r, s, t) = (rand_scalar(), rand_scalar(), rand_scalar());

        let a = commit_scalar(&pp, x, r);
        let b = commit_scalar(&pp, y, s);
        let c = commit_scalar(&pp, wrong_z, t);

        let challenge = rand_scalar();
        let proof = ScalarProductGate::prove(&pp, x, r, y, s, wrong_z, t, challenge);
        assert!(!proof.verify(&pp, &a, &b, &c, challenge));
    }

    #[test]
    fn mismatched_commitment_fails() {
        let pp = ScalarCommitParams::setup();
        let x = Scalar::from(6u64);
        let y = Scalar::from(7u64);
        let z = x * y;
        let (r, s, t) = (rand_scalar(), rand_scalar(), rand_scalar());

        let b = commit_scalar(&pp, y, s);
        let c = commit_scalar(&pp, z, t);

        let challenge = rand_scalar();
        let proof = ScalarProductGate::prove(&pp, x, r, y, s, z, t, challenge);

        let other_a = commit_scalar(&pp, Scalar::from(99u64), r);
        assert!(!proof.verify(&pp, &other_a, &b, &c, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let pp = ScalarCommitParams::setup();
        let x = Scalar::from(6u64);
        let y = Scalar::from(7u64);
        let z = x * y;
        let (r, s, t) = (rand_scalar(), rand_scalar(), rand_scalar());

        let a = commit_scalar(&pp, x, r);
        let b = commit_scalar(&pp, y, s);
        let c = commit_scalar(&pp, z, t);

        let challenge = rand_scalar();
        let proof = ScalarProductGate::prove(&pp, x, r, y, s, z, t, challenge);

        let different_challenge = rand_scalar();
        assert!(!proof.verify(&pp, &a, &b, &c, different_challenge));
    }

    #[test]
    fn zero_operands_work() {
        // Edge case: x=0, y=0 -> z=0. Degenerate but should still hold.
        let pp = ScalarCommitParams::setup();
        let x = Scalar::ZERO;
        let y = Scalar::ZERO;
        let z = Scalar::ZERO;
        let (r, s, t) = (rand_scalar(), rand_scalar(), rand_scalar());

        let a = commit_scalar(&pp, x, r);
        let b = commit_scalar(&pp, y, s);
        let c = commit_scalar(&pp, z, t);

        let challenge = rand_scalar();
        let proof = ScalarProductGate::prove(&pp, x, r, y, s, z, t, challenge);
        assert!(proof.verify(&pp, &a, &b, &c, challenge));
    }
}

//! Value Switch Gate: proves two commitments — under DIFFERENT generator
//! pairs — open to the SAME scalar value.
//!
//! Not a paper transcription — a small, standard Sigma-protocol
//! composition (AND-composition sharing one response variable; the
//! textbook technique for proving one secret satisfies two equations at
//! once) derived for this module's specific integration need: Stage 2's
//! updated balance is built as a homomorphic combination under
//! [`crate::vector_commitment::VectorCommitParams`]' generators
//! (matching [`crate::shuffle::bayer_groth::shuffle_argument::ShuffleArgument`]'s
//! convention, which this module reuses unchanged for the shuffle
//! half), while Stage 4 ([`crate::range_check::persephone`]) needs that
//! same value committed under `ScalarCommitParams`' generators to run
//! its range check. This gate is the bridge.
//!
//! ## Derivation (hand-verified before implementing)
//! For `P_A = v*g_A + r_A*h_A` and `P_B = v*g_B + r_B*h_B` (same `v`,
//! independent `r_A, r_B`, independent generator pairs): sample masks
//! `d_v, d_rA, d_rB`; compute `T_A = d_v*g_A + d_rA*h_A`, `T_B = d_v*g_B
//! + d_rB*h_B` (the SAME `d_v` in both); challenge `e`; responses `z_v =
//! d_v + e*v`, `z_rA = d_rA + e*r_A`, `z_rB = d_rB + e*r_B`.
//! Verification: `z_v*g_A + z_rA*h_A =? T_A + e*P_A` AND `z_v*g_B +
//! z_rB*h_B =? T_B + e*P_B`. Expanding the first check's left side:
//! `(d_v+ev)g_A + (d_rA+er_A)h_A = (d_v g_A+d_rA h_A) + e(v g_A+r_A h_A)
//! = T_A + e*P_A` — matches, since `v*g_A+r_A*h_A = P_A` by definition
//! of `P_A`. The second check is structurally identical. Reusing the
//! SAME `z_v` in both equations is what soundness-binds the two
//! commitments to one shared `v`: two accepting transcripts at
//! different challenges `e, e'` yield `v = (z_v-z_v')/(e-e')` from
//! EITHER equation (standard special-soundness extraction), and because
//! `z_v` is shared, it's the same `v` both times.
//!
//! Interactive for now: `challenge` is an explicit `Scalar` parameter,
//! matching this crate's general Sigma-protocol convention (unlike the
//! Persephone module family, this gate has no size-bound-check role, so
//! there's no reason to depart from the usual full-range challenge).

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

#[derive(Clone, Copy, Debug)]
pub struct ValueSwitchGate {
    pub t_a: RistrettoPoint,
    pub t_b: RistrettoPoint,
    pub z_v: Scalar,
    pub z_ra: Scalar,
    pub z_rb: Scalar,
}

impl ValueSwitchGate {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 * 5
    }

    /// Prove `p_a = v*g_a + r_a*h_a` and `p_b = v*g_b + r_b*h_b` (same
    /// `v`, independent `r_a`/`r_b`) for the given generators.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        g_a: RistrettoPoint,
        h_a: RistrettoPoint,
        g_b: RistrettoPoint,
        h_b: RistrettoPoint,
        v: Scalar,
        r_a: Scalar,
        r_b: Scalar,
        challenge: Scalar,
    ) -> Self {
        let d_v = Scalar::random(&mut OsRng);
        let d_ra = Scalar::random(&mut OsRng);
        let d_rb = Scalar::random(&mut OsRng);

        let t_a = d_v * g_a + d_ra * h_a;
        let t_b = d_v * g_b + d_rb * h_b;

        let z_v = d_v + challenge * v;
        let z_ra = d_ra + challenge * r_a;
        let z_rb = d_rb + challenge * r_b;

        ValueSwitchGate { t_a, t_b, z_v, z_ra, z_rb }
    }

    /// Verify against public `p_a`, `p_b` (the two commitments), the
    /// same generators used in `prove`, and the same `challenge`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        g_a: RistrettoPoint,
        h_a: RistrettoPoint,
        p_a: RistrettoPoint,
        g_b: RistrettoPoint,
        h_b: RistrettoPoint,
        p_b: RistrettoPoint,
        challenge: Scalar,
    ) -> bool {
        let lhs_a = self.z_v * g_a + self.z_ra * h_a;
        let rhs_a = self.t_a + challenge * p_a;
        let lhs_b = self.z_v * g_b + self.z_rb * h_b;
        let rhs_b = self.t_b + challenge * p_b;
        lhs_a == rhs_a && lhs_b == rhs_b
    }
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

    #[test]
    fn honest_proof_verifies() {
        let (g_a, h_a, g_b, h_b) = (rand_point(), rand_point(), rand_point(), rand_point());
        let (v, r_a, r_b) = (rand_scalar(), rand_scalar(), rand_scalar());
        let p_a = v * g_a + r_a * h_a;
        let p_b = v * g_b + r_b * h_b;
        let challenge = rand_scalar();

        let proof = ValueSwitchGate::prove(g_a, h_a, g_b, h_b, v, r_a, r_b, challenge);
        assert!(proof.verify(g_a, h_a, p_a, g_b, h_b, p_b, challenge));
    }

    #[test]
    fn different_values_fails() {
        let (g_a, h_a, g_b, h_b) = (rand_point(), rand_point(), rand_point(), rand_point());
        let (v, r_a, r_b) = (rand_scalar(), rand_scalar(), rand_scalar());
        let p_a = v * g_a + r_a * h_a;
        let p_b = (v + Scalar::ONE) * g_b + r_b * h_b; // different value under B
        let challenge = rand_scalar();

        let proof = ValueSwitchGate::prove(g_a, h_a, g_b, h_b, v, r_a, r_b, challenge);
        assert!(!proof.verify(g_a, h_a, p_a, g_b, h_b, p_b, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let (g_a, h_a, g_b, h_b) = (rand_point(), rand_point(), rand_point(), rand_point());
        let (v, r_a, r_b) = (rand_scalar(), rand_scalar(), rand_scalar());
        let p_a = v * g_a + r_a * h_a;
        let p_b = v * g_b + r_b * h_b;
        let challenge = rand_scalar();

        let proof = ValueSwitchGate::prove(g_a, h_a, g_b, h_b, v, r_a, r_b, challenge);
        let wrong_p_a = p_a + rand_point();
        assert!(!proof.verify(g_a, h_a, wrong_p_a, g_b, h_b, p_b, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (g_a, h_a, g_b, h_b) = (rand_point(), rand_point(), rand_point(), rand_point());
        let (v, r_a, r_b) = (rand_scalar(), rand_scalar(), rand_scalar());
        let p_a = v * g_a + r_a * h_a;
        let p_b = v * g_b + r_b * h_b;
        let challenge = rand_scalar();

        let proof = ValueSwitchGate::prove(g_a, h_a, g_b, h_b, v, r_a, r_b, challenge);
        assert!(!proof.verify(g_a, h_a, p_a, g_b, h_b, p_b, challenge + Scalar::ONE));
    }

    #[test]
    fn tampered_response_fails() {
        let (g_a, h_a, g_b, h_b) = (rand_point(), rand_point(), rand_point(), rand_point());
        let (v, r_a, r_b) = (rand_scalar(), rand_scalar(), rand_scalar());
        let p_a = v * g_a + r_a * h_a;
        let p_b = v * g_b + r_b * h_b;
        let challenge = rand_scalar();

        let mut proof = ValueSwitchGate::prove(g_a, h_a, g_b, h_b, v, r_a, r_b, challenge);
        proof.z_v += Scalar::ONE;
        assert!(!proof.verify(g_a, h_a, p_a, g_b, h_b, p_b, challenge));
    }
}

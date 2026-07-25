//! Π.VVer — value-consistency proof (paper Protocol 2).

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use rand_core::OsRng;

use crate::commitment::Commitment;
use crate::params::PublicParams;
use crate::transcript::TranscriptProtocol;

/// The prover's secret Round-1 nonces, consumed by [`VVerNonces::respond`].
#[derive(Clone, Debug)]
pub struct VVerNonces {
    a_iden: Scalar,
    a_ran: Scalar,
}

impl VVerNonces {
    /// Round 3 (prover): answer `beta`.
    pub fn respond(self, beta: Scalar, id: Scalar, blinding: Scalar) -> (Scalar, Scalar) {
        let z_iden = self.a_iden + beta * id;
        let z_ran = self.a_ran + beta * blinding;
        (z_iden, z_ran)
    }
}

#[derive(Clone, Debug)]
pub struct VVerProof {
    pub t: RistrettoPoint,
    pub z_iden: Scalar,
    pub z_ran: Scalar,
}

impl VVerProof {
    /// Round 1 (prover): sample the nonces and emit the first message `t`.
    pub fn commit(pp: &PublicParams) -> (VVerNonces, RistrettoPoint) {
        let a_iden = Scalar::random(&mut OsRng);
        let a_ran = Scalar::random(&mut OsRng);
        let t = a_iden * pp.g + a_ran * pp.k;
        (VVerNonces { a_iden, a_ran }, t)
    }

    /// Assemble the proof object from the interactive messages.
    pub fn from_parts(t: RistrettoPoint, z_iden: Scalar, z_ran: Scalar) -> Self {
        VVerProof { t, z_iden, z_ran }
    }

    /// Verifier's final check against an explicit Round-2 challenge `beta`.
    pub fn check(&self, pp: &PublicParams, c: &Commitment, value: Scalar, beta: Scalar) -> bool {
        let stripped = c.0 - value * pp.h;
        let lhs = self.z_iden * pp.g + self.z_ran * pp.k;
        let rhs = self.t + beta * stripped;
        lhs == rhs
    }

    /// Prove that `c` commits to the public `value` (Fiat-Shamir).
    pub fn prove(
        pp: &PublicParams,
        c: &Commitment,
        value: Scalar,
        id: Scalar,
        blinding: Scalar,
        transcript: &mut Transcript,
    ) -> Self {
        let (nonces, t) = Self::commit(pp);
        let beta = fiat_shamir_challenge(pp, c, value, &t, transcript);
        let (z_iden, z_ran) = nonces.respond(beta, id, blinding);
        Self::from_parts(t, z_iden, z_ran)
    }

    /// Verify that `c` commits to the public `value` (Fiat-Shamir).
    pub fn verify(
        &self,
        pp: &PublicParams,
        c: &Commitment,
        value: Scalar,
        transcript: &mut Transcript,
    ) -> bool {
        let beta = fiat_shamir_challenge(pp, c, value, &self.t, transcript);
        self.check(pp, c, value, beta)
    }
}

/// Derive the Fiat-Shamir challenge, binding the full statement and `t`.
fn fiat_shamir_challenge(
    pp: &PublicParams,
    c: &Commitment,
    value: Scalar,
    t: &RistrettoPoint,
    transcript: &mut Transcript,
) -> Scalar {
    transcript.ibc_domain_sep(b"vver");
    transcript.append_params(pp);
    transcript.append_point(b"c", &c.0);
    transcript.append_scalar(b"v", &value);
    transcript.append_point(b"t", t);
    transcript.challenge_scalar(b"beta")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commitment::commit;
    use crate::params::{hash_identity, value_to_scalar};
    use crate::transcript::random_challenge;

    fn pp() -> PublicParams {
        PublicParams::setup()
    }

    fn fresh_transcript() -> Transcript {
        Transcript::new(b"test-vver")
    }

    #[test]
    fn correct_value_verifies() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let proof = VVerProof::prove(&pp, &c, v, id, r, &mut fresh_transcript());
        assert!(proof.verify(&pp, &c, v, &mut fresh_transcript()));
    }

    #[test]
    fn wrong_public_value_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let claimed = value_to_scalar(9_999);
        let proof = VVerProof::prove(&pp, &c, claimed, id, r, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c, claimed, &mut fresh_transcript()));
    }

    #[test]
    fn wrong_identity_witness_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let bad_id = hash_identity(b"user_99");
        let proof = VVerProof::prove(&pp, &c, v, bad_id, r, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c, v, &mut fresh_transcript()));
    }

    #[test]
    fn wrong_blinding_witness_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let bad_r = Scalar::from(1u64);
        let proof = VVerProof::prove(&pp, &c, v, id, bad_r, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c, v, &mut fresh_transcript()));
    }

    #[test]
    fn proof_is_bound_to_the_claimed_value() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let proof = VVerProof::prove(&pp, &c, v, id, r, &mut fresh_transcript());

        let other_value = value_to_scalar(1_501);
        assert!(!proof.verify(&pp, &c, other_value, &mut fresh_transcript()));
    }

    #[test]
    fn proof_against_different_commitment_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let proof = VVerProof::prove(&pp, &c, v, id, r, &mut fresh_transcript());

        let other_c = commit(&pp, hash_identity(b"other"), v, Scalar::from(7u64));
        assert!(!proof.verify(&pp, &other_c, v, &mut fresh_transcript()));
    }

    #[test]
    fn zero_value_verifies() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(0);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let proof = VVerProof::prove(&pp, &c, v, id, r, &mut fresh_transcript());
        assert!(proof.verify(&pp, &c, v, &mut fresh_transcript()));
    }

    #[test]
    fn mismatched_transcripts_fail() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let proof = VVerProof::prove(&pp, &c, v, id, r, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c, v, &mut Transcript::new(b"other-session")));
    }

    #[test]
    fn two_proofs_for_same_statement_differ() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let p1 = VVerProof::prove(&pp, &c, v, id, r, &mut fresh_transcript());
        let p2 = VVerProof::prove(&pp, &c, v, id, r, &mut fresh_transcript());
        assert_ne!(p1.t, p2.t);
    }

    #[test]
    fn interactive_roundtrip_verifies() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let (nonces, t) = VVerProof::commit(&pp);
        let beta = random_challenge();
        let (z_iden, z_ran) = nonces.respond(beta, id, r);
        let proof = VVerProof::from_parts(t, z_iden, z_ran);

        assert!(proof.check(&pp, &c, v, beta));
    }

    #[test]
    fn interactive_wrong_value_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let (nonces, t) = VVerProof::commit(&pp);
        let beta = random_challenge();
        let (z_iden, z_ran) = nonces.respond(beta, id, r);
        let proof = VVerProof::from_parts(t, z_iden, z_ran);

        let claimed = value_to_scalar(9_999);
        assert!(!proof.check(&pp, &c, claimed, beta));
    }

    #[test]
    fn interactive_wrong_challenge_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let (nonces, t) = VVerProof::commit(&pp);
        let beta = random_challenge();
        let (z_iden, z_ran) = nonces.respond(beta, id, r);
        let proof = VVerProof::from_parts(t, z_iden, z_ran);

        assert!(!proof.check(&pp, &c, v, random_challenge()));
    }

    #[test]
    fn fiat_shamir_is_the_interactive_protocol_at_a_derived_challenge() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let proof = VVerProof::prove(&pp, &c, v, id, r, &mut fresh_transcript());
        let beta = fiat_shamir_challenge(&pp, &c, v, &proof.t, &mut fresh_transcript());

        assert!(proof.check(&pp, &c, v, beta));
    }
}

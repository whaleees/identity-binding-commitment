//! Π.IDEq — identity-equality proof (paper Protocol 1).

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use rand_core::OsRng;

use crate::commitment::Commitment;
use crate::params::PublicParams;
use crate::transcript::TranscriptProtocol;

/// The prover's secret Round-1 nonces, consumed by [`IdEqNonces::respond`].
#[derive(Clone, Debug)]
pub struct IdEqNonces {
    a_val: Scalar,
    a_ran: Scalar,
}

impl IdEqNonces {
    /// Round 3 (prover): answer `beta` using both commitments' openings.
    pub fn respond(
        self,
        beta: Scalar,
        (v0, r0): (Scalar, Scalar),
        (v1, r1): (Scalar, Scalar),
    ) -> (Scalar, Scalar) {
        let z_val = self.a_val + beta * (v0 - v1);
        let z_ran = self.a_ran + beta * (r0 - r1);
        (z_val, z_ran)
    }
}

#[derive(Clone, Debug)]
pub struct IdEqProof {
    pub t: RistrettoPoint,
    pub z_val: Scalar,
    pub z_ran: Scalar,
}

impl IdEqProof {
    /// Round 1 (prover): sample the nonces and emit the first message `t`.
    pub fn commit(pp: &PublicParams) -> (IdEqNonces, RistrettoPoint) {
        let a_val = Scalar::random(&mut OsRng);
        let a_ran = Scalar::random(&mut OsRng);
        let t = a_val * pp.h + a_ran * pp.k;
        (IdEqNonces { a_val, a_ran }, t)
    }

    /// Assemble the proof object from the interactive messages.
    pub fn from_parts(t: RistrettoPoint, z_val: Scalar, z_ran: Scalar) -> Self {
        IdEqProof { t, z_val, z_ran }
    }

    /// Verifier's final check against an explicit Round-2 challenge `beta`.
    pub fn check(&self, pp: &PublicParams, c0: &Commitment, c1: &Commitment, beta: Scalar) -> bool {
        let lhs = self.z_val * pp.h + self.z_ran * pp.k;
        let rhs = self.t + beta * (c0.0 - c1.0);
        lhs == rhs
    }

    /// Prove that `c0` and `c1` commit to the same identity (Fiat-Shamir).
    pub fn prove(
        pp: &PublicParams,
        c0: &Commitment,
        c1: &Commitment,
        (v0, r0): (Scalar, Scalar),
        (v1, r1): (Scalar, Scalar),
        transcript: &mut Transcript,
    ) -> Self {
        let (nonces, t) = Self::commit(pp);
        let beta = fiat_shamir_challenge(pp, c0, c1, &t, transcript);
        let (z_val, z_ran) = nonces.respond(beta, (v0, r0), (v1, r1));
        Self::from_parts(t, z_val, z_ran)
    }

    /// Verify that `c0` and `c1` commit to the same identity (Fiat-Shamir).
    pub fn verify(
        &self,
        pp: &PublicParams,
        c0: &Commitment,
        c1: &Commitment,
        transcript: &mut Transcript,
    ) -> bool {
        let beta = fiat_shamir_challenge(pp, c0, c1, &self.t, transcript);
        self.check(pp, c0, c1, beta)
    }
}

/// Derive the Fiat-Shamir challenge, binding the full statement and `t`.
fn fiat_shamir_challenge(
    pp: &PublicParams,
    c0: &Commitment,
    c1: &Commitment,
    t: &RistrettoPoint,
    transcript: &mut Transcript,
) -> Scalar {
    transcript.ibc_domain_sep(b"ideq");
    transcript.append_params(pp);
    transcript.append_point(b"c0", &c0.0);
    transcript.append_point(b"c1", &c1.0);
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
        Transcript::new(b"test-ideq")
    }

    #[test]
    fn same_identity_verifies() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let (v0, r0) = (value_to_scalar(1_500), Scalar::from(99u64));
        let (v1, r1) = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, id, v0, r0);
        let c1 = commit(&pp, id, v1, r1);

        let proof = IdEqProof::prove(&pp, &c0, &c1, (v0, r0), (v1, r1), &mut fresh_transcript());
        assert!(proof.verify(&pp, &c0, &c1, &mut fresh_transcript()));
    }

    #[test]
    fn different_identities_fail() {
        let pp = pp();
        let (v0, r0) = (value_to_scalar(1_500), Scalar::from(99u64));
        let (v1, r1) = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, hash_identity(b"user_42"), v0, r0);
        let c1 = commit(&pp, hash_identity(b"user_99"), v1, r1);

        let proof = IdEqProof::prove(&pp, &c0, &c1, (v0, r0), (v1, r1), &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c0, &c1, &mut fresh_transcript()));
    }

    #[test]
    fn wrong_witnesses_fail() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let (v0, r0) = (value_to_scalar(1_500), Scalar::from(99u64));
        let (v1, r1) = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, id, v0, r0);
        let c1 = commit(&pp, id, v1, r1);

        let bad_v0 = value_to_scalar(9_999);
        let proof = IdEqProof::prove(
            &pp,
            &c0,
            &c1,
            (bad_v0, r0),
            (v1, r1),
            &mut fresh_transcript(),
        );
        assert!(!proof.verify(&pp, &c0, &c1, &mut fresh_transcript()));
    }

    #[test]
    fn proof_is_bound_to_the_commitment_pair() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let (v0, r0) = (value_to_scalar(1_500), Scalar::from(99u64));
        let (v1, r1) = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, id, v0, r0);
        let c1 = commit(&pp, id, v1, r1);

        let proof = IdEqProof::prove(&pp, &c0, &c1, (v0, r0), (v1, r1), &mut fresh_transcript());

        assert!(!proof.verify(&pp, &c1, &c0, &mut fresh_transcript()));

        let c2 = commit(&pp, id, value_to_scalar(5), Scalar::from(1u64));
        assert!(!proof.verify(&pp, &c0, &c2, &mut fresh_transcript()));
    }

    #[test]
    fn identical_commitments_verify() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let (v, r) = (value_to_scalar(1_500), Scalar::from(99u64));
        let c = commit(&pp, id, v, r);

        let proof = IdEqProof::prove(&pp, &c, &c, (v, r), (v, r), &mut fresh_transcript());
        assert!(proof.verify(&pp, &c, &c, &mut fresh_transcript()));
    }

    #[test]
    fn mismatched_transcripts_fail() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let (v0, r0) = (value_to_scalar(1_500), Scalar::from(99u64));
        let (v1, r1) = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, id, v0, r0);
        let c1 = commit(&pp, id, v1, r1);

        let proof = IdEqProof::prove(&pp, &c0, &c1, (v0, r0), (v1, r1), &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c0, &c1, &mut Transcript::new(b"other-session")));
    }

    #[test]
    fn two_proofs_for_same_statement_differ() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let (v0, r0) = (value_to_scalar(1_500), Scalar::from(99u64));
        let (v1, r1) = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, id, v0, r0);
        let c1 = commit(&pp, id, v1, r1);

        let p1 = IdEqProof::prove(&pp, &c0, &c1, (v0, r0), (v1, r1), &mut fresh_transcript());
        let p2 = IdEqProof::prove(&pp, &c0, &c1, (v0, r0), (v1, r1), &mut fresh_transcript());
        assert_ne!(p1.t, p2.t);
    }

    #[test]
    fn interactive_roundtrip_verifies() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let opening0 = (value_to_scalar(1_500), Scalar::from(99u64));
        let opening1 = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, id, opening0.0, opening0.1);
        let c1 = commit(&pp, id, opening1.0, opening1.1);

        let (nonces, t) = IdEqProof::commit(&pp);
        let beta = random_challenge();
        let (z_val, z_ran) = nonces.respond(beta, opening0, opening1);
        let proof = IdEqProof::from_parts(t, z_val, z_ran);

        assert!(proof.check(&pp, &c0, &c1, beta));
    }

    #[test]
    fn interactive_different_identities_fail() {
        let pp = pp();
        let opening0 = (value_to_scalar(1_500), Scalar::from(99u64));
        let opening1 = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, hash_identity(b"user_42"), opening0.0, opening0.1);
        let c1 = commit(&pp, hash_identity(b"user_99"), opening1.0, opening1.1);

        let (nonces, t) = IdEqProof::commit(&pp);
        let beta = random_challenge();
        let (z_val, z_ran) = nonces.respond(beta, opening0, opening1);
        let proof = IdEqProof::from_parts(t, z_val, z_ran);

        assert!(!proof.check(&pp, &c0, &c1, beta));
    }

    #[test]
    fn interactive_wrong_challenge_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let opening0 = (value_to_scalar(1_500), Scalar::from(99u64));
        let opening1 = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, id, opening0.0, opening0.1);
        let c1 = commit(&pp, id, opening1.0, opening1.1);

        let (nonces, t) = IdEqProof::commit(&pp);
        let beta = random_challenge();
        let (z_val, z_ran) = nonces.respond(beta, opening0, opening1);
        let proof = IdEqProof::from_parts(t, z_val, z_ran);

        assert!(!proof.check(&pp, &c0, &c1, beta + Scalar::ONE));
    }

    #[test]
    fn fiat_shamir_uses_the_interactive_core() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let opening0 = (value_to_scalar(1_500), Scalar::from(99u64));
        let opening1 = (value_to_scalar(80), Scalar::from(7u64));
        let c0 = commit(&pp, id, opening0.0, opening0.1);
        let c1 = commit(&pp, id, opening1.0, opening1.1);

        let proof = IdEqProof::prove(&pp, &c0, &c1, opening0, opening1, &mut fresh_transcript());
        let beta = fiat_shamir_challenge(&pp, &c0, &c1, &proof.t, &mut fresh_transcript());

        assert!(proof.check(&pp, &c0, &c1, beta));
    }
}

//! Knowledge-of-opening proof (Okamoto/Schnorr over three generators).
//!
//! Proves knowledge of `(id, v, r)` such that `c = id·g + v·h + r·k`
//! without revealing any of them. Non-interactive via Fiat-Shamir.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use rand_core::OsRng;

use crate::commitment::Commitment;
use crate::params::PublicParams;
use crate::transcript::TranscriptProtocol;

#[derive(Clone, Debug)]
pub struct OpeningProof {
    pub t: RistrettoPoint,
    pub z1: Scalar,
    pub z2: Scalar,
    pub z3: Scalar,
}

impl OpeningProof {
    /// Prove knowledge of the opening `(id, value, blinding)` of `c`.
    ///
    /// The transcript is passed in so composed proofs (like Π.VVer) can
    /// bind multiple sub-proofs to one Fiat-Shamir context.
    pub fn prove(
        pp: &PublicParams,
        c: &Commitment,
        id: Scalar,
        value: Scalar,
        blinding: Scalar,
        transcript: &mut Transcript,
    ) -> Self {
        // 1. Random masks
        let a1 = Scalar::random(&mut OsRng);
        let a2 = Scalar::random(&mut OsRng);
        let a3 = Scalar::random(&mut OsRng);

        let t = a1 * pp.g + a2 * pp.h + a3 * pp.k;

        // 2. Fiat-Shamir challenge
        transcript.ibc_domain_sep(b"opening");
        transcript.append_point(b"g", &pp.g);
        transcript.append_point(b"h", &pp.h);
        transcript.append_point(b"k", &pp.k);
        transcript.append_point(b"c", &c.0);
        transcript.append_point(b"t", &t);
        let e = transcript.challenge_scalar(b"e");

        // 3. Responses
        let z1 = a1 + e * id;
        let z2 = a2 + e * value;
        let z3 = a3 + e * blinding;

        OpeningProof { t, z1, z2, z3 }
    }

    /// Verify that the prover knows a valid opening of `c`.
    pub fn verify(
        &self,
        pp: &PublicParams,
        c: &Commitment,
        transcript: &mut Transcript,
    ) -> bool {
        // Recompute the same challenge the prover derived
        transcript.ibc_domain_sep(b"opening");
        transcript.append_point(b"g", &pp.g);
        transcript.append_point(b"h", &pp.h);
        transcript.append_point(b"k", &pp.k);
        transcript.append_point(b"c", &c.0);
        transcript.append_point(b"t", &self.t);
        let e = transcript.challenge_scalar(b"e");

        // Check: z1·g + z2·h + z3·k == t + e·c
        let lhs = self.z1 * pp.g + self.z2 * pp.h + self.z3 * pp.k;
        let rhs = self.t + e * c.0;

        lhs == rhs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commitment::commit;
    use crate::params::{hash_identity, value_to_scalar};

    fn pp() -> PublicParams {
        PublicParams::setup()
    }

    fn fresh_transcript() -> Transcript {
        Transcript::new(b"test-opening")
    }

    #[test]
    fn honest_proof_verifies() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let proof = OpeningProof::prove(&pp, &c, id, v, r, &mut fresh_transcript());
        assert!(proof.verify(&pp, &c, &mut fresh_transcript()));
    }

    #[test]
    fn wrong_identity_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let bad_id = hash_identity(b"user_99");
        let proof = OpeningProof::prove(&pp, &c, bad_id, v, r, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c, &mut fresh_transcript()));
    }

    #[test]
    fn wrong_value_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let bad_v = value_to_scalar(9_999);
        let proof = OpeningProof::prove(&pp, &c, id, bad_v, r, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c, &mut fresh_transcript()));
    }

    #[test]
    fn wrong_blinding_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let bad_r = Scalar::from(1u64);
        let proof = OpeningProof::prove(&pp, &c, id, v, bad_r, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c, &mut fresh_transcript()));
    }

    #[test]
    fn proof_against_different_commitment_fails() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let proof = OpeningProof::prove(&pp, &c, id, v, r, &mut fresh_transcript());

        let other_c = commit(&pp, hash_identity(b"other"), v, r);
        assert!(!proof.verify(&pp, &other_c, &mut fresh_transcript()));
    }

    #[test]
    fn two_proofs_for_same_commitment_differ() {
        let pp = pp();
        let id = hash_identity(b"user_42");
        let v = value_to_scalar(1_500);
        let r = Scalar::from(99u64);
        let c = commit(&pp, id, v, r);

        let p1 = OpeningProof::prove(&pp, &c, id, v, r, &mut fresh_transcript());
        let p2 = OpeningProof::prove(&pp, &c, id, v, r, &mut fresh_transcript());

        // Different random masks → different t and z values
        assert_ne!(p1.t, p2.t);
    }
}

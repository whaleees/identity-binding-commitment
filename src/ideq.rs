//! Π.IDEq — identity-equality proof (paper Protocol 1).
//!
//! Proves that two commitments `c0 = id0·g + v0·h + r0·k` and
//! `c1 = id1·g + v1·h + r1·k` bind the **same identity** (`id0 = id1`)
//! without revealing the identity, the values, or the blindings.
//!
//! # How it works
//!
//! Subtract the commitments. If (and only if, under binding) the identities
//! are equal, the `id·g` terms cancel:
//!
//! ```text
//! Δ = c0 − c1 = (id0 − id1)·g + (v0 − v1)·h + (r0 − r1)·k
//!             =                 (v0 − v1)·h + (r0 − r1)·k     when id0 = id1
//! ```
//!
//! So "same identity" reduces to: `Δ` opens over the bases `{h, k}` alone,
//! with **no** `g` component. The prover demonstrates knowledge of such an
//! opening — the witnesses are `w_val = v0 − v1` and `w_ran = r0 − r1` — via
//! a two-base Okamoto/Schnorr Sigma protocol, exactly the [`OpeningProof`]
//! machinery restricted to two generators:
//!
//! ```text
//! Prover:   α_val, α_ran ← random;   t = α_val·h + α_ran·k
//! Both:     β = Hash(transcript ‖ g,h,k ‖ c0,c1 ‖ t)          (Fiat-Shamir)
//! Prover:   z_val = α_val + β·(v0 − v1);   z_ran = α_ran + β·(r0 − r1)
//! Verifier: accept iff  z_val·h + z_ran·k == t + β·(c0 − c1)
//! ```
//!
//! Soundness rests on the independence of the generators: a prover whose
//! `id0 ≠ id1` would need to express the leftover `(id0 − id1)·g` in terms
//! of `h` and `k`, i.e. find a discrete-log relation among hash-derived
//! generators (CDLS, Theorem 2 — "folklore" equality proof).
//!
//! [`OpeningProof`]: crate::opening::OpeningProof

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use rand_core::OsRng;

use crate::commitment::Commitment;
use crate::params::PublicParams;
use crate::transcript::TranscriptProtocol;

#[derive(Clone, Debug)]
pub struct IdEqProof {
    pub t: RistrettoPoint,
    pub z_val: Scalar,
    pub z_ran: Scalar,
}

impl IdEqProof {
    /// Prove that `c0` and `c1` commit to the same identity.
    ///
    /// Each opening is the `(value, blinding)` pair of its commitment. The
    /// prover — notably — never touches the identity scalar itself: equality
    /// is proven through cancellation, not through knowledge of `id`.
    pub fn prove(
        pp: &PublicParams,
        c0: &Commitment,
        c1: &Commitment,
        (v0, r0): (Scalar, Scalar),
        (v1, r1): (Scalar, Scalar),
        transcript: &mut Transcript,
    ) -> Self {
        // 1. Random masks over the two bases that remain after cancellation
        let a_val = Scalar::random(&mut OsRng);
        let a_ran = Scalar::random(&mut OsRng);

        let t = a_val * pp.h + a_ran * pp.k;

        // 2. Fiat-Shamir challenge over statement (c0, c1) and commitment t
        transcript.ibc_domain_sep(b"ideq");
        transcript.append_point(b"g", &pp.g);
        transcript.append_point(b"h", &pp.h);
        transcript.append_point(b"k", &pp.k);
        transcript.append_point(b"c0", &c0.0);
        transcript.append_point(b"c1", &c1.0);
        transcript.append_point(b"t", &t);
        let beta = transcript.challenge_scalar(b"beta");

        // 3. Responses over the difference witnesses
        let z_val = a_val + beta * (v0 - v1);
        let z_ran = a_ran + beta * (r0 - r1);

        IdEqProof { t, z_val, z_ran }
    }

    /// Verify that `c0` and `c1` commit to the same identity.
    pub fn verify(
        &self,
        pp: &PublicParams,
        c0: &Commitment,
        c1: &Commitment,
        transcript: &mut Transcript,
    ) -> bool {
        // Recompute the same challenge the prover derived
        transcript.ibc_domain_sep(b"ideq");
        transcript.append_point(b"g", &pp.g);
        transcript.append_point(b"h", &pp.h);
        transcript.append_point(b"k", &pp.k);
        transcript.append_point(b"c0", &c0.0);
        transcript.append_point(b"c1", &c1.0);
        transcript.append_point(b"t", &self.t);
        let beta = transcript.challenge_scalar(b"beta");

        // Check: z_val·h + z_ran·k == t + β·(c0 − c1)
        let lhs = self.z_val * pp.h + self.z_ran * pp.k;
        let rhs = self.t + beta * (c0.0 - c1.0);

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

        // The prover follows the protocol honestly with the true value and
        // blinding witnesses — the leftover (id0 − id1)·g still breaks it.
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
        let proof =
            IdEqProof::prove(&pp, &c0, &c1, (bad_v0, r0), (v1, r1), &mut fresh_transcript());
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

        // Swapped order changes the statement (Δ negates) and the challenge
        assert!(!proof.verify(&pp, &c1, &c0, &mut fresh_transcript()));

        // A different pair with the same identity is still a different statement
        let c2 = commit(&pp, id, value_to_scalar(5), Scalar::from(1u64));
        assert!(!proof.verify(&pp, &c0, &c2, &mut fresh_transcript()));
    }

    #[test]
    fn identical_commitments_verify() {
        // Edge case: v0 = v1 and r0 = r1, so Δ is the identity point.
        // The statement is still true (same id), and the proof degenerates
        // to proving knowledge of the zero opening — it must still verify.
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
}

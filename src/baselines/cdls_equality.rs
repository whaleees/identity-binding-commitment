//! CDLS Construction 2.2 — `EqualityProof(C1, C2)`, the equality baseline.
//!
//! Celi, Levin, Rowell, "CDLS: Proving Knowledge of Committed Discrete
//! Logarithms with Soundness" (2023), Construction 2.2 and Theorem 2
//! (Folklore), both on page 7. Two Pedersen commitments over the generators
//! `(g, h)` hide the same value `x` and differ only in randomness, so
//! subtracting them cancels `x·g` and leaves `C1 − C2 = (r1 − r2)·h` — a
//! one-base Schnorr proof over `h` with witness `z = r1 − r2`.
//!
//! The paper is multiplicative and this crate is additive; the two are the same
//! group law written two ways:
//!
//! ```text
//! paper:     t ← h^α;   s ← c(r1 − r2) + α;   V checks  h^s = t·(C1·C2^-1)^c
//! additive:  t = α·h;   s = c·(r1 − r2) + α;  V checks  s·h = t + c·(C1 − C2)
//! ```
//!
//! This module deliberately keeps its own two generators and its own domain
//! separator: it is a **benchmark baseline** for [`crate::ideq`] (see
//! `benches/equality_comparison.rs`), not part of the IBC scheme and not its
//! ancestor — Theorem 2 is labelled folklore, and the two protocols coincide
//! because both rederive the same subtract-and-open move from Pedersen plus
//! Sigma. Π.IDEq proves the stronger statement: two *three*-generator
//! commitments share a hidden identity while their values may differ, so its
//! difference leaves two unknowns and costs 96 B against the 64 B here.
//!
//! Theorem 2 states the relation `R = {((C1, C2, g, h, q), (z)) | C1 − C2 = z·h}`.
//! As the paper observes, a witness for `R` exists even when `C1` and `C2` open
//! to different values — taking advantage of it means solving a discrete log of
//! `C1 − C2` to the base `h`, so equality of the committed values holds under
//! the discrete-log assumption rather than unconditionally.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use merlin::Transcript;
use rand_core::OsRng;
use sha2::Sha512;

use crate::transcript::TranscriptProtocol;

pub const LABEL_G_VAL: &[u8] = b"cdls-baseline/construction-2.2/v1/generator/value";
pub const LABEL_H_RAN: &[u8] = b"cdls-baseline/construction-2.2/v1/generator/randomness";

/// Transcript domain separator. Disjoint from the IBC one in
/// [`crate::transcript`] so a challenge can never carry across the two schemes.
pub const DOMAIN_SEP: &[u8] = b"cdls-baseline/construction-2.2/v1";

/// The paper's public parameters: `g, h ∈ G` with `ord(g) = ord(h) = q`.
#[derive(Clone, Copy, Debug)]
pub struct CdlsParams {
    pub g: RistrettoPoint,
    pub h: RistrettoPoint,
}

impl CdlsParams {
    /// Derive both generators by hash-to-curve, with no known relative discrete log.
    pub fn setup() -> Self {
        let g = RistrettoPoint::hash_from_bytes::<Sha512>(LABEL_G_VAL);
        let h = RistrettoPoint::hash_from_bytes::<Sha512>(LABEL_H_RAN);

        debug_assert_ne!(g, RistrettoPoint::identity());
        debug_assert_ne!(h, RistrettoPoint::identity());
        debug_assert_ne!(g, h);

        CdlsParams { g, h }
    }
}

/// A two-generator Pedersen commitment: `C = x·g + r·h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdlsCommitment(pub RistrettoPoint);

pub fn commit(pp: &CdlsParams, x: Scalar, r: Scalar) -> CdlsCommitment {
    CdlsCommitment(x * pp.g + r * pp.h)
}

/// The prover's secret Round-1 nonce `α`, consumed by [`CdlsNonce::respond`].
#[derive(Clone, Debug)]
pub struct CdlsNonce {
    alpha: Scalar,
}

impl CdlsNonce {
    /// Round 3 (prover): `s ← c(r1 − r2) + α`.
    pub fn respond(self, challenge: Scalar, r1: Scalar, r2: Scalar) -> Scalar {
        challenge * (r1 - r2) + self.alpha
    }
}

/// The proof: the Round-1 point `t` and the Round-3 scalar `s`, 64 B on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdlsEqualityProof {
    t: CompressedRistretto,
    s: Scalar,
}

impl CdlsEqualityProof {
    /// Round 1 (prover): sample `α` and emit `t = α·h`.
    pub fn commit(pp: &CdlsParams) -> (CdlsNonce, CompressedRistretto) {
        let alpha = Scalar::random(&mut OsRng);
        let t = (alpha * pp.h).compress();
        (CdlsNonce { alpha }, t)
    }

    /// Assemble the proof object from the interactive messages.
    pub fn from_parts(t: CompressedRistretto, s: Scalar) -> Self {
        CdlsEqualityProof { t, s }
    }

    /// Round 4 (verifier): `s·h == t + c·(C1 − C2)` for an explicit challenge `c`.
    pub fn check(
        &self,
        pp: &CdlsParams,
        c1: &CdlsCommitment,
        c2: &CdlsCommitment,
        challenge: Scalar,
    ) -> bool {
        let Some(t) = self.t.decompress() else {
            return false;
        };
        let lhs = self.s * pp.h;
        let rhs = t + challenge * (c1.0 - c2.0);
        lhs == rhs
    }

    /// Prove that `c1` and `c2` hide the same value (Fiat-Shamir).
    pub fn prove(
        pp: &CdlsParams,
        c1: &CdlsCommitment,
        c2: &CdlsCommitment,
        r1: Scalar,
        r2: Scalar,
        transcript: &mut Transcript,
    ) -> Self {
        let (nonce, t) = Self::commit(pp);
        let challenge = fiat_shamir_challenge(pp, c1, c2, &t, transcript);
        let s = nonce.respond(challenge, r1, r2);
        Self::from_parts(t, s)
    }

    /// Verify that `c1` and `c2` hide the same value (Fiat-Shamir).
    pub fn verify(
        &self,
        pp: &CdlsParams,
        c1: &CdlsCommitment,
        c2: &CdlsCommitment,
        transcript: &mut Transcript,
    ) -> bool {
        let challenge = fiat_shamir_challenge(pp, c1, c2, &self.t, transcript);
        self.check(pp, c1, c2, challenge)
    }

    /// The 64-byte wire form: compressed `t`, then `s`.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(self.t.as_bytes());
        out[32..].copy_from_slice(self.s.as_bytes());
        out
    }

    /// Parse the wire form, rejecting a malformed `t` or a non-canonical `s`.
    pub fn from_bytes(bytes: &[u8; 64]) -> Option<Self> {
        let t = CompressedRistretto::from_slice(&bytes[..32]).ok()?;
        t.decompress()?;

        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&bytes[32..]);
        let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(scalar))?;

        Some(CdlsEqualityProof { t, s })
    }
}

/// Derive the Fiat-Shamir challenge, binding the full statement and `t`.
fn fiat_shamir_challenge(
    pp: &CdlsParams,
    c1: &CdlsCommitment,
    c2: &CdlsCommitment,
    t: &CompressedRistretto,
    transcript: &mut Transcript,
) -> Scalar {
    transcript.append_message(b"dom-sep", DOMAIN_SEP);
    transcript.append_message(b"protocol", b"cdls-equality");
    transcript.append_point(b"g", &pp.g);
    transcript.append_point(b"h", &pp.h);
    transcript.append_point(b"c1", &c1.0);
    transcript.append_point(b"c2", &c2.0);
    transcript.append_message(b"t", t.as_bytes());
    transcript.challenge_scalar(b"c")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::PublicParams;
    use crate::transcript::random_challenge;

    fn pp() -> CdlsParams {
        CdlsParams::setup()
    }

    fn fresh_transcript() -> Transcript {
        Transcript::new(b"test-cdls-equality")
    }

    /// Two commitments to the same `x`, plus the randomness the prover uses.
    fn same_value(pp: &CdlsParams) -> (CdlsCommitment, CdlsCommitment, Scalar, Scalar) {
        let x = Scalar::from(1_500u64);
        let (r1, r2) = (Scalar::from(99u64), Scalar::from(7u64));
        (commit(pp, x, r1), commit(pp, x, r2), r1, r2)
    }

    #[test]
    fn setup_is_deterministic() {
        let a = CdlsParams::setup();
        let b = CdlsParams::setup();
        assert_eq!(a.g, b.g);
        assert_eq!(a.h, b.h);
    }

    #[test]
    fn generators_are_distinct_and_nonidentity() {
        let pp = pp();
        assert_ne!(pp.g, pp.h);
        assert_ne!(pp.g, RistrettoPoint::identity());
        assert_ne!(pp.h, RistrettoPoint::identity());
    }

    /// The baseline must stand on its own labels, not on the IBC generators.
    #[test]
    fn generators_are_separated_from_the_ibc_ones() {
        let pp = pp();
        let ibc = PublicParams::setup();
        for ours in [pp.g, pp.h] {
            for theirs in [ibc.g, ibc.h, ibc.k] {
                assert_ne!(ours, theirs);
            }
        }
    }

    #[test]
    fn equal_values_cancel_in_the_difference() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);
        assert_eq!(c1.0 - c2.0, (r1 - r2) * pp.h);
    }

    #[test]
    fn honest_proof_verifies() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());
        assert!(proof.verify(&pp, &c1, &c2, &mut fresh_transcript()));
    }

    #[test]
    fn different_values_fail() {
        let pp = pp();
        let (r1, r2) = (Scalar::from(99u64), Scalar::from(7u64));
        let c1 = commit(&pp, Scalar::from(1_500u64), r1);
        let c2 = commit(&pp, Scalar::from(900u64), r2);

        // A witness for Theorem 2's relation still exists here — it is the
        // discrete log of `c1 − c2` to the base `h`, which the prover cannot
        // compute. Its honest `z = r1 − r2` is not that witness.
        let proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c1, &c2, &mut fresh_transcript()));
    }

    #[test]
    fn wrong_witness_fails() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let bad_r1 = r1 + Scalar::ONE; // z ≠ r1 − r2
        let proof = CdlsEqualityProof::prove(&pp, &c1, &c2, bad_r1, r2, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c1, &c2, &mut fresh_transcript()));
    }

    #[test]
    fn tampered_t_fails() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let mut proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());
        proof.t = (Scalar::from(3u64) * pp.h).compress();
        assert!(!proof.verify(&pp, &c1, &c2, &mut fresh_transcript()));
    }

    #[test]
    fn tampered_s_fails() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let mut proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());
        proof.s += Scalar::ONE;
        assert!(!proof.verify(&pp, &c1, &c2, &mut fresh_transcript()));
    }

    #[test]
    fn proof_is_bound_to_the_commitment_pair() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());

        assert!(!proof.verify(&pp, &c2, &c1, &mut fresh_transcript()));

        let c3 = commit(&pp, Scalar::from(1_500u64), Scalar::from(5u64));
        assert!(!proof.verify(&pp, &c1, &c3, &mut fresh_transcript()));
    }

    #[test]
    fn mismatched_transcripts_fail() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());
        assert!(!proof.verify(&pp, &c1, &c2, &mut Transcript::new(b"other-session")));
    }

    #[test]
    fn a_foreign_domain_separator_breaks_the_proof() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());

        // Same statement and same `t`, but the IBC domain separator instead of
        // this module's: the challenge changes, so the response no longer fits.
        let mut foreign = fresh_transcript();
        foreign.ibc_domain_sep(b"ideq");
        foreign.append_point(b"g", &pp.g);
        foreign.append_point(b"h", &pp.h);
        foreign.append_point(b"c1", &c1.0);
        foreign.append_point(b"c2", &c2.0);
        foreign.append_message(b"t", proof.t.as_bytes());

        assert!(!proof.check(&pp, &c1, &c2, foreign.challenge_scalar(b"c")));
    }

    #[test]
    fn serialization_round_trips() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());
        let bytes = proof.to_bytes();
        assert_eq!(bytes.len(), 64);

        let parsed = CdlsEqualityProof::from_bytes(&bytes).expect("well-formed proof");
        assert_eq!(parsed, proof);
        assert!(parsed.verify(&pp, &c1, &c2, &mut fresh_transcript()));
    }

    #[test]
    fn from_bytes_rejects_malformed_input() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);
        let proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());

        let mut bad_point = proof.to_bytes();
        bad_point[..32].copy_from_slice(&[0xFF; 32]); // not a Ristretto encoding
        assert!(CdlsEqualityProof::from_bytes(&bad_point).is_none());

        let mut bad_scalar = proof.to_bytes();
        bad_scalar[32..].copy_from_slice(&[0xFF; 32]); // above the group order
        assert!(CdlsEqualityProof::from_bytes(&bad_scalar).is_none());
    }

    #[test]
    fn two_proofs_for_same_statement_differ() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let p1 = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());
        let p2 = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());
        assert_ne!(p1.t, p2.t);
    }

    #[test]
    fn interactive_roundtrip_verifies() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let (nonce, t) = CdlsEqualityProof::commit(&pp);
        let challenge = random_challenge();
        let s = nonce.respond(challenge, r1, r2);
        let proof = CdlsEqualityProof::from_parts(t, s);

        assert!(proof.check(&pp, &c1, &c2, challenge));
    }

    #[test]
    fn interactive_wrong_challenge_fails() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let (nonce, t) = CdlsEqualityProof::commit(&pp);
        let challenge = random_challenge();
        let s = nonce.respond(challenge, r1, r2);
        let proof = CdlsEqualityProof::from_parts(t, s);

        assert!(!proof.check(&pp, &c1, &c2, challenge + Scalar::ONE));
    }

    #[test]
    fn fiat_shamir_uses_the_interactive_core() {
        let pp = pp();
        let (c1, c2, r1, r2) = same_value(&pp);

        let proof = CdlsEqualityProof::prove(&pp, &c1, &c2, r1, r2, &mut fresh_transcript());
        let challenge = fiat_shamir_challenge(&pp, &c1, &c2, &proof.t, &mut fresh_transcript());

        assert!(proof.check(&pp, &c1, &c2, challenge));
    }
}

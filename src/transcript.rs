//! Challenge generation shared by every proof.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use rand_core::OsRng;

use crate::params::PublicParams;

/// A fresh uniformly random challenge — the interactive verifier's Round 2.
pub fn random_challenge() -> Scalar {
    Scalar::random(&mut OsRng)
}

/// Curve-typed extension methods for [`merlin::Transcript`].
pub trait TranscriptProtocol {
    fn ibc_domain_sep(&mut self, protocol: &'static [u8]);
    fn append_params(&mut self, pp: &PublicParams);
    fn append_point(&mut self, label: &'static [u8], point: &RistrettoPoint);
    fn append_scalar(&mut self, label: &'static [u8], scalar: &Scalar);
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar;
}

impl TranscriptProtocol for Transcript {
    fn ibc_domain_sep(&mut self, protocol: &'static [u8]) {
        self.append_message(b"dom-sep", b"identity-binding-commitment/v1");
        self.append_message(b"protocol", protocol);
    }

    fn append_params(&mut self, pp: &PublicParams) {
        self.append_point(b"g", &pp.g);
        self.append_point(b"h", &pp.h);
        self.append_point(b"k", &pp.k);
    }

    fn append_point(&mut self, label: &'static [u8], point: &RistrettoPoint) {
        self.append_message(label, point.compress().as_bytes());
    }

    fn append_scalar(&mut self, label: &'static [u8], scalar: &Scalar) {
        self.append_message(label, scalar.as_bytes());
    }

    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar {
        let mut buf = [0u8; 64];
        self.challenge_bytes(label, &mut buf);
        Scalar::from_bytes_mod_order_wide(&buf)
    }
}

#[cfg(test)]
mod tests {
    use super::TranscriptProtocol;
    use crate::commitment::commit;
    use crate::params::{PublicParams, hash_identity, value_to_scalar};
    use curve25519_dalek::scalar::Scalar;
    use merlin::Transcript;

    #[test]
    fn challenge_is_deterministic() {
        let pp = PublicParams::setup();
        let c = commit(
            &pp,
            hash_identity(b"u"),
            value_to_scalar(1),
            Scalar::from(2u64),
        );

        let mut t1 = Transcript::new(b"test");
        t1.ibc_domain_sep(b"unit");
        t1.append_point(b"c", &c.0);
        let e1 = t1.challenge_scalar(b"e");

        let mut t2 = Transcript::new(b"test");
        t2.ibc_domain_sep(b"unit");
        t2.append_point(b"c", &c.0);
        let e2 = t2.challenge_scalar(b"e");

        assert_eq!(e1, e2);
    }

    #[test]
    fn random_challenges_differ() {
        assert_ne!(super::random_challenge(), super::random_challenge());
    }

    #[test]
    fn challenge_depends_on_appended_data() {
        let pp = PublicParams::setup();
        let c1 = commit(
            &pp,
            hash_identity(b"a"),
            value_to_scalar(1),
            Scalar::from(2u64),
        );
        let c2 = commit(
            &pp,
            hash_identity(b"b"),
            value_to_scalar(1),
            Scalar::from(2u64),
        );

        let mut t1 = Transcript::new(b"test");
        t1.append_point(b"c", &c1.0);
        let e1 = t1.challenge_scalar(b"e");

        let mut t2 = Transcript::new(b"test");
        t2.append_point(b"c", &c2.0);
        let e2 = t2.challenge_scalar(b"e");

        assert_ne!(e1, e2);
    }
}

//! Fiat-Shamir transcript shared by every proof: a thin typed layer over `merlin`.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;

/// Curve-typed extension methods for [`merlin::Transcript`].
pub trait TranscriptProtocol {
    fn ibc_domain_sep(&mut self, protocol: &'static [u8]);
    fn append_point(&mut self, label: &'static [u8], point: &RistrettoPoint);
    fn append_scalar(&mut self, label: &'static [u8], scalar: &Scalar);
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar;

    /// Append a whole vector of points under one label, length-bound so two
    /// vectors sharing a prefix but differing in length don't collide.
    fn append_point_vec(&mut self, label: &'static [u8], points: &[RistrettoPoint]);

    /// Append a whole vector of scalars under one label. Same length-binding
    /// rationale as [`TranscriptProtocol::append_point_vec`].
    fn append_scalar_vec(&mut self, label: &'static [u8], scalars: &[Scalar]);

    /// Draw `n` independent challenge scalars from one label (e.g. `x`, `y`,
    /// `z` in the shuffle argument) without hand-rolling per-index labels.
    fn challenge_scalars(&mut self, label: &'static [u8], n: usize) -> Vec<Scalar>;
}

impl TranscriptProtocol for Transcript {
    fn ibc_domain_sep(&mut self, protocol: &'static [u8]) {
        self.append_message(b"dom-sep", b"identity-binding-commitment/v1");
        self.append_message(b"protocol", protocol);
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

    fn append_point_vec(&mut self, label: &'static [u8], points: &[RistrettoPoint]) {
        self.append_message(label, &(points.len() as u64).to_le_bytes());

        for point in points{
            self.append_point(label, point);
        }
    }

    fn append_scalar_vec(&mut self, label: &'static [u8], scalars: &[Scalar]) {
        self.append_message(label, &(scalars.len() as u64).to_le_bytes());

        for scalar in scalars{
            self.append_scalar(label, scalar);
        }
    }

    fn challenge_scalars(&mut self, label: &'static [u8], n: usize) -> Vec<Scalar> {
        let mut scalars = Vec::with_capacity(n);
        for _ in 0..n {
            scalars.push(self.challenge_scalar(label));
        }
        scalars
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
        let c = commit(&pp, hash_identity(b"u"), value_to_scalar(1), Scalar::from(2u64));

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
    fn challenge_depends_on_appended_data() {
        let pp = PublicParams::setup();
        let c1 = commit(&pp, hash_identity(b"a"), value_to_scalar(1), Scalar::from(2u64));
        let c2 = commit(&pp, hash_identity(b"b"), value_to_scalar(1), Scalar::from(2u64));

        let mut t1 = Transcript::new(b"test");
        t1.append_point(b"c", &c1.0);
        let e1 = t1.challenge_scalar(b"e");

        let mut t2 = Transcript::new(b"test");
        t2.append_point(b"c", &c2.0);
        let e2 = t2.challenge_scalar(b"e");

        assert_ne!(e1, e2);
    }

    #[test]
    fn point_vec_challenge_is_deterministic() {
        let pp = PublicParams::setup();
        let points = [pp.g, pp.h, pp.k];

        let mut t1 = Transcript::new(b"test");
        t1.append_point_vec(b"pts", &points);
        let e1 = t1.challenge_scalar(b"e");

        let mut t2 = Transcript::new(b"test");
        t2.append_point_vec(b"pts", &points);
        let e2 = t2.challenge_scalar(b"e");

        assert_eq!(e1, e2);
    }

    #[test]
    fn point_vec_of_different_length_does_not_collide() {
        // A 2-element vector and a 3-element vector that share the same
        // prefix must not produce the same transcript state, even though
        // the underlying bytes of the shared prefix are identical.
        let pp = PublicParams::setup();
        let short = [pp.g, pp.h];
        let long = [pp.g, pp.h, pp.k];

        let mut t1 = Transcript::new(b"test");
        t1.append_point_vec(b"pts", &short);
        let e1 = t1.challenge_scalar(b"e");

        let mut t2 = Transcript::new(b"test");
        t2.append_point_vec(b"pts", &long);
        let e2 = t2.challenge_scalar(b"e");

        assert_ne!(e1, e2);
    }

    #[test]
    fn point_vec_order_matters() {
        let pp = PublicParams::setup();
        let forward = [pp.g, pp.h, pp.k];
        let reversed = [pp.k, pp.h, pp.g];

        let mut t1 = Transcript::new(b"test");
        t1.append_point_vec(b"pts", &forward);
        let e1 = t1.challenge_scalar(b"e");

        let mut t2 = Transcript::new(b"test");
        t2.append_point_vec(b"pts", &reversed);
        let e2 = t2.challenge_scalar(b"e");

        assert_ne!(e1, e2);
    }

    #[test]
    fn scalar_vec_challenge_is_deterministic() {
        let scalars = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];

        let mut t1 = Transcript::new(b"test");
        t1.append_scalar_vec(b"vals", &scalars);
        let e1 = t1.challenge_scalar(b"e");

        let mut t2 = Transcript::new(b"test");
        t2.append_scalar_vec(b"vals", &scalars);
        let e2 = t2.challenge_scalar(b"e");

        assert_eq!(e1, e2);
    }

    #[test]
    fn scalar_vec_of_different_length_does_not_collide() {
        let short = [Scalar::from(1u64), Scalar::from(2u64)];
        let long = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];

        let mut t1 = Transcript::new(b"test");
        t1.append_scalar_vec(b"vals", &short);
        let e1 = t1.challenge_scalar(b"e");

        let mut t2 = Transcript::new(b"test");
        t2.append_scalar_vec(b"vals", &long);
        let e2 = t2.challenge_scalar(b"e");

        assert_ne!(e1, e2);
    }

    #[test]
    fn challenge_scalars_returns_requested_count() {
        let mut t = Transcript::new(b"test");
        let challenges = t.challenge_scalars(b"abc", 3);
        assert_eq!(challenges.len(), 3);
    }

    #[test]
    fn challenge_scalars_are_pairwise_distinct() {
        let mut t = Transcript::new(b"test");
        let challenges = t.challenge_scalars(b"xyz", 3);
        assert_ne!(challenges[0], challenges[1]);
        assert_ne!(challenges[1], challenges[2]);
        assert_ne!(challenges[0], challenges[2]);
    }

    #[test]
    fn challenge_scalars_is_deterministic() {
        let mut t1 = Transcript::new(b"test");
        let c1 = t1.challenge_scalars(b"abc", 3);

        let mut t2 = Transcript::new(b"test");
        let c2 = t2.challenge_scalars(b"abc", 3);

        assert_eq!(c1, c2);
    }

    #[test]
    fn challenge_scalars_zero_length() {
        let mut t = Transcript::new(b"test");
        let challenges = t.challenge_scalars(b"abc", 0);
        assert!(challenges.is_empty());
    }
}

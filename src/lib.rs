#![forbid(unsafe_code)]

pub mod baselines;
pub mod commitment;
pub mod ideq;
pub mod opening;
pub mod params;
pub mod transcript;
pub mod vver;

pub use commitment::{Commitment, commit, random_blinding, verify};
pub use ideq::{IdEqNonces, IdEqProof};
pub use opening::OpeningProof;
pub use params::{PublicParams, hash_identity, value_to_scalar};
pub use transcript::{TranscriptProtocol, random_challenge};
pub use vver::{VVerNonces, VVerProof};

pub use curve25519_dalek::ristretto::RistrettoPoint;
pub use curve25519_dalek::scalar::Scalar;
pub use merlin::Transcript;

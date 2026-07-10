#![forbid(unsafe_code)]
//! Identity-Binding Commitment (IBC): `c = id·g + v·h + r·k`.
//!
//! The foundation — [`PublicParams::setup`], [`commit`], [`verify`], and the
//! shared Fiat-Shamir [`TranscriptProtocol`] — plus the zero-knowledge proofs:
//! [`OpeningProof`] (knowledge of opening) and [`IdEqProof`] (Π.IDEq,
//! two commitments bind the same identity).
//!
//! ```
//! use identity_binding_commitment::{
//!     PublicParams, commit, verify, hash_identity, value_to_scalar, random_blinding,
//! };
//!
//! let pp = PublicParams::setup();
//! let id = hash_identity(b"user_42");
//! let value = value_to_scalar(1_500);
//! let blinding = random_blinding();
//!
//! let c = commit(&pp, id, value, blinding);
//! assert!(verify(&pp, &c, id, value, blinding));
//! ```

pub mod commitment;
pub mod ideq;
pub mod opening;
pub mod params;
pub mod transcript;

pub use commitment::{Commitment, commit, random_blinding, verify};
pub use ideq::IdEqProof;
pub use opening::OpeningProof;
pub use params::{PublicParams, hash_identity, value_to_scalar};
pub use transcript::TranscriptProtocol;

pub use curve25519_dalek::ristretto::RistrettoPoint;
pub use curve25519_dalek::scalar::Scalar;
pub use merlin::Transcript;

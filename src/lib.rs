#![forbid(unsafe_code)]
//! Identity-Binding Commitment (IBC): `c = id·g + v·h + r·k`.
//!
//! The foundation only: [`PublicParams::setup`], [`commit`], [`verify`], and the
//! shared Fiat-Shamir [`TranscriptProtocol`]. No zero-knowledge proof yet.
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
pub mod multiexp_argument;
pub mod oblivious_update;
pub mod opening;
pub mod params;
pub mod range_check;
pub mod scalar_ops;
pub mod shuffle;
pub mod sum_verification;
pub mod transcript;
pub mod vector_commitment;

pub use commitment::{Commitment, commit, random_blinding, verify};
pub use opening::OpeningProof;
pub use params::{PublicParams, hash_identity, value_to_scalar};
pub use transcript::TranscriptProtocol;

pub use curve25519_dalek::ristretto::RistrettoPoint;
pub use curve25519_dalek::scalar::Scalar;
pub use merlin::Transcript;

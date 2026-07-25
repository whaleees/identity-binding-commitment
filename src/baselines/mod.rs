//! Baselines from related work, kept separate from the IBC scheme itself.
//!
//! Each module here reimplements a published construction faithfully, on its
//! own parameters and its own domain separators, so the thesis can benchmark it
//! against ours without either side borrowing the other's setup. Nothing in
//! this subtree is used by [`crate::commitment`], [`crate::ideq`] or
//! [`crate::vver`].

pub mod cdls_equality;

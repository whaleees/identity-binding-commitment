//! Stage 2 — Oblivious Verified Update: update ONE account's balance in
//! a tracked set without revealing which one, by reusing Stage 1's
//! shuffle machinery instead of building a separate ORAM system. See
//! `papers/brief/oblivious-update-implementation-notes.md` for the full
//! design rationale (in particular: why not PVORM/Circuit ORAM).

pub mod expiry_update_argument;
pub mod oblivious_update_argument;
pub mod value_switch_gate;

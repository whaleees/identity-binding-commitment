# Identity-Binding Commitment (IBC)

This is the commitment layer for a privacy-preserving cross-border payment and AML
compliance research prototype. It covers the foundation (setup, commit, verify, and
the shared Fiat-Shamir transcript), the knowledge-of-opening proof, and the
identity-equality proof Π.IDEq, and the value-verification proof Π.VVer.

## Quick start

You need Rust 1.85 or newer, since the crate uses edition 2024. From this directory:

```powershell
cargo test                 # build and run the tests
cargo run --example demo   # run setup, commit, and verify with printed output
cargo doc --open           # open the API docs in a browser
```

This is a library, so it has no `cargo run` of its own. `cargo test` is what
exercises the whole foundation, and the demo is there if you want to watch a
commitment get built and checked.

Calling it from code:

```rust
use identity_binding_commitment::{
    PublicParams, commit, verify, hash_identity, value_to_scalar, random_blinding,
};

let pp = PublicParams::setup();
let id = hash_identity(b"user_42");
let value = value_to_scalar(1_500);
let blinding = random_blinding();

let c = commit(&pp, id, value, blinding);
assert!(verify(&pp, &c, id, value, blinding));
```

## Crypto stack

Everything sits on one curve so the pieces compose. The hard primitives (curve
arithmetic and hashing) come from audited crates, and this crate is the thin wiring
on top. It builds with `#![forbid(unsafe_code)]`.

- `curve25519-dalek` (v4): Ristretto255 group arithmetic. Prime order, no cofactor,
  about 128-bit security, and no pairings to pull in.
- `merlin`: the Fiat-Shamir transcript engine.
- `sha2`: SHA-512, used for hash-to-curve and hash-to-scalar.
- `rand_core`: OS randomness for the blinding factors.

Built and tested on Rust 1.95 with curve25519-dalek v4.1.3.

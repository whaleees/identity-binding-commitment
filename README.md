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

## How the proofs work

### The commitment

Everything is built on one commitment. `setup` publishes three group generators
`g`, `h`, `k` whose discrete-log relations to each other are unknown (they are
hashed from fixed labels, so nobody can write one as a multiple of another). A
commitment locks an identity `id` and a value `v` together, blinded by a random
`r`:

```text
c = id·g + v·h + r·k        (a single group element, 32 bytes)
```

Because the generators are independent, `c` reveals nothing about `id`, `v`, or
`r` (hiding), yet the committer cannot later open it to a different `(id, v)`
(binding). Both proofs below prove a statement *about* `c` without opening it.

### Both proofs are the same 3-round shape (a Sigma protocol)

Π.IDEq and Π.VVer are Sigma protocols: three messages between a **prover** (the
server, PayPay — it knows the secrets) and a **verifier** (the client, Alipay+ —
it only sees `c` and the public claim), then one final equation the verifier
checks.

| Round | Who | What happens | Where in the code |
|---|---|---|---|
| **Round 1 — commitment** | Prover | Sample random nonces, send a first message `t` | `IdEqProof::commit` / `VVerProof::commit` in `ideq.rs` / `vver.rs` |
| **Round 2 — challenge** | Verifier | Send a random challenge `β` | `random_challenge()` in `transcript.rs` |
| **Round 3 — response** | Prover | Answer `β` with `z` values computed from the secrets | `IdEqNonces::respond` / `VVerNonces::respond` in `ideq.rs` / `vver.rs` |
| **Final check** | Verifier | Accept iff one group equation holds | `IdEqProof::check` / `VVerProof::check` |

The response is built so the check equation only balances when the prover really
knew the secrets — but `z = nonce + β·secret` hides the secret behind the
one-time random nonce, so the verifier learns nothing (zero-knowledge). A cheat
succeeds only by guessing `β` in advance, which happens with probability `1/p`
(the soundness error).

### Π.IDEq — two commitments share an identity (`ideq.rs`)

Goal: prove `c0` and `c1` were built from the **same** `id`, without revealing
it. The trick is to subtract the two commitments:

```text
Δ = c0 − c1 = (id0 − id1)·g + (v0 − v1)·h + (r0 − r1)·k
            =                 (v0 − v1)·h + (r0 − r1)·k     when id0 = id1
```

If the identities match, the `id·g` term cancels and `Δ` lives entirely over
`{h, k}` — no `g` component left. So "same identity" reduces to proving `Δ`
opens over `{h, k}`, a two-base Okamoto proof. Notice the prover never touches
the `id` scalar itself; equality is shown by cancellation.

```text
Round 1  (commit):   a_val, a_ran ← random;   t = a_val·h + a_ran·k
Round 2  (challenge):                         β
Round 3  (respond):  z_val = a_val + β·(v0 − v1);   z_ran = a_ran + β·(r0 − r1)
Check:               z_val·h + z_ran·k  ==  t + β·(c0 − c1)
```

### Π.VVer — a commitment opens to a public value (`vver.rs`)

Goal: prove `c` commits to a **publicly known** `v'` (e.g. the transaction
amount on the request), without revealing `id` or `r`. Same idea, but this time
we strip the known value off:

```text
c − v'·h = id·g + (v − v')·h + r·k
         = id·g +             r·k     when v = v'
```

If the claimed value is correct, the `v·h` term cancels and what remains lives
over `{g, k}`. The prover then proves knowledge of that opening — the witnesses
are `id` and `r`.

```text
Round 1  (commit):   a_iden, a_ran ← random;   t = a_iden·g + a_ran·k
Round 2  (challenge):                          β
Round 3  (respond):  z_iden = a_iden + β·id;   z_ran = a_ran + β·r
Check:               z_iden·g + z_ran·k  ==  t + β·(c − v'·h)
```

### Where Round 2 comes from — interactive vs. Fiat-Shamir

Round 2 is the verifier's job: pick a challenge the prover could not have
predicted. `transcript.rs` owns both ways of producing it:

- **Interactive** — the verifier draws a fresh uniformly random `β` with
  `random_challenge()`. This is the honest live protocol; the tests in
  `ideq.rs` / `vver.rs` drive it directly through `commit → respond → check`.
- **Non-interactive (Fiat-Shamir)** — there is no live verifier, so the prover
  *derives* `β` by hashing the whole statement (`g, h, k`, the commitments, and
  its own Round-1 message `t`) through a `merlin` transcript. That hashing is
  the `TranscriptProtocol` trait in `transcript.rs` (`append_params`,
  `append_point`, `challenge_scalar`); each proof's private `fiat_shamir_challenge`
  helper calls it. Because `β` depends on `t`, the prover is bound to `t` before
  it learns `β` — it cannot work backwards. This is what `prove` and `verify` use,
  and it collapses the three rounds into one self-contained proof object.

Both paths run the *same* Round 1 and Round 3 code; only the source of `β`
differs. That is why `prove` is literally `commit` then `fiat_shamir_challenge`
then `respond`, and `verify` recomputes the same `β` and calls `check`.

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

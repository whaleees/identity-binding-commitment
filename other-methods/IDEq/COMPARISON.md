# Π.IDEq — comparison methods (ranked)

## Our method (the reference point)
Π.IDEq proves two identity-binding commitments hide the **same identity**, without revealing it.
Given `c0 = id0·g + v0·h + r0·k` and `c1 = id1·g + v1·h + r1·k`, the prover forms `Δ = c0 − c1`.
If `id0 = id1` the `id·g` term cancels, leaving a commitment over only `{h, k}`. The prover runs a
two-base Okamoto opening proof on `Δ`, made non-interactive with Fiat-Shamir. The `id` scalar is never
used by the prover.

**Goal:** prove two commitments share a hidden identity. The papers below are the comparison set,
ranked by how useful each is as an alternative method to compare against.

## Ranking

1. **CDLS — Celi, Levin, Rowell (2023).** The closest existing method. Its folklore EqualityProof
   (Construction 2.2) is the same subtract-and-open move we use, on a two-generator Pedersen commitment.
   We generalize it to three generators so it binds identity as well as value.
2. **Chase, Orrù, Perrin, Zaverucha (2022) — DL equality across groups.** Same goal (prove two
   commitments hide the same value) with a different, modern method: cross-group Sigma with
   Fiat-Shamir-with-aborts, plus concrete parameters.
3. **Camenisch–Stadler (1997) — general statements about discrete logs.** The classic Sigma approach to
   proving an equal exponent across two commitments; our proof fits its `PK{...}` notation directly.
4. **Maurer (2009) — unifying ZK proofs of knowledge.** One abstract protocol subsuming Schnorr,
   Okamoto, Chaum–Pedersen, and equality proofs. Useful for placing our method as a known instance of a
   general framework.

## Comparison table

| Rank | Paper | Research Goal | Method | Data | Metrics | Similarity to Our Method | Same Goal? | Main Difference | Relevance |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **CDLS** — Celi, Levin, Rowell (2023) | Sound Sigma protocols for committed discrete logs; includes a folklore equality-of-committed-values proof (Construction 2.2) | Subtract two Pedersen commitments (`C1/C2 = h^z`) and prove the opening — the same subtract-and-open move we use | Theoretical; prime-order EC groups. Rust implementation + benchmarks for the main scheme | 2-special-soundness, knowledge error, constant proof size, prover/verifier time | The equality construction is essentially identical to ours on a 2-generator Pedersen commitment | Yes | Two generators (value only); we use three (binds identity + value). Their equality proof is a preliminary, not the paper's main result | **5** |
| 2 | **Chase, Orrù, Perrin, Zaverucha** (2022) | Prove two values committed in **different groups** are equal | Sigma protocol with Fiat-Shamir-with-aborts (Lyubashevsky style), bitwise, for cross-group equality | Theoretical; two groups of different order; concrete parameters given | Proof size, soundness, concrete security | Same goal (two commitments hide the same value), generalized to the cross-group case | Yes | Cross-group needs abort and range machinery; ours is one prime-order group and much cheaper. Motivated by joining attributes across credentials | **4** |
| 3 | **Camenisch–Stadler** (1997) | General framework and `PK{...}` notation for statements about discrete logs, including equality of representations | Sigma protocols for linear relations, e.g. `PK{(a,b): y=g^a h^b ∧ ỹ=g̃^a h̃^b}` (equal exponent across commitments) | Theoretical; groups of known or hidden order | Soundness, ZK; proof size grows with the statement | Our IDEq is directly expressible in their notation as an equal-`id` statement across `c0, c1` | Yes | A general framework, not an identity-binding commitment; no 3-generator instantiation or identity semantics | **4** |
| 4 | **Maurer** (2009) | One general Sigma protocol (preimage of a group homomorphism) that subsumes Schnorr, Okamoto, Chaum–Pedersen, equality proofs | Prove knowledge of a preimage `x` with `z_i = φ_i(x)`; equality of discrete logs is one `x` shared across homomorphisms | Theoretical; abstract groups and homomorphisms | Soundness, ZK; stated abstractly | Our IDEq is an instance (shared `id`-preimage across the two commitment maps) | Partial | An abstract unifying framework with no commitment or identity semantics and no concrete scheme | **3** |

## Notes
Chaum–Pedersen and Agrawal–Ganesh–Mohassel remain in `papers/IDEq` and `papers/VVer` as method
ancestors we build on, so they are not repeated here. PGC (confidential payments) was considered but
dropped: it uses an equality-of-committed-value proof only for amounts, not identity, so its goal
diverges. It can be restored from `papers/` if a payment-domain baseline is wanted. If a
credential-based comparison is wanted instead, Camenisch–Lysyanskaya and Coconut are in `papers/IDEq`.

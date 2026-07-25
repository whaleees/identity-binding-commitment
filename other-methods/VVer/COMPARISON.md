# Π.VVer — comparison methods (ranked top 3)

> These three are also the **benchmark targets**: each will be implemented and measured against
> Π.VVer on the metrics in `proposed-method/Identity Binding Commitment.pdf` p7 (proof-gen time,
> verification time, proof size, commitment size, throughput). See [Implementation notes](#implementation-notes-benchmarking).

## Our method (the reference point)
Π.VVer proves an identity-binding commitment binds a **specific, publicly-known value** `v'`,
without revealing the identity or the randomness. Given `c = id·g_iden + v·g_val + r·g_ran`, the
verifier strips the public value by computing `c − v'·g_val`. If `v = v'` the `g_val` term cancels,
leaving `id·g_iden + r·g_ran` — a 2-generator Pedersen commitment over `{g_iden, g_ran}`. The prover
then runs a two-base Okamoto/Schnorr **proof of knowledge of the opening** `(id, r)` of that
remainder, made non-interactive with Fiat-Shamir. Soundness error ≈ `1/p`: a wrong value leaves a
`(v−v')·g_val` term that a cheat could only cancel by finding a discrete-log relation among the
generators.

In one line: **a Sigma-protocol proof that a Pedersen-type commitment opens to a publicly-known
committed value** (a value-consistency check). The value is disclosed.

**Goal:** prove the value sealed inside `c` equals a public `v'`, hiding everything else. The three
papers below are the comparison set. The closest analogue anywhere is the **commitment-to-zero**
proof used in confidential transactions: our Π.VVer is exactly that gadget generalized from the
`v'=0` case to an arbitrary public `v'`, and lifted onto a 3-generator commitment that also binds an
identity.

## Ranking

1. **PGC — Chen, Ma, Tang, Au (2020).** The closest *same-method* construction. Its "twisted ElGamal"
   ciphertext is a Pedersen commitment in disguise (`g^v·h^r` shape), and PGC proves transaction validity
   with a modular suite of Schnorr/Sigma proofs — knowledge-of-opening, plaintext-equality, and a
   **commit-to-zero** (balance) relation — exactly our strip-and-open pattern, with an audit step that
   opens a commitment to a disclosed value. Ships concrete benchmarks, so it doubles as our performance
   yardstick.
2. **Confidential Transactions / Confidential Assets — Maxwell (2016); Poelstra et al. (2017).** The
   *deployed origin* of the commitment-to-zero gadget. The balance check homomorphically strips known
   amounts; the residual is a commitment to the public constant zero (or the public fee `f`), proven by a
   Schnorr proof over the residual blinding. This is the `v'=0` / `v'=f` special case of Π.VVer, and the
   must-cite baseline our method generalizes.
3. **Kate, Zaverucha, Goldberg (2010) — KZG polynomial commitments.** The headline *same goal, different
   method* contrast: a hiding commitment proven to **open to a public value**, but via pairing-based
   point-evaluation `φ(i)=y` under t-SDH with a trusted SRS. Justifies our design choice — Π.VVer is
   transparent and pairing-free, with no toxic-waste setup.

## Comparison table

| Rank | Paper | Research Goal | Method | Data | Metrics | Similarity to Our Method | Same Goal? | Main Difference | Relevance |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **PGC** — Chen, Ma, Tang, Au (2020) | Account-based confidential payments with regulatory auditability (hide amounts/balances, prove correctness) | "Twisted ElGamal" (a Pedersen commitment `g^v·h^r` inside a ciphertext) + modular Schnorr/Sigma proofs: knowledge-of-opening, plaintext-equality, and **commit-to-zero** (balance); Fiat-Shamir under DDH | Theoretical + full open-source Go/C implementation; synthetic-transaction benchmarks | Tx ≈ 1.4 KB; prove < 28 ms; verify ≈ 9 ms; beats Paillier by 1–2 orders of magnitude; soundness ≈ `1/p` under DL/DDH | Same construction shape: strip a value and prove the opening of the remainder with a two/three-base Schnorr Sigma proof. Its commit-to-zero is our `v'=0` case; its audit-opening opens a commitment to a disclosed value | Partial | Headline goal is confidential amounts over ElGamal ciphertexts; equality-to-a-public-value is one sub-gadget, not the whole point, and there is no identity-binding third generator | **4** |
| 2 | **Confidential Transactions / Assets** — Maxwell (2016); Poelstra, Back, Friedenbach, Maxwell, Wuille (2017) | Hide Bitcoin amounts (and asset types) while keeping "no coins created" publicly checkable | Pedersen commitments `C=v·H+r·G`; balance enforced homomorphically so the net commitment must open to the public constant 0 (or fee `f`), proven by a Schnorr proof over the residual blinding | Construction + security theorems (binding, hiding, ZK, no-inflation); deployed on the Elements sidechain | 33-byte commitment; ECDL + ROM, no trusted setup | The commit-to-zero balance proof is exactly the `v'=0`/`v'=f` special case of Π.VVer, using the same Schnorr/Sigma opening machinery over a Pedersen commitment | Partial | Only the balance sub-proof discloses a public value, and only the zero/fee case, over 2 generators (no bound identity), enforced by homomorphic point equality rather than a dedicated opening proof | **4** |
| 3 | **Kate, Zaverucha, Goldberg** (2010) | Constant-size polynomial commitments with constant-size evaluation proofs | Pairing-based `C=g^{φ(α)}` over a trusted SRS (t-SDH); an evaluation proof shows the committed polynomial **opens to a public value `y` at a public point `i`** via a single group-element witness `w=g^{ψ(α)}` and a pairing check; Pedersen-style hiding variant available | Theoretical; security proofs; asymptotic analysis; communication comparison vs prior VSS | O(1) commitment, O(1) proof, O(1) verify (few pairings); t-SDH assumption; unconditional hiding in the Pedersen variant | Same abstract goal — prove a hiding commitment opens/evaluates to a *public* value while hiding the rest — generalized to a whole polynomial | Yes (abstract) | Categorically different machinery: pairings, t-SDH, trusted SRS with toxic waste, and a committed polynomial vs our transparent, pairing-free two-base Schnorr proof on a committed scalar | **3** |

## Also relevant — already in the repo (not duplicated here)

These genuinely touch Π.VVer too, but their PDFs already live under `papers/` or `other-methods/IDEq`:

- **Camenisch–Stadler (1997)** — `other-methods/IDEq`. The `PK{...}` grammar and the representation/opening
  proof our Π.VVer is a direct instance of: `PK{(id,r): c' = id·g_iden + r·g_ran}`.
- **Okamoto (1992)** — `papers/IDEq`. The two-base proof of knowledge of a representation; Π.VVer's
  remainder-opening step *is* Okamoto's scheme applied to `c − v'·g_val`. Method ancestor.
- **Chaum–Pedersen (1992)** — `papers/IDEq`. Equality of discrete logs; the "strip a known quantity and prove
  the opening" move is Chaum–Pedersen-style. Method ancestor.
- **Coconut (2018)** and **Camenisch–Lysyanskaya (2004)** — `papers/IDEq`. Selective-disclosure credentials:
  the same "reveal an attribute equal to a public value" check, in the credential domain.
- **Camenisch–Chaabouni–shelat (2008)** — `papers/VVer`. Set membership; the singleton set is value-equality.

## Notes

- **Scope of this survey:** Π.VVer proves a commitment opens to a **public** `v'`.
- **Removed from this set** (surveyed and assessed, kept out to focus on the three benchmark targets):
  *Groth–Kohlweiss one-out-of-many* (rel. 3 — same `v'=0` base gadget, but its goal is one-out-of-**many**
  membership, so its cost is apples-to-oranges against a singleton check); *Chase–Meiklejohn–Zaverucha
  keyed-verification credentials* (rel. 3 — structurally identical disclosure step, but wrapped in a full
  algebraic-MAC credential system). Scored relevance 2 and dropped earlier: Catalano–Fiore vector
  commitments (binding-only, not hiding); Benarroch et al. zk set membership (hides the element,
  accumulator+SNARK); Provisions (goal is to hide every value). Also surveyed and dropped as redundant or
  off-goal: Zether, Quisquis, Mimblewimble (CT variants), Pointproofs / Hyperproofs, Caulk and lookup
  arguments, LegoSNARK / Lipmaa commit-and-prove, Cramer–Damgård–Schoenmakers, Maurer. Any of these can be
  restored on request.
- **Takeaway for the thesis:** no paper states "prove a 3-generator identity-binding commitment opens to a
  public value" — that framing is the contribution. The nearest prior art is the confidential-transaction
  **commitment-to-zero** gadget (rows 1–2), which Π.VVer generalizes to arbitrary public `v'` and lifts onto a
  commitment that simultaneously binds an identity. Cite rows 1–2 as the closest baselines and row 3 (KZG)
  as the "same goal, different method" contrast.

## Implementation notes (benchmarking)

All three are reimplemented and measured against Π.VVer on the same machine, exported through the existing
Criterion harness (`benches/`). What to expect from each:

| # | Baseline | Effort | Stack | Why it earns a slot |
|---|---|---|---|---|
| 1 | **PGC** Sigma / audit-opening | Medium | Same (Ristretto / dalek) | Same-family academic baseline, and PGC **publishes numbers** (tx ≈ 1.4 KB, prove < 28 ms, verify ≈ 9 ms) to cross-check our harness against |
| 2 | **CT** commitment-to-zero | **Low** (~60 lines) | Same (Ristretto / dalek) | The `v'=0` ancestor. Perfect apples-to-apples — same curve, same library, same machine |
| 3 | **KZG** evaluation proof | **High** | **Different** — BLS12-381 + pairings + trusted SRS (arkworks) | The different-paradigm contrast that justifies our transparent, pairing-free, setup-free design |

Two caveats to record in the results chapter so they are not mistaken for errors:

- **CT and PGC measure nearly the same thing for this metric.** Both reduce to *strip the known value, then a
  **one-base** Schnorr on the residual*, whereas Π.VVer runs a **two-base** Okamoto because it also carries the
  identity. That is not redundancy to hide — it is the headline result: it isolates exactly what binding an
  identity costs (≈ +1 scalar-mult on prove, +1 on verify, +32 B of proof).
- **KZG is expected to beat us on proof size.** A KZG opening is one G1 element (**48 B**) versus our ≈ 96 B
  (point + 2 scalars), while its verification should be roughly an order of magnitude slower (pairings,
  ~1–3 ms vs our ~50–200 µs). Also note that committing a *single scalar* with KZG is a degenerate use of a
  primitive built for degree-`t` polynomials — state this as a fairness caveat.

A near-free fourth baseline worth adding: a plain **2-generator Pedersen opening proof** (the existing
`OpeningProof` machinery), which isolates the cost of the third generator on its own.

## Files

Each paper has a plain-language explainer in `docx/` (black & white, ground-up):

| Rank | PDF | Explainer |
|---|---|---|
| 1 | `Chen-Ma-Tang-Au-PGC-...pdf` | `docx/Chen-Ma-Tang-Au-PGC-...docx` |
| 2 | `Poelstra-Back-Friedenbach-Maxwell-Wuille-Confidential-Assets.pdf` | `docx/Poelstra-...-Confidential-Assets.docx` |
| 3 | `Kate-Zaverucha-Goldberg-Constant-Size-Commitments-to-Polynomials.pdf` | `docx/Kate-Zaverucha-Goldberg-...docx` |

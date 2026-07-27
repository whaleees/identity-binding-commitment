//! ZK-MultNNP (Zero-Knowledge Multiplicative Non-Negative Proof): proves
//! `w1 * w2 >= 0` for two committed non-negative-bounded integers `w1,
//! w2`, without revealing either.
//!
//! Direct transcription of Persephone (`papers/range-check/Persephone.pdf`),
//! Protocol 2 "Realization of ZK-MultNNP" (Section VI) — itself adapted
//! from Couteau-Klooß-Lin-Reichle's ZKRP (transcribed in the same paper
//! as Protocol 4, Appendix B, used here to algebraically cross-verify
//! Protocol 2's dense formulas by hand before implementing: a `g^gamma`
//! factor in the verification equation was easy to miss reading a
//! compressed screenshot of Protocol 2 alone, and only became clear by
//! deriving the completeness equation symbolically and cross-checking
//! against Protocol 4's cleaner box). Relies on Legendre's three-square
//! theorem: `4*w1*w2 + 1 = y1^2 + y2^2 + y3^2` has an integer solution
//! `(y1,y2,y3)` iff `w1*w2 >= 0`.
//!
//! ## Completeness derivation (hand-verified before implementing)
//! For an honest prover, `f_i = b_i` (`i=0..3`, standard Schnorr openings
//! of `c_y0:=c_w1, c_y1, c_y2, c_y3`) by the usual Schnorr algebra. The
//! interesting equation is `f = 𝔟` where
//! `𝔟 = h^sigma * (c_w2)^(4*m0) * c_y1^(-m1) * c_y2^(-m2) * c_y3^(-m3)`
//! (Initialization) and
//! `f = h^tau * g^gamma * (c_w2)^(4*z0) * c_y1^(-z1) * c_y2^(-z2) * c_y3^(-z3)`
//! (Verification), `tau = sigma + gamma*(y1*r_y1+y2*r_y2+y3*r_y3 -
//! 4*r_w2*w1)`. Expanding both in the exponents of `g` and `h`
//! separately: the `h`-exponents match term-for-term (the `4*r_w2*w1`
//! cross-terms cancel exactly against `tau`'s definition). The
//! `g`-exponents match only because `y1^2+y2^2+y3^2 = 4*w1*w2+1`
//! (step 1's decomposition) makes the `gamma`-coefficient collapse to
//! `-1`, which the `g^gamma` factor exactly cancels — this is the one
//! easy-to-miss term.
//!
//! ## Parameters (simplified from the paper)
//! The paper's exact parameterization (`S`, `B`, `C`, `L` all tied to a
//! security parameter `lambda` via specific bit-length formulas,
//! Appendix C) is simplified here to explicit generous bounds
//! ([`MultNnpParams`]) — this crate is a complexity/functionality
//! demonstration, not a hardened implementation, so bit-optimal mask
//! sizing (needed for the tightest possible statistical
//! zero-knowledge/soundness trade-off) is out of scope. The STRUCTURE of
//! every check (including the mask-size bound check in `verify`, step
//! 1-3 of the paper's Verification) is preserved.
//!
//! ## Integer vs. `Scalar` representation
//! `w1, w2` and the derived `y1, y2, y3` are genuine small non-negative
//! quantities (needed as `u64` for the three-square search and the
//! `z_i` size-check in Verification steps 1-3), as are the freshly
//! sampled masks `m_i, s_i, sigma` — represented as `u64` at the API
//! boundary, converted to `Scalar` only for the group arithmetic
//! (mirrors `params.rs`'s `value_to_scalar` pattern). **Commitment
//! randomness (`r_w1`, `r_w2`) is a full `Scalar`, not `u64`** — unlike
//! the mask-bound-checked values above, nothing in the verification
//! equation requires it to be small, and `chain_argument.rs` needs to
//! pass in *homomorphically-derived* randomness (e.g. `-r_l` for
//! `c_{B-l} = g^B/c_l`), which is only representable via `Scalar`'s
//! modular arithmetic, not as a bounded non-negative integer.
//!
//! Interactive for now: `prove`/`verify` take `challenge` as an explicit
//! **bounded integer** (`u64`, matching the paper's `gamma <- [0,C]`) —
//! deliberately NOT a full-range `Scalar` like the rest of this crate's
//! Sigma protocols, since Persephone's soundness error is `~1/C` (a
//! genuinely different, weaker-per-execution trade-off the paper makes
//! in exchange for smaller communication, not an oversight here).

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};

use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};

/// Simplified stand-ins for the paper's `S` (mask bound), `B` (value
/// bound), `C` (challenge bound), `L` (padding parameter) — see this
/// module's doc comment.
#[derive(Clone, Copy, Debug)]
pub struct MultNnpParams {
    pub value_bound: u64,
    pub mask_bound: u64,
    pub challenge_bound: u64,
    pub padding: u64,
}

impl MultNnpParams {
    /// Generous demo-scale defaults: values up to ~2^20 (~1M), masks and
    /// padding sized with wide margin over `value_bound * challenge_bound`
    /// so the response `z_i`/`t_i` stay comfortably inside their
    /// checked ranges for this crate's test/example scale.
    pub fn demo_scale() -> Self {
        MultNnpParams { value_bound: 1 << 20, mask_bound: 1 << 40, challenge_bound: 1 << 16, padding: 1 << 8 }
    }
}

pub fn commit_u64(pp: &ScalarCommitParams, v: u64, r: u64) -> ScalarCommitment {
    commit_scalar(pp, Scalar::from(v), Scalar::from(r))
}

pub(crate) fn isqrt(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut x = (n as f64).sqrt() as u128 + 2;
    while x * x > n {
        x -= 1;
    }
    while (x + 1) * (x + 1) <= n {
        x += 1;
    }
    x
}

/// Find non-negative `(y1,y2,y3)` with `y1^2+y2^2+y3^2 = n`. Exhaustive
/// search, `O(n)` worst case — fine for this crate's demo-scale values,
/// does NOT scale to the paper's full `B=2^32` benchmark range (their
/// own Table III flags three-square decomposition as the dominant
/// per-step cost for exactly this reason; a production implementation
/// would need a number-theoretic algorithm, e.g. Cornacchia's algorithm
/// via Gaussian integers, instead of brute force). Panics if no
/// decomposition exists (shouldn't happen for `n = 4*w1*w2+1`,
/// `w1*w2>=0`, per Legendre's three-square theorem).
pub(crate) fn three_square_decomposition(n: u128) -> (u64, u64, u64) {
    let bound1 = isqrt(n);
    for y1 in 0..=bound1 {
        let rem1 = n - y1 * y1;
        let bound2 = isqrt(rem1);
        for y2 in 0..=bound2 {
            let rem2 = rem1 - y2 * y2;
            let y3 = isqrt(rem2);
            if y3 * y3 == rem2 {
                return (y1 as u64, y2 as u64, y3 as u64);
            }
        }
    }
    panic!("no three-square decomposition found for n={n} — should be impossible per Legendre's theorem for n=4*w1*w2+1, w1*w2>=0");
}

fn rand_below(bound: u64) -> u64 {
    if bound <= 1 {
        return 0;
    }
    OsRng.next_u64() % bound
}

fn hash_points(points: &[RistrettoPoint]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    for p in points {
        hasher.update(p.compress().to_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

#[derive(Clone, Debug)]
pub struct MultNnpGate {
    pub c_y1: ScalarCommitment,
    pub c_y2: ScalarCommitment,
    pub c_y3: ScalarCommitment,
    /// `Lambda = H(b0‖b1‖b2‖b3‖bb)` (SHA-512), the compressed
    /// Initialization message — sending this instead of `b0..b3,bb`
    /// directly is what keeps Initialization's wire cost small; the
    /// verifier reconstructs equivalent values from the response and
    /// checks the hash matches.
    pub lambda: [u8; 64],
    /// `[z0,z1,z2,z3]`.
    pub z: [Scalar; 4],
    /// `[t0,t1,t2,t3]`.
    pub t: [Scalar; 4],
    pub tau: Scalar,
}

impl MultNnpGate {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 * 3 + 64 + 32 * 4 + 32 * 4 + 32
    }

    /// Prove `w1 * w2 >= 0` for `c_w1 = commit_u64(scalar_pp, w1, r_w1)`
    /// (used only by `verify`, not needed here) and `c_w2` (passed in
    /// explicitly rather than rebuilt from `w2, r_w2`, so this also
    /// works for `c_w2` values *derived homomorphically* elsewhere, e.g.
    /// `chain_argument.rs`'s `c_{B-l} = g^B / c_l` — whose effective
    /// randomness `-r_l` is a large `Scalar` via modular wraparound, not
    /// a small non-negative integer, unlike `w1`/`w2` themselves (always
    /// genuine small non-negative quantities, needed as `u64` for the
    /// three-square search). `r_w1`/`r_w2` are therefore full `Scalar`s
    /// here, NOT bounded like the rest of this module family's masks —
    /// see this module's doc comment on the integer-vs-`Scalar` split.
    /// Panics if `w1`, `w2` exceed `params.value_bound` (caller error,
    /// not a soundness issue).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        scalar_pp: &ScalarCommitParams,
        params: &MultNnpParams,
        w1: u64,
        r_w1: Scalar,
        w2: u64,
        r_w2: Scalar,
        c_w2: &ScalarCommitment,
        challenge: u64,
    ) -> Self {
        assert!(w1 <= params.value_bound && w2 <= params.value_bound, "w1/w2 must be within value_bound");
        assert!(challenge <= params.challenge_bound, "challenge must be within challenge_bound");

        // Step 1: three-square decomposition of 4*w1*w2+1.
        let product = 4u128 * (w1 as u128) * (w2 as u128) + 1;
        let (y1, y2, y3) = three_square_decomposition(product);
        let y = [w1, y1, y2, y3]; // y0 := w1 (only used for i=1,2,3 below; i=0 handled via w1/r_w1 directly)

        // Steps 2-3: mask commitments for y1,y2,y3.
        let r_y1 = rand_below(params.mask_bound);
        let r_y2 = rand_below(params.mask_bound);
        let r_y3 = rand_below(params.mask_bound);
        let c_y1 = commit_u64(scalar_pp, y1, r_y1);
        let c_y2 = commit_u64(scalar_pp, y2, r_y2);
        let c_y3 = commit_u64(scalar_pp, y3, r_y3);

        // Steps 4-6: masks m_i in [0,BCL], s_i in [0,SCL], b_i = com(m_i;s_i).
        let mcl = params.value_bound.saturating_mul(params.challenge_bound).saturating_mul(params.padding);
        let scl = params.mask_bound.saturating_mul(params.challenge_bound).saturating_mul(params.padding);
        let m: [u64; 4] = core::array::from_fn(|_| rand_below(mcl));
        let s: [u64; 4] = core::array::from_fn(|_| rand_below(scl));
        let b: [ScalarCommitment; 4] = core::array::from_fn(|i| commit_u64(scalar_pp, m[i], s[i]));

        // Step 7: sigma in [0, 4*S*B*C*L].
        let sigma_bound = 4u64
            .saturating_mul(params.mask_bound)
            .saturating_mul(params.value_bound)
            .saturating_mul(params.challenge_bound)
            .saturating_mul(params.padding);
        let sigma = rand_below(sigma_bound);

        // Step 8: bb = h^sigma * (c_w2)^(4*m0) * c_y1^-m1 * c_y2^-m2 * c_y3^-m3.
        let bb = scalar_pp.h * Scalar::from(sigma) + c_w2.0 * Scalar::from(4u64 * m[0])
            - c_y1.0 * Scalar::from(m[1])
            - c_y2.0 * Scalar::from(m[2])
            - c_y3.0 * Scalar::from(m[3]);

        // Step 9: Lambda = H(b0..b3, bb). Sent: c_y1,c_y2,c_y3,Lambda.
        let lambda = hash_points(&[b[0].0, b[1].0, b[2].0, b[3].0, bb]);

        // Response: z_i = m_i + gamma*y_i, t_i = s_i + gamma*r_yi (i=0..3),
        // with y_0=w1, r_y0=r_w1.
        let gamma = challenge;
        let z: [Scalar; 4] = core::array::from_fn(|i| Scalar::from(m[i]) + Scalar::from(gamma) * Scalar::from(y[i]));
        let r_y = [r_w1, Scalar::from(r_y1), Scalar::from(r_y2), Scalar::from(r_y3)];
        let t: [Scalar; 4] = core::array::from_fn(|i| Scalar::from(s[i]) + Scalar::from(gamma) * r_y[i]);

        // tau = sigma + gamma*(y1*r_y1+y2*r_y2+y3*r_y3 - 4*r_w2*w1).
        let sum_yr: Scalar = (1..=3).map(|i| Scalar::from(y[i]) * r_y[i]).fold(Scalar::ZERO, |acc, v| acc + v);
        let tau = Scalar::from(sigma) + Scalar::from(gamma) * (sum_yr - Scalar::from(4u64) * r_w2 * Scalar::from(w1));

        MultNnpGate { c_y1, c_y2, c_y3, lambda, z, t, tau }
    }

    /// Verify against public `c_w1`, `c_w2`, `params`, and the same
    /// `challenge` used in `prove`.
    pub fn verify(
        &self,
        scalar_pp: &ScalarCommitParams,
        params: &MultNnpParams,
        c_w1: &ScalarCommitment,
        c_w2: &ScalarCommitment,
        challenge: u64,
    ) -> bool {
        // Verification steps 1-3: size-check z_i for i=1,2,3 (catches a
        // cheating prover submitting out-of-range responses).
        let z_bound = params.value_bound.saturating_mul(params.challenge_bound).saturating_mul(params.padding + 1);
        for zi in &self.z[1..] {
            if !scalar_below_bound(zi, z_bound) {
                return false;
            }
        }

        let gamma = challenge;
        let c_y0 = *c_w1;
        let c_y = [c_y0, self.c_y1, self.c_y2, self.c_y3];

        // Verification steps 4-6: f_i = g^z_i h^t_i c_yi^{-gamma}, i=0..3.
        let f: [RistrettoPoint; 4] = core::array::from_fn(|i| {
            scalar_pp.g * self.z[i] + scalar_pp.h * self.t[i] - c_y[i].0 * Scalar::from(gamma)
        });

        // Verification step 7: f = h^tau * g^gamma * (c_w2)^(4z0) * prod c_yi^{-zi}.
        let f_final = scalar_pp.h * self.tau
            + scalar_pp.g * Scalar::from(gamma)
            + c_w2.0 * (Scalar::from(4u64) * self.z[0])
            - self.c_y1.0 * self.z[1]
            - self.c_y2.0 * self.z[2]
            - self.c_y3.0 * self.z[3];

        let lambda_check = hash_points(&[f[0], f[1], f[2], f[3], f_final]);
        lambda_check == self.lambda
    }
}

/// `true` iff `s`, interpreted as a non-negative integer, is `< bound`
/// (i.e. `s`'s byte representation has no bits set above `bound`'s bit
/// width). Used for the mask-size check (Verification steps 1-3) —
/// `z_i` is computed via ordinary (non-wrapping, since every operand is
/// far below the field order) integer arithmetic in `prove`, so this
/// correctly recovers its integer value for comparison.
fn scalar_below_bound(s: &Scalar, bound: u64) -> bool {
    let bytes = s.to_bytes(); // little-endian
    if bytes[8..].iter().any(|&b| b != 0) {
        return false; // more than 64 bits used, definitely >= any u64 bound
    }
    let mut low = [0u8; 8];
    low.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(low) < bound
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn setup() -> (ScalarCommitParams, MultNnpParams) {
        (ScalarCommitParams::setup(), MultNnpParams::demo_scale())
    }

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn commit(pp: &ScalarCommitParams, v: u64, r: Scalar) -> ScalarCommitment {
        commit_scalar(pp, Scalar::from(v), r)
    }

    #[test]
    fn honest_proof_verifies_both_positive() {
        let (pp, params) = setup();
        let (w1, w2) = (7u64, 9u64);
        let (r_w1, r_w2) = (rand_scalar(), rand_scalar());
        let c_w1 = commit(&pp, w1, r_w1);
        let c_w2 = commit(&pp, w2, r_w2);
        let challenge = 42u64;

        let proof = MultNnpGate::prove(&pp, &params, w1, r_w1, w2, r_w2, &c_w2, challenge);
        assert!(proof.verify(&pp, &params, &c_w1, &c_w2, challenge));
    }

    #[test]
    fn honest_proof_verifies_one_zero() {
        // w1*w2 = 0 >= 0, edge case for the three-square decomposition
        // (4*0+1=1=1^2+0^2+0^2).
        let (pp, params) = setup();
        let (w1, w2) = (0u64, 5000u64);
        let (r_w1, r_w2) = (rand_scalar(), rand_scalar());
        let c_w1 = commit(&pp, w1, r_w1);
        let c_w2 = commit(&pp, w2, r_w2);
        let challenge = 17u64;

        let proof = MultNnpGate::prove(&pp, &params, w1, r_w1, w2, r_w2, &c_w2, challenge);
        assert!(proof.verify(&pp, &params, &c_w1, &c_w2, challenge));
    }

    #[test]
    fn honest_proof_verifies_larger_values() {
        let (pp, params) = setup();
        let (w1, w2) = (123_456u64, 654_321u64);
        let (r_w1, r_w2) = (rand_scalar(), rand_scalar());
        let c_w1 = commit(&pp, w1, r_w1);
        let c_w2 = commit(&pp, w2, r_w2);
        let challenge = 9999u64;

        let proof = MultNnpGate::prove(&pp, &params, w1, r_w1, w2, r_w2, &c_w2, challenge);
        assert!(proof.verify(&pp, &params, &c_w1, &c_w2, challenge));
    }

    #[test]
    fn honest_proof_verifies_with_negative_derived_randomness() {
        // Exercises r_w1/r_w2 being a "negative" (large, via modular
        // wraparound) Scalar — the exact scenario chain_argument.rs hits
        // for homomorphically-derived commitments like c_{B-l}=g^B/c_l.
        let (pp, params) = setup();
        let (w1, w2) = (3u64, 4u64);
        let (r_w1, r_w2) = (Scalar::ZERO - Scalar::from(999u64), Scalar::ZERO - Scalar::from(1u64));
        let c_w1 = commit(&pp, w1, r_w1);
        let c_w2 = commit(&pp, w2, r_w2);
        let challenge = 7u64;

        let proof = MultNnpGate::prove(&pp, &params, w1, r_w1, w2, r_w2, &c_w2, challenge);
        assert!(proof.verify(&pp, &params, &c_w1, &c_w2, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let (pp, params) = setup();
        let (w1, w2) = (7u64, 9u64);
        let (r_w1, r_w2) = (rand_scalar(), rand_scalar());
        let c_w2 = commit(&pp, w2, r_w2);
        let challenge = 42u64;

        let proof = MultNnpGate::prove(&pp, &params, w1, r_w1, w2, r_w2, &c_w2, challenge);
        let other_c_w1 = commit(&pp, w1 + 1, r_w1);
        assert!(!proof.verify(&pp, &params, &other_c_w1, &c_w2, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (pp, params) = setup();
        let (w1, w2) = (7u64, 9u64);
        let (r_w1, r_w2) = (rand_scalar(), rand_scalar());
        let c_w1 = commit(&pp, w1, r_w1);
        let c_w2 = commit(&pp, w2, r_w2);
        let challenge = 42u64;

        let proof = MultNnpGate::prove(&pp, &params, w1, r_w1, w2, r_w2, &c_w2, challenge);
        assert!(!proof.verify(&pp, &params, &c_w1, &c_w2, challenge + 1));
    }

    #[test]
    fn tampered_response_fails() {
        let (pp, params) = setup();
        let (w1, w2) = (7u64, 9u64);
        let (r_w1, r_w2) = (rand_scalar(), rand_scalar());
        let c_w1 = commit(&pp, w1, r_w1);
        let c_w2 = commit(&pp, w2, r_w2);
        let challenge = 42u64;

        let mut proof = MultNnpGate::prove(&pp, &params, w1, r_w1, w2, r_w2, &c_w2, challenge);
        proof.z[1] += Scalar::ONE;
        assert!(!proof.verify(&pp, &params, &c_w1, &c_w2, challenge));
    }

    #[test]
    fn tampered_tau_fails() {
        let (pp, params) = setup();
        let (w1, w2) = (7u64, 9u64);
        let (r_w1, r_w2) = (rand_scalar(), rand_scalar());
        let c_w1 = commit(&pp, w1, r_w1);
        let c_w2 = commit(&pp, w2, r_w2);
        let challenge = 42u64;

        let mut proof = MultNnpGate::prove(&pp, &params, w1, r_w1, w2, r_w2, &c_w2, challenge);
        proof.tau += Scalar::ONE;
        assert!(!proof.verify(&pp, &params, &c_w1, &c_w2, challenge));
    }

    #[test]
    fn three_square_decomposition_matches_target() {
        for n in [1u128, 4, 5, 9, 41, 1_000_001] {
            let (y1, y2, y3) = three_square_decomposition(n);
            assert_eq!(y1 as u128 * y1 as u128 + y2 as u128 * y2 as u128 + y3 as u128 * y3 as u128, n);
        }
    }
}

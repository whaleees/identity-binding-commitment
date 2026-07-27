//! Hadamard product gate: proves `z = x ∘ y` (entrywise product) for
//! three committed `n`-dim vectors `x, y, z`, without revealing any of
//! them.
//!
//! Direct transcription of Groth 2009
//! (`papers/shuffle/Groth2009_LinearAlgebra_SublinearZK.pdf`), combining
//! two of its techniques:
//! - Section 3.3 ("Reducing Equations with Hadamard Products..."): pick
//!   `t <- Van_n(Z_p)` and reduce the `n`-dim equation `z=x∘y` to the
//!   scalar identity `z·t^T = x·(y∘t)^T`, via the bilinear map
//!   `val(u,v) := u·(v∘t)^T = sum_l u_l*v_l*t_l`.
//! - Section 4.1 ("The Minimal Case"): the paper states its 3-move
//!   argument for `z=x∗y` (`a,b` commitments to `n`-dim `x,y`, `c` a
//!   commitment to scalar `z`) works "for `∗` one of the two bilinear
//!   maps `x∗y=xy^T` or `x∗y=x(y∘t)^T`" — i.e. unchanged if we swap in
//!   `val` as the bilinear map. That gives us a proof that a FRESH
//!   scalar commitment `c_Z` (built by the prover from `x,y`) equals
//!   `val(x,y)`; a second, separate LINEAR opening of `z` (revealing a
//!   masked `z`, degree 1 in the challenge, with the mask's own
//!   `t`-weighted sum standing in for `c_Z`'s mask) then ties `c_Z` back
//!   to the SAME `z` bound in `c_z`. See the module's earlier design
//!   notes in `papers/brief/complexity-analysis-notes.md` ("Tahap 8")
//!   for why these two pieces can't be merged into one degree-2
//!   structure (an earlier attempt tried that and found a genuine
//!   algebra mismatch) and why keeping them separate is both correct
//!   and still just as sound (Schwartz-Zippel over `t`, binding over the
//!   fresh `c_Z`/`t_Z` commitments).
//!
//! Used by the row-fold chain in `product_argument_pure.rs` to prove `B
//! = D_1 ∘ D_2 ∘ ... ∘ D_m` ("B is true", Bayer-Groth 2012 Section 5's
//! sketch, filled in with Groth 2009's actual technique instead of a
//! citation to itself).
//!
//! Interactive for now: `prove`/`verify` take `hadamard_challenge` (for
//! the `t` weight vector) and `challenge` (the Sigma protocol's own
//! challenge `e`) as explicit parameters.

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use crate::scalar_ops::powers_of;
use crate::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use crate::vector_commitment::{VectorCommitParams, VectorCommitment, commit_vector};

fn val(u: &[Scalar], v: &[Scalar], t: &[Scalar]) -> Scalar {
    u.iter().zip(v.iter()).zip(t.iter()).map(|((ui, vi), ti)| ui * vi * ti).sum()
}

#[derive(Clone, Debug)]
pub struct HadamardProductGate {
    /// Fresh scalar commitment to `Z := val(x,y)`, built by the prover.
    pub c_z_scalar: ScalarCommitment,
    pub a_d: VectorCommitment,
    pub b_d: VectorCommitment,
    pub e_d: VectorCommitment,
    pub c1: ScalarCommitment,
    pub c0: ScalarCommitment,
    pub t_z: ScalarCommitment,
    pub fx: Vec<Scalar>,
    pub fy: Vec<Scalar>,
    pub rx: Scalar,
    pub sy: Scalar,
    pub tz: Scalar,
    pub fz: Vec<Scalar>,
    pub uz: Scalar,
    pub w_z: Scalar,
}

impl HadamardProductGate {
    /// Wire size in bytes.
    pub fn size_bytes(&self) -> usize {
        32 * 7 + self.fx.len() * 32 + self.fy.len() * 32 + 32 + 32 + 32 + self.fz.len() * 32 + 32 + 32
    }

    /// Prove `z = x ∘ y` for `c_x = commit_vector(pp,x,r_x)`, `c_y =
    /// commit_vector(pp,y,r_y)`, `c_z = commit_vector(pp,z,r_z)`.
    /// Panics if `x`, `y`, `z` don't all have length `pp.g.len()`.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        pp: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        x: &[Scalar],
        r_x: Scalar,
        y: &[Scalar],
        r_y: Scalar,
        z: &[Scalar],
        r_z: Scalar,
        hadamard_challenge: Scalar,
        challenge: Scalar,
    ) -> Self {
        let n = pp.g.len();
        assert_eq!(x.len(), n, "x length must match pp.g length");
        assert_eq!(y.len(), n, "y length must match pp.g length");
        assert_eq!(z.len(), n, "z length must match pp.g length");
        let _ = r_z; // z's opening blinding is used only via r_z below (kept for symmetry/clarity)

        let t = powers_of(hadamard_challenge, n);
        let e = challenge;

        let big_z = val(x, y, &t);
        let tau_z = Scalar::random(&mut OsRng);
        let c_z_scalar = commit_scalar(scalar_pp, big_z, tau_z);

        let dx: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let dy: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let dz: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
        let (rd, sd, ud) = (Scalar::random(&mut OsRng), Scalar::random(&mut OsRng), Scalar::random(&mut OsRng));

        let a_d = commit_vector(pp, &dx, rd);
        let b_d = commit_vector(pp, &dy, sd);
        let e_d = commit_vector(pp, &dz, ud);

        let (t1_r, t0_r) = (Scalar::random(&mut OsRng), Scalar::random(&mut OsRng));
        let c1 = commit_scalar(scalar_pp, val(x, &dy, &t) + val(&dx, y, &t), t1_r);
        let c0 = commit_scalar(scalar_pp, val(&dx, &dy, &t), t0_r);

        let big_dz: Scalar = dz.iter().zip(t.iter()).map(|(dzi, ti)| dzi * ti).sum();
        let tau_dz = Scalar::random(&mut OsRng);
        let t_z = commit_scalar(scalar_pp, big_dz, tau_dz);

        let fx: Vec<Scalar> = x.iter().zip(dx.iter()).map(|(xi, dxi)| e * xi + dxi).collect();
        let fy: Vec<Scalar> = y.iter().zip(dy.iter()).map(|(yi, dyi)| e * yi + dyi).collect();
        let rx_resp = e * r_x + rd;
        let sy_resp = e * r_y + sd;
        let tz_resp = e * e * tau_z + e * t1_r + t0_r;

        let fz: Vec<Scalar> = z.iter().zip(dz.iter()).map(|(zi, dzi)| e * zi + dzi).collect();
        let uz_resp = e * r_z + ud;
        let w_z_resp = e * tau_z + tau_dz;

        HadamardProductGate {
            c_z_scalar,
            a_d,
            b_d,
            e_d,
            c1,
            c0,
            t_z,
            fx,
            fy,
            rx: rx_resp,
            sy: sy_resp,
            tz: tz_resp,
            fz,
            uz: uz_resp,
            w_z: w_z_resp,
        }
    }

    /// Verify against public `c_x, c_y, c_z` and the same
    /// `hadamard_challenge`/`challenge` used in `prove`.
    pub fn verify(
        &self,
        pp: &VectorCommitParams,
        scalar_pp: &ScalarCommitParams,
        c_x: &VectorCommitment,
        c_y: &VectorCommitment,
        c_z: &VectorCommitment,
        hadamard_challenge: Scalar,
        challenge: Scalar,
    ) -> bool {
        let n = pp.g.len();
        if self.fx.len() != n || self.fy.len() != n || self.fz.len() != n {
            return false;
        }
        let t = powers_of(hadamard_challenge, n);
        let e = challenge;

        // Check 1: x opens correctly.
        if c_x.0 * e + self.a_d.0 != commit_vector(pp, &self.fx, self.rx).0 {
            return false;
        }
        // Check 2: y opens correctly.
        if c_y.0 * e + self.b_d.0 != commit_vector(pp, &self.fy, self.sy).0 {
            return false;
        }
        // Check 3: Z = val(x,y), via the minimal-case structure against c_z_scalar.
        let lhs3 = self.c_z_scalar.0 * (e * e) + self.c1.0 * e + self.c0.0;
        let rhs3 = commit_scalar(scalar_pp, val(&self.fx, &self.fy, &t), self.tz).0;
        if lhs3 != rhs3 {
            return false;
        }
        // Check 4: z opens correctly.
        if c_z.0 * e + self.e_d.0 != commit_vector(pp, &self.fz, self.uz).0 {
            return false;
        }
        // Check 5: Z (via c_z_scalar) matches z's t-weighted sum (via c_z/fz).
        let fz_weighted: Scalar = self.fz.iter().zip(t.iter()).map(|(fzi, ti)| fzi * ti).sum();
        let lhs5 = self.c_z_scalar.0 * e + self.t_z.0;
        let rhs5 = commit_scalar(scalar_pp, fz_weighted, self.w_z).0;
        if lhs5 != rhs5 {
            return false;
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_scalar() -> Scalar {
        Scalar::random(&mut OsRng)
    }

    fn setup(n: usize) -> (VectorCommitParams, ScalarCommitParams) {
        (VectorCommitParams::setup(n), ScalarCommitParams::setup())
    }

    #[test]
    fn honest_proof_verifies() {
        let (pp, scalar_pp) = setup(4);
        let x = [Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64), Scalar::from(7u64)];
        let y = [Scalar::from(1u64), Scalar::from(4u64), Scalar::from(2u64), Scalar::from(6u64)];
        let z: Vec<Scalar> = x.iter().zip(y.iter()).map(|(xi, yi)| xi * yi).collect();
        let (r_x, r_y, r_z) = (rand_scalar(), rand_scalar(), rand_scalar());
        let c_x = commit_vector(&pp, &x, r_x);
        let c_y = commit_vector(&pp, &y, r_y);
        let c_z = commit_vector(&pp, &z, r_z);

        let (hadamard_challenge, challenge) = (rand_scalar(), rand_scalar());
        let proof =
            HadamardProductGate::prove(&pp, &scalar_pp, &x, r_x, &y, r_y, &z, r_z, hadamard_challenge, challenge);
        assert!(proof.verify(&pp, &scalar_pp, &c_x, &c_y, &c_z, hadamard_challenge, challenge));
    }

    #[test]
    fn wrong_z_fails() {
        let (pp, scalar_pp) = setup(4);
        let x = [Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64), Scalar::from(7u64)];
        let y = [Scalar::from(1u64), Scalar::from(4u64), Scalar::from(2u64), Scalar::from(6u64)];
        let mut z: Vec<Scalar> = x.iter().zip(y.iter()).map(|(xi, yi)| xi * yi).collect();
        z[0] += Scalar::ONE; // wrong: z is NOT x∘y anymore
        let (r_x, r_y, r_z) = (rand_scalar(), rand_scalar(), rand_scalar());
        let c_x = commit_vector(&pp, &x, r_x);
        let c_y = commit_vector(&pp, &y, r_y);
        let c_z = commit_vector(&pp, &z, r_z);

        let (hadamard_challenge, challenge) = (rand_scalar(), rand_scalar());
        let proof =
            HadamardProductGate::prove(&pp, &scalar_pp, &x, r_x, &y, r_y, &z, r_z, hadamard_challenge, challenge);
        assert!(!proof.verify(&pp, &scalar_pp, &c_x, &c_y, &c_z, hadamard_challenge, challenge));
    }

    #[test]
    fn wrong_commitment_fails() {
        let (pp, scalar_pp) = setup(4);
        let x = [Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64), Scalar::from(7u64)];
        let y = [Scalar::from(1u64), Scalar::from(4u64), Scalar::from(2u64), Scalar::from(6u64)];
        let z: Vec<Scalar> = x.iter().zip(y.iter()).map(|(xi, yi)| xi * yi).collect();
        let (r_x, r_y, r_z) = (rand_scalar(), rand_scalar(), rand_scalar());
        let c_x = commit_vector(&pp, &x, r_x);
        let c_y = commit_vector(&pp, &y, r_y);

        let (hadamard_challenge, challenge) = (rand_scalar(), rand_scalar());
        let proof =
            HadamardProductGate::prove(&pp, &scalar_pp, &x, r_x, &y, r_y, &z, r_z, hadamard_challenge, challenge);

        let other_c_z = commit_vector(&pp, &z, rand_scalar()); // different randomness
        assert!(!proof.verify(&pp, &scalar_pp, &c_x, &c_y, &other_c_z, hadamard_challenge, challenge));
    }

    #[test]
    fn wrong_hadamard_challenge_at_verify_fails() {
        let (pp, scalar_pp) = setup(4);
        let x = [Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64), Scalar::from(7u64)];
        let y = [Scalar::from(1u64), Scalar::from(4u64), Scalar::from(2u64), Scalar::from(6u64)];
        let z: Vec<Scalar> = x.iter().zip(y.iter()).map(|(xi, yi)| xi * yi).collect();
        let (r_x, r_y, r_z) = (rand_scalar(), rand_scalar(), rand_scalar());
        let c_x = commit_vector(&pp, &x, r_x);
        let c_y = commit_vector(&pp, &y, r_y);
        let c_z = commit_vector(&pp, &z, r_z);

        let (hadamard_challenge, challenge) = (rand_scalar(), rand_scalar());
        let proof =
            HadamardProductGate::prove(&pp, &scalar_pp, &x, r_x, &y, r_y, &z, r_z, hadamard_challenge, challenge);

        let different = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c_x, &c_y, &c_z, different, challenge));
    }

    #[test]
    fn wrong_challenge_at_verify_fails() {
        let (pp, scalar_pp) = setup(4);
        let x = [Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64), Scalar::from(7u64)];
        let y = [Scalar::from(1u64), Scalar::from(4u64), Scalar::from(2u64), Scalar::from(6u64)];
        let z: Vec<Scalar> = x.iter().zip(y.iter()).map(|(xi, yi)| xi * yi).collect();
        let (r_x, r_y, r_z) = (rand_scalar(), rand_scalar(), rand_scalar());
        let c_x = commit_vector(&pp, &x, r_x);
        let c_y = commit_vector(&pp, &y, r_y);
        let c_z = commit_vector(&pp, &z, r_z);

        let (hadamard_challenge, challenge) = (rand_scalar(), rand_scalar());
        let proof =
            HadamardProductGate::prove(&pp, &scalar_pp, &x, r_x, &y, r_y, &z, r_z, hadamard_challenge, challenge);

        let different = rand_scalar();
        assert!(!proof.verify(&pp, &scalar_pp, &c_x, &c_y, &c_z, hadamard_challenge, different));
    }

    #[test]
    fn tampered_response_fails() {
        let (pp, scalar_pp) = setup(4);
        let x = [Scalar::from(2u64), Scalar::from(3u64), Scalar::from(5u64), Scalar::from(7u64)];
        let y = [Scalar::from(1u64), Scalar::from(4u64), Scalar::from(2u64), Scalar::from(6u64)];
        let z: Vec<Scalar> = x.iter().zip(y.iter()).map(|(xi, yi)| xi * yi).collect();
        let (r_x, r_y, r_z) = (rand_scalar(), rand_scalar(), rand_scalar());
        let c_x = commit_vector(&pp, &x, r_x);
        let c_y = commit_vector(&pp, &y, r_y);
        let c_z = commit_vector(&pp, &z, r_z);

        let (hadamard_challenge, challenge) = (rand_scalar(), rand_scalar());
        let mut proof =
            HadamardProductGate::prove(&pp, &scalar_pp, &x, r_x, &y, r_y, &z, r_z, hadamard_challenge, challenge);
        proof.fz[0] += Scalar::ONE;
        assert!(!proof.verify(&pp, &scalar_pp, &c_x, &c_y, &c_z, hadamard_challenge, challenge));
    }
}

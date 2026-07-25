//! CDLS Construction 2.2 vs Π.IDEq — the equality-proof comparison.
//!
//! Run with `cargo bench --bench equality_comparison`.
//!
//! The two schemes do not prove the same statement, and the timings must not be
//! read as if they did. CDLS 2.2 proves that two **two**-generator Pedersen
//! commitments hide the same value and differ only in randomness, so their
//! difference leaves one unknown and the proof is a one-base Schnorr. Π.IDEq
//! proves that two **three**-generator identity-binding commitments share a
//! hidden identity while their values may differ, so their difference leaves
//! two unknowns and the proof is a two-base Okamoto opening. CDLS is expected
//! to come out slightly cheaper because it does strictly less work; neither
//! side is tuned to favour the other.

use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

use identity_binding_commitment::baselines::cdls_equality::{self, CdlsEqualityProof, CdlsParams};
use identity_binding_commitment::{
    IdEqProof, PublicParams, Scalar, Transcript, commit, hash_identity, value_to_scalar,
};
use rand_core::OsRng;

/// Wire sizes. A compressed Ristretto point and a scalar are both 32 B.
const POINT: usize = 32;
const SCALAR: usize = 32;

/// CDLS 2.2 proof = `(t, s)`; checked against `to_bytes()` in [`bench_equality`].
const CDLS_PROOF_BYTES: usize = POINT + SCALAR;
/// Π.IDEq proof = `(t, z_val, z_ran)`.
const IDEQ_PROOF_BYTES: usize = POINT + 2 * SCALAR;

// Variable-base scalar multiplications, counted by reading the two
// implementations rather than by instrumenting the runtime. Both write their
// group operations as plain `Scalar * RistrettoPoint`; neither reaches for a
// multiscalar-multiplication shortcut, so the counts below are exact.
//
//   CDLS 2.2 (src/baselines/cdls_equality.rs)
//     prove   t = α·h                                              → 1
//     verify  s·h,  challenge·(c1 − c2)                            → 2
//
//   Π.IDEq (src/ideq.rs)
//     prove   t = a_val·h + a_ran·k                                → 2
//     verify  z_val·h,  z_ran·k,  beta·(c0 − c1)                   → 3
//
// The point subtraction `c1 − c2` and the final addition are group additions,
// not scalar multiplications, so they are excluded. Fiat-Shamir costs one point
// compression per generator and per statement element (5 for CDLS, 6 for
// Π.IDEq), which is not a scalar multiplication either.
const CDLS_PROVE_MULS: usize = 1;
const CDLS_VERIFY_MULS: usize = 2;
const IDEQ_PROVE_MULS: usize = 2;
const IDEQ_VERIFY_MULS: usize = 3;

/// Fresh transcript per proof — matches how the protocols are actually run.
fn transcript() -> Transcript {
    Transcript::new(b"equality-bench")
}

/// One random scalar, sampled the same way for both schemes.
fn rand_scalar() -> Scalar {
    Scalar::random(&mut OsRng)
}

fn bench_equality(c: &mut Criterion) {
    // Π.IDEq: two three-generator commitments sharing a hidden identity while
    // their values differ.
    let pp = PublicParams::setup();
    let id = hash_identity(b"user_42");
    let (v0, r0) = (value_to_scalar(1_500), rand_scalar());
    let (v1, r1) = (value_to_scalar(900), rand_scalar());
    let c0 = commit(&pp, id, v0, r0);
    let c1 = commit(&pp, id, v1, r1);
    let ideq = IdEqProof::prove(&pp, &c0, &c1, (v0, r0), (v1, r1), &mut transcript());

    // CDLS 2.2: two two-generator Pedersen commitments to the same value,
    // differing only in randomness.
    let cp = CdlsParams::setup();
    let x = value_to_scalar(1_500);
    let (s1, s2) = (rand_scalar(), rand_scalar());
    let d1 = cdls_equality::commit(&cp, x, s1);
    let d2 = cdls_equality::commit(&cp, x, s2);
    let cdls = CdlsEqualityProof::prove(&cp, &d1, &d2, s1, s2, &mut transcript());

    // Both statements must actually hold, or the timings measure nothing.
    assert!(ideq.verify(&pp, &c0, &c1, &mut transcript()));
    assert!(cdls.verify(&cp, &d1, &d2, &mut transcript()));
    assert_eq!(cdls.to_bytes().len(), CDLS_PROOF_BYTES);

    let mut g = c.benchmark_group("equality");

    g.bench_function("ideq_prove", |b| {
        b.iter(|| {
            IdEqProof::prove(
                black_box(&pp),
                black_box(&c0),
                black_box(&c1),
                (v0, r0),
                (v1, r1),
                &mut transcript(),
            )
        })
    });
    g.bench_function("ideq_verify", |b| {
        b.iter(|| {
            ideq.verify(
                black_box(&pp),
                black_box(&c0),
                black_box(&c1),
                &mut transcript(),
            )
        })
    });
    g.bench_function("cdls_prove", |b| {
        b.iter(|| {
            CdlsEqualityProof::prove(
                black_box(&cp),
                black_box(&d1),
                black_box(&d2),
                s1,
                s2,
                &mut transcript(),
            )
        })
    });
    g.bench_function("cdls_verify", |b| {
        b.iter(|| {
            cdls.verify(
                black_box(&cp),
                black_box(&d1),
                black_box(&d2),
                &mut transcript(),
            )
        })
    });

    g.finish();
}

/// Print the deterministic side of the comparison once (not timed).
fn report_costs() {
    eprintln!("\n=== Equality proofs: CDLS Construction 2.2 vs Π.IDEq ===");
    eprintln!(
        "CDLS 2.2 EqualityProof : proof {CDLS_PROOF_BYTES} B | prover {CDLS_PROVE_MULS} \
         var-base scalar mul  | verifier {CDLS_VERIFY_MULS}"
    );
    eprintln!(
        "Π.IDEq                 : proof {IDEQ_PROOF_BYTES} B | prover {IDEQ_PROVE_MULS} \
         var-base scalar muls | verifier {IDEQ_VERIFY_MULS}"
    );
    eprintln!(
        "CDLS commits over 2 generators and proves equal values (one unknown after\n\
         subtraction); Π.IDEq commits over 3 and proves equal identities (two)."
    );
    eprintln!("========================================================\n");
}

fn benches(c: &mut Criterion) {
    report_costs();
    bench_equality(c);
}

criterion_group!(equality_comparison, benches);
criterion_main!(equality_comparison);

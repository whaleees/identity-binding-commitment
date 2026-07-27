//! Shuffle argument benchmark for `ShuffleArgumentPure` — the "pure
//! paper" counterpart to `bayer_groth_decomposition/bench.rs`'s
//! `ShuffleArgument`. Same statement, same `m x n` grid, same "Metriks"
//! table format; the permutation-binding half runs `ProductArgumentPure`
//! (Bayer-Groth 2012 Section 5, Theorem 8: `HadamardProductArgument` +
//! `SingleValueProductArgument`, both genuinely paper-pure as of "Tahap
//! 11" — see `papers/brief/complexity-analysis-notes.md`) instead of the
//! ad-hoc coordinate-link bridge.
//!
//! Run with default N values:
//!   cargo run --release --example shuffle_argument_pure_bench
//!
//! Run with explicit N values (space-separated):
//!   cargo run --release --example shuffle_argument_pure_bench -- 100 1000 10000
//!
//! Complexity note: permutation-binding here is `O(m+n)` communication
//! (the row-fold is now ONE `ZeroArgument` call, `O(m)`, instead of an
//! `(m-1)`-gate chain; the finish is ONE `SingleValueProductArgument`
//! call, `O(n)`, instead of `ShuffleArgument`'s ad-hoc chain) — a real
//! asymptotic improvement over both the ad-hoc bridge and this file's
//! own earlier hybrid version (see "Tahap 9" vs "Tahap 11" in
//! `papers/brief/complexity-analysis-notes.md`). The consistency
//! sub-argument (`ShuffleConsistencyArgumentSqrt`, shared unchanged with
//! `ShuffleArgument`) is `O(sqrt(N))`. See
//! `examples/shuffle/compare_full_shuffle/` for a direct head-to-head.
//! Always run with `--release` — debug builds are 10-50x slower for EC
//! arithmetic and will make even N=100 feel slow.

use std::time::Instant;

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::scalar_ops::powers_of;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument::choose_grid;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument_pure::ShuffleArgumentPure;
use identity_binding_commitment::vector_commitment::VectorCommitParams;
use rand_core::{OsRng, RngCore};

const LARGE_N_WARN_THRESHOLD: usize = 50_000;

fn random_permutation(n: usize) -> Vec<usize> {
    let mut perm: Vec<usize> = (0..n).collect();
    let mut rng = OsRng;
    for i in (1..n).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        perm.swap(i, j);
    }
    perm
}

fn human_bytes(bytes: usize) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

fn human_duration(secs: f64) -> String {
    if secs >= 1.0 {
        format!("{:.3} s", secs)
    } else if secs >= 1e-3 {
        format!("{:.3} ms", secs * 1e3)
    } else {
        format!("{:.3} µs", secs * 1e6)
    }
}

struct Row {
    n: usize,
    prove_secs: f64,
    verify_secs: f64,
    size_bytes: usize,
    result_ok: bool,
}

/// Build a random baseline `C_1..C_N` and a valid re-randomized shuffle
/// `C'_1..C'_N` matching `permutation` and challenge `x`.
fn build_shuffle(
    pp: &VectorCommitParams,
    permutation: &[usize],
    x: Scalar,
) -> (Vec<RistrettoPoint>, Vec<RistrettoPoint>, Scalar) {
    let n = permutation.len();
    let c: Vec<RistrettoPoint> = (0..n).map(|_| RistrettoPoint::random(&mut OsRng)).collect();

    let x_powers = powers_of(x, n + 1);
    let b: Vec<Scalar> = permutation.iter().map(|&pi| x_powers[pi + 1]).collect();

    let rho: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
    let c_prime: Vec<RistrettoPoint> = (0..n).map(|i| c[permutation[i]] + pp.h * rho[i]).collect();
    let rho_prime: Scalar = -rho.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();

    (c, c_prime, rho_prime)
}

fn run_one(n: usize) -> Row {
    let (m, row_n) = choose_grid(n);
    let pp = VectorCommitParams::setup(row_n);
    let scalar_pp = ScalarCommitParams::setup();
    let permutation = random_permutation(n);

    let r_a_rows: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut OsRng)).collect();
    let s_b_rows: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut OsRng)).collect();
    let x = Scalar::random(&mut OsRng);
    let y = Scalar::random(&mut OsRng);
    let z = Scalar::random(&mut OsRng);
    let fold_challenge = Scalar::random(&mut OsRng);
    let bilinear_challenge = Scalar::random(&mut OsRng);
    let zero_challenge = Scalar::random(&mut OsRng);
    let single_challenge = Scalar::random(&mut OsRng);
    let challenge = Scalar::random(&mut OsRng);
    let (c, c_prime, rho_prime) = build_shuffle(&pp, &permutation, x);

    let t0 = Instant::now();
    let proof = ShuffleArgumentPure::prove(
        &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_challenge,
        bilinear_challenge, zero_challenge, single_challenge, challenge,
    );
    let prove_secs = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let ok = proof.verify(
        &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_challenge, bilinear_challenge, zero_challenge,
        single_challenge, challenge,
    );
    let verify_secs = t1.elapsed().as_secs_f64();

    Row {
        n,
        prove_secs,
        verify_secs,
        size_bytes: proof.size_bytes(),
        result_ok: ok,
    }
}

/// Estimated proof size in bytes, without running the protocol.
/// `c_a_rows`/`c_b_rows`: `O(m)`. `product_proof` (`ProductArgumentPure`):
/// `c_p` is `O(1)`; `hadamard_proof` (`HadamardProductArgument` ->
/// `ZeroArgument`) is `O(m)` (`c_b_mid` is `m-2` points, `ZeroArgument`'s
/// `c_d` is `2m` scalar commitments, plus two `row_n`-length response
/// vectors); `single_value_proof` (`SingleValueProductArgument`) is
/// `O(row_n)` (two `row_n`-length response vectors plus two
/// `(row_n-1)`-length commitments). `consistency_proof`
/// (`ShuffleConsistencyArgumentSqrt`, unchanged from `ShuffleArgument`)
/// is `O(sqrt(N))`.
fn estimated_size_bytes(n: usize) -> usize {
    let (m, row_n) = choose_grid(n);
    let c_a_rows = m * 32;
    let c_b_rows = m * 32;

    let c_p = if m > 1 { 32 } else { 0 };
    let hadamard_proof = if m > 1 {
        let c_b_mid = m.saturating_sub(2) * 32;
        // ZeroArgument::size_bytes() at its own m_za = m: 2 vector
        // commitments (c_a0,c_bm) + c_d (2m scalar commitments) +
        // a,b (row_n scalars each) + r,s,t (3 scalars).
        let zero_proof = 32 * 2 + 2 * m * 32 + 2 * row_n * 32 + 3 * 32;
        c_b_mid + zero_proof
    } else {
        0
    };
    // SingleValueProductArgument::size_bytes(): c_d,c_delta,c_gamma (3
    // points) + a_tilde,b_tilde (row_n scalars each) + r_tilde,s_tilde.
    let single_value_proof = 32 * 3 + 2 * row_n * 32 + 2 * 32;

    let product_proof = c_p + hadamard_proof + single_value_proof;

    // MultiExpArgumentSqrt::size_bytes(): c_a0 (32) + diag (2m-1 points)
    // + a (row_n scalars) + r + tau (2 scalars).
    let consistency = 32 * (1 + (2 * m - 1) + row_n + 2);

    c_a_rows + c_b_rows + product_proof + consistency
}

fn main() {
    let _ = powers_of(Scalar::from(2u64), 1);

    let args: Vec<String> = std::env::args().skip(1).collect();
    let ns: Vec<usize> = if args.is_empty() {
        vec![10, 50, 100, 500, 1000, 10_000]
    } else {
        args.iter()
            .map(|s| s.parse::<usize>().unwrap_or_else(|_| panic!("invalid N: {s}")))
            .collect()
    };

    println!("Shuffle Argument \"pure paper\" benchmark (ProductArgumentPure + ShuffleConsistencyArgumentSqrt)");
    println!(
        "Row-fold (HadamardProductGate chain) and consistency check are both measured directly; \
         see this file's module doc for the honest O(N)-vs-O(N) complexity comparison with ShuffleArgument.\n"
    );

    let mut rows = Vec::new();
    for &n in &ns {
        if n == 0 {
            eprintln!("skipping N=0 (not a valid vector length)");
            continue;
        }
        if n > LARGE_N_WARN_THRESHOLD {
            eprintln!(
                "WARNING: N={} is above {} — with O(N) permutation-binding cost this may take a very long time \
                 and allocate an estimated {} for the proof alone. Proceeding anyway since you asked for it.",
                n, LARGE_N_WARN_THRESHOLD, human_bytes(estimated_size_bytes(n))
            );
        }
        eprintln!("running N={n} ...");
        rows.push(run_one(n));
    }

    println!(
        "\n{:>8} | {:>14} | {:>14} | {:>12} | {:>6}",
        "N", "Proof time", "Verify time", "Proof size", "OK?"
    );
    println!("{}", "-".repeat(66));
    for r in &rows {
        println!(
            "{:>8} | {:>14} | {:>14} | {:>12} | {:>6}",
            r.n,
            human_duration(r.prove_secs),
            human_duration(r.verify_secs),
            human_bytes(r.size_bytes),
            if r.result_ok { "yes" } else { "NO" },
        );
    }

    // O(n) projection to N=10000, fit from the largest measured point.
    if let [.., last] = rows.as_slice() {
        if last.n < 10_000 {
            let c_prove = last.prove_secs / last.n as f64;
            let c_verify = last.verify_secs / last.n as f64;
            let target_n = 10_000f64;
            println!(
                "\nProjected at N=10000 (O(n) fit from N={}): proof ~ {}, verify ~ {}, size ~ {}",
                last.n,
                human_duration(c_prove * target_n),
                human_duration(c_verify * target_n),
                human_bytes(estimated_size_bytes(10_000)),
            );
            println!(
                "(Run `cargo run --release --example shuffle_argument_pure_bench -- 10000` for a real measurement.)"
            );
        }
    }
}

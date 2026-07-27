//! Shuffle argument benchmark — measures proof time, verify time, and
//! proof size for `ShuffleArgument` (permutation-binding core +
//! baseline/output consistency, Fase 6) at several values of N, matching
//! the "Metriks" table format in `papers/brief/Identity Binding
//! Commitment.pdf` (Shuffle proof time, Shuffle verify time, proof size).
//!
//! Run with default N values (includes the paper's N=10000 target):
//!   cargo run --release --example shuffle_argument_adhoc_bench
//!
//! Run with explicit N values (space-separated):
//!   cargo run --release --example shuffle_argument_adhoc_bench -- 100 1000 10000
//!
//! Complexity journey (see `papers/brief/complexity-analysis-notes.md`
//! for the full derivation of each stage):
//!   - Tahap 1: naive per-coordinate coordinate-link, O(n^2).
//!   - Tahap 2: batched coordinate-link (Groth 2009 Sec. 3.1), O(n).
//!   - Tahap 5: chain-multiplication gates compressed to O(log n).
//!   - Tahap 6: shuffle-consistency check now O(sqrt(N)) via
//!     `ShuffleConsistencyArgumentSqrt` (Bayer-Groth Sec. 4's
//!     diagonal-sum Multi-Exponentiation Argument, row-decomposed
//!     `m x n` grid). `c_a_rows`/`c_b_rows`/coordinate-links/
//!     `b_commits`/`partial_commits` remain O(N) — only the consistency
//!     sub-argument reaches O(sqrt(N)) so far.
//! Always run with `--release` — debug builds are 10-50x slower for EC
//! arithmetic and will make even N=100 feel slow.

use std::time::Instant;

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::scalar_ops::powers_of;
use identity_binding_commitment::shuffle::bayer_groth::product_argument::gate_round_count;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument::{ShuffleArgument, choose_grid};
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
/// `C'_1..C'_N` matching `permutation` and challenge `x` — see
/// `ShuffleConsistencyArgument`'s derivation in
/// `shuffle_consistency_argument.rs` for why `rho_prime` is defined this
/// way.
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
    let big_n = m * row_n;
    let pp = VectorCommitParams::setup(row_n);
    let scalar_pp = ScalarCommitParams::setup();
    let permutation = random_permutation(n);

    let r_a_rows: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut OsRng)).collect();
    let s_b_rows: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut OsRng)).collect();
    let x = Scalar::random(&mut OsRng);
    let y = Scalar::random(&mut OsRng);
    let z = Scalar::random(&mut OsRng);
    let link_challenge = Scalar::random(&mut OsRng);
    let gate_batch_challenge = Scalar::random(&mut OsRng);
    let gate_round_challenges: Vec<Scalar> =
        (0..gate_round_count(big_n)).map(|_| Scalar::random(&mut OsRng)).collect();
    let challenge = Scalar::random(&mut OsRng);
    let (c, c_prime, rho_prime) = build_shuffle(&pp, &permutation, x);

    let t0 = Instant::now();
    let proof = ShuffleArgument::prove(
        &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
        gate_batch_challenge, &gate_round_challenges, challenge,
    );
    let prove_secs = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let ok = proof.verify(
        &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
        challenge,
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
/// `c_a_rows`/`c_b_rows` and the `m` `coord_links` are `O(m*n_row) =
/// O(N)` (row-decomposed but unbatched across rows — see
/// `product_argument.rs`'s doc comment); the consistency check is now
/// `O(sqrt(N))` via `ShuffleConsistencyArgumentSqrt`; the `N-1`
/// chain-multiplication gates are batched into ONE `O(log N)`-size
/// `SumProductArgument`. `b_commits`/`partial_commits` (the intermediate
/// value commitments) remain `O(N)` regardless — see
/// `product_argument.rs`'s doc comment for why.
fn estimated_size_bytes(n: usize) -> usize {
    let (m, row_n) = choose_grid(n);
    let big_n = m * row_n;
    let c_a_rows = m * 32;
    let c_b_rows = m * 32;
    let coord_links = m * 32 * (4 + row_n);
    let consistency = 32 * (1 + 2 * m - 1 + row_n + 2); // multiexp_sqrt size (c_b_rows already counted above)
    let b_commits = big_n * 32;
    let partial_commits = big_n.saturating_sub(1) * 32;
    let log_gates = gate_round_count(big_n).max(1);
    let gate_proof = log_gates * 2 * 32 + 32 * 9; // O(log N) rounds + final minimal-case gate
    c_a_rows + c_b_rows + coord_links + consistency + b_commits + partial_commits + gate_proof + 32
}

fn main() {
    // Sanity check consumed only to keep `powers_of` linked/exercised in
    // this binary (the crate's own public_target() logic mirrors it) —
    // no output, just avoids an unused-import warning without pretending
    // this example re-derives the shuffle math itself.
    let _ = powers_of(Scalar::from(2u64), 1);

    let args: Vec<String> = std::env::args().skip(1).collect();
    let ns: Vec<usize> = if args.is_empty() {
        vec![10, 50, 100, 500, 1000, 10_000]
    } else {
        args.iter()
            .map(|s| s.parse::<usize>().unwrap_or_else(|_| panic!("invalid N: {s}")))
            .collect()
    };

    println!("Shuffle Argument benchmark (permutation-binding core, Fase 6)");
    println!(
        "Shuffle-consistency check is O(sqrt(N)) (Tahap 6); ProductArgument's \
         coordinate-link/b_commits/partial_commits remain O(N) (Tahap 2/5).\n"
    );

    let mut rows = Vec::new();
    for &n in &ns {
        if n == 0 {
            eprintln!("skipping N=0 (not a valid vector length)");
            continue;
        }
        if n > LARGE_N_WARN_THRESHOLD {
            eprintln!(
                "WARNING: N={} is above {} — with O(n^2) cost this may take a very long time \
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

    // O(n) projection to N=10000, fit from the largest measured point
    // (time ~ c * n), so there's still a usable number for the paper's
    // target column even if N=10000 wasn't actually run.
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
                "(Run `cargo run --release --example shuffle_argument_adhoc_bench -- 10000` for a real measurement.)"
            );
        }
    }
}

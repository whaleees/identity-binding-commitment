//! Shuffle argument benchmark for `ShuffleArgumentBulletproof` — the
//! `O(log N)`-consistency-check comparison variant alongside
//! `bayer_groth_decomposition/bench.rs` (`ShuffleArgument`, ad-hoc) and
//! `pure_paper_full_shuffle/bench.rs` (`ShuffleArgumentPure`,
//! Hadamard-fold). Same overall statement, flat (not grid) commitments —
//! see `src/shuffle/bayer_groth/shuffle_argument_bulletproof.rs`'s module
//! doc for why.
//!
//! Run with default N values:
//!   cargo run --release --example shuffle_argument_bulletproof_bench
//!
//! Run with explicit N values (space-separated):
//!   cargo run --release --example shuffle_argument_bulletproof_bench -- 100 1000 10000
//!
//! Always run with `--release` — debug builds are 10-50x slower for EC
//! arithmetic and will make even N=100 feel slow.

use std::time::Instant;

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::scalar_ops::powers_of;
use identity_binding_commitment::shuffle::bayer_groth::product_argument::gate_round_count;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument_bulletproof::ShuffleArgumentBulletproof;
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
    ipa_n: usize,
    prove_secs: f64,
    verify_secs: f64,
    size_bytes: usize,
    result_ok: bool,
}

fn build_shuffle(h: RistrettoPoint, permutation: &[usize], x: Scalar) -> (Vec<RistrettoPoint>, Vec<RistrettoPoint>, Scalar) {
    let n = permutation.len();
    let c: Vec<RistrettoPoint> = (0..n).map(|_| RistrettoPoint::random(&mut OsRng)).collect();

    let x_powers = powers_of(x, n + 1);
    let b: Vec<Scalar> = permutation.iter().map(|&pi| x_powers[pi + 1]).collect();

    let rho: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
    let c_prime: Vec<RistrettoPoint> = (0..n).map(|i| c[permutation[i]] + h * rho[i]).collect();
    let rho_prime: Scalar = -rho.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();

    (c, c_prime, rho_prime)
}

fn run_one(n: usize) -> Row {
    let ipa_n = ShuffleArgumentBulletproof::ipa_len(n);
    let log_n = ipa_n.trailing_zeros();
    let pp = VectorCommitParams::setup(ipa_n);
    let scalar_pp = ScalarCommitParams::setup();
    let permutation = random_permutation(n);

    let r_a = Scalar::random(&mut OsRng);
    let s_b = Scalar::random(&mut OsRng);
    let x = Scalar::random(&mut OsRng);
    let y = Scalar::random(&mut OsRng);
    let z = Scalar::random(&mut OsRng);
    let link_challenge = Scalar::random(&mut OsRng);
    let gate_batch_challenge = Scalar::random(&mut OsRng);
    let gate_round_challenges: Vec<Scalar> =
        (0..gate_round_count(ipa_n)).map(|_| Scalar::random(&mut OsRng)).collect();
    let challenge = Scalar::random(&mut OsRng);
    let combination_challenge = Scalar::random(&mut OsRng);
    let ipa_challenges: Vec<Scalar> = (0..log_n).map(|_| Scalar::random(&mut OsRng)).collect();
    let (c, c_prime, rho_prime) = build_shuffle(pp.h, &permutation, x);

    let t0 = Instant::now();
    let proof = ShuffleArgumentBulletproof::prove(
        &pp, &scalar_pp, &permutation, r_a, s_b, &c, &c_prime, rho_prime, x, y, z, link_challenge,
        gate_batch_challenge, &gate_round_challenges, challenge, combination_challenge, &ipa_challenges,
    );
    let prove_secs = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let ok = proof.verify(
        &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
        challenge, combination_challenge, &ipa_challenges,
    );
    let verify_secs = t1.elapsed().as_secs_f64();

    Row { n, ipa_n, prove_secs, verify_secs, size_bytes: proof.size_bytes(), result_ok: ok }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ns: Vec<usize> = if args.is_empty() {
        vec![10, 50, 100, 500, 1000, 10_000]
    } else {
        args.iter().map(|s| s.parse::<usize>().unwrap_or_else(|_| panic!("invalid N: {s}"))).collect()
    };

    println!("Shuffle Argument \"Bulletproofs-style\" benchmark (ProductArgument on a flat row + ShuffleConsistencyArgumentIpa)");
    println!(
        "Consistency check is O(log N) group elements instead of O(sqrt(N)); permutation-binding (ProductArgument) \
         stays O(N) either way — see this file's module doc.\n"
    );

    let mut rows = Vec::new();
    for &n in &ns {
        if n == 0 {
            eprintln!("skipping N=0 (not a valid vector length)");
            continue;
        }
        if n > LARGE_N_WARN_THRESHOLD {
            eprintln!(
                "WARNING: N={n} is above {LARGE_N_WARN_THRESHOLD} — permutation-binding is still O(N), this may take a while."
            );
        }
        eprintln!("running N={n} ...");
        rows.push(run_one(n));
    }

    println!(
        "\n{:>8} | {:>8} | {:>14} | {:>14} | {:>12} | {:>6}",
        "N", "padded", "Proof time", "Verify time", "Proof size", "OK?"
    );
    println!("{}", "-".repeat(78));
    for r in &rows {
        println!(
            "{:>8} | {:>8} | {:>14} | {:>14} | {:>12} | {:>6}",
            r.n,
            r.ipa_n,
            human_duration(r.prove_secs),
            human_duration(r.verify_secs),
            human_bytes(r.size_bytes),
            if r.result_ok { "yes" } else { "NO" },
        );
    }
}

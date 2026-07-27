//! Single consolidated, flag-driven comparison for the FULL shuffle
//! statement (`c_prime` is a valid re-randomized shuffle of `c` under a
//! secret permutation) across the three implemented methods —
//! `ShuffleArgument` ("adhoc"), `ShuffleArgumentPure` ("pure"),
//! `ShuffleArgumentBulletproof` ("bulletproof"). Replaces the earlier
//! sprawl of `compare.rs`/`compare_permutation.rs`/
//! `compare_full_shuffle.rs`/`compare_three_way.rs`/`compare_5x.rs` (each
//! comparing a different subset of methods, or the same methods with a
//! hardcoded repeat count) with one file that takes the method set,
//! repeat count, and N values as flags.
//!
//! All selected methods prove the EXACT SAME statement on the EXACT
//! SAME witness per trial (same permutation, same baseline `c`/output
//! `c_prime`, same `x`) — the fairness discipline the deleted files
//! established, kept unchanged here.
//!
//! Run with defaults (all 3 methods, N = 10/100/1000, 1 trial each):
//!   cargo run --release --example shuffle_compare
//!
//! Flags (any order, before or after N values):
//!   --methods=adhoc,pure,bulletproof   (default: all three)
//!   --repeat=K                         (default: 1; averages K fresh-witness trials)
//!
//! Explicit N values (space-separated, replaces the default list):
//!   cargo run --release --example shuffle_compare -- 100 1000 10000
//!   cargo run --release --example shuffle_compare -- --methods=pure,bulletproof --repeat=5 1000 10000
//!
//! **Cost warning**: `adhoc`/`pure` are `O(N)` end-to-end (only their
//! shared consistency half is `O(sqrt(N))`); `bulletproof` is `O(N)`
//! permutation-binding + `O(log N)` consistency. At N=10000 a single
//! `adhoc`/`pure` prove already takes ~20s+ — `--repeat` multiplies that
//! linearly, so raise it gradually.
//!
//! Always run with `--release`.

use std::time::Instant;

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::scalar_ops::powers_of;
use identity_binding_commitment::shuffle::bayer_groth::product_argument::gate_round_count;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument::{ShuffleArgument, choose_grid};
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument_bulletproof::ShuffleArgumentBulletproof;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument_pure::ShuffleArgumentPure;
use identity_binding_commitment::vector_commitment::VectorCommitParams;
use rand_core::{OsRng, RngCore};

fn human_duration(secs: f64) -> String {
    if secs >= 1.0 {
        format!("{:.3} s", secs)
    } else if secs >= 1e-3 {
        format!("{:.3} ms", secs * 1e3)
    } else {
        format!("{:.3} µs", secs * 1e6)
    }
}

fn human_bytes(bytes: usize) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= KB { format!("{:.2} KB", b / KB) } else { format!("{bytes} B") }
}

fn rand_scalar() -> Scalar {
    Scalar::random(&mut OsRng)
}

fn rand_point() -> RistrettoPoint {
    RistrettoPoint::random(&mut OsRng)
}

fn random_permutation(n: usize) -> Vec<usize> {
    let mut perm: Vec<usize> = (0..n).collect();
    let mut rng = OsRng;
    for i in (1..n).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        perm.swap(i, j);
    }
    perm
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    Adhoc,
    Pure,
    Bulletproof,
}

impl Method {
    fn parse(s: &str) -> Self {
        match s {
            "adhoc" => Method::Adhoc,
            "pure" => Method::Pure,
            "bulletproof" | "bp" => Method::Bulletproof,
            other => panic!("unknown method '{other}' (expected adhoc, pure, or bulletproof)"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Method::Adhoc => "adhoc",
            Method::Pure => "pure",
            Method::Bulletproof => "bulletproof",
        }
    }
}

struct Trial {
    prove: f64,
    verify: f64,
    size: usize,
    ok: bool,
}

struct Averaged {
    prove_mean: f64,
    prove_min: f64,
    prove_max: f64,
    verify_mean: f64,
    verify_min: f64,
    verify_max: f64,
    size: usize,
    all_ok: bool,
}

impl Averaged {
    fn from_trials(trials: &[Trial]) -> Self {
        let r = trials.len() as f64;
        Averaged {
            prove_mean: trials.iter().map(|t| t.prove).sum::<f64>() / r,
            prove_min: trials.iter().map(|t| t.prove).fold(f64::INFINITY, f64::min),
            prove_max: trials.iter().map(|t| t.prove).fold(f64::NEG_INFINITY, f64::max),
            verify_mean: trials.iter().map(|t| t.verify).sum::<f64>() / r,
            verify_min: trials.iter().map(|t| t.verify).fold(f64::INFINITY, f64::min),
            verify_max: trials.iter().map(|t| t.verify).fold(f64::NEG_INFINITY, f64::max),
            size: trials[0].size, // structural: identical across trials at a fixed N
            all_ok: trials.iter().all(|t| t.ok),
        }
    }

    fn prove_str(&self) -> String {
        format!("{} [{}-{}]", human_duration(self.prove_mean), human_duration(self.prove_min), human_duration(self.prove_max))
    }

    fn verify_str(&self) -> String {
        format!("{} [{}-{}]", human_duration(self.verify_mean), human_duration(self.verify_min), human_duration(self.verify_max))
    }
}

/// Build a fresh (permutation, c, c_prime, rho_prime, x) witness shared
/// by every method in one trial.
fn build_witness(n: usize) -> (Vec<usize>, Vec<RistrettoPoint>, Vec<RistrettoPoint>, Scalar, Scalar) {
    let permutation = random_permutation(n);
    let c: Vec<RistrettoPoint> = (0..n).map(|_| rand_point()).collect();
    let x = rand_scalar();

    let x_powers = powers_of(x, n + 1);
    let b: Vec<Scalar> = permutation.iter().map(|&pi| x_powers[pi + 1]).collect();

    let h = VectorCommitParams::setup(1).h;
    let rho: Vec<Scalar> = (0..n).map(|_| rand_scalar()).collect();
    let c_prime: Vec<RistrettoPoint> = (0..n).map(|i| c[permutation[i]] + h * rho[i]).collect();
    let rho_prime: Scalar = -rho.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();

    (permutation, c, c_prime, rho_prime, x)
}

fn run_adhoc(
    n: usize,
    permutation: &[usize],
    c: &[RistrettoPoint],
    c_prime: &[RistrettoPoint],
    rho_prime: Scalar,
    x: Scalar,
) -> Trial {
    let (m, row_n) = choose_grid(n);
    let pp_row = VectorCommitParams::setup(row_n);
    let scalar_pp = ScalarCommitParams::setup();
    let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let (y, z) = (rand_scalar(), rand_scalar());
    let link_challenge = rand_scalar();
    let gate_batch_challenge = rand_scalar();
    let gate_round_challenges: Vec<Scalar> = (0..gate_round_count(m * row_n)).map(|_| rand_scalar()).collect();
    let challenge = rand_scalar();

    let t0 = Instant::now();
    let proof = ShuffleArgument::prove(
        &pp_row, &scalar_pp, permutation, &r_a_rows, &s_b_rows, c, c_prime, rho_prime, x, y, z, link_challenge,
        gate_batch_challenge, &gate_round_challenges, challenge,
    );
    let prove = t0.elapsed().as_secs_f64();
    let size = proof.size_bytes();

    let t0 = Instant::now();
    let ok = proof.verify(
        &pp_row, &scalar_pp, c, c_prime, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
        challenge,
    );
    let verify = t0.elapsed().as_secs_f64();

    Trial { prove, verify, size, ok }
}

fn run_pure(
    n: usize,
    permutation: &[usize],
    c: &[RistrettoPoint],
    c_prime: &[RistrettoPoint],
    rho_prime: Scalar,
    x: Scalar,
) -> Trial {
    let (m, row_n) = choose_grid(n);
    let pp_row = VectorCommitParams::setup(row_n);
    let scalar_pp = ScalarCommitParams::setup();
    let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let (y, z) = (rand_scalar(), rand_scalar());
    let fold_challenge = rand_scalar();
    let bilinear_challenge = rand_scalar();
    let zero_challenge = rand_scalar();
    let single_challenge = rand_scalar();
    let challenge = rand_scalar();

    let t0 = Instant::now();
    let proof = ShuffleArgumentPure::prove(
        &pp_row, &scalar_pp, permutation, &r_a_rows, &s_b_rows, c, c_prime, rho_prime, x, y, z, fold_challenge,
        bilinear_challenge, zero_challenge, single_challenge, challenge,
    );
    let prove = t0.elapsed().as_secs_f64();
    let size = proof.size_bytes();

    let t0 = Instant::now();
    let ok = proof.verify(
        &pp_row, &scalar_pp, c, c_prime, x, y, z, fold_challenge, bilinear_challenge, zero_challenge,
        single_challenge, challenge,
    );
    let verify = t0.elapsed().as_secs_f64();

    Trial { prove, verify, size, ok }
}

fn run_bulletproof(
    n: usize,
    permutation: &[usize],
    c: &[RistrettoPoint],
    c_prime: &[RistrettoPoint],
    rho_prime: Scalar,
    x: Scalar,
) -> Trial {
    let ipa_n = ShuffleArgumentBulletproof::ipa_len(n);
    let pp_flat = VectorCommitParams::setup(ipa_n);
    let scalar_pp = ScalarCommitParams::setup();
    let (r_a, s_b) = (rand_scalar(), rand_scalar());
    let (y, z) = (rand_scalar(), rand_scalar());
    let link_challenge = rand_scalar();
    let gate_batch_challenge = rand_scalar();
    let gate_round_challenges: Vec<Scalar> = (0..gate_round_count(ipa_n)).map(|_| rand_scalar()).collect();
    let challenge = rand_scalar();
    let combination_challenge = rand_scalar();
    let ipa_challenges: Vec<Scalar> = (0..ipa_n.trailing_zeros()).map(|_| rand_scalar()).collect();

    let t0 = Instant::now();
    let proof = ShuffleArgumentBulletproof::prove(
        &pp_flat, &scalar_pp, permutation, r_a, s_b, c, c_prime, rho_prime, x, y, z, link_challenge,
        gate_batch_challenge, &gate_round_challenges, challenge, combination_challenge, &ipa_challenges,
    );
    let prove = t0.elapsed().as_secs_f64();
    let size = proof.size_bytes();

    let t0 = Instant::now();
    let ok = proof.verify(
        &pp_flat, &scalar_pp, c, c_prime, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
        challenge, combination_challenge, &ipa_challenges,
    );
    let verify = t0.elapsed().as_secs_f64();

    Trial { prove, verify, size, ok }
}

fn run_method(
    method: Method,
    n: usize,
    permutation: &[usize],
    c: &[RistrettoPoint],
    c_prime: &[RistrettoPoint],
    rho_prime: Scalar,
    x: Scalar,
) -> Trial {
    match method {
        Method::Adhoc => run_adhoc(n, permutation, c, c_prime, rho_prime, x),
        Method::Pure => run_pure(n, permutation, c, c_prime, rho_prime, x),
        Method::Bulletproof => run_bulletproof(n, permutation, c, c_prime, rho_prime, x),
    }
}

fn main() {
    let mut methods = vec![Method::Adhoc, Method::Pure, Method::Bulletproof];
    let mut repeat = 1usize;
    let mut sizes: Vec<usize> = Vec::new();

    for arg in std::env::args().skip(1) {
        if let Some(rest) = arg.strip_prefix("--methods=") {
            methods = rest.split(',').map(Method::parse).collect();
        } else if let Some(rest) = arg.strip_prefix("--repeat=") {
            repeat = rest.parse().unwrap_or_else(|_| panic!("invalid --repeat value: {rest}"));
        } else {
            sizes.push(arg.parse().unwrap_or_else(|_| panic!("invalid N: {arg}")));
        }
    }
    if sizes.is_empty() {
        sizes = vec![10, 100, 1000];
    }

    println!(
        "Shuffle comparison: methods=[{}], repeat={repeat}, N={:?}",
        methods.iter().map(|m| m.label()).collect::<Vec<_>>().join(","),
        sizes
    );
    println!("Every method proves the EXACT SAME statement on the EXACT SAME witness per trial.\n");

    for &n in &sizes {
        println!("N={n}");
        for &method in &methods {
            let mut trials = Vec::with_capacity(repeat);
            for _ in 0..repeat {
                let (permutation, c, c_prime, rho_prime, x) = build_witness(n);
                trials.push(run_method(method, n, &permutation, &c, &c_prime, rho_prime, x));
            }
            let avg = Averaged::from_trials(&trials);
            let mismatch = if avg.all_ok { "" } else { "  [MISMATCH]" };
            println!(
                "  {:<12} prove {}, verify {}, size {}{}",
                method.label(),
                avg.prove_str(),
                avg.verify_str(),
                human_bytes(avg.size),
                mismatch
            );
        }
    }
}

//! Fair, isolated, flag-driven comparison for Persephone's core claim:
//! chaining (2 `MultNnpGate`s once + 1 per subsequent step) vs the
//! naive baseline Section VII-IX of the paper itself compares against
//! (4 independent `ZkrpGate` proofs per step, `0<=l_t`, `0<=x_t-l_t`,
//! `0<=u_t-x_t`, `0<=B-u_t` — eq. 7 — with NO state carried between
//! steps). Both sides verify the exact same underlying sequence of
//! `(l_t, x_t, u_t)` per trial (the same shrinking-spending-limit
//! scenario used in `persephone_demo.rs`/`persephone_bench.rs`) — same
//! fairness discipline as `examples/shuffle/compare.rs`.
//!
//! Replaces the earlier `persephone_compare.rs` (single trial only) +
//! `persephone_compare_5x.rs` (hardcoded 5-trial average, a separate
//! file only because PowerShell doesn't support bash-style
//! `VAR=value command` env-var syntax) with one file taking `--repeat`
//! as a flag instead.
//!
//! Run with default T values, 1 trial each:
//!   cargo run --release --example persephone_compare
//!
//! Run with explicit T values and/or averaging over K trials:
//!   cargo run --release --example persephone_compare -- 10 100 1000
//!   cargo run --release --example persephone_compare -- --repeat=5 1000 10000
//!
//! **Cost warning**: the naive baseline is `O(T)` with NO chaining
//! benefit, and each step's three-square decomposition stays near the
//! worst case (values close to `B/2`) the whole time — at T=1000 it
//! already takes ~60s to prove alone (see `papers/brief/context.md`).
//! At T=10000 expect naive prove time north of 10 minutes PER TRIAL, so
//! `--repeat` there is a long-running job — run it in the background or
//! expect to wait.
//!
//! Always run with `--release`.

use std::time::Instant;

use identity_binding_commitment::Scalar;
use identity_binding_commitment::range_check::persephone::chain_argument::{BoundUpdate, ChainInit, VerifyRangesStep};
use identity_binding_commitment::range_check::persephone::commitment_refresh::CommitmentRefreshParams;
use identity_binding_commitment::range_check::persephone::mult_nnp_gate::{MultNnpParams, commit_u64};
use identity_binding_commitment::range_check::persephone::zkrp_gate::ZkrpGate;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use rand_core::{OsRng, RngCore};

fn human_bytes(bytes: usize) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    let b = bytes as f64;
    if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{bytes} B")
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

struct Trial {
    prove: f64,
    verify: f64,
    size: usize,
    ok: bool,
}

/// Mean and [min-max] over `repeat` trials at a given T. With
/// `repeat=1` this degenerates to plain single-trial numbers.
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
            size: trials[0].size, // structural: identical across trials at a fixed T
            all_ok: trials.iter().all(|t| t.ok),
        }
    }

    fn cell(&self, repeat: usize) -> String {
        if repeat == 1 {
            format!("{} | {} | {}", human_duration(self.prove_mean), human_duration(self.verify_mean), human_bytes(self.size))
        } else {
            format!(
                "{} [{}-{}] | {} [{}-{}] | {}",
                human_duration(self.prove_mean),
                human_duration(self.prove_min),
                human_duration(self.prove_max),
                human_duration(self.verify_mean),
                human_duration(self.verify_min),
                human_duration(self.verify_max),
                human_bytes(self.size)
            )
        }
    }
}

struct Row {
    steps: usize,
    chained: Averaged,
    naive: Averaged,
}

/// Same `f_update` as `persephone_demo.rs`/`chain_argument.rs`'s tests:
/// `l` fixed at 0, `u` shrinks by the verified amount each round.
/// Returns the shared `(l_t, x_t, u_t)` sequence both sides verify.
fn scenario(bound_b: u64, steps: usize) -> Vec<(u64, u64, u64)> {
    let per_payment = bound_b / (2 * steps.max(1) as u64);
    let mut u = bound_b;
    let mut seq = Vec::with_capacity(steps);
    for _ in 0..steps {
        let x = per_payment.max(1);
        seq.push((0u64, x, u));
        u -= x;
    }
    seq
}

/// Persephone: `ChainInit` once, then `T` chained `VerifyRangesStep`s —
/// each only re-proving membership (1 `MultNnpGate`), relying on the
/// PREVIOUS step's already-verified state.
fn run_chained(bound_b: u64, seq: &[(u64, u64, u64)]) -> Trial {
    let scalar_pp = ScalarCommitParams::setup();
    let mult_params = MultNnpParams::demo_scale();
    let refresh_params = CommitmentRefreshParams::demo_scale();

    let (l0, u0) = (0u64, bound_b);
    let t0 = Instant::now();
    let (init, mut state) = ChainInit::prove(&scalar_pp, &mult_params, bound_b, l0, 111, u0, 222, 7, 13);
    let mut prove = t0.elapsed().as_secs_f64();

    let t0 = Instant::now();
    let init_verified = init.verify(&scalar_pp, &mult_params, bound_b, 7, 13);
    let mut verify = t0.elapsed().as_secs_f64();
    let mut ok = init_verified.is_some();

    let mut size = init.size_bytes();
    let (mut verifier_c_l, mut verifier_c_u) = init_verified.expect("init must verify");

    for (i, &(_l_t, x_t, _u_t)) in seq.iter().enumerate() {
        let r_xt = Scalar::from(1000 + i as u64);
        let c_xt = commit_scalar(&scalar_pp, Scalar::from(x_t), r_xt);

        let new_l =
            BoundUpdate { value: 0, derived_randomness: Scalar::ZERO, derived_commitment: commit_u64(&scalar_pp, 0, 0) };
        let new_u = BoundUpdate {
            value: state.u - x_t,
            derived_randomness: state.r_u - r_xt,
            derived_commitment: ScalarCommitment(verifier_c_u.0 - c_xt.0),
        };
        let (mc, rcl, rcu) = (200 + i as u64, 300 + i as u64, 400 + i as u64);

        let t0 = Instant::now();
        let (step, next_state) = VerifyRangesStep::prove(
            &scalar_pp, &mult_params, &refresh_params, &state, x_t, r_xt, &new_l, &new_u, mc, rcl, rcu,
        );
        prove += t0.elapsed().as_secs_f64();
        size += step.size_bytes();

        let derived_c_l = commit_u64(&scalar_pp, 0, 0);
        let derived_c_u = ScalarCommitment(verifier_c_u.0 - step.c_xt.0);

        let t0 = Instant::now();
        let step_ok = step.verify(
            &scalar_pp, &mult_params, &verifier_c_l, &verifier_c_u, &derived_c_l, &derived_c_u, mc, rcl, rcu,
        );
        verify += t0.elapsed().as_secs_f64();
        ok &= step_ok;

        verifier_c_l = step.c_l_new;
        verifier_c_u = step.c_u_new;
        state = next_state;
    }

    Trial { prove, verify, size, ok }
}

/// Naive baseline (eq. 7): for EACH step, independently prove all 4
/// conditions (`0<=l_t`, `0<=x_t-l_t`, `0<=u_t-x_t`, `0<=B-u_t`) from
/// scratch via `ZkrpGate` — no state, no invariant carried from the
/// previous step.
fn run_naive(bound_b: u64, seq: &[(u64, u64, u64)]) -> Trial {
    let scalar_pp = ScalarCommitParams::setup();
    let mult_params = MultNnpParams::demo_scale();
    let mut rng = OsRng;

    let mut prove = 0.0;
    let mut verify = 0.0;
    let mut size = 0usize;
    let mut ok = true;

    for (i, &(l_t, x_t, u_t)) in seq.iter().enumerate() {
        let terms = [l_t, x_t - l_t, u_t - x_t, bound_b - u_t];
        for (j, &v) in terms.iter().enumerate() {
            let r_v = Scalar::from(rng.next_u64());
            let c_v = ScalarCommitment(scalar_pp.g * Scalar::from(v) + scalar_pp.h * r_v);
            let challenge = 1000 + (i as u64) * 4 + j as u64;

            let t0 = Instant::now();
            let proof = ZkrpGate::prove(&scalar_pp, &mult_params, bound_b, v, r_v, &c_v, challenge);
            prove += t0.elapsed().as_secs_f64();
            size += proof.size_bytes();

            let t0 = Instant::now();
            let step_ok = proof.verify(&scalar_pp, &mult_params, bound_b, &c_v, challenge);
            verify += t0.elapsed().as_secs_f64();
            ok &= step_ok;
        }
    }

    Trial { prove, verify, size, ok }
}

fn run_t(bound_b: u64, steps: usize, repeat: usize) -> Row {
    let mut chained_trials = Vec::with_capacity(repeat);
    let mut naive_trials = Vec::with_capacity(repeat);
    for i in 0..repeat {
        if repeat > 1 {
            eprintln!("  T={steps}: trial {}/{repeat} ...", i + 1);
        }
        let seq = scenario(bound_b, steps);
        chained_trials.push(run_chained(bound_b, &seq));
        naive_trials.push(run_naive(bound_b, &seq));
    }
    Row { steps, chained: Averaged::from_trials(&chained_trials), naive: Averaged::from_trials(&naive_trials) }
}

fn main() {
    let mut repeat = 1usize;
    let mut ts: Vec<usize> = Vec::new();
    for arg in std::env::args().skip(1) {
        if let Some(rest) = arg.strip_prefix("--repeat=") {
            repeat = rest.parse().unwrap_or_else(|_| panic!("invalid --repeat value: {rest}"));
        } else {
            ts.push(arg.parse().unwrap_or_else(|_| panic!("invalid T: {arg}")));
        }
    }
    if ts.is_empty() {
        ts = vec![10, 50, 100, 500];
    }
    let bound_b = 500_000u64;

    println!("Persephone: chained (Protocol 1) vs naive baseline (4x ZkrpGate/step, eq. 7, no chaining), repeat={repeat}");
    println!("Both sides verify the EXACT SAME (l_t, x_t, u_t) sequence per trial.\n");

    let mut rows = Vec::new();
    for &t in &ts {
        if t >= 5000 && repeat > 1 {
            eprintln!(
                "WARNING: T={t} with naive baseline O(T), no chaining benefit — this may take many minutes PER \
                 trial ({repeat} trials total). Proceeding since you asked for it."
            );
        }
        eprintln!("running T={t} ({repeat} trial{}) ...", if repeat == 1 { "" } else { "s" });
        rows.push(run_t(bound_b, t, repeat));
    }

    println!(
        "\n{:>8} | {:<44} | {:<44}",
        "",
        "chained (Persephone)",
        "naive (4x ZkrpGate/step)"
    );
    for r in &rows {
        let mismatch = if r.chained.all_ok && r.naive.all_ok { "" } else { "  [MISMATCH]" };
        println!("T={}{}", r.steps, mismatch);
        println!("  chained: prove | verify | size = {}", r.chained.cell(repeat));
        println!("  naive:   prove | verify | size = {}", r.naive.cell(repeat));
    }
}

//! Persephone chain benchmark — measures total prove/verify time and
//! proof size for `ChainInit` + `T` `VerifyRangesStep`s, at several
//! values of `T`, matching the "Metriks"-table format used by the
//! shuffle benches (`examples/shuffle/*/bench.rs`).
//!
//! Demonstrates the paper's core complexity claim in practice: cost is
//! `2` `MultNnpGate`s once (init) `+ 1` per subsequent step — NOT `4`
//! `MultNnpGate`-equivalents per step (the independent-per-timestep
//! baseline; see `chain_argument.rs`'s module doc for the counting
//! argument). This bench only measures Persephone's OWN scaling with
//! `T`; see `persephone_compare.rs` for the head-to-head against the
//! naive baseline (4x `ZkrpGate`/step, no chaining).
//!
//! Run with default T values:
//!   cargo run --release --example persephone_bench
//!
//! Run with explicit T values (space-separated):
//!   cargo run --release --example persephone_bench -- 10 100 1000
//!
//! Always run with `--release`.

use std::time::Instant;

use identity_binding_commitment::Scalar;
use identity_binding_commitment::range_check::persephone::chain_argument::{BoundUpdate, ChainInit, VerifyRangesStep};
use identity_binding_commitment::range_check::persephone::commitment_refresh::CommitmentRefreshParams;
use identity_binding_commitment::range_check::persephone::mult_nnp_gate::{MultNnpParams, commit_u64};
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};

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

struct Row {
    steps: usize,
    prove_secs: f64,
    verify_secs: f64,
    size_bytes: usize,
    ok: bool,
}

fn run_one(steps: usize) -> Row {
    let scalar_pp = ScalarCommitParams::setup();
    let mult_params = MultNnpParams::demo_scale();
    let refresh_params = CommitmentRefreshParams::demo_scale();
    let bound_b = 500_000u64;
    let per_payment = bound_b / (2 * (steps.max(1) as u64));

    let t0 = Instant::now();
    let (init, mut state) = ChainInit::prove(&scalar_pp, &mult_params, bound_b, 0, 111, bound_b, 222, 7, 13);
    let mut prove_secs = t0.elapsed().as_secs_f64();

    let t0 = Instant::now();
    let init_verified = init.verify(&scalar_pp, &mult_params, bound_b, 7, 13);
    let mut verify_secs = t0.elapsed().as_secs_f64();
    let mut ok = init_verified.is_some();

    let mut size = init.size_bytes();
    let (mut verifier_c_l, mut verifier_c_u) = init_verified.expect("init must verify");

    for i in 0..steps {
        let x_t = per_payment.max(1);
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
        prove_secs += t0.elapsed().as_secs_f64();
        size += step.size_bytes();

        let derived_c_l = commit_u64(&scalar_pp, 0, 0);
        let derived_c_u = ScalarCommitment(verifier_c_u.0 - step.c_xt.0);

        let t0 = Instant::now();
        let step_ok = step.verify(
            &scalar_pp, &mult_params, &verifier_c_l, &verifier_c_u, &derived_c_l, &derived_c_u, mc, rcl, rcu,
        );
        verify_secs += t0.elapsed().as_secs_f64();
        ok &= step_ok;

        verifier_c_l = step.c_l_new;
        verifier_c_u = step.c_u_new;
        state = next_state;
    }

    Row { steps, prove_secs, verify_secs, size_bytes: size, ok }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ts: Vec<usize> = if args.is_empty() {
        vec![1, 10, 50, 100, 500, 1000]
    } else {
        args.iter().map(|s| s.parse::<usize>().unwrap_or_else(|_| panic!("invalid T: {s}"))).collect()
    };

    println!("Persephone chain benchmark (ChainInit + T x VerifyRangesStep)");
    println!("Cost: 2 MultNnpGate once (init) + 1 MultNnpGate per subsequent step (not 4 per step).\n");

    let mut rows = Vec::new();
    for &t in &ts {
        eprintln!("running T={t} ...");
        rows.push(run_one(t));
    }

    println!("\n{:>8} | {:>14} | {:>14} | {:>12} | {:>6}", "T", "Prove time", "Verify time", "Proof size", "OK?");
    println!("{}", "-".repeat(66));
    for r in &rows {
        println!(
            "{:>8} | {:>14} | {:>14} | {:>12} | {:>6}",
            r.steps,
            human_duration(r.prove_secs),
            human_duration(r.verify_secs),
            human_bytes(r.size_bytes),
            if r.ok { "yes" } else { "NO" },
        );
    }

    // Linear fit (slope, intercept) from the two largest measured
    // points, to make the "2 init + 1/step" claim concrete in bytes.
    if rows.len() >= 2 {
        let (a, b) = (&rows[rows.len() - 2], &rows[rows.len() - 1]);
        if b.steps > a.steps {
            let slope = (b.size_bytes as f64 - a.size_bytes as f64) / (b.steps as f64 - a.steps as f64);
            let intercept = a.size_bytes as f64 - slope * a.steps as f64;
            println!(
                "\nLinear fit from T={}..{}: size(T) ~ {:.1} B/step * T + {:.0} B (init overhead)",
                a.steps, b.steps, slope, intercept
            );
        }
    }
}

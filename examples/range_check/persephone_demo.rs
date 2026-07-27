//! Pseudocode-annotated, per-step-timed trace of Persephone's Chain of
//! Verified Commitments (`ChainInitialization` + `VerifyRanges`,
//! Protocol 1) — same format as `examples/shuffle/compare_step_timing.rs`
//! (pseudocode-style step labels, individual `Instant` timers per step,
//! not just an aggregate total).
//!
//! Scenario: a spending limit `B`, checked across `T` sequential
//! payments — `l_t` fixed at 0, `u_t` shrinking by each verified payment
//! (the `f_update` choice documented in `chain_argument.rs`'s module
//! doc comment). Includes a negative scenario: a tampered proof gets
//! rejected by the verifier.
//!
//! Run:
//!   cargo run --release --example persephone_demo

use std::time::Instant;

use identity_binding_commitment::Scalar;
use identity_binding_commitment::range_check::persephone::chain_argument::{BoundUpdate, ChainInit, VerifyRangesStep};
use identity_binding_commitment::range_check::persephone::commitment_refresh::CommitmentRefreshParams;
use identity_binding_commitment::range_check::persephone::mult_nnp_gate::{MultNnpParams, commit_u64};
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};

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

fn report(label: &str, dt: f64) {
    println!("  {:<66} {}", label, human_duration(dt));
}

fn main() {
    println!("=== Persephone: Chain of Verified Commitments (demo limit pengeluaran) ===\n");

    let scalar_pp = ScalarCommitParams::setup();
    let mult_params = MultNnpParams::demo_scale();
    let refresh_params = CommitmentRefreshParams::demo_scale();
    let bound_b = 1_000_000u64;
    println!("[Prasyarat] Limit pengeluaran B = {bound_b}, disepakati kedua pihak.\n");

    // --- ChainInitialization ---
    println!("--- ChainInitialization (t=0) ---");
    let (l0, u0) = (0u64, bound_b);
    let (r_l0, r_u0_l0) = (111u64, 222u64);
    let (ch_l, ch_u) = (7u64, 13u64);

    let t0 = Instant::now();
    let (init, mut state) = ChainInit::prove(&scalar_pp, &mult_params, bound_b, l0, r_l0, u0, r_u0_l0, ch_l, ch_u);
    report("1. ChainInit.Prove: 2x ZK-MultNNP (l0*(B-l0)>=0, (u0-l0)*(B-u0)>=0)", t0.elapsed().as_secs_f64());

    let t0 = Instant::now();
    let (mut verifier_c_l, mut verifier_c_u) =
        init.verify(&scalar_pp, &mult_params, bound_b, ch_l, ch_u).expect("init must verify");
    report("2. ChainInit.Verify", t0.elapsed().as_secs_f64());
    println!("   ukuran: {}\n", human_bytes(init.size_bytes()));

    // --- VerifyRanges over 3 payments ---
    println!("--- VerifyRanges (t=1..3): 3 pembayaran berurutan ---");
    let payments = [200_000u64, 300_000u64, 150_000u64];
    let mut total_prove = 0.0;
    let mut total_verify = 0.0;
    let mut total_size = init.size_bytes();

    for (i, &x_t) in payments.iter().enumerate() {
        let t = i + 1;
        let r_xt = Scalar::from(1000 + i as u64);
        let c_xt = commit_scalar(&scalar_pp, Scalar::from(x_t), r_xt);

        let new_l = BoundUpdate { value: 0, derived_randomness: Scalar::ZERO, derived_commitment: commit_u64(&scalar_pp, 0, 0) };
        let new_u = BoundUpdate {
            value: state.u - x_t,
            derived_randomness: state.r_u - r_xt,
            derived_commitment: ScalarCommitment(verifier_c_u.0 - c_xt.0),
        };

        let (mc, rcl, rcu) = (50 + i as u64, 60 + i as u64, 70 + i as u64);

        let t0 = Instant::now();
        let (step, next_state) = VerifyRangesStep::prove(
            &scalar_pp, &mult_params, &refresh_params, &state, x_t, r_xt, &new_l, &new_u, mc, rcl, rcu,
        );
        let dt = t0.elapsed().as_secs_f64();
        report(&format!("t={t}. VerifyRanges.Prove: x_{t}={x_t} dalam [0,{}]? 1x MultNNP + 2x Refresh", state.u), dt);
        total_prove += dt;

        let derived_c_l = commit_u64(&scalar_pp, 0, 0);
        let derived_c_u = ScalarCommitment(verifier_c_u.0 - step.c_xt.0);

        let t0 = Instant::now();
        let ok = step.verify(
            &scalar_pp, &mult_params, &verifier_c_l, &verifier_c_u, &derived_c_l, &derived_c_u, mc, rcl, rcu,
        );
        let dt = t0.elapsed().as_secs_f64();
        report(&format!("t={t}. VerifyRanges.Verify -> {ok}"), dt);
        total_verify += dt;
        total_size += step.size_bytes();

        verifier_c_l = step.c_l_new;
        verifier_c_u = step.c_u_new;
        state = next_state;
    }

    println!("\n  Total prove (3 langkah, setelah init): {}", human_duration(total_prove));
    println!("  Total verify (3 langkah, setelah init): {}", human_duration(total_verify));
    println!("  Total ukuran (init + 3 langkah): {}", human_bytes(total_size));
    println!("  Sisa limit setelah 3 pembayaran: {} (dari {})", state.u, bound_b);

    // --- Demo negatif: proof dikorup setelah dibuat ---
    println!("\n=== Demo negatif: PayPay curang (proof langkah terakhir dikorup setelah dibuat) ===");
    let x_t = 50_000u64;
    let r_xt = Scalar::from(2000u64);
    let c_xt = commit_scalar(&scalar_pp, Scalar::from(x_t), r_xt);
    let new_l = BoundUpdate { value: 0, derived_randomness: Scalar::ZERO, derived_commitment: commit_u64(&scalar_pp, 0, 0) };
    let new_u = BoundUpdate {
        value: state.u - x_t,
        derived_randomness: state.r_u - r_xt,
        derived_commitment: ScalarCommitment(verifier_c_u.0 - c_xt.0),
    };
    let (mut bad_step, _) =
        VerifyRangesStep::prove(&scalar_pp, &mult_params, &refresh_params, &state, x_t, r_xt, &new_l, &new_u, 200, 201, 202);
    bad_step.gate.z[1] += Scalar::ONE; // corrupt the response
    let derived_c_l = commit_u64(&scalar_pp, 0, 0);
    let derived_c_u = ScalarCommitment(verifier_c_u.0 - bad_step.c_xt.0);
    let bad_ok = bad_step.verify(
        &scalar_pp, &mult_params, &verifier_c_l, &verifier_c_u, &derived_c_l, &derived_c_u, 200, 201, 202,
    );
    println!("Alipay+ cek ulang dengan response ZK-MultNNP yang sudah dikorup...");
    println!("=> valid = {bad_ok}");
    println!("=> Hasil: {}", if bad_ok { "DITERIMA (BUG!)" } else { "DITOLAK (benar)" });
}

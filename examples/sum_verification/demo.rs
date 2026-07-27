//! Pseudocode-annotated, per-step-timed trace of the full Stage 3 -> 4
//! pipeline: individual transaction-value commitments -> homomorphic
//! sum (Stage 3) -> range/threshold check against the sliding-window
//! limit (Stage 4, Persephone) — same format as
//! `examples/shuffle/compare_step_timing.rs` /
//! `examples/range_check/persephone_demo.rs`.
//!
//! Scenario: `threshold` = compliance limit for the window. As each new
//! transaction arrives, PayPay recomputes `S^T` (Stage 3) and re-proves
//! `0 <= S^T <= threshold` (Stage 4) — `l=0, u=threshold` stay FIXED
//! across rounds here (the simplest valid `f_update`: the identity
//! function, still satisfying Persephone's eq. 5 `0<=l_t<=u_t<=B`),
//! unlike `persephone_demo.rs`'s shrinking-spending-limit example.
//!
//! Includes a negative scenario demonstrating WHY the external
//! `step.c_xt == sum_commitments(...)` check matters: `VerifyRangesStep`
//! alone only proves internal consistency of whatever `x_t` it's given
//! — it has no idea whether that `x_t` is really the sum of the public
//! transaction commitments unless the caller checks.
//!
//! Run:
//!   cargo run --release --example sum_verification_demo

use std::time::Instant;

use identity_binding_commitment::Scalar;
use identity_binding_commitment::range_check::persephone::chain_argument::{BoundUpdate, ChainInit, VerifyRangesStep};
use identity_binding_commitment::range_check::persephone::commitment_refresh::CommitmentRefreshParams;
use identity_binding_commitment::range_check::persephone::mult_nnp_gate::MultNnpParams;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use identity_binding_commitment::sum_verification::{sum_commitments, sum_witness};

fn human_duration(secs: f64) -> String {
    if secs >= 1.0 {
        format!("{:.3} s", secs)
    } else if secs >= 1e-3 {
        format!("{:.3} ms", secs * 1e3)
    } else {
        format!("{:.3} µs", secs * 1e6)
    }
}

fn report(label: &str, dt: f64) {
    println!("  {:<66} {}", label, human_duration(dt));
}

fn main() {
    println!("=== Stage 3 -> Stage 4: transaksi individual -> S^T -> threshold check ===\n");

    let scalar_pp = ScalarCommitParams::setup();
    let mult_params = MultNnpParams::demo_scale();
    let refresh_params = CommitmentRefreshParams::demo_scale();
    let threshold = 20_000u64;
    println!("[Prasyarat] threshold sliding-window = {threshold}, disepakati kedua pihak.\n");

    // --- ChainInit: tetapkan [0, threshold] sebagai window terverifikasi, sekali ---
    println!("--- ChainInit: tetapkan [0, threshold] sekali di awal ---");
    let (ch_l, ch_u) = (11u64, 21u64);
    let t0 = Instant::now();
    let (init, mut state) = ChainInit::prove(&scalar_pp, &mult_params, threshold, 0, 5, threshold, 6, ch_l, ch_u);
    report("1. ChainInit.Prove: 2x ZK-MultNNP (0*(threshold-0)>=0, (threshold-0)*(threshold-threshold)>=0)", t0.elapsed().as_secs_f64());

    let t0 = Instant::now();
    let (mut verifier_c_l, mut verifier_c_u) =
        init.verify(&scalar_pp, &mult_params, threshold, ch_l, ch_u).expect("init must verify");
    report("2. ChainInit.Verify", t0.elapsed().as_secs_f64());
    println!();

    // --- Window t=1..4: transaksi baru masuk, S^T dihitung ulang, dicek ulang ---
    println!("--- Transaksi baru masuk satu per satu, S^T dihitung ulang & dicek ulang ---");
    let new_transactions = [3000u64, 4500u64, 2000u64, 6000u64];
    let mut values: Vec<u64> = Vec::new();
    let mut randomness: Vec<Scalar> = Vec::new();
    let mut commitments: Vec<ScalarCommitment> = Vec::new();

    for (i, &v) in new_transactions.iter().enumerate() {
        let t = i + 1;
        let r_v = Scalar::from(5000 + i as u64);
        let c_v = commit_scalar(&scalar_pp, Scalar::from(v), r_v);
        println!("\nt={t}: transaksi baru v_{t} = {v}, commit c_{t}");
        values.push(v);
        randomness.push(r_v);
        commitments.push(c_v);

        let t0 = Instant::now();
        let (s_t, r_sum) = sum_witness(&values, &randomness);
        report("  Stage 3 (Prover): (S^T, r_sum) <- sum_witness(values, randomness)", t0.elapsed().as_secs_f64());

        let t0 = Instant::now();
        let c_s_t = sum_commitments(&commitments);
        report("  Stage 3 (Verifier): c_S^T <- sum_commitments(commitments)  [independen, dari commitment publik]", t0.elapsed().as_secs_f64());

        // f_update = identity: l,u tetap [0, threshold] setiap ronde.
        let new_l = BoundUpdate { value: state.l, derived_randomness: state.r_l, derived_commitment: state.c_l };
        let new_u = BoundUpdate { value: state.u, derived_randomness: state.r_u, derived_commitment: state.c_u };
        let (mc, rcl, rcu) = (100 + i as u64, 200 + i as u64, 300 + i as u64);

        let t0 = Instant::now();
        let (step, next_state) = VerifyRangesStep::prove(
            &scalar_pp, &mult_params, &refresh_params, &state, s_t, r_sum, &new_l, &new_u, mc, rcl, rcu,
        );
        report("  Stage 4 (Prover): VerifyRangesStep.Prove(x_t=S^T)  [0<=S^T<=threshold?]", t0.elapsed().as_secs_f64());

        let t0 = Instant::now();
        let tied_to_real_data = step.c_xt == c_s_t;
        report("  Stage 4 (Verifier): cek step.c_xt == c_S^T  [KUNCI: mengikat proof ke transaksi ASLI]", t0.elapsed().as_secs_f64());

        let t0 = Instant::now();
        let ok = step.verify(
            &scalar_pp, &mult_params, &verifier_c_l, &verifier_c_u, &new_l.derived_commitment, &new_u.derived_commitment,
            mc, rcl, rcu,
        );
        report("  Stage 4 (Verifier): step.Verify(...)", t0.elapsed().as_secs_f64());

        println!(
            "  => S^T = {s_t}, terikat ke data asli = {tied_to_real_data}, valid = {ok} => {}",
            if tied_to_real_data && ok { "DITERIMA" } else { "DITOLAK" }
        );

        verifier_c_l = step.c_l_new;
        verifier_c_u = step.c_u_new;
        state = next_state;
    }

    // --- Demo negatif: verifier lupa cek c_xt == c_S^T ---
    println!("\n=== Demo negatif: PayPay curang, klaim S^T lebih kecil dari transaksi asli ===");
    let real_c_s_t = sum_commitments(&commitments);
    let (real_s_t, _) = sum_witness(&values, &randomness);
    println!("S^T asli dari transaksi = {real_s_t} (jumlah 4 transaksi di atas)");

    let fake_s_t = 1u64; // PayPay claims a much smaller sum
    let fake_r_sum = Scalar::from(999u64);
    let new_l = BoundUpdate { value: state.l, derived_randomness: state.r_l, derived_commitment: state.c_l };
    let new_u = BoundUpdate { value: state.u, derived_randomness: state.r_u, derived_commitment: state.c_u };
    let (step, _) = VerifyRangesStep::prove(
        &scalar_pp, &mult_params, &refresh_params, &state, fake_s_t, fake_r_sum, &new_l, &new_u, 900, 901, 902,
    );
    let internally_valid = step.verify(
        &scalar_pp, &mult_params, &verifier_c_l, &verifier_c_u, &new_l.derived_commitment, &new_u.derived_commitment, 900, 901, 902,
    );
    let tied_to_real_data = step.c_xt == real_c_s_t;
    println!("PayPay membuat proof untuk x_t=1 (bukan S^T={real_s_t} yang sebenarnya)...");
    println!("  step.Verify(...) sendiri (konsistensi internal saja) = {internally_valid}  <- LOLOS, tidak tahu soal transaksi asli!");
    println!("  step.c_xt == sum_commitments(transaksi asli) = {tied_to_real_data}  <- INI yang menangkap kecurangan");
    println!(
        "=> Hasil akhir (internally_valid AND tied_to_real_data) = {}",
        if internally_valid && tied_to_real_data { "DITERIMA (BUG!)" } else { "DITOLAK (benar)" }
    );
}

//! Pseudocode-annotated, per-step-timed trace of Stage 2 (Oblivious
//! Verified Update) — same format as `persephone_demo.rs` /
//! `sum_verification/demo.rs`.
//!
//! Scenario: PayPay tracks ONE user's N transaction slots in their
//! sliding window. A new transaction lands in a SPECIFIC slot (known
//! only to PayPay); PayPay updates that slot's value and proves the
//! update is valid, WITHOUT revealing which of the user's N slots
//! changed. Every commitment here belongs to the SAME user — this
//! mechanism never mixes another user's transactions in. Includes a
//! negative scenario (tampered proof rejected) and an explicit note on
//! what the verifier does and does not learn.
//!
//! Run:
//!   cargo run --release --example oblivious_update_demo

use std::time::Instant;

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::oblivious_update::oblivious_update_argument::ObliviousUpdateArgument;
use identity_binding_commitment::range_check::persephone::mult_nnp_gate::MultNnpParams;
use identity_binding_commitment::shuffle::bayer_groth::product_argument::gate_round_count;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument::choose_grid;
use identity_binding_commitment::vector_commitment::VectorCommitParams;
use rand_core::OsRng;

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

fn rand_scalar() -> Scalar {
    Scalar::random(&mut OsRng)
}

fn build_commitments(pp: &VectorCommitParams, values: &[u64]) -> (Vec<RistrettoPoint>, Vec<Scalar>) {
    let randomness: Vec<Scalar> = values.iter().map(|_| rand_scalar()).collect();
    let c: Vec<RistrettoPoint> =
        values.iter().zip(randomness.iter()).map(|(&v, &r)| pp.g[0] * Scalar::from(v) + pp.h * r).collect();
    (c, randomness)
}

fn main() {
    println!("=== Stage 2: Oblivious Verified Update (via shuffle Stage 1, bukan ORAM) ===\n");

    let user = "Carol";
    let tx_labels = ["Tx#1", "Tx#2", "Tx#3", "Tx#4", "Tx#5"];
    let tx_values = [100_000u64, 25_000, 450_000, 80_000, 12_000];
    let n = tx_labels.len();
    let (_, row_n) = choose_grid(n);

    let pp_row = VectorCommitParams::setup(row_n);
    let scalar_pp = ScalarCommitParams::setup();
    let mult_params = MultNnpParams::demo_scale();
    // bound_b must fit within MultNnpParams::demo_scale()'s value_bound
    // (2^20): ZkrpGate needs both new_balance and (bound_b-new_balance)
    // representable within it.
    let bound_b = 1_000_000u64;

    let (c, value_randomness) = build_commitments(&pp_row, &tx_values);
    println!("[Prasyarat] {n} transaksi milik SATU user (\"{user}\") dalam sliding window-nya (PayPay tahu nilai tiap transaksi; Alipay+ cuma lihat commitment):");
    for (label, val) in tx_labels.iter().zip(tx_values.iter()) {
        println!("  {label}: nilai privat = {val} (commitment publik, nilai TIDAK terlihat Alipay+)");
    }

    // PayPay's secret: which of the user's own slots, and by how much.
    let secret_target_tx = 2; // Tx#3, index 2 -- known only to PayPay
    let delta: i64 = 50_000; // deposit
    println!(
        "\n[Rahasia PayPay] Transaksi baru untuk \"{}\" milik {user}: delta = {delta:+} -- Alipay+ TIDAK diberi tahu slot mana.",
        tx_labels[secret_target_tx]
    );

    // PayPay picks a fresh secret permutation (over the user's OWN
    // transaction slots only) with permutation[n-1] = secret_target_tx.
    let mut permutation: Vec<usize> = (0..n).filter(|&i| i != secret_target_tx).collect();
    // shuffle the rest (simple Fisher-Yates over the remaining n-1 slots)
    use rand_core::RngCore;
    let mut rng = OsRng;
    for i in (1..permutation.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        permutation.swap(i, j);
    }
    permutation.push(secret_target_tx); // position n-1 := the real target

    println!("\n--- Prove ---");
    let (m, _) = choose_grid(n);
    let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let (x, y, z) = (rand_scalar(), rand_scalar(), rand_scalar());
    let link_challenge = rand_scalar();
    let gate_batch_challenge = rand_scalar();
    let gate_round_challenges: Vec<Scalar> = (0..gate_round_count(m * row_n)).map(|_| rand_scalar()).collect();
    let challenge = rand_scalar();
    let switch_challenge = rand_scalar();
    let range_challenge = 77u64;

    let t0 = Instant::now();
    let (proof, c_prime) = ObliviousUpdateArgument::prove(
        &pp_row, &scalar_pp, &mult_params, &permutation, &tx_values, &value_randomness, &r_a_rows, &s_b_rows, &c,
        delta, bound_b, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges, challenge,
        switch_challenge, range_challenge,
    );
    let dt = t0.elapsed().as_secs_f64();
    report("1. ShuffleArgument.Prove (dipakai APA ADANYA dari Stage 1)", dt);
    println!("   -> kirim c_prime (N commitment milik {user} yang teracak) ke Alipay+");
    println!("   -> kirim c_delta (commitment tersembunyi ke delta) ke Alipay+");
    println!("   -> kirim c_new_balance + ValueSwitchGate (link ke generator Persephone) ke Alipay+");
    println!("   -> kirim ZkrpGate (0<=saldo_baru<={bound_b}?, dipakai APA ADANYA dari Stage 4) ke Alipay+");
    println!("   ukuran total proof: {}", human_bytes(proof.size_bytes()));

    println!("\n--- Verify ---");
    let t0 = Instant::now();
    let ok = proof.verify(
        &pp_row, &scalar_pp, &mult_params, &c, &c_prime, bound_b, x, y, z, link_challenge, gate_batch_challenge,
        &gate_round_challenges, challenge, switch_challenge, range_challenge,
    );
    let dt = t0.elapsed().as_secs_f64();
    report("2. Verify: shuffle_proof && switch_proof && range_proof", dt);
    println!("\n=> valid = {ok} => {}", if ok { "UPDATE DITERIMA" } else { "DITOLAK" });

    println!("\n[Yang Alipay+ TAHU]  : SATU dari {n} transaksi {user} diperbarui; nilai hasilnya berada di [0,{bound_b}].");
    println!("[Yang Alipay+ TIDAK TAHU]: transaksi mana yang diperbarui, berapa delta-nya, atau nilai lama/barunya.");
    println!("(Permutasi π rahasia PayPay-lah yang menyembunyikan korespondensi posisi -> slot asli.)");

    // --- Negative demo: tampered delta commitment ---
    println!("\n=== Demo negatif: PayPay curang (c_delta dikorup setelah proof dibuat) ===");
    let mut bad_proof = proof.clone();
    bad_proof.c_delta += RistrettoPoint::random(&mut OsRng);
    let bad_ok = bad_proof.verify(
        &pp_row, &scalar_pp, &mult_params, &c, &c_prime, bound_b, x, y, z, link_challenge, gate_batch_challenge,
        &gate_round_challenges, challenge, switch_challenge, range_challenge,
    );
    println!("Alipay+ cek ulang dengan c_delta yang sudah dikorup...");
    println!("=> valid = {bad_ok}");
    println!("=> Hasil: {}", if bad_ok { "DITERIMA (BUG!)" } else { "DITOLAK (benar)" });
}

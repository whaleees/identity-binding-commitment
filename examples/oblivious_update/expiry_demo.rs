//! Pseudocode-annotated, per-step-timed trace of the "Verified To-Do
//! List" / expiry half of Stage 2 — `ExpiryUpdateArgument`. Same format
//! as `demo.rs` (Stage 2's update-only demo) / `persephone_demo.rs`.
//!
//! Scenario: PayPay tracks ONE user's sliding-window transaction
//! history — N of THAT user's own transactions, each with a (value,
//! age-in-window) pair (`age` = months since the transaction entered
//! the window, NOT anyone's personal age — see this module's own doc
//! comment). One transaction is old enough to expire (age >= 12
//! months); PayPay zeroes its value and proves the zeroing is valid AND
//! the transaction was genuinely old enough, WITHOUT revealing WHICH of
//! the user's N transactions it was. Every commitment in this proof
//! belongs to the SAME user — this mechanism never mixes another user's
//! transactions in. Includes two negative scenarios: a cheating prover
//! trying to expire a transaction that's too young (rejected at the
//! PROTOCOL level, not a Rust panic), and a tampered `c_delta` (mirrors
//! `demo.rs`'s negative scenario).
//!
//! Run:
//!   cargo run --release --example oblivious_update_expiry_demo

use std::time::Instant;

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::oblivious_update::expiry_update_argument::{EXPIRY_THRESHOLD_MONTHS, ExpiryUpdateArgument};
use identity_binding_commitment::range_check::persephone::mult_nnp_gate::{MultNnpGate, MultNnpParams, commit_u64};
use identity_binding_commitment::shuffle::bayer_groth::product_argument::gate_round_count;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument::choose_grid;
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
    println!("=== Stage 2b: Verified Expiry Update (ExpiryUpdateArgument) ===\n");

    let user = "Carol";
    let tx_labels = ["Tx#1", "Tx#2", "Tx#3", "Tx#4", "Tx#5"];
    let tx_values = [100_000u64, 25_000, 450_000, 80_000, 12_000];
    let tx_age_months = [3u64, 15, 20, 1, 12]; // Tx#2 (15) and Tx#5 (12) are expiry-eligible
    let n = tx_labels.len();
    let (m, row_n) = choose_grid(n);

    let pp_row = VectorCommitParams::setup(row_n);
    let scalar_pp = ScalarCommitParams::setup();
    let mult_params = MultNnpParams::demo_scale();

    let (c, value_randomness) = build_commitments(&pp_row, &tx_values);
    let (c_age, age_randomness) = build_commitments(&pp_row, &tx_age_months);
    println!("[Prasyarat] {n} transaksi milik SATU user (\"{user}\") dalam sliding window-nya (PayPay tahu nilai & usia tiap transaksi; Alipay+ cuma lihat commitment):");
    for ((label, val), age) in tx_labels.iter().zip(tx_values.iter()).zip(tx_age_months.iter()) {
        let eligible = if *age >= EXPIRY_THRESHOLD_MONTHS { "eligible" } else { "belum eligible" };
        println!("  {label}: nilai privat = {val}, usia privat = {age} bulan sejak masuk window ({eligible})");
    }

    // PayPay's secret: which of Carol's own transactions (must be eligible, age >= 12).
    let secret_target_tx = 1; // Tx#2, index 1, age 15 -- known only to PayPay
    println!(
        "\n[Rahasia PayPay] Expire \"{}\" milik {user} (usia {} bulan >= {} bulan) -- Alipay+ TIDAK diberi tahu transaksi mana.",
        tx_labels[secret_target_tx], tx_age_months[secret_target_tx], EXPIRY_THRESHOLD_MONTHS
    );

    // PayPay picks a fresh secret permutation (over Carol's OWN transactions
    // only) with permutation[n-1] = secret_target_tx.
    let mut permutation: Vec<usize> = (0..n).filter(|&i| i != secret_target_tx).collect();
    let mut rng = OsRng;
    for i in (1..permutation.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        permutation.swap(i, j);
    }
    permutation.push(secret_target_tx);

    println!("\n--- Prove ---");
    let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let (x, y, z) = (rand_scalar(), rand_scalar(), rand_scalar());
    let link_challenge = rand_scalar();
    let gate_batch_challenge = rand_scalar();
    let gate_round_challenges: Vec<Scalar> = (0..gate_round_count(m * row_n)).map(|_| rand_scalar()).collect();
    let challenge = rand_scalar();
    let switch_challenge = rand_scalar();
    let age_switch_challenge = rand_scalar();
    let age_challenge = 42u64;

    let t0 = Instant::now();
    let (proof, c_prime, c_age_prime) = ExpiryUpdateArgument::prove(
        &pp_row, &scalar_pp, &mult_params, &permutation, &tx_values, &value_randomness, &tx_age_months, &age_randomness,
        &r_a_rows, &s_b_rows, &c, &c_age, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
        challenge, switch_challenge, age_switch_challenge, age_challenge,
    );
    let dt = t0.elapsed().as_secs_f64();
    report("1. ProductArgument (permutation-binding, SATU KALI)", dt);
    println!("   -> kirim c_prime, c_age_prime (2x N commitment milik {user} yang teracak) ke Alipay+");
    println!("   -> kirim ShuffleConsistencyArgumentSqrt x2 (nilai & usia, b_rows SAMA) ke Alipay+");
    println!("   -> kirim c_delta (=-nilai_transaksi_lama, dipaksa), c_new_balance + ValueSwitchGate ke Alipay+");
    println!("   -> kirim c_age_scalar + ValueSwitchGate (usia) + MultNnpGate (usia-12>=0) ke Alipay+");
    println!("   ukuran total proof: {}", human_bytes(proof.size_bytes()));

    println!("\n--- Verify ---");
    let t0 = Instant::now();
    let ok = proof.verify(
        &pp_row, &scalar_pp, &mult_params, &c, &c_prime, &c_age, &c_age_prime, x, y, z, link_challenge,
        gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, age_switch_challenge,
        age_challenge,
    );
    let dt = t0.elapsed().as_secs_f64();
    report("2. Verify: product && 2x consistency && 2x switch && age_proof", dt);
    println!("\n=> valid = {ok} => {}", if ok { "EXPIRY DITERIMA" } else { "DITOLAK" });

    println!("\n[Yang Alipay+ TAHU]  : SATU dari {n} transaksi {user} di-expire; usianya (tersembunyi) sudah >= {EXPIRY_THRESHOLD_MONTHS} bulan; nilai akhirnya TEPAT 0.");
    println!("[Yang Alipay+ TIDAK TAHU]: transaksi mana, usia persisnya, atau nilai lamanya.");

    // --- Negative demo 1: premature expiry, rejected at the PROTOCOL level ---
    println!("\n=== Demo negatif #1: prover curang coba expire transaksi yang BELUM eligible ===");
    let cheat_tx = 3; // Tx#4, age 1 -- not eligible
    println!("PayPay (curang) mencoba klaim \"{}\" milik {user} (usia asli {} bulan) sudah >= {EXPIRY_THRESHOLD_MONTHS} bulan...", tx_labels[cheat_tx], tx_age_months[cheat_tx]);
    let r_age_scalar = rand_scalar();
    let real_c_age_scalar = commit_scalar(&scalar_pp, Scalar::from(tx_age_months[cheat_tx]), r_age_scalar);
    let c_w1_real = ScalarCommitment(real_c_age_scalar.0 - scalar_pp.g * Scalar::from(EXPIRY_THRESHOLD_MONTHS));
    let c_w2 = commit_u64(&scalar_pp, 1, 0);
    let t0 = Instant::now();
    let fake_age_proof = MultNnpGate::prove(&scalar_pp, &mult_params, 0u64, rand_scalar(), 1, Scalar::ZERO, &c_w2, age_challenge);
    let dt = t0.elapsed().as_secs_f64();
    report("   fake MultNnpGate.Prove (klaim w1=0, tidak cocok binding asli)", dt);
    let t0 = Instant::now();
    let cheat_ok = fake_age_proof.verify(&scalar_pp, &mult_params, &c_w1_real, &c_w2, age_challenge);
    let dt = t0.elapsed().as_secs_f64();
    report("   Verify terhadap c_age_scalar yang ASLI (usia 1 bulan)", dt);
    println!("=> valid = {cheat_ok} => {}", if cheat_ok { "DITERIMA (BUG!)" } else { "DITOLAK (benar -- ditolak di level protokol kriptografi, bukan cuma guard Rust)" });

    // --- Negative demo 2: tampered c_delta ---
    println!("\n=== Demo negatif #2: c_delta dikorup setelah proof dibuat ===");
    let mut bad_proof = proof.clone();
    bad_proof.c_delta += RistrettoPoint::random(&mut OsRng);
    let bad_ok = bad_proof.verify(
        &pp_row, &scalar_pp, &mult_params, &c, &c_prime, &c_age, &c_age_prime, x, y, z, link_challenge,
        gate_batch_challenge, &gate_round_challenges, challenge, switch_challenge, age_switch_challenge,
        age_challenge,
    );
    println!("Alipay+ cek ulang dengan c_delta yang sudah dikorup...");
    println!("=> valid = {bad_ok} => {}", if bad_ok { "DITERIMA (BUG!)" } else { "DITOLAK (benar)" });
}

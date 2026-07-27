//! Narrated walkthrough of the interactive Shuffle Argument protocol —
//! prints every round as "PayPay (Prover) ... -> kirim ... ke Alipay+
//! (Verifier)" / "Alipay+ ... -> kirim ..." so the message flow matches
//! the step-by-step analysis in `papers/brief/shuffle-argument-roadmap.md`
//! (Fase 9). Uses a small N=4 so the whole trace fits on screen; for
//! performance numbers at larger N see `bench.rs` in this same folder.
//!
//! Run:
//!   cargo run --release --example shuffle_argument_adhoc_demo

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::scalar_ops::powers_of;
use identity_binding_commitment::shuffle::bayer_groth::product_argument::gate_round_count;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument::{ShuffleArgument, choose_grid};
use identity_binding_commitment::vector_commitment::VectorCommitParams;
use rand_core::OsRng;

fn hex_short(bytes: &[u8]) -> String {
    let full: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    format!("{}...{}", &full[..8], &full[full.len() - 8..])
}

fn point_hex(p: &RistrettoPoint) -> String {
    hex_short(&p.compress().to_bytes())
}

fn scalar_hex(s: &Scalar) -> String {
    hex_short(s.as_bytes())
}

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

fn main() {
    let n = 4;
    let permutation = [2usize, 0, 3, 1]; // pi(1)=3, pi(2)=1, pi(3)=4, pi(4)=2 (1-indexed)
    let (m, row_n) = choose_grid(n); // N=4 -> m=2, row_n=2 (perfect square, no padding)

    println!("=== Alur Shuffle Argument (interaktif, N={n}, grid {m}x{row_n}) ===\n");

    println!("[Prasyarat] PayPay & Alipay+ sama-sama pegang baseline C_1..C_{n}.");
    let pp = VectorCommitParams::setup(row_n);
    let scalar_pp = ScalarCommitParams::setup();
    let x_for_baseline = Scalar::random(&mut OsRng); // only used to build a valid demo scenario
    let (c, c_prime, rho_prime) = build_shuffle(&pp, &permutation, x_for_baseline);
    for (i, ci) in c.iter().enumerate() {
        println!("  C_{} = {}", i + 1, point_hex(ci));
    }
    println!();

    // --- Round 1 ---
    println!("--- Round 1 ---");
    let r_a_rows: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut OsRng)).collect();
    println!(
        "PayPay (Prover): permutasi rahasia pi = {:?} (1-indexed: {:?})",
        permutation,
        permutation.iter().map(|p| p + 1).collect::<Vec<_>>()
    );
    println!("PayPay: commit ke pi(1)..pi(N), sebagai {m} baris komitmen c_A_1..c_A_{m} (grid {m}x{row_n})");
    // (c_a_rows computed inside ShuffleArgument::prove below; shown here for narration)
    let a: Vec<Scalar> = permutation.iter().map(|&pi| Scalar::from((pi + 1) as u64)).collect();
    let a_rows: Vec<Vec<Scalar>> = (0..m).map(|i| a[i * row_n..(i + 1) * row_n].to_vec()).collect();
    let c_a_rows_preview: Vec<_> = (0..m)
        .map(|i| identity_binding_commitment::vector_commitment::commit_vector(&pp, &a_rows[i], r_a_rows[i]))
        .collect();
    for (i, c_ai) in c_a_rows_preview.iter().enumerate() {
        println!("  -> kirim c_A_{} = {} ke Alipay+", i + 1, point_hex(&c_ai.0));
    }
    println!();

    // --- Round 2 ---
    println!("--- Round 2 ---");
    let x = x_for_baseline; // same x used to build c_prime above, for consistency
    println!("Alipay+ (Verifier): pilih x acak = {}", scalar_hex(&x));
    println!("  -> kirim x ke PayPay");
    let s_b_rows: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut OsRng)).collect();
    println!("PayPay: hitung b_i = x^pi(i), commit sebagai {m} baris c_B_1..c_B_{m}");
    let x_powers = powers_of(x, n + 1);
    let b: Vec<Scalar> = permutation.iter().map(|&pi| x_powers[pi + 1]).collect();
    let b_rows: Vec<Vec<Scalar>> = (0..m).map(|i| b[i * row_n..(i + 1) * row_n].to_vec()).collect();
    let c_b_rows_preview: Vec<_> = (0..m)
        .map(|i| identity_binding_commitment::vector_commitment::commit_vector(&pp, &b_rows[i], s_b_rows[i]))
        .collect();
    for (i, c_bi) in c_b_rows_preview.iter().enumerate() {
        println!("  -> kirim c_B_{} = {} ke Alipay+", i + 1, point_hex(&c_bi.0));
    }
    println!();

    // --- Round 3 ---
    println!("--- Round 3 ---");
    let y = Scalar::random(&mut OsRng);
    let z = Scalar::random(&mut OsRng);
    println!("Alipay+: pilih y = {}, z = {}", scalar_hex(&y), scalar_hex(&z));
    println!("  -> kirim y, z ke PayPay");
    let link_challenge = Scalar::random(&mut OsRng);
    let gate_batch_challenge = Scalar::random(&mut OsRng);
    let gate_round_challenges: Vec<Scalar> =
        (0..gate_round_count(m * row_n)).map(|_| Scalar::random(&mut OsRng)).collect();
    let challenge = Scalar::random(&mut OsRng);
    println!(
        "Alipay+: pilih link_challenge = {}, gate_batch_challenge = {}, challenge = {} (untuk sub-protokol internal)",
        scalar_hex(&link_challenge),
        scalar_hex(&gate_batch_challenge),
        scalar_hex(&challenge)
    );
    println!("  -> kirim link_challenge, gate_batch_challenge, gate_round_challenges, challenge ke PayPay");
    println!();

    println!("PayPay: jalankan ProductArgument (bukti permutasi sama di c_A_rows & c_B_rows)");
    println!("PayPay: jalankan ShuffleConsistencyArgumentSqrt O(sqrt(N)) (bukti C'_i = C_pi(i) + h*rho_i)");
    let proof = ShuffleArgument::prove(
        &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, link_challenge,
        gate_batch_challenge, &gate_round_challenges, challenge,
    );
    println!(
        "  -> kirim ShuffleArgument {{ c_A_rows, c_B_rows, product_proof, consistency_proof }} ke Alipay+ ({} bytes)",
        proof.size_bytes()
    );
    println!();

    // --- Verifikasi ---
    println!("--- Verifikasi (Alipay+) ---");
    println!("Alipay+: turunkan c_{{d-z}}_rows sendiri secara homomorfik dari c_A_rows, c_B_rows, y, z");
    println!("         (TIDAK menerima ini dari PayPay)");
    println!("Alipay+: hitung target = prod(y*i + x^i - z) untuk i=1..{n} (di-pad ke {}) sendiri", m * row_n);
    println!("Alipay+: hitung L = sum_i C_i * x^i sendiri");
    let ok = proof.verify(
        &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
        challenge,
    );
    println!("Alipay+: cek valid1 = ProductArgument::verify(...)  [permutasi sama di c_A_rows/c_B_rows]");
    println!("Alipay+: cek valid2 = ShuffleConsistencyArgumentSqrt::verify(...)  [C' konsisten dgn C, O(sqrt(N))]");
    println!("\n=> valid1 AND valid2 = {ok}");
    println!("=> Hasil: {}", if ok { "SHUFFLE DITERIMA" } else { "DITOLAK" });

    // --- Demo negatif: prover curang ---
    println!("\n=== Demo negatif: PayPay curang (C' dikorup setelah proof dibuat) ===");
    let mut bad_c_prime = c_prime.clone();
    bad_c_prime[0] += RistrettoPoint::random(&mut OsRng);
    let bad_ok = proof.verify(
        &pp, &scalar_pp, &c, &bad_c_prime, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
        challenge,
    );
    println!("Alipay+ cek ulang dengan C'_1 yang sudah dikorup...");
    println!("=> valid1 AND valid2 = {bad_ok}");
    println!("=> Hasil: {}", if bad_ok { "SHUFFLE DITERIMA (BUG!)" } else { "DITOLAK (benar)" });
}

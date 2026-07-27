//! Narrated walkthrough of `ShuffleArgumentPure` — the "pure paper"
//! counterpart to `bayer_groth_decomposition/demo.rs`'s `ShuffleArgument`.
//! Same statement, same `m x n` grid, same PayPay/Alipay+ framing. The
//! permutation-binding half runs `ProductArgumentPure` — Bayer-Groth
//! 2012 Section 5 (Theorem 8): `HadamardProductArgument` folds the `m`
//! rows into one, `SingleValueProductArgument` proves that folded row's
//! entries multiply to the target — both genuinely paper-pure as of
//! "Tahap 11" (`papers/brief/complexity-analysis-notes.md`), transcribed
//! from the extended version of the paper
//! (`papers/shuffle/Groth2012_MinimalShuffle.pdf`) after the EUROCRYPT
//! proceedings version already in this repo turned out to only cite
//! these two sub-protocols (`[13]`/`[14]`) without including them.
//!
//! Run:
//!   cargo run --release --example shuffle_argument_pure_demo

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::scalar_ops::powers_of;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument::choose_grid;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument_pure::ShuffleArgumentPure;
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

    println!("=== Alur Shuffle Argument \"murni paper\" (interaktif, N={n}, grid {m}x{row_n}) ===\n");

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
    let fold_challenge = Scalar::random(&mut OsRng);
    let bilinear_challenge = Scalar::random(&mut OsRng);
    let zero_challenge = Scalar::random(&mut OsRng);
    let single_challenge = Scalar::random(&mut OsRng);
    let challenge = Scalar::random(&mut OsRng);
    println!(
        "Alipay+: pilih fold_challenge = {}, bilinear_challenge = {}, zero_challenge = {}, single_challenge = {}, \
         challenge = {} (untuk sub-protokol internal)",
        scalar_hex(&fold_challenge),
        scalar_hex(&bilinear_challenge),
        scalar_hex(&zero_challenge),
        scalar_hex(&single_challenge),
        scalar_hex(&challenge)
    );
    println!("  -> kirim semua challenge di atas ke PayPay");
    println!();

    println!(
        "PayPay: jalankan ProductArgumentPure (Bayer-Groth 2012 §5, Theorem 8) — HadamardProductArgument lipat \
         {m} baris D_1..D_{m} jadi satu baris P via SATU ZeroArgument (§5.1+5.2, bukan rantai {} gerbang), lalu \
         SingleValueProductArgument (§5.3) buktikan P (n={row_n}) berkali jadi target — keduanya murni paper",
        m.saturating_sub(1)
    );
    println!("PayPay: jalankan ShuffleConsistencyArgumentSqrt O(sqrt(N)) (bukti C'_i = C_pi(i) + h*rho_i)");
    let proof = ShuffleArgumentPure::prove(
        &pp, &scalar_pp, &permutation, &r_a_rows, &s_b_rows, &c, &c_prime, rho_prime, x, y, z, fold_challenge,
        bilinear_challenge, zero_challenge, single_challenge, challenge,
    );
    println!(
        "  -> kirim ShuffleArgumentPure {{ c_A_rows, c_B_rows, product_proof, consistency_proof }} ke Alipay+ ({} bytes)",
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
        &pp, &scalar_pp, &c, &c_prime, x, y, z, fold_challenge, bilinear_challenge, zero_challenge,
        single_challenge, challenge,
    );
    println!("Alipay+: cek valid1 = ProductArgumentPure::verify(...)  [permutasi sama di c_A_rows/c_B_rows]");
    println!("Alipay+: cek valid2 = ShuffleConsistencyArgumentSqrt::verify(...)  [C' konsisten dgn C, O(sqrt(N))]");
    println!("\n=> valid1 AND valid2 = {ok}");
    println!("=> Hasil: {}", if ok { "SHUFFLE DITERIMA" } else { "DITOLAK" });

    // --- Demo negatif: prover curang ---
    println!("\n=== Demo negatif: PayPay curang (C' dikorup setelah proof dibuat) ===");
    let mut bad_c_prime = c_prime.clone();
    bad_c_prime[0] += RistrettoPoint::random(&mut OsRng);
    let bad_ok = proof.verify(
        &pp, &scalar_pp, &c, &bad_c_prime, x, y, z, fold_challenge, bilinear_challenge, zero_challenge,
        single_challenge, challenge,
    );
    println!("Alipay+ cek ulang dengan C'_1 yang sudah dikorup...");
    println!("=> valid1 AND valid2 = {bad_ok}");
    println!("=> Hasil: {}", if bad_ok { "SHUFFLE DITERIMA (BUG!)" } else { "DITOLAK (benar)" });
}

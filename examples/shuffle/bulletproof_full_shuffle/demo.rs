//! Narrated walkthrough of `ShuffleArgumentBulletproof` — the third
//! Stage 1 comparison variant, alongside `ShuffleArgument` (ad-hoc) and
//! `ShuffleArgumentPure` (Hadamard-fold). Same PayPay/Alipay+ framing and
//! the same overall statement (`c_prime` is a valid re-randomized
//! shuffle of `c` under a secret permutation), but the consistency half
//! now runs `ShuffleConsistencyArgumentIpa` — an `O(log N)` Bulletproofs-
//! style inner-product argument — instead of the `O(sqrt(N))`
//! `ShuffleConsistencyArgumentSqrt` the other two share. See
//! `src/shuffle/bayer_groth/shuffle_argument_bulletproof.rs` and
//! `src/shuffle/bayer_groth/shuffle_consistency_argument_ipa.rs`'s module
//! docs for the derivation, including the flat-vs-grid soundness caveat
//! that shapes this variant's structure, and `papers/brief/context.md`
//! for the write-up.
//!
//! Run:
//!   cargo run --release --example shuffle_argument_bulletproof_demo

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::scalar_ops::powers_of;
use identity_binding_commitment::shuffle::bayer_groth::product_argument::gate_round_count;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::ScalarCommitParams;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument_bulletproof::ShuffleArgumentBulletproof;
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
    h: RistrettoPoint,
    permutation: &[usize],
    x: Scalar,
) -> (Vec<RistrettoPoint>, Vec<RistrettoPoint>, Scalar) {
    let n = permutation.len();
    let c: Vec<RistrettoPoint> = (0..n).map(|_| RistrettoPoint::random(&mut OsRng)).collect();

    let x_powers = powers_of(x, n + 1);
    let b: Vec<Scalar> = permutation.iter().map(|&pi| x_powers[pi + 1]).collect();

    let rho: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
    let c_prime: Vec<RistrettoPoint> = (0..n).map(|i| c[permutation[i]] + h * rho[i]).collect();
    let rho_prime: Scalar = -rho.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();

    (c, c_prime, rho_prime)
}

fn main() {
    let n = 5; // deliberately NOT a power of two, to show the padding step
    let permutation = [4usize, 2, 0, 3, 1];
    let ipa_n = ShuffleArgumentBulletproof::ipa_len(n); // 5 -> 8
    let log_n = ipa_n.trailing_zeros();

    println!("=== Alur Shuffle Argument \"Bulletproofs-style\" (interaktif, N={n}, dipad ke {ipa_n}=2^{log_n}) ===\n");

    println!("[Prasyarat] PayPay & Alipay+ sama-sama pegang baseline C_1..C_{n}.");
    println!(
        "Beda dari ShuffleArgument/ShuffleArgumentPure: TIDAK ada grid m x sqrt(N) di sini — seluruh vektor \
         dikomit FLAT dengan {ipa_n} generator independen (lihat doc comment modul untuk kenapa mencampur \
         beberapa baris grid justru membuka celah forge)."
    );
    let pp = VectorCommitParams::setup(ipa_n);
    let scalar_pp = ScalarCommitParams::setup();
    let x_for_baseline = Scalar::random(&mut OsRng);
    let (c, c_prime, rho_prime) = build_shuffle(pp.h, &permutation, x_for_baseline);
    for (i, ci) in c.iter().enumerate() {
        println!("  C_{} = {}", i + 1, point_hex(ci));
    }
    println!();

    // --- Round 1 ---
    println!("--- Round 1 ---");
    let r_a = Scalar::random(&mut OsRng);
    println!(
        "PayPay (Prover): permutasi rahasia pi = {:?} (1-indexed: {:?})",
        permutation,
        permutation.iter().map(|p| p + 1).collect::<Vec<_>>()
    );
    println!("PayPay: commit ke pi(1)..pi(N) (di-pad ke {ipa_n}) sebagai SATU c_A flat");
    println!();

    // --- Round 2 ---
    println!("--- Round 2 ---");
    let x = x_for_baseline;
    println!("Alipay+ (Verifier): pilih x acak = {}", scalar_hex(&x));
    println!("  -> kirim x ke PayPay");
    let s_b = Scalar::random(&mut OsRng);
    println!("PayPay: hitung b_i = x^pi(i), commit sebagai SATU c_B flat");
    println!();

    // --- Round 3 ---
    println!("--- Round 3 ---");
    let y = Scalar::random(&mut OsRng);
    let z = Scalar::random(&mut OsRng);
    println!("Alipay+: pilih y = {}, z = {}", scalar_hex(&y), scalar_hex(&z));
    let link_challenge = Scalar::random(&mut OsRng);
    let gate_batch_challenge = Scalar::random(&mut OsRng);
    let gate_round_challenges: Vec<Scalar> =
        (0..gate_round_count(ipa_n)).map(|_| Scalar::random(&mut OsRng)).collect();
    let challenge = Scalar::random(&mut OsRng);
    let combination_challenge = Scalar::random(&mut OsRng);
    let ipa_challenges: Vec<Scalar> = (0..log_n).map(|_| Scalar::random(&mut OsRng)).collect();
    println!(
        "Alipay+: pilih link_challenge, gate_batch_challenge, challenge (untuk ProductArgument, TIDAK berubah) \
         + combination_challenge dan {log_n} ipa_challenges (BARU, khusus konsistensi O(log N))"
    );
    println!("  -> kirim semua challenge ke PayPay");
    println!();

    println!("PayPay: jalankan ProductArgument APA ADANYA (pada SATU baris panjang {ipa_n}, bukan grid)");
    println!(
        "PayPay: jalankan ShuffleConsistencyArgumentIpa — lipat vektor sepanjang {ipa_n} jadi {log_n} ronde \
         (L_j,R_j) via InnerProductArgument (Bulletproofs Protocol 2, dispesialisasi), bukan diagonal sqrt(N)"
    );
    let t0 = std::time::Instant::now();
    let proof = ShuffleArgumentBulletproof::prove(
        &pp, &scalar_pp, &permutation, r_a, s_b, &c, &c_prime, rho_prime, x, y, z, link_challenge,
        gate_batch_challenge, &gate_round_challenges, challenge, combination_challenge, &ipa_challenges,
    );
    let prove_secs = t0.elapsed().as_secs_f64();
    println!(
        "  -> kirim ShuffleArgumentBulletproof {{ c_a, c_b, product_proof, consistency_proof }} ke Alipay+ \
         ({} bytes, {:.3} ms)",
        proof.size_bytes(),
        prove_secs * 1e3
    );
    println!();

    // --- Verifikasi ---
    println!("--- Verifikasi (Alipay+) ---");
    println!("Alipay+: turunkan c_dz sendiri secara homomorfik dari c_a, c_b, y, z (TIDAK menerima ini dari PayPay)");
    println!("Alipay+: hitung target = prod(y*i + x^i - z) untuk i=1..{ipa_n} sendiri");
    println!("Alipay+: hitung L = sum_i C_i * x^i sendiri");
    let t1 = std::time::Instant::now();
    let ok = proof.verify(
        &pp, &scalar_pp, &c, &c_prime, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
        challenge, combination_challenge, &ipa_challenges,
    );
    let verify_secs = t1.elapsed().as_secs_f64();
    println!("Alipay+: cek valid1 = ProductArgument::verify(...)  [permutasi sama di c_a/c_b]");
    println!("Alipay+: cek valid2 = ShuffleConsistencyArgumentIpa::verify(...)  [C' konsisten dgn C, O(log N)]");
    println!("\n=> valid1 AND valid2 = {ok} ({:.3} ms)", verify_secs * 1e3);
    println!("=> Hasil: {}", if ok { "SHUFFLE DITERIMA" } else { "DITOLAK" });

    // --- Demo negatif: prover curang ---
    println!("\n=== Demo negatif: PayPay curang (C' dikorup setelah proof dibuat) ===");
    let mut bad_c_prime = c_prime.clone();
    bad_c_prime[0] += RistrettoPoint::random(&mut OsRng);
    let bad_ok = proof.verify(
        &pp, &scalar_pp, &c, &bad_c_prime, x, y, z, link_challenge, gate_batch_challenge, &gate_round_challenges,
        challenge, combination_challenge, &ipa_challenges,
    );
    println!("Alipay+ cek ulang dengan C'_1 yang sudah dikorup...");
    println!("=> valid1 AND valid2 = {bad_ok}");
    println!("=> Hasil: {}", if bad_ok { "SHUFFLE DITERIMA (BUG!)" } else { "DITOLAK (benar)" });
}

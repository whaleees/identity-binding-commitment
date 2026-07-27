//! End-to-end demo of the whole system, both round shapes described in
//! the brief's "Alur satu ronde" (`papers/brief/context.md` §0):
//!
//!   Alur A (tanpa verified-expiry): Stage 1 -> Stage 3 -> Stage 4
//!   Alur B (dengan verified-expiry): Stage 1 -> Stage 2 -> Stage 3 -> Stage 4
//!
//! Unlike the individual per-stage demos (`shuffle_argument_pure_demo`,
//! `oblivious_update_expiry_demo`, `sum_verification_demo`,
//! `persephone_demo`), which each fabricate their own standalone data,
//! this one THREADS real output from one stage into the next stage's
//! input, and times every individual prover/verifier operation and
//! challenge along the way — pseudocode-style step labels, same
//! convention as every other demo in this crate.
//!
//! ## Entity model: ONE user, N of their OWN transactions
//! Every entry in this demo (`N` accounts/slots) belongs to a SINGLE
//! user (labeled "Carol" below) — this is that one user's own
//! sliding-window transaction history, not N different people. Stage 1
//! hides WHICH of Carol's own transactions is at which position; Stage
//! 2 hides WHICH of Carol's own transactions gets zeroed. No proof in
//! this pipeline ever mixes another user's commitments in — see
//! `oblivious_update_expiry_demo`'s own module doc comment for the same
//! point made about `ExpiryUpdateArgument` in isolation.
//!
//! ## Cross-domain bridging note (read before treating this as a full audit)
//! Stage 1/2 commit values under [`VectorCommitParams`] generators (the
//! shuffle grid); Stage 3/4 sum and range-check under
//! [`ScalarCommitParams`] generators. The ONE transaction touched by
//! Stage 2 this round gets a real cryptographic bridge for free
//! (`ExpiryUpdateArgument`'s `switch_proof` + revealed `r_new_balance`,
//! proving its post-expiry ScalarCommitParams commitment opens to
//! EXACTLY 0, tied to the hidden VectorCommitParams entry). The other
//! `N-1` transactions, whose values did NOT change this round, are
//! carried forward using their own ALREADY-VERIFIED ScalarCommitParams
//! commitments from a previous round (never re-opened) — sound (an
//! unchanged commitment needs no new proof) but this demo builds that
//! "previous round" state by simple fiat (both commitments built from
//! the same known plaintext at setup), since re-deriving genuine
//! prior-round history is out of scope for a single-round demo. A
//! general N-transaction cross-domain audit trail is not yet built —
//! noted honestly here rather than glossed over, same convention as
//! this crate's "Yang sengaja TIDAK diklaim" doc sections.
//!
//! Run with the default N=5 transactions, 1 expired in Alur B:
//!   cargo run --release --example full_pipeline_demo
//!
//! Run with an explicit transaction count and/or expiry count:
//!   cargo run --release --example full_pipeline_demo -- --n=1000
//!   cargo run --release --example full_pipeline_demo -- --n=100 --expire=5
//!
//! ## Expiring MORE than one transaction (`--expire=K`)
//! `ExpiryUpdateArgument` itself only ever zeroes ONE transaction per
//! proof — that's a documented limitation ("Belum dikerjakan" /
//! "hanya 1 slot per proof" in `context.md`/`oblivious-update-implementation-notes.md`),
//! not something this demo works around with new cryptography. `K`
//! expired transactions means `K` SEPARATE, independent proofs, each
//! run against the SAME Stage-1-shuffled baseline `c_prime_b` with its
//! OWN fresh secret permutation — nothing stops a verifier from
//! checking several independent "one hidden transaction expired"
//! proofs against one baseline; each still only reveals "one of N
//! transactions is now proven-zero", never which one, and never
//! anything about the other proofs run alongside it (there is no
//! shared secret state between the K proofs). If fewer than `K`
//! transactions in the synthetic data are actually eligible (age >=
//! 12), the run caps at however many are available and says so.
//!
//! **Cost warning**: Stage 1 (`ShuffleArgumentPure`) runs TWICE (once
//! per alur) at `O(N)` prove cost; each of the `K` `ExpiryUpdateArgument`
//! rounds internally uses the ad-hoc `ProductArgument` (also `O(N)`
//! prove) for its permutation-binding half — so Alur B's total cost is
//! roughly `K` times a single-expiry round. At N=10000 a single round
//! already takes on the order of a minute; scale `K` accordingly and
//! expect to run large `--n`/`--expire` combinations in the background.
//! N=10/100/1000 all stay well under a few seconds per round.

use std::time::Instant;

use identity_binding_commitment::RistrettoPoint;
use identity_binding_commitment::Scalar;
use identity_binding_commitment::oblivious_update::expiry_update_argument::{EXPIRY_THRESHOLD_MONTHS, ExpiryUpdateArgument};
use identity_binding_commitment::range_check::persephone::chain_argument::{BoundUpdate, ChainInit, VerifyRangesStep};
use identity_binding_commitment::range_check::persephone::commitment_refresh::CommitmentRefreshParams;
use identity_binding_commitment::range_check::persephone::mult_nnp_gate::MultNnpParams;
use identity_binding_commitment::shuffle::bayer_groth::product_argument::gate_round_count;
use identity_binding_commitment::shuffle::bayer_groth::scalar_commitment::{ScalarCommitParams, ScalarCommitment, commit_scalar};
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument::choose_grid;
use identity_binding_commitment::shuffle::bayer_groth::shuffle_argument_pure::ShuffleArgumentPure;
use identity_binding_commitment::sum_verification::{sum_commitments, sum_witness};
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

fn report(total: &mut f64, label: &str, dt: f64) {
    *total += dt;
    println!("    {:<70} {}", label, human_duration(dt));
}

fn rand_scalar() -> Scalar {
    Scalar::random(&mut OsRng)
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

fn build_commitments(pp: &VectorCommitParams, values: &[u64]) -> (Vec<RistrettoPoint>, Vec<Scalar>) {
    let randomness: Vec<Scalar> = values.iter().map(|_| rand_scalar()).collect();
    let c: Vec<RistrettoPoint> =
        values.iter().zip(randomness.iter()).map(|(&v, &r)| pp.g[0] * Scalar::from(v) + pp.h * r).collect();
    (c, randomness)
}

/// Stage 1: shuffle the whole VectorCommitParams-domain value ledger.
/// Returns (c_prime, permuted_values, permuted_randomness, permutation).
fn stage1_shuffle(
    total: &mut f64,
    pp_row: &VectorCommitParams,
    scalar_pp: &ScalarCommitParams,
    n: usize,
    c: &[RistrettoPoint],
    values: &[u64],
    value_randomness: &[Scalar],
) -> (Vec<RistrettoPoint>, Vec<u64>, Vec<Scalar>, Vec<usize>) {
    let permutation = random_permutation(n);
    let (m, _) = choose_grid(n);
    let r_a_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let s_b_rows: Vec<Scalar> = (0..m).map(|_| rand_scalar()).collect();
    let (x, y, z) = (rand_scalar(), rand_scalar(), rand_scalar());
    let fold_challenge = rand_scalar();
    let bilinear_challenge = rand_scalar();
    let zero_challenge = rand_scalar();
    let single_challenge = rand_scalar();
    let challenge = rand_scalar();

    let rho: Vec<Scalar> = (0..n).map(|_| rand_scalar()).collect();
    let c_prime: Vec<RistrettoPoint> = (0..n).map(|i| c[permutation[i]] + pp_row.h * rho[i]).collect();
    let x_powers = identity_binding_commitment::scalar_ops::powers_of(x, n + 1);
    let b: Vec<Scalar> = permutation.iter().map(|&pi| x_powers[pi + 1]).collect();
    let rho_prime: Scalar = -rho.iter().zip(b.iter()).map(|(ri, bi)| ri * bi).sum::<Scalar>();

    let t0 = Instant::now();
    let proof = ShuffleArgumentPure::prove(
        pp_row, scalar_pp, &permutation, &r_a_rows, &s_b_rows, c, &c_prime, rho_prime, x, y, z, fold_challenge,
        bilinear_challenge, zero_challenge, single_challenge, challenge,
    );
    report(total, "[Stage 1] Prover: ShuffleArgument.Prove (acak seluruh ledger nilai)", t0.elapsed().as_secs_f64());
    println!("      -> kirim c_prime ({n} commitment teracak, {}) + proof ({})", human_bytes(n * 32), human_bytes(proof.size_bytes()));

    let t0 = Instant::now();
    let ok = proof.verify(pp_row, scalar_pp, c, &c_prime, x, y, z, fold_challenge, bilinear_challenge, zero_challenge, single_challenge, challenge);
    report(total, "[Stage 1] Verifier: ShuffleArgument.Verify", t0.elapsed().as_secs_f64());
    assert!(ok, "Stage 1 shuffle must verify");

    let permuted_values: Vec<u64> = permutation.iter().map(|&pi| values[pi]).collect();
    let permuted_randomness: Vec<Scalar> = permutation
        .iter()
        .zip(rho.iter())
        .map(|(&pi, &rho_i)| value_randomness[pi] + rho_i)
        .collect();

    (c_prime, permuted_values, permuted_randomness, permutation)
}

/// N transaction labels "Tx#1".."Tx#N".
fn make_tx_labels(n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("Tx#{i}")).collect()
}

/// N synthetic transaction values. Kept to a fixed TOTAL budget
/// regardless of N (so the sum always stays well under
/// `MultNnpParams::demo_scale()`'s `value_bound` (2^20), which both
/// `threshold` and every intermediate Persephone bound must fit
/// within) — per-transaction value shrinks as N grows, same trade-off
/// `persephone_compare.rs`'s `scenario()` makes.
fn make_tx_values(n: usize) -> Vec<u64> {
    const TOTAL_BUDGET: u64 = 500_000;
    let per_tx = (TOTAL_BUDGET / n as u64).max(1);
    (0..n).map(|i| per_tx + (i as u64 % 7) * (per_tx / 20).max(1)).collect() // mild spread, not perfectly uniform
}

/// N synthetic transaction ages (months in window). Index 0 is always
/// forced to an eligible age (15) so there's always at least one
/// expiry-eligible transaction regardless of N; the rest cycle through
/// 1..24 months for a realistic eligible/not-eligible mix.
fn make_tx_ages(n: usize) -> Vec<u64> {
    (0..n).map(|i| if i == 0 { 15 } else { ((i * 7) % 24) as u64 + 1 }).collect()
}

fn main() {
    println!("=== Full Pipeline Demo: Stage 1 -> (Stage 2) -> Stage 3 -> Stage 4 ===\n");

    let mut n = 5usize;
    let mut expire_count = 1usize;
    for arg in std::env::args().skip(1) {
        if let Some(rest) = arg.strip_prefix("--n=") {
            n = rest.parse().unwrap_or_else(|_| panic!("invalid --n value: {rest}"));
        } else if let Some(rest) = arg.strip_prefix("--expire=") {
            expire_count = rest.parse().unwrap_or_else(|_| panic!("invalid --expire value: {rest}"));
        }
    }
    assert!(n >= 1, "--n must be at least 1");
    assert!(expire_count >= 1, "--expire must be at least 1");
    if n >= 5000 {
        eprintln!(
            "WARNING: N={n} — Stage 1 (ShuffleArgumentPure) runs TWICE and Stage 2's ad-hoc ProductArgument is \
             O(N); this may take on the order of a minute. Proceeding since you asked for it."
        );
    }

    let user = "Carol";
    let tx_labels = make_tx_labels(n);
    let tx_values = make_tx_values(n);
    let tx_age_months = make_tx_ages(n);
    let threshold = 700_000u64; // sliding-window compliance limit, Stage 4 (tx_values sum stays under this by construction)

    let (_, row_n) = choose_grid(n);
    let pp_row = VectorCommitParams::setup(row_n);
    let scalar_pp = ScalarCommitParams::setup();
    let mult_params = MultNnpParams::demo_scale();
    let refresh_params = CommitmentRefreshParams::demo_scale();

    println!("[Prasyarat] {n} transaksi milik SATU user (\"{user}\"), threshold sliding-window Stage 4 = {threshold}:");
    if n <= 20 {
        for ((label, val), age) in tx_labels.iter().zip(tx_values.iter()).zip(tx_age_months.iter()) {
            println!("  {label}: nilai = {val}, usia = {age} bulan sejak masuk window");
        }
    } else {
        let eligible_count = tx_age_months.iter().filter(|&&a| a >= EXPIRY_THRESHOLD_MONTHS).count();
        println!(
            "  (N={n} terlalu banyak untuk dicetak satu per satu; {eligible_count}/{n} transaksi eligible untuk expiry)"
        );
    }
    println!("  Total nilai transaksi {user} saat ini (untuk konteks) = {}\n", tx_values.iter().sum::<u64>());

    let (c0, value_randomness0) = build_commitments(&pp_row, &tx_values);
    let (c_age0, age_randomness0) = build_commitments(&pp_row, &tx_age_months);
    // Stage 3/4-domain commitments, carried forward round-to-round;
    // built here from the same known plaintext (see module doc comment).
    let scalar_randomness0: Vec<Scalar> = tx_values.iter().map(|_| rand_scalar()).collect();
    let c_scalar0: Vec<ScalarCommitment> =
        tx_values.iter().zip(scalar_randomness0.iter()).map(|(&v, &r)| commit_scalar(&scalar_pp, Scalar::from(v), r)).collect();

    // =========================== ALUR A ===========================
    println!("############################################");
    println!("# ALUR A (tanpa verified-expiry): 1 -> 3 -> 4 #");
    println!("############################################\n");
    let mut total_a = 0.0;

    println!("--- Stage 1: Verifiable Shuffle ---");
    let (_c_prime_a, _permuted_values_a, _permuted_randomness_a, _perm_a) =
        stage1_shuffle(&mut total_a, &pp_row, &scalar_pp, n, &c0, &tx_values, &value_randomness0);
    println!("      (Stage 1 shuffle hanya menyembunyikan URUTAN; Stage 3 menjumlahkan tanpa peduli urutan,\n       jadi commitment scalar-domain untuk Stage 3/4 tetap yang lama, tak berubah.)\n");

    println!("--- Stage 3: Sum Verification ---");
    let t0 = Instant::now();
    let (s_t_a, r_sum_a) = sum_witness(&tx_values, &scalar_randomness0);
    report(&mut total_a, "[Stage 3] Prover: sum_witness(values, randomness) -> (S^T, r_sum)", t0.elapsed().as_secs_f64());

    let t0 = Instant::now();
    let c_s_t_a = sum_commitments(&c_scalar0);
    report(&mut total_a, "[Stage 3] Verifier: sum_commitments(c_scalar) -> c_S^T  (independen)", t0.elapsed().as_secs_f64());
    println!("      S^T = {s_t_a}\n");

    println!("--- Stage 4: Threshold Check (Persephone: ChainInit + VerifyRangesStep) ---");
    let t0 = Instant::now();
    let (init_a, state_a) = ChainInit::prove(&scalar_pp, &mult_params, threshold, 0, 5, threshold, 6, 71, 73);
    report(&mut total_a, "[Stage 4] Prover: ChainInit.Prove ([l,u]=[0,threshold], sekali)", t0.elapsed().as_secs_f64());

    let t0 = Instant::now();
    let (verifier_c_l_a, verifier_c_u_a) =
        init_a.verify(&scalar_pp, &mult_params, threshold, 71, 73).expect("ChainInit must verify");
    report(&mut total_a, "[Stage 4] Verifier: ChainInit.Verify", t0.elapsed().as_secs_f64());
    println!("      -> proof ChainInit ({})", human_bytes(init_a.size_bytes()));

    let new_l_a = BoundUpdate { value: state_a.l, derived_randomness: state_a.r_l, derived_commitment: state_a.c_l };
    let new_u_a = BoundUpdate { value: state_a.u, derived_randomness: state_a.r_u, derived_commitment: state_a.c_u };
    let t0 = Instant::now();
    let (step_a, _next_a) = VerifyRangesStep::prove(
        &scalar_pp, &mult_params, &refresh_params, &state_a, s_t_a, r_sum_a, &new_l_a, &new_u_a, 100, 200, 300,
    );
    report(&mut total_a, "[Stage 4] Prover: VerifyRangesStep.Prove (0<=S^T<=threshold?, x_t=S^T)", t0.elapsed().as_secs_f64());
    println!("      -> proof VerifyRangesStep ({})", human_bytes(step_a.size_bytes()));

    let t0 = Instant::now();
    let tied_a = step_a.c_xt == c_s_t_a;
    report(&mut total_a, "[Stage 4] Verifier: cek step.c_xt == c_S^T (mengikat ke transaksi ASLI)", t0.elapsed().as_secs_f64());

    let t0 = Instant::now();
    let step_ok_a = step_a.verify(
        &scalar_pp, &mult_params, &verifier_c_l_a, &verifier_c_u_a, &new_l_a.derived_commitment,
        &new_u_a.derived_commitment, 100, 200, 300,
    );
    report(&mut total_a, "[Stage 4] Verifier: VerifyRangesStep.Verify", t0.elapsed().as_secs_f64());
    let ok_a = tied_a && step_ok_a;
    println!("\n  => S^T={s_t_a} dalam [0,{threshold}], terikat ke data asli = {tied_a}, valid = {step_ok_a} => {}", if ok_a { "DITERIMA" } else { "DITOLAK" });
    println!("  Total waktu Alur A (semua prove+verify+challenge di atas): {}\n", human_duration(total_a));

    // =========================== ALUR B ===========================
    println!("###################################################");
    println!("# ALUR B (dengan verified-expiry): 1 -> 2 -> 3 -> 4 #");
    println!("###################################################\n");
    let mut total_b = 0.0;

    println!("--- Stage 1: Verifiable Shuffle ---");
    let (c_prime_b, permuted_values_b, permuted_randomness_b, perm1) =
        stage1_shuffle(&mut total_b, &pp_row, &scalar_pp, n, &c0, &tx_values, &value_randomness0);

    // ExpiryUpdateArgument ties the value array and age array together
    // via ONE shared permutation, so both arrays must already be index-
    // aligned to the SAME transaction before it runs. Stage 1 only
    // shuffled the value ledger — reindex ages/c_age by the same perm1
    // (no new proof needed: this is PayPay's own bookkeeping over data
    // it already knows the opening of, not a new privacy claim).
    let ages_s1: Vec<u64> = perm1.iter().map(|&pi| tx_age_months[pi]).collect();
    let age_randomness_s1: Vec<Scalar> = perm1.iter().map(|&pi| age_randomness0[pi]).collect();
    let c_age_s1: Vec<RistrettoPoint> = perm1.iter().map(|&pi| c_age0[pi]).collect();

    // K separate expiries = K separate proofs against the SAME
    // Stage-1-shuffled baseline (see module doc comment "Expiring MORE
    // than one transaction"), each with its own fresh secret
    // permutation. Eligible targets: positions (in perm1's order) whose
    // age qualifies; cap to however many actually exist.
    let eligible_positions: Vec<usize> =
        (0..n).filter(|&pos| ages_s1[pos] >= EXPIRY_THRESHOLD_MONTHS).collect();
    let actual_expire_count = expire_count.min(eligible_positions.len());
    if actual_expire_count < expire_count {
        eprintln!(
            "PERINGATAN: diminta --expire={expire_count}, tapi cuma {} transaksi eligible (usia >= {EXPIRY_THRESHOLD_MONTHS} bulan) dari {n} -- dibatasi ke {actual_expire_count}.",
            eligible_positions.len()
        );
    }
    let targets = &eligible_positions[..actual_expire_count];

    println!("--- Stage 2: Verified Expiry Update (ExpiryUpdateArgument x{actual_expire_count}) ---");
    let mut expired_originals: Vec<usize> = Vec::with_capacity(actual_expire_count);
    let mut expired_r_new_balance: Vec<Scalar> = Vec::with_capacity(actual_expire_count);
    let mut expired_c_new_balance: Vec<ScalarCommitment> = Vec::with_capacity(actual_expire_count);

    for (round, &target_pos) in targets.iter().enumerate() {
        let target_original = perm1[target_pos];
        let target_label = &tx_labels[target_original];
        println!(
            "  Ronde {}/{actual_expire_count}: expire \"{target_label}\" milik {user} (usia {} bulan >= {EXPIRY_THRESHOLD_MONTHS}) -- posisi tersembunyi dari Alipay+.",
            round + 1,
            tx_age_months[target_original]
        );

        let (m2, row_n2) = choose_grid(n);
        let r_a_rows2: Vec<Scalar> = (0..m2).map(|_| rand_scalar()).collect();
        let s_b_rows2: Vec<Scalar> = (0..m2).map(|_| rand_scalar()).collect();
        let (x2, y2, z2) = (rand_scalar(), rand_scalar(), rand_scalar());
        let link_challenge = rand_scalar();
        let gate_batch_challenge = rand_scalar();
        let gate_round_challenges: Vec<Scalar> = (0..gate_round_count(m2 * row_n2)).map(|_| rand_scalar()).collect();
        let challenge2 = rand_scalar();
        let switch_challenge = rand_scalar();
        let age_switch_challenge = rand_scalar();
        let age_challenge = 42u64 + round as u64;

        let mut permutation2: Vec<usize> = (0..n).filter(|&i| i != target_pos).collect();
        let mut rng = OsRng;
        for i in (1..permutation2.len()).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            permutation2.swap(i, j);
        }
        permutation2.push(target_pos);

        let t0 = Instant::now();
        let (expiry_proof, c_prime_final, c_age_prime) = ExpiryUpdateArgument::prove(
            &pp_row, &scalar_pp, &mult_params, &permutation2, &permuted_values_b, &permuted_randomness_b, &ages_s1,
            &age_randomness_s1, &r_a_rows2, &s_b_rows2, &c_prime_b, &c_age_s1, x2, y2, z2, link_challenge,
            gate_batch_challenge, &gate_round_challenges, challenge2, switch_challenge, age_switch_challenge,
            age_challenge,
        );
        report(&mut total_b, &format!("    [Stage 2] Prover: ExpiryUpdateArgument.Prove (ronde {})", round + 1), t0.elapsed().as_secs_f64());

        let t0 = Instant::now();
        let ok2 = expiry_proof.verify(
            &pp_row, &scalar_pp, &mult_params, &c_prime_b, &c_prime_final, &c_age_s1, &c_age_prime, x2, y2, z2,
            link_challenge, gate_batch_challenge, &gate_round_challenges, challenge2, switch_challenge,
            age_switch_challenge, age_challenge,
        );
        report(&mut total_b, &format!("    [Stage 2] Verifier: ExpiryUpdateArgument.Verify (ronde {})", round + 1), t0.elapsed().as_secs_f64());
        assert!(ok2, "Stage 2 expiry round {} must verify", round + 1);

        expired_originals.push(target_original);
        expired_r_new_balance.push(expiry_proof.r_new_balance);
        expired_c_new_balance.push(expiry_proof.c_new_balance);
    }
    println!("      ({actual_expire_count} proof independen, tiap satu cuma membuktikan SATU transaksi ter-zero -- tidak ada state yang dibagi antar ronde)\n");

    let expired_labels: Vec<&str> = expired_originals.iter().map(|&o| tx_labels[o].as_str()).collect();
    println!("--- Stage 3: Sum Verification ({} sudah 0 di c_scalar) ---", expired_labels.join(", "));
    let mut values_b = tx_values.to_vec();
    let mut randomness_b = scalar_randomness0.clone();
    let mut c_scalar_b = c_scalar0.clone();
    for ((&orig, &r), &c) in expired_originals.iter().zip(expired_r_new_balance.iter()).zip(expired_c_new_balance.iter()) {
        values_b[orig] = 0;
        randomness_b[orig] = r;
        c_scalar_b[orig] = c;
    }

    let t0 = Instant::now();
    let (s_t_b, r_sum_b) = sum_witness(&values_b, &randomness_b);
    report(&mut total_b, "[Stage 3] Prover: sum_witness(values, randomness) -> (S^T, r_sum)", t0.elapsed().as_secs_f64());
    let _ = r_sum_b;

    let t0 = Instant::now();
    let c_s_t_b = sum_commitments(&c_scalar_b);
    report(&mut total_b, "[Stage 3] Verifier: sum_commitments(c_scalar) -> c_S^T", t0.elapsed().as_secs_f64());
    println!("      S^T = {s_t_b} (turun dari {} setelah {} di-expire)\n", tx_values.iter().sum::<u64>(), expired_labels.join(", "));

    println!("--- Stage 4: Threshold Check (Persephone: ChainInit + VerifyRangesStep) ---");
    let t0 = Instant::now();
    let (init_b, state_b) = ChainInit::prove(&scalar_pp, &mult_params, threshold, 0, 5, threshold, 6, 81, 83);
    report(&mut total_b, "[Stage 4] Prover: ChainInit.Prove ([l,u]=[0,threshold], sekali)", t0.elapsed().as_secs_f64());

    let t0 = Instant::now();
    let (verifier_c_l_b, verifier_c_u_b) =
        init_b.verify(&scalar_pp, &mult_params, threshold, 81, 83).expect("ChainInit must verify");
    report(&mut total_b, "[Stage 4] Verifier: ChainInit.Verify", t0.elapsed().as_secs_f64());
    println!("      -> proof ChainInit ({})", human_bytes(init_b.size_bytes()));

    let new_l_b = BoundUpdate { value: state_b.l, derived_randomness: state_b.r_l, derived_commitment: state_b.c_l };
    let new_u_b = BoundUpdate { value: state_b.u, derived_randomness: state_b.r_u, derived_commitment: state_b.c_u };
    let t0 = Instant::now();
    let (step_b, _next_b) = VerifyRangesStep::prove(
        &scalar_pp, &mult_params, &refresh_params, &state_b, s_t_b, r_sum_b, &new_l_b, &new_u_b, 100, 200, 300,
    );
    report(&mut total_b, "[Stage 4] Prover: VerifyRangesStep.Prove (0<=S^T<=threshold?, x_t=S^T)", t0.elapsed().as_secs_f64());
    println!("      -> proof VerifyRangesStep ({})", human_bytes(step_b.size_bytes()));

    let t0 = Instant::now();
    let tied_b = step_b.c_xt == c_s_t_b;
    report(&mut total_b, "[Stage 4] Verifier: cek step.c_xt == c_S^T (mengikat ke transaksi ASLI)", t0.elapsed().as_secs_f64());

    let t0 = Instant::now();
    let step_ok_b = step_b.verify(
        &scalar_pp, &mult_params, &verifier_c_l_b, &verifier_c_u_b, &new_l_b.derived_commitment,
        &new_u_b.derived_commitment, 100, 200, 300,
    );
    report(&mut total_b, "[Stage 4] Verifier: VerifyRangesStep.Verify", t0.elapsed().as_secs_f64());
    let ok_b = tied_b && step_ok_b;
    println!("\n  => S^T={s_t_b} dalam [0,{threshold}], terikat ke data asli = {tied_b}, valid = {step_ok_b} => {}", if ok_b { "DITERIMA" } else { "DITOLAK" });
    println!("  Total waktu Alur B (semua prove+verify+challenge di atas): {}\n", human_duration(total_b));

    println!("=== Ringkasan ===");
    println!("  Alur A (1->3->4):    {}", human_duration(total_a));
    println!("  Alur B (1->2->3->4): {}  (selisih Stage 2: {})", human_duration(total_b), human_duration(total_b - total_a));
}

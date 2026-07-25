use std::fs;
use std::time::Instant;

use identity_binding_commitment::{
    Commitment, IdEqProof, PublicParams, Scalar, Transcript, VVerProof, commit, hash_identity,
    random_blinding, value_to_scalar,
};
use rust_xlsxwriter::{Color, Format, FormatAlign, FormatBorder, Workbook, Worksheet, XlsxError};

/// Shared reader for Criterion's saved results (also used by benches/ibc.rs),
/// so the Benchmark tab and sheet can be filled without a handoff file.
#[path = "../benches/support/bench_data.rs"]
mod bench_data;

// ---------------------------------------------------------------- data model

const COUNTRIES: [&str; 6] = ["JP", "ID", "SG", "TH", "MY", "PH"];

/// One synthetic transaction, mirroring the Scope Paper's "Input simulasi".
struct Tx {
    user: usize,
    #[allow(dead_code)]
    issuer: &'static str,
    #[allow(dead_code)]
    merchant: &'static str,
    #[allow(dead_code)]
    timestamp: u64,
    amount: u64,
    id: Scalar, // hash_identity(user)
    v: Scalar,  // value_to_scalar(amount)
    r: Scalar,  // blinding (OS RNG)
    c: Commitment,
}

/// Deterministic xorshift64* PRNG — reproducible synthetic data.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }

    /// Uniform-enough integer in `[0, n)` for simulation purposes.
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn fresh_transcript() -> Transcript {
    Transcript::new(b"skenario-uji")
}

/// Generate the synthetic dataset (users × transactions).
fn generate(pp: &PublicParams, rng: &mut Rng, n_users: usize, tx_per_user: usize) -> Vec<Tx> {
    let mut txs = Vec::with_capacity(n_users * tx_per_user);
    let base_ts = 1_753_000_000u64; // fixed synthetic epoch
    for user in 0..n_users {
        let issuer = COUNTRIES[rng.below(COUNTRIES.len() as u64) as usize];
        let id = hash_identity(format!("user_{user}").as_bytes());
        for t in 0..tx_per_user {
            let merchant = COUNTRIES[rng.below(COUNTRIES.len() as u64) as usize];
            let amount = 1 + rng.below(10_000);
            let v = value_to_scalar(amount);
            let r = random_blinding();
            let c = commit(pp, id, v, r);
            txs.push(Tx {
                user,
                issuer,
                merchant,
                timestamp: base_ts + (user * tx_per_user + t) as u64 * 60,
                amount,
                id,
                v,
                r,
                c,
            });
        }
    }
    txs
}

// ---------------------------------------------------------------- reporting

struct SummaryRow {
    scenario: &'static str,
    metric: String,
    value: String,
    target: String,
    pass: bool,
}

struct Report {
    rows: Vec<SummaryRow>,
    timings: Vec<(&'static str, &'static str, usize, u128)>, // scenario, op, iter, micros
}

impl Report {
    fn add(
        &mut self,
        scenario: &'static str,
        metric: &str,
        value: String,
        target: &str,
        pass: bool,
    ) {
        self.rows.push(SummaryRow {
            scenario,
            metric: metric.to_string(),
            value,
            target: target.to_string(),
            pass,
        });
    }

    fn time(&mut self, scenario: &'static str, op: &'static str, iter: usize, micros: u128) {
        self.timings.push((scenario, op, iter, micros));
    }
}

/// Mean and p95 (in ms) of a set of microsecond samples.
fn stats_ms(samples: &[u128]) -> (f64, f64) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let mean = sorted.iter().sum::<u128>() as f64 / sorted.len() as f64 / 1000.0;
    let p95_idx = ((sorted.len() as f64 * 0.95) as usize).min(sorted.len() - 1);
    let p95 = sorted[p95_idx] as f64 / 1000.0;
    (mean, p95)
}

// ---------------------------------------------------------------- scenarios

/// S1 — Single transaction verification (Π.VVer).
fn scenario_1(pp: &PublicParams, txs: &[Tx], report: &mut Report) {
    println!(
        "\n[S1] Single transaction verification (Π.VVer) — {} tx",
        txs.len()
    );

    let (mut commit_us, mut prove_us, mut verify_us) = (vec![], vec![], vec![]);
    let mut true_accept = 0usize;

    // Honest runs: correct public value must verify.
    for (i, tx) in txs.iter().enumerate() {
        let t0 = Instant::now();
        let c = commit(pp, tx.id, tx.v, tx.r);
        commit_us.push(t0.elapsed().as_micros());
        assert_eq!(c, tx.c);

        let t0 = Instant::now();
        let proof = VVerProof::prove(pp, &tx.c, tx.v, tx.id, tx.r, &mut fresh_transcript());
        prove_us.push(t0.elapsed().as_micros());

        let t0 = Instant::now();
        let ok = proof.verify(pp, &tx.c, tx.v, &mut fresh_transcript());
        verify_us.push(t0.elapsed().as_micros());
        if ok {
            true_accept += 1;
        }
        report.time("S1", "commit", i, commit_us[i]);
        report.time("S1", "vver_prove", i, prove_us[i]);
        report.time("S1", "vver_verify", i, verify_us[i]);
    }

    // Dishonest runs: wrong claimed value must be rejected.
    let mut false_accept = 0usize;
    for tx in txs {
        let wrong = value_to_scalar(tx.amount + 1);
        let proof = VVerProof::prove(pp, &tx.c, wrong, tx.id, tx.r, &mut fresh_transcript());
        if proof.verify(pp, &tx.c, wrong, &mut fresh_transcript()) {
            false_accept += 1;
        }
    }

    let n = txs.len();
    let ta_rate = 100.0 * true_accept as f64 / n as f64;
    let fa_rate = 100.0 * false_accept as f64 / n as f64;
    let (c_mean, c_p95) = stats_ms(&commit_us);
    let (p_mean, _) = stats_ms(&prove_us);
    let (v_mean, v_p95) = stats_ms(&verify_us);

    report.add(
        "S1",
        "value true-accept rate",
        format!("{ta_rate:.3}% ({true_accept}/{n})"),
        "> 99.9%",
        ta_rate > 99.9,
    );
    report.add(
        "S1",
        "value false-accept rate",
        format!("{fa_rate:.3}% ({false_accept}/{n})"),
        "≈ 0",
        false_accept == 0,
    );
    report.add(
        "S1",
        "false-reject rate",
        format!("{:.3}%", 100.0 - ta_rate),
        "0",
        true_accept == n,
    );
    report.add(
        "S1",
        "commit time (mean)",
        format!("{c_mean:.3} ms (p95 {c_p95:.3})"),
        "< 10 ms",
        c_p95 < 10.0,
    );
    report.add(
        "S1",
        "Π.VVer prove time (mean)",
        format!("{p_mean:.3} ms"),
        "< 10 ms",
        p_mean < 10.0,
    );
    report.add(
        "S1",
        "Π.VVer verify time (mean)",
        format!("{v_mean:.3} ms (p95 {v_p95:.3})"),
        "< 20 ms",
        v_p95 < 20.0,
    );
}

/// S2 — Multi-transaction identity linking (Π.IDEq).
fn scenario_2(pp: &PublicParams, txs: &[Tx], rng: &mut Rng, pairs: usize, report: &mut Report) {
    println!(
        "[S2] Multi-transaction identity linking (Π.IDEq) — {pairs} same + {pairs} different pairs"
    );

    let by_user = group_by_user(txs);
    let n_users = by_user.len();

    let (mut prove_us, mut verify_us) = (vec![], vec![]);

    // Same-user pairs: proof must accept (decision: "same").
    let mut true_accept = 0usize;
    for i in 0..pairs {
        let u = rng.below(n_users as u64) as usize;
        let us = &by_user[u];
        let (a, b) = distinct_pair(rng, us.len());
        let (t0x, t1x) = (&txs[us[a]], &txs[us[b]]);

        let t0 = Instant::now();
        let proof = IdEqProof::prove(
            pp,
            &t0x.c,
            &t1x.c,
            (t0x.v, t0x.r),
            (t1x.v, t1x.r),
            &mut fresh_transcript(),
        );
        prove_us.push(t0.elapsed().as_micros());
        let t0 = Instant::now();
        let ok = proof.verify(pp, &t0x.c, &t1x.c, &mut fresh_transcript());
        verify_us.push(t0.elapsed().as_micros());
        if ok {
            true_accept += 1;
        }
        report.time("S2", "ideq_prove", i, prove_us[i]);
        report.time("S2", "ideq_verify", i, verify_us[i]);
    }

    // Different-user pairs: honest prover, real witnesses — must still reject.
    let mut false_accept = 0usize;
    for _ in 0..pairs {
        let (u0, u1) = distinct_pair(rng, n_users);
        let t0x = &txs[by_user[u0][rng.below(by_user[u0].len() as u64) as usize]];
        let t1x = &txs[by_user[u1][rng.below(by_user[u1].len() as u64) as usize]];
        let proof = IdEqProof::prove(
            pp,
            &t0x.c,
            &t1x.c,
            (t0x.v, t0x.r),
            (t1x.v, t1x.r),
            &mut fresh_transcript(),
        );
        if proof.verify(pp, &t0x.c, &t1x.c, &mut fresh_transcript()) {
            false_accept += 1;
        }
    }

    let ta_rate = 100.0 * true_accept as f64 / pairs as f64;
    let fa_rate = 100.0 * false_accept as f64 / pairs as f64;
    let (p_mean, _) = stats_ms(&prove_us);
    let (v_mean, v_p95) = stats_ms(&verify_us);

    report.add(
        "S2",
        "IDEq true-accept rate",
        format!("{ta_rate:.3}% ({true_accept}/{pairs})"),
        "> 99.9%",
        ta_rate > 99.9,
    );
    report.add(
        "S2",
        "IDEq false-accept rate",
        format!("{fa_rate:.3}% ({false_accept}/{pairs})"),
        "≈ 0",
        false_accept == 0,
    );
    report.add(
        "S2",
        "Π.IDEq prove time (mean)",
        format!("{p_mean:.3} ms"),
        "< 10 ms",
        p_mean < 10.0,
    );
    report.add(
        "S2",
        "Π.IDEq verify time (mean)",
        format!("{v_mean:.3} ms (p95 {v_p95:.3})"),
        "< 20 ms",
        v_p95 < 20.0,
    );
}

/// S3 — Cross-border same-user linkage: chain n commitments with n−1 proofs.
fn scenario_3(pp: &PublicParams, report: &mut Report) {
    let sizes = [10usize, 50, 200];
    println!("[S3] Cross-border same-user linkage — chain sizes {sizes:?}");

    let id = hash_identity(b"tourist_jp_007"); // JP tourist, merchants abroad
    let mut per_link_ms = Vec::new();

    for (si, &n) in sizes.iter().enumerate() {
        // One user, n transactions across foreign merchants.
        let chain: Vec<(Scalar, Scalar, Commitment)> = (0..n)
            .map(|i| {
                let v = value_to_scalar(100 + i as u64 * 7);
                let r = random_blinding();
                (v, r, commit(pp, id, v, r))
            })
            .collect();

        let t0 = Instant::now();
        let mut linked = 0usize;
        for w in chain.windows(2) {
            let (v0, r0, c0) = &w[0];
            let (v1, r1, c1) = &w[1];
            let proof =
                IdEqProof::prove(pp, c0, c1, (*v0, *r0), (*v1, *r1), &mut fresh_transcript());
            if proof.verify(pp, c0, c1, &mut fresh_transcript()) {
                linked += 1;
            }
        }
        let total_ms = t0.elapsed().as_micros() as f64 / 1000.0;
        let per_link = total_ms / (n - 1) as f64;
        per_link_ms.push(per_link);
        report.time("S3", "chain_total", si, (total_ms * 1000.0) as u128);

        let rate = 100.0 * linked as f64 / (n - 1) as f64;
        report.add(
            "S3",
            &format!("linkage success (n={n})"),
            format!("{rate:.1}% ({linked}/{})", n - 1),
            "> 99.5%",
            rate > 99.5,
        );
        report.add(
            "S3",
            &format!("linking time (n={n})"),
            format!("{total_ms:.1} ms total, {per_link:.3} ms/link"),
            "linear in n",
            true, // judged by the constancy check below
        );
    }

    // Linearity: per-link cost must be ~constant across chain sizes.
    let min = per_link_ms.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = per_link_ms.iter().cloned().fold(0.0f64, f64::max);
    let linear = max / min < 2.0; // p95-style tolerance for OS noise
    report.add(
        "S3",
        "latency linearity (max/min per-link)",
        format!("{:.2}× ({min:.3}–{max:.3} ms/link)", max / min),
        "< 2× (≈ constant per link)",
        linear,
    );
}

/// S4 — Adversarial scenario: no valid witness anywhere.
fn scenario_4(pp: &PublicParams, txs: &[Tx], rng: &mut Rng, trials: usize, report: &mut Report) {
    println!("[S4] Adversarial — forged proofs, replay, ID guessing, linking without proof");

    let by_user = group_by_user(txs);
    let n_users = by_user.len();

    // --- S4a: forged random proofs against a same-user pair must all fail.
    let u = 0usize;
    let (a, b) = (by_user[u][0], by_user[u][1]);
    let (c0, c1) = (&txs[a].c, &txs[b].c);
    let mut forged_accepted = 0usize;
    for _ in 0..trials {
        let fake = IdEqProof {
            t: random_blinding() * pp.g,
            z_val: random_blinding(),
            z_ran: random_blinding(),
        };
        if fake.verify(pp, c0, c1, &mut fresh_transcript()) {
            forged_accepted += 1;
        }
    }
    report.add(
        "S4a",
        "forged proofs accepted",
        format!("{forged_accepted}/{trials}"),
        "0 (soundness ≈ 1/p)",
        forged_accepted == 0,
    );

    // --- S4b: replaying a valid proof against a different pair must fail.
    let mut replay_accepted = 0usize;
    for _ in 0..trials {
        let us = &by_user[rng.below(n_users as u64) as usize];
        if us.len() < 4 {
            continue;
        }
        let (t0x, t1x) = (&txs[us[0]], &txs[us[1]]);
        let (t2x, t3x) = (&txs[us[2]], &txs[us[3]]);
        let proof = IdEqProof::prove(
            pp,
            &t0x.c,
            &t1x.c,
            (t0x.v, t0x.r),
            (t1x.v, t1x.r),
            &mut fresh_transcript(),
        );
        // Same user on both pairs — the *statement* differs, so it must fail.
        if proof.verify(pp, &t2x.c, &t3x.c, &mut fresh_transcript()) {
            replay_accepted += 1;
        }
    }
    report.add(
        "S4b",
        "replayed proofs accepted",
        format!("{replay_accepted}/{trials}"),
        "0 (strong Fiat-Shamir)",
        replay_accepted == 0,
    );

    // --- S4c: guess which user a commitment belongs to, from its bytes alone.
    // Each commitment is attacked exactly once: the adversary's guess is a
    // deterministic function of the bytes, so re-sampling the same commitment
    // adds no information (it would only shrink the apparent variance).
    let mut id_hits = 0usize;
    for tx in txs {
        let bytes = tx.c.to_bytes();
        // Deterministic adversary heuristic: derive a guess from the bytes.
        let guess = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize % n_users;
        if guess == tx.user {
            id_hits += 1;
        }
    }
    let n_txs = txs.len();
    let hit_rate = 100.0 * id_hits as f64 / n_txs as f64;
    let baseline = 100.0 / n_users as f64;
    // 4-sigma statistical window around the random-guess baseline, sized to
    // the number of *distinct* commitments attacked.
    let sigma = (baseline / 100.0 * (1.0 - baseline / 100.0) / n_txs as f64).sqrt() * 100.0;
    let ok = (hit_rate - baseline).abs() < 4.0 * sigma;
    report.add(
        "S4c",
        "ID guessing hit rate",
        format!("{hit_rate:.2}% (baseline {baseline:.2}%)"),
        "≈ 1/N (random guess)",
        ok,
    );

    // --- S4d: decide same/different user from commitment bytes alone.
    let mut link_hits = 0usize;
    for _ in 0..trials {
        let same = rng.below(2) == 0;
        let (ca, cb) = if same {
            let us = &by_user[rng.below(n_users as u64) as usize];
            let (i, j) = distinct_pair(rng, us.len());
            (&txs[us[i]].c, &txs[us[j]].c)
        } else {
            let (u0, u1) = distinct_pair(rng, n_users);
            (
                &txs[by_user[u0][rng.below(by_user[u0].len() as u64) as usize]].c,
                &txs[by_user[u1][rng.below(by_user[u1].len() as u64) as usize]].c,
            )
        };
        // Adversary heuristic: parity comparison of the first bytes.
        let guess_same = (ca.to_bytes()[0] ^ cb.to_bytes()[0]) & 1 == 0;
        if guess_same == same {
            link_hits += 1;
        }
    }
    let acc = 100.0 * link_hits as f64 / trials as f64;
    let sigma = (0.25f64 / trials as f64).sqrt() * 100.0;
    let ok = (acc - 50.0).abs() < 4.0 * sigma;
    report.add(
        "S4d",
        "linking-without-proof accuracy",
        format!("{acc:.2}%"),
        "≈ 50% (coin flip)",
        ok,
    );
}

// ---------------------------------------------------------------- helpers

fn group_by_user(txs: &[Tx]) -> Vec<Vec<usize>> {
    let n_users = txs.iter().map(|t| t.user).max().unwrap() + 1;
    let mut by_user = vec![Vec::new(); n_users];
    for (i, tx) in txs.iter().enumerate() {
        by_user[tx.user].push(i);
    }
    by_user
}

fn distinct_pair(rng: &mut Rng, n: usize) -> (usize, usize) {
    let a = rng.below(n as u64) as usize;
    let mut b = rng.below(n as u64) as usize;
    while b == a {
        b = rng.below(n as u64) as usize;
    }
    (a, b)
}

// ---------------------------------------------------------------- HTML report

/// Map a summary-row key to its tab family ("S4a" → "S4").
fn family(key: &str) -> &'static str {
    match &key[..2] {
        "S1" => "S1",
        "S2" => "S2",
        "S3" => "S3",
        _ => "S4",
    }
}

/// Per-tab explanation: (family, tab title, HTML paragraphs).
///
/// The text explains, ground-up, what each Scope-Paper scenario tests, how the
/// harness runs it, and which RTM acceptance criteria the targets come from.
const EXPLANATIONS: [(&str, &str, &str); 4] = [
    (
        "S1",
        "S1: Single Transaction Verification",
        r#"<p>Skenario pertama mengikuti alur paling dasar di Scope Paper: satu transaksi dibuat
commitment-nya, lalu nilainya diverifikasi. Server membentuk
<code>c&nbsp;=&nbsp;Commit(id,&nbsp;v,&nbsp;r)</code>, kemudian lewat &Pi;.VVer membuktikan
bahwa <code>c</code> memang memuat nilai transaksi <code>v</code> yang diumumkan. Identitas
user dan randomness <code>r</code> tidak pernah dibuka.</p>
<p>Pengujiannya dua arah. Arah jujur memakai nilai yang benar, dan semua proof harus diterima;
dari sini didapat angka true accept (completeness) serta false reject. Arah curang mengklaim
nilai yang salah (<code>v+1</code>) dengan witness asli, dan semua proof harus ditolak; dari
sini didapat angka false accept (soundness).</p>
<p>Waktu pembentukan commitment, waktu prove, dan waktu verify juga dicatat per transaksi.</p>
<p>Targetnya diambil dari baris RTM "Identity Binding Commitment" (commit di bawah 10 ms,
tanpa collision) dan "Value Verification Proof" (akurasi di atas 99.9%, false accept
mendekati 0, verify di bawah 20 ms).</p>"#,
    ),
    (
        "S2",
        "S2: Multi-Transaction Identity Linking",
        r#"<p>Skenario kedua menguji apakah &Pi;.IDEq bisa memutuskan bahwa dua transaksi berasal
dari user yang sama tanpa membuka siapa user-nya. Caranya: dua commitment
<code>c&#8320;</code> dan <code>c&#8321;</code> dikurangkan. Kalau identitasnya sama, komponen
<code>id·g</code> saling menghapus, sehingga prover bisa membuktikan pembukaan sisanya.</p>
<p>Ada dua kelas pasangan. Pasangan dari user yang sama harus diterima (keputusan "same"), dan
dari sinilah true accept diukur. Pasangan dari user berbeda tetap dibuktikan secara jujur
dengan witness aslinya, tetapi karena komponen <code>id</code> tidak saling menghapus,
proof-nya harus ditolak (keputusan "different"); dari sinilah false accept diukur.</p>
<p>Pasangan dipilih acak dari dataset sintetis memakai PRNG berseed supaya hasilnya bisa
direproduksi.</p>
<p>Targetnya dari baris RTM "Identity Equality Proof": true accept di atas 99.9% dan false
accept mendekati 0.</p>"#,
    ),
    (
        "S3",
        "S3: Cross-Border Same-User Linkage",
        r#"<p>Ini use case utama tesisnya: turis Jepang bertransaksi di merchant beberapa negara
(SG, TH, dan seterusnya), dan sistem harus bisa menghubungkan semua transaksi itu sebagai
milik satu user tanpa membuka identitasnya. Caranya dengan merangkai <code>n</code> transaksi
memakai <code>n&minus;1</code> proof &Pi;.IDEq berantai (c&#8321; dengan c&#8322;, c&#8322;
dengan c&#8323;, dan seterusnya).</p>
<p>Rantai dibangun untuk tiga ukuran (<code>n&nbsp;=&nbsp;10, 50, 200</code>). Yang dilihat
ada dua. Pertama success rate: semua link dalam rantai harus terverifikasi. Kedua linearitas
latency: RTM mensyaratkan latency tumbuh linear terhadap jumlah transaksi, dan itu dibuktikan
dengan waktu per link yang kurang lebih konstan di semua ukuran rantai (rasio max/min di
bawah 2 kali).</p>
<p>Targetnya dari baris RTM "Cross-Border Identity Linking": success rate di atas 99.5% dan
latency linear terhadap jumlah transaksi.</p>"#,
    ),
    (
        "S4",
        "S4: Adversarial Scenario",
        r#"<p>Skenario terakhir menguji sisi keamanan. Semua serangan dijalankan tanpa witness yang
sah, persis pertanyaan di Scope Paper: bisakah verifier menebak ID atau menghubungkan
transaksi tanpa proof yang valid?</p>
<p>S4a menguji soundness dengan proof palsu. Adversary mengarang
<code>(t, z_val, z_ran)</code> acak untuk pasangan commitment milik user yang sama. Peluang
lolosnya secara teori 1/p, sekitar 2<sup>&minus;252</sup>, jadi dari 10.000 percobaan tidak
boleh ada satu pun yang diterima.</p>
<p>S4b menguji replay. Proof yang sah untuk pasangan <code>(c&#8320;, c&#8321;)</code>
dipakai ulang untuk pasangan lain milik user yang sama. Karena challenge &beta; di-hash dari
statement-nya (strong Fiat-Shamir), proof terikat ke pasangan asalnya dan harus ditolak.</p>
<p>S4c menguji hiding. Adversary hanya melihat byte commitment, lalu menebak user asalnya di
antara N kandidat. Commitment-nya perfectly hiding, jadi hit rate seharusnya sekitar 1/N,
sama saja dengan menebak acak. Tiap commitment diserang tepat satu kali, dan batas lolosnya
dihitung dengan jendela statistik 4&sigma;.</p>
<p>S4d menguji unlinkability. Adversary melihat sepasang commitment dan menebak apakah
keduanya milik user yang sama, hanya dari byte-nya. Akurasinya seharusnya sekitar 50%,
setara lempar koin.</p>
<p>Targetnya dari baris RTM "Commitment Privacy Protection" (inference mendekati random
guess) ditambah sifat soundness &Pi;.IDEq (sekitar 1/p).</p>"#,
    ),
];

/// Explanation shown above the bench table in the "Benchmark" tab.
const BENCH_EXPLANATION: &str = r#"<p>Tab ini berisi hasil <code>cargo bench</code> (Criterion),
pengukuran performa yang lebih presisi daripada timing di tab skenario. Bedanya begini: di
skenario, tiap panggilan diukur sekali dengan <code>Instant::now()</code> dan inputnya
berbeda-beda, jadi angkanya ikut membawa noise dari OS. Criterion memanaskan CPU dulu,
mengulang tiap operasi ribuan kali, membuang outlier, baru melaporkan mean dan median.
Pengukuran seperti inilah yang dimaksud kolom "Cara Ukur" di tabel metrik (rata-rata 1000
eksekusi).</p>
<p>Targetnya dari tabel metrik slide deck: proof generation di bawah 10 ms, verification di
bawah 5 ms, throughput di atas 100 TPS, dan commitment 32 sampai 64 byte.</p>
<p>Tabel di bawah terisi otomatis dari data Criterion di <code>target/criterion</code>, baik
saat <code>cargo bench</code> selesai maupun saat skenario uji dijalankan ulang
sesudahnya.</p>"#;

/// Table for the "Benchmark" tab, straight from Criterion's saved results;
/// a short note replaces it when `cargo bench` has never run.
fn bench_table_html() -> String {
    match bench_data::load_rows() {
        Some(rows) => bench_data::table_html(&rows),
        None => String::from(
            "<p><i>Belum ada data benchmark. Jalankan <code>cargo bench</code>, lalu tab ini \
             (dan <code>results/bench.xlsx</code>) terisi otomatis.</i></p>",
        ),
    }
}

/// Render the tabbed HTML report (pure-CSS tabs, no external assets).
fn html_report(
    report: &Report,
    n_users: usize,
    tx_per_user: usize,
    pairs: usize,
    trials: usize,
    all_pass: bool,
) -> String {
    let table = |rows: &[&SummaryRow]| -> String {
        let mut t = String::from(
            "<table><thead><tr><th>Skenario</th><th>Metrik</th><th>Hasil</th>\
             <th>Target</th><th>Status</th></tr></thead><tbody>",
        );
        for r in rows {
            let badge = if r.pass {
                "<span class=\"pass\">PASS</span>"
            } else {
                "<span class=\"fail\">FAIL</span>"
            };
            t.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                r.scenario, r.metric, r.value, r.target, badge
            ));
        }
        t.push_str("</tbody></table>");
        t
    };

    let mut html = String::from(
        r#"<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<title>Hasil Skenario Uji IBC</title>
<style>
  body { font-family: "Segoe UI", system-ui, sans-serif; margin: 0; background: #f5f5f5; color: #1a1a1a; }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 24px 24px 48px; }
  h1 { font-size: 1.35rem; margin-bottom: 4px; }
  .sub { color: #555; margin-bottom: 6px; }
  input[name="tab"] { display: none; }
  .tabs { display: flex; flex-wrap: wrap; gap: 4px; border-bottom: 2px solid #999; margin-top: 20px; }
  .tabs label { padding: 8px 20px; cursor: pointer; border: 1px solid #bbb; border-bottom: none;
                border-radius: 8px 8px 0 0; background: #e4e4e4; font-weight: 600; color: #444; }
  .tabs label:hover { background: #d8d8d8; }
  .panel { display: none; border: 1px solid #999; border-top: none; padding: 20px 24px;
           background: #fff; border-radius: 0 0 8px 8px; }
  .panel h2 { font-size: 1.15rem; margin-top: 0; }
  table { border-collapse: collapse; width: 100%; margin-top: 12px; font-size: 0.92rem; }
  th, td { border: 1px solid #ccc; padding: 6px 10px; text-align: left; }
  th { background: #efefef; }
  code { background: #f0f0f0; padding: 1px 5px; border-radius: 4px; }
  .pass { color: #1a7f37; font-weight: 700; }
  .fail { color: #c62828; font-weight: 700; }
  .note { background: #f4f4f4; border-left: 4px solid #999; padding: 10px 14px; margin-top: 14px;
          font-size: 0.9rem; }
  .overall { font-size: 1.05rem; font-weight: 700; margin-top: 10px; }
"#,
    );
    // Tab visibility + active-tab styling (input state reaches into .wrap via ~).
    for f in ["ringkasan", "s1", "s2", "s3", "s4", "bench"] {
        html.push_str(&format!(
            "  #tab-{f}:checked ~ .wrap #panel-{f} {{ display: block; }}\n  \
             #tab-{f}:checked ~ .wrap label[for=\"tab-{f}\"] {{ background: #fff; color: #000; \
             border-color: #999; position: relative; top: 2px; }}\n"
        ));
    }
    html.push_str("</style>\n</head>\n<body>\n");
    for (i, f) in ["ringkasan", "s1", "s2", "s3", "s4", "bench"]
        .iter()
        .enumerate()
    {
        html.push_str(&format!(
            "<input type=\"radio\" name=\"tab\" id=\"tab-{f}\"{}>\n",
            if i == 0 { " checked" } else { "" }
        ));
    }

    html.push_str(&format!(
        r#"<div class="wrap">
<h1>Hasil Skenario Uji: Identity-Binding Commitment</h1>
<div class="sub">Empat skenario simulasi dari Scope Paper (PIC Kresna), diuji terhadap
acceptance criteria RTM. Dataset sintetisnya {n_users} user &times; {tx_per_user} transaksi,
dibangkitkan PRNG berseed supaya hasilnya bisa direproduksi. S2 memakai {pairs} pasangan per
kelas dan S4 {trials} percobaan adversarial. Commitment 32 B; proof &Pi;.IDEq dan &Pi;.VVer
masing-masing 96 B.</div>
<div class="tabs">
<label for="tab-ringkasan">Ringkasan</label>
<label for="tab-s1">S1: Value Verification</label>
<label for="tab-s2">S2: Identity Linking</label>
<label for="tab-s3">S3: Cross-Border</label>
<label for="tab-s4">S4: Adversarial</label>
<label for="tab-bench">Benchmark</label>
</div>
"#
    ));

    // ---- Ringkasan tab: all rows + overall verdict.
    let all: Vec<&SummaryRow> = report.rows.iter().collect();
    html.push_str(
        "<div class=\"panel\" id=\"panel-ringkasan\">\n<h2>Ringkasan semua skenario</h2>\n",
    );
    html.push_str(
        "<p>Semua metrik dari keempat skenario, dibandingkan dengan target acceptance
        criteria RTM. Penjelasan tiap skenario ada di tab masing-masing.</p>",
    );
    html.push_str(&table(&all));
    html.push_str(&format!(
        "<div class=\"overall\">Keseluruhan: {}</div>\n",
        if all_pass {
            "<span class=\"pass\">SEMUA PASS</span>"
        } else {
            "<span class=\"fail\">ADA YANG GAGAL</span>"
        }
    ));
    html.push_str(
        "<div class=\"note\">Semua angka di halaman ini juga tersimpan di
         <code>results/skenario_uji.xlsx</code>, lengkap dengan statistik timing per operasi
         dan data mentah per iterasi (bahan histogram). Hasil <code>cargo bench</code> ada di
         tab Benchmark dan di <code>results/bench.xlsx</code>.</div>\n</div>\n",
    );

    // ---- One tab per scenario family.
    for (fam, title, explanation) in EXPLANATIONS {
        let rows: Vec<&SummaryRow> = report
            .rows
            .iter()
            .filter(|r| family(r.scenario) == fam)
            .collect();
        html.push_str(&format!(
            "<div class=\"panel\" id=\"panel-{}\">\n<h2>{title}</h2>\n{explanation}\n<h3>Hasil</h3>\n{}\n</div>\n",
            fam.to_lowercase(),
            table(&rows)
        ));
    }

    // ---- Benchmark tab (Criterion). The markers let `cargo bench` re-inject
    // a fresh table into this file without regenerating the whole report.
    html.push_str(&format!(
        "<div class=\"panel\" id=\"panel-bench\">\n<h2>Benchmark Presisi (Criterion)</h2>\n\
         {BENCH_EXPLANATION}\n<h3>Hasil</h3>\n{}\n{}\n{}\n</div>\n",
        bench_data::START,
        bench_table_html(),
        bench_data::END
    ));

    html.push_str("</div>\n</body>\n</html>\n");
    html
}

// ---------------------------------------------------------------- Excel report

/// Per-sheet explanation for the Excel workbook: (family, sheet name, paragraphs).
///
/// Same content as the HTML tabs, in plain text. Each paragraph becomes one
/// wrapped, merged row above the scenario's results table.
const XLSX_EXPLANATIONS: [(&str, &str, &[&str]); 4] = [
    (
        "S1",
        "S1 Value Verification",
        &[
            "Skenario pertama mengikuti alur paling dasar di Scope Paper: satu transaksi dibuat \
             commitment-nya, lalu nilainya diverifikasi. Server membentuk c = Commit(id, v, r), \
             kemudian lewat Π.VVer membuktikan bahwa c memang memuat nilai transaksi v yang \
             diumumkan. Identitas user dan randomness r tidak pernah dibuka.",
            "Pengujiannya dua arah. Arah jujur memakai nilai yang benar dan semua proof harus \
             diterima; dari sini didapat angka true accept (completeness) serta false reject. \
             Arah curang mengklaim nilai yang salah (v+1) dengan witness asli dan semua proof \
             harus ditolak; dari sini didapat angka false accept (soundness).",
            "Waktu pembentukan commitment, waktu prove, dan waktu verify juga dicatat per \
             transaksi.",
            "Targetnya diambil dari baris RTM \"Identity Binding Commitment\" (commit di bawah \
             10 ms, tanpa collision) dan \"Value Verification Proof\" (akurasi di atas 99.9%, \
             false accept mendekati 0, verify di bawah 20 ms).",
        ],
    ),
    (
        "S2",
        "S2 Identity Linking",
        &[
            "Skenario kedua menguji apakah Π.IDEq bisa memutuskan bahwa dua transaksi berasal \
             dari user yang sama tanpa membuka siapa user-nya. Caranya: dua commitment c0 dan c1 \
             dikurangkan. Kalau identitasnya sama, komponen id·g saling menghapus, sehingga \
             prover bisa membuktikan pembukaan sisanya.",
            "Ada dua kelas pasangan. Pasangan dari user yang sama harus diterima (keputusan \
             \"same\"), dan dari sinilah true accept diukur. Pasangan dari user berbeda tetap \
             dibuktikan secara jujur dengan witness aslinya, tetapi karena komponen id tidak \
             saling menghapus, proof-nya harus ditolak (keputusan \"different\"); dari sinilah \
             false accept diukur.",
            "Pasangan dipilih acak dari dataset sintetis memakai PRNG berseed supaya hasilnya \
             bisa direproduksi.",
            "Targetnya dari baris RTM \"Identity Equality Proof\": true accept di atas 99.9% dan \
             false accept mendekati 0.",
        ],
    ),
    (
        "S3",
        "S3 Cross-Border",
        &[
            "Ini use case utama tesisnya: turis Jepang bertransaksi di merchant beberapa negara \
             (SG, TH, dan seterusnya), dan sistem harus bisa menghubungkan semua transaksi itu \
             sebagai milik satu user tanpa membuka identitasnya. Caranya dengan merangkai n \
             transaksi memakai n-1 proof Π.IDEq berantai (c1 dengan c2, c2 dengan c3, dan \
             seterusnya).",
            "Rantai dibangun untuk tiga ukuran (n = 10, 50, 200). Yang dilihat ada dua. Pertama \
             success rate: semua link dalam rantai harus terverifikasi. Kedua linearitas \
             latency: RTM mensyaratkan latency tumbuh linear terhadap jumlah transaksi, dan itu \
             dibuktikan dengan waktu per link yang kurang lebih konstan di semua ukuran rantai \
             (rasio max/min di bawah 2 kali).",
            "Targetnya dari baris RTM \"Cross-Border Identity Linking\": success rate di atas \
             99.5% dan latency linear terhadap jumlah transaksi.",
        ],
    ),
    (
        "S4",
        "S4 Adversarial",
        &[
            "Skenario terakhir menguji sisi keamanan. Semua serangan dijalankan tanpa witness \
             yang sah, persis pertanyaan di Scope Paper: bisakah verifier menebak ID atau \
             menghubungkan transaksi tanpa proof yang valid?",
            "S4a menguji soundness dengan proof palsu. Adversary mengarang (t, z_val, z_ran) \
             acak untuk pasangan commitment milik user yang sama. Peluang lolosnya secara teori \
             1/p, sekitar 2^-252, jadi dari 10.000 percobaan tidak boleh ada satu pun yang \
             diterima.",
            "S4b menguji replay. Proof yang sah untuk pasangan (c0, c1) dipakai ulang untuk \
             pasangan lain milik user yang sama. Karena challenge β di-hash dari statement-nya \
             (strong Fiat-Shamir), proof terikat ke pasangan asalnya dan harus ditolak.",
            "S4c menguji hiding. Adversary hanya melihat byte commitment, lalu menebak user \
             asalnya di antara N kandidat. Commitment-nya perfectly hiding, jadi hit rate \
             seharusnya sekitar 1/N, sama saja dengan menebak acak. Tiap commitment diserang \
             tepat satu kali, dan batas lolosnya dihitung dengan jendela statistik 4 sigma.",
            "S4d menguji unlinkability. Adversary melihat sepasang commitment dan menebak apakah \
             keduanya milik user yang sama, hanya dari byte-nya. Akurasinya seharusnya sekitar \
             50%, setara lempar koin.",
            "Targetnya dari baris RTM \"Commitment Privacy Protection\" (inference mendekati \
             random guess) ditambah sifat soundness Π.IDEq (sekitar 1/p).",
        ],
    ),
];

/// Write one wrapped, full-width paragraph per row; returns the next free row.
fn put_paragraphs(
    ws: &mut Worksheet,
    paragraphs: &[&str],
    mut row: u32,
    fmt: &Format,
) -> Result<u32, XlsxError> {
    for p in paragraphs {
        // Estimate wrapped height: merged width ≈ 110 chars, 15 pt per line.
        let lines = (p.chars().count() as f64 / 110.0).ceil().max(1.0);
        ws.set_row_height(row, lines * 15.0)?;
        ws.merge_range(row, 0, row, 4, p, fmt)?;
        row += 1;
    }
    Ok(row)
}

/// Write a results table starting at `row`; returns the next free row.
#[allow(clippy::too_many_arguments)]
fn put_table(
    ws: &mut Worksheet,
    rows: &[&SummaryRow],
    mut row: u32,
    head: &Format,
    cell: &Format,
    pass: &Format,
    fail: &Format,
) -> Result<u32, XlsxError> {
    for (c, h) in ["Skenario", "Metrik", "Hasil", "Target", "Status"]
        .iter()
        .enumerate()
    {
        ws.write_string_with_format(row, c as u16, *h, head)?;
    }
    row += 1;
    for r in rows {
        ws.write_string_with_format(row, 0, r.scenario, cell)?;
        ws.write_string_with_format(row, 1, &r.metric, cell)?;
        ws.write_string_with_format(row, 2, &r.value, cell)?;
        ws.write_string_with_format(row, 3, &r.target, cell)?;
        let (txt, fmt) = if r.pass {
            ("PASS", pass)
        } else {
            ("FAIL", fail)
        };
        ws.write_string_with_format(row, 4, txt, fmt)?;
        row += 1;
    }
    Ok(row)
}

/// Build results/skenario_uji.xlsx: sheet "Summary" + one sheet per scenario,
/// each sheet carrying its explanation above the results table.
fn xlsx_report(
    report: &Report,
    n_users: usize,
    tx_per_user: usize,
    pairs: usize,
    trials: usize,
    all_pass: bool,
) -> Result<(), XlsxError> {
    let mut wb = Workbook::new();

    let title = Format::new().set_bold().set_font_size(13);
    let section = Format::new().set_bold().set_font_size(11);
    let para = Format::new().set_text_wrap().set_align(FormatAlign::Top);
    let head = Format::new()
        .set_bold()
        .set_background_color(Color::RGB(0xEFEFEF))
        .set_border(FormatBorder::Thin);
    let cell = Format::new()
        .set_border(FormatBorder::Thin)
        .set_align(FormatAlign::Top)
        .set_text_wrap();
    let pass = Format::new()
        .set_bold()
        .set_font_color(Color::RGB(0x1A7F37))
        .set_border(FormatBorder::Thin);
    let fail = Format::new()
        .set_bold()
        .set_font_color(Color::RGB(0xC62828))
        .set_border(FormatBorder::Thin);

    let widths: [(u16, f64); 5] = [(0, 10.0), (1, 42.0), (2, 38.0), (3, 32.0), (4, 10.0)];

    // ---- Sheet 1: Ringkasan (all rows + verdict).
    let ws = wb.add_worksheet();
    ws.set_name("Summary")?;
    for (c, w) in widths {
        ws.set_column_width(c, w)?;
    }
    ws.write_string_with_format(
        0,
        0,
        "Hasil Skenario Uji: Identity-Binding Commitment (PIC Kresna)",
        &title,
    )?;
    let info = [
        format!(
            "Dataset sintetis: {n_users} user × {tx_per_user} transaksi, dibangkitkan PRNG \
             berseed supaya bisa direproduksi. S2 memakai {pairs} pasangan per kelas dan S4 \
             {trials} percobaan adversarial."
        ),
        "Commitment 32 B; proof Π.IDEq dan Π.VVer masing-masing 96 B. Target diambil dari \
         acceptance criteria RTM. Penjelasan tiap skenario ada di sheet masing-masing; \
         statistik timing dan data mentah per iterasi ada di sheet paling belakang."
            .to_string(),
    ];
    let mut row = 2;
    for line in &info {
        row = put_paragraphs(ws, &[line.as_str()], row, &para)?;
    }
    row += 1;
    let all: Vec<&SummaryRow> = report.rows.iter().collect();
    row = put_table(ws, &all, row, &head, &cell, &pass, &fail)?;
    ws.write_string_with_format(
        row + 1,
        0,
        if all_pass {
            "Keseluruhan: SEMUA PASS"
        } else {
            "Keseluruhan: ADA YANG GAGAL"
        },
        if all_pass { &pass } else { &fail },
    )?;

    // ---- One sheet per scenario family.
    for (fam, sheet_name, paragraphs) in XLSX_EXPLANATIONS {
        let ws = wb.add_worksheet();
        ws.set_name(sheet_name)?;
        for (c, w) in widths {
            ws.set_column_width(c, w)?;
        }
        ws.write_string_with_format(0, 0, sheet_name, &title)?;
        let mut row = put_paragraphs(ws, paragraphs, 2, &para)?;
        row += 1;
        ws.write_string_with_format(row, 0, "Hasil", &section)?;
        let rows: Vec<&SummaryRow> = report
            .rows
            .iter()
            .filter(|r| family(r.scenario) == fam)
            .collect();
        put_table(ws, &rows, row + 1, &head, &cell, &pass, &fail)?;
    }

    // ---- Benchmark sheet, filled from Criterion's saved results if any.
    if let Some(bench_rows) = bench_data::load_rows() {
        let ws = wb.add_worksheet();
        ws.set_name("Benchmark")?;
        for (c, w) in [(0u16, 34.0), (1u16, 42.0), (2u16, 20.0), (3u16, 10.0)] {
            ws.set_column_width(c, w)?;
        }
        ws.write_string_with_format(0, 0, "Benchmark presisi (cargo bench)", &title)?;
        let intro = "Angka di sheet ini berasal dari cargo bench (Criterion): warm-up dulu, \
                     tiap operasi diulang ribuan kali, outlier dibuang, baru dilaporkan mean \
                     dan median. Pengukuran seperti inilah yang dimaksud kolom \"Cara Ukur\" \
                     di tabel metrik (rata-rata 1000 eksekusi).";
        let mut row = put_paragraphs(ws, &[intro], 2, &para)?;
        row += 1;
        for (c, h) in ["Metrik", "Hasil", "Target", "Status"].iter().enumerate() {
            ws.write_string_with_format(row, c as u16, *h, &head)?;
        }
        row += 1;
        for r in &bench_rows {
            ws.write_string_with_format(row, 0, &r.metric, &cell)?;
            ws.write_string_with_format(row, 1, &r.value, &cell)?;
            ws.write_string_with_format(row, 2, &r.target, &cell)?;
            let (txt, fmt) = if r.pass {
                ("PASS", &pass)
            } else {
                ("FAIL", &fail)
            };
            ws.write_string_with_format(row, 3, txt, fmt)?;
            row += 1;
        }
    }

    // ---- Timing statistics per operation (from the scenario runs).
    let num = Format::new()
        .set_num_format("0.000")
        .set_border(FormatBorder::Thin);
    let ws = wb.add_worksheet();
    ws.set_name("Timing Statistics")?;
    for (c, w) in [(0u16, 10.0), (1u16, 16.0), (2u16, 8.0)] {
        ws.set_column_width(c, w)?;
    }
    for c in 3u16..8 {
        ws.set_column_width(c, 12.0)?;
    }
    ws.write_string_with_format(0, 0, "Statistik timing per operasi (ms)", &title)?;
    let intro = "Ringkasan dari data timing skenario: tiap operasi diukur sekali per \
                 panggilan dengan Instant::now(), lalu di sini dirangkum. Data mentahnya \
                 per iterasi ada di sheet \"Raw Data\", bahan untuk histogram atau \
                 boxplot. Angka chain_total di S3 adalah total satu rantai penuh, bukan \
                 per operasi.";
    let mut row = put_paragraphs(ws, &[intro], 2, &para)?;
    row += 1;
    let headers = [
        "Skenario", "Operasi", "N", "Mean", "Median", "P95", "Min", "Max",
    ];
    for (c, h) in headers.iter().enumerate() {
        ws.write_string_with_format(row, c as u16, *h, &head)?;
    }
    row += 1;
    for (sc, op, n, stats) in timing_summary(&report.timings) {
        ws.write_string_with_format(row, 0, &sc, &cell)?;
        ws.write_string_with_format(row, 1, &op, &cell)?;
        ws.write_number_with_format(row, 2, n as f64, &cell)?;
        for (i, v) in stats.iter().enumerate() {
            ws.write_number_with_format(row, 3 + i as u16, *v, &num)?;
        }
        row += 1;
    }

    // ---- Raw per-iteration samples (for plots in the report chapter).
    let ws = wb.add_worksheet();
    ws.set_name("Raw Data")?;
    for (c, w) in [(0u16, 10.0), (1u16, 16.0), (2u16, 10.0), (3u16, 12.0)] {
        ws.set_column_width(c, w)?;
    }
    for (c, h) in ["Skenario", "Operasi", "Iterasi", "Mikrodetik"]
        .iter()
        .enumerate()
    {
        ws.write_string_with_format(0, c as u16, *h, &head)?;
    }
    for (i, (sc, op, iter, us)) in report.timings.iter().enumerate() {
        let r = i as u32 + 1;
        ws.write_string(r, 0, *sc)?;
        ws.write_string(r, 1, *op)?;
        ws.write_number(r, 2, *iter as f64)?;
        ws.write_number(r, 3, *us as f64)?;
    }

    wb.save("results/skenario_uji.xlsx")
}

/// Per-(scenario, operation) stats over the raw samples, in insertion order:
/// (scenario, operation, n, [mean, median, p95, min, max]) with times in ms.
fn timing_summary(
    timings: &[(&'static str, &'static str, usize, u128)],
) -> Vec<(String, String, usize, [f64; 5])> {
    let mut keys: Vec<(&str, &str)> = Vec::new();
    for &(sc, op, ..) in timings {
        if !keys.contains(&(sc, op)) {
            keys.push((sc, op));
        }
    }
    keys.into_iter()
        .map(|(sc, op)| {
            let mut v: Vec<f64> = timings
                .iter()
                .filter(|(s, o, ..)| *s == sc && *o == op)
                .map(|(.., us)| *us as f64 / 1000.0)
                .collect();
            v.sort_by(f64::total_cmp);
            let n = v.len();
            let mean = v.iter().sum::<f64>() / n as f64;
            let median = v[n / 2];
            let p95 = v[((n as f64 * 0.95) as usize).min(n - 1)];
            (
                sc.to_string(),
                op.to_string(),
                n,
                [mean, median, p95, v[0], v[n - 1]],
            )
        })
        .collect()
}

// ---------------------------------------------------------------- main

fn main() {
    let n_users: usize = std::env::var("SKENARIO_USERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let tx_per_user: usize = std::env::var("SKENARIO_TX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    let pairs = 1000usize; // S2 sample size per class
    let trials = 10_000usize; // S4 adversarial trials

    println!("=== Persiapan Skenario Uji — IBC (PIC Kresna) ===");
    println!("dataset: {n_users} users × {tx_per_user} tx  (seeded PRNG, reproducible)");
    println!("sizes: commitment 32 B, Π.IDEq proof 96 B, Π.VVer proof 96 B");

    let pp = PublicParams::setup();
    let mut rng = Rng(0x005E_ED50_2523_1308_u64); // fixed seed → reproducible data
    let txs = generate(&pp, &mut rng, n_users, tx_per_user);

    let mut report = Report {
        rows: vec![],
        timings: vec![],
    };

    scenario_1(&pp, &txs, &mut report);
    scenario_2(&pp, &txs, &mut rng, pairs, &mut report);
    scenario_3(&pp, &mut report);
    scenario_4(&pp, &txs, &mut rng, trials, &mut report);

    // ---------------- summary table
    println!("\n=== Ringkasan vs acceptance criteria (RTM) ===");
    println!(
        "{:<4} {:<38} {:<34} {:<28} Status",
        "Skn", "Metrik", "Hasil", "Target"
    );
    println!("{}", "-".repeat(116));
    let mut all_pass = true;
    for row in &report.rows {
        let status = if row.pass { "PASS" } else { "FAIL" };
        all_pass &= row.pass;
        println!(
            "{:<4} {:<38} {:<34} {:<28} {}",
            row.scenario, row.metric, row.value, row.target, status
        );
    }
    println!("{}", "-".repeat(116));
    println!(
        "Keseluruhan: {}",
        if all_pass {
            "SEMUA PASS"
        } else {
            "ADA YANG GAGAL"
        }
    );

    fs::create_dir_all("results").expect("create results dir");

    // ---------------- tabbed HTML report (one tab per scenario + explanations)
    let html = html_report(&report, n_users, tx_per_user, pairs, trials, all_pass);
    fs::write("results/report.html", html).expect("write report.html");

    // ---------------- Excel workbook (one sheet per scenario + explanations)
    match xlsx_report(&report, n_users, tx_per_user, pairs, trials, all_pass) {
        Ok(()) => println!(
            "\nExcel: results/skenario_uji.xlsx (ringkasan, per skenario, benchmark, \
             statistik timing, data mentah)"
        ),
        Err(e) => println!(
            "\nGAGAL menulis results/skenario_uji.xlsx ({e}). Kalau file-nya sedang \
             terbuka di Excel, tutup dulu lalu jalankan ulang."
        ),
    }
    println!("Report: results/report.html");
    println!("Untuk statistik timing presisi jalankan: cargo bench");
}

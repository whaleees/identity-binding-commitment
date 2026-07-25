# Persiapan Skenario Uji — Identity-Binding Commitment (PIC: Kresna)

> Dokumen ini adalah deliverable aktivitas **"Persiapan Skenario Uji"** pada timeline TA.
> Isinya: rancangan eksperimen yang menerjemahkan **"Skenario simulasi"** dari Scope Paper
> (hal. 1–2, bagian PIC Kresna) menjadi prosedur uji yang bisa dijalankan, dengan target
> angka diambil dari **RTM** (acceptance criteria) dan tabel metrik tesis (§5.1).
>
> Setelah dokumen ini, aktivitas berikutnya ("Finishing dan Collecting Data / Running Test")
> tinggal **menjalankan** harness dan mengumpulkan angkanya.

---

## 1. Tujuan

Membuktikan secara eksperimental bahwa implementasi IBC + Π.IDEq + Π.VVer memenuhi
target yang dijanjikan di RTM dan Scope Paper:

1. Commitment dapat dibentuk secara efisien (< 10 ms).
2. Proof Π.IDEq dan Π.VVer valid (true accept > 99.9%, false accept ≈ 0).
3. Identitas user tetap tersembunyi (inference ≈ random guess).
4. Transaksi lintas negara tetap bisa di-link secara privat (success rate > 99.5%,
   latency linear terhadap jumlah transaksi).

## 2. Traceability: RTM → Skenario → Metrik → Target

| # | Fitur RTM (PIC Kresna) | Skenario uji | Metrik yang diukur | Target (acceptance criteria) |
|---|---|---|---|---|
| 1 | Identity Binding Commitment | S1 (dan semua skenario, karena semua memakai commitment) | waktu pembentukan commitment; ukuran commitment | < 10 ms; 32–64 B; tidak ada collision |
| 2 | Value Verification Proof | **S1 — Single transaction verification** | akurasi verifikasi nilai; false accept; waktu verify | akurasi > 99.9%; false accept ≈ 0; verify < 20 ms |
| 3 | Identity Equality Proof | **S2 — Multi-transaction identity linking** | true accept (pasangan user sama); false accept (pasangan user beda) | true accept > 99.9%; false accept ≈ 0 |
| 4 | Cross-Border Identity Linking | **S3 — Cross-border same-user scenario** | success rate linkage; latency vs jumlah transaksi | success rate > 99.5%; latency linear |
| 5 | Commitment Privacy Protection | **S4 — Adversarial scenario** | tingkat keberhasilan tebakan ID; tingkat keberhasilan linking tanpa proof; penolakan proof palsu | inference ≈ random guess (≈ 1/N user; ≈ 50% untuk pasangan); proof palsu ditolak 100% |

Kolom "Skenario uji" S1–S4 = persis 4 butir **"Skenario simulasi"** di Scope Paper.

## 3. Data sintetis (Input simulasi)

Generator data sintetis mengikuti daftar **Input simulasi** Scope Paper:

| Input Scope Paper | Realisasi di harness |
|---|---|
| Jumlah user | parameter `N_USERS` (default 100) |
| Jumlah transaksi per user | parameter `TX_PER_USER` (default 10) |
| Negara asal issuer | dipilih dari {JP, ID, SG, TH, MY, PH} per user |
| Negara merchant | dipilih per transaksi dari daftar yang sama |
| Nominal transaksi | uniform 1 – 10.000 (satuan bebas; skalar non-negatif) |
| Timestamp | menaik monoton dari epoch dasar sintetis |
| Randomness commitment | `random_blinding()` (OS RNG — keamanan riil) |

Data non-kripto (nominal, negara, pemilihan pasangan) dibangkitkan dengan PRNG
**berseed tetap (xorshift64\*)** supaya eksperimen **reproducible** — angka yang sama
bisa direproduksi saat penulisan laporan. Blinding tetap dari OS RNG karena sifat
hiding komitmen justru yang sedang diuji.

## 4. Rincian skenario

### S1 — Single transaction verification (Π.VVer)

- **Langkah:** buat `N` transaksi → commitment `c = Commit(id, v, r)` → prover membuat
  Π.VVer untuk nilai `v` yang benar → verifier memeriksa. Lalu ulangi dengan **nilai klaim
  yang salah** (`v' ≠ v`) — proof harus ditolak.
- **Ukur:** waktu commit, waktu prove, waktu verify (mean & p95), ukuran proof,
  true accept rate, false accept rate, false reject rate.
- **Lulus jika:** true accept = 100% (completeness Sigma protocol memang sempurna);
  false accept = 0; commit < 10 ms; verify < 20 ms.

### S2 — Multi-transaction identity linking (Π.IDEq)

- **Langkah:** bentuk `M` pasangan commitment **user sama** dan `M` pasangan
  **user berbeda**. Untuk tiap pasangan, prover jujur menjalankan Π.IDEq dengan witness
  aslinya; verifier memutuskan *same/different* dari hasil verify.
- **Ukur:** true accept rate (pasangan sama → diterima), false accept rate (pasangan beda
  → tetap ditolak walau prover jujur memakai witness asli), waktu prove & verify.
- **Lulus jika:** true accept > 99.9%; false accept = 0.

### S3 — Cross-border same-user scenario

- **Langkah:** satu user (issuer JP) bertransaksi di beberapa negara (SG, TH, …).
  Sistem me-link `n` transaksi tersebut dengan `n−1` proof Π.IDEq berantai
  (c₁↔c₂, c₂↔c₃, …). Ulangi untuk `n ∈ {10, 50, 200}` untuk melihat linearitas.
- **Ukur:** success rate linkage (semua link terverifikasi), total waktu linking per `n`,
  waktu per link (harus ± konstan ⇒ total linear terhadap `n`).
- **Lulus jika:** success rate > 99.5%; waktu per link ± konstan di semua `n`.

### S4 — Adversarial scenario

Empat sub-uji, semuanya **tanpa** witness yang sah:

- **S4a — Proof palsu:** adversary mengarang proof acak `(t, z_val, z_ran)` untuk pasangan
  user sama. Harus **ditolak 100%** (soundness; peluang lolos teoretis 1/p ≈ 2⁻²⁵²).
- **S4b — Replay:** proof Π.IDEq yang sah untuk `(c₀, c₁)` dipakai ulang untuk pasangan
  lain `(c₂, c₃)` milik user yang sama. Harus **ditolak** (strong Fiat-Shamir mengikat
  proof ke statement-nya).
- **S4c — Tebak identitas:** adversary melihat satu commitment dan menebak user asalnya
  di antara `N` kandidat (heuristik deterministik dari byte commitment). Hit rate harus
  ≈ **1/N** (random guess) — perfect hiding.
- **S4d — Linking tanpa proof:** adversary melihat sepasang commitment dan menebak
  *same/different user* hanya dari byte-nya. Akurasi harus ≈ **50%** (coin flip) —
  unlinkability.

- **Lulus jika:** S4a & S4b: 0 proof diterima; S4c: hit rate dalam kisaran statistik 1/N;
  S4d: akurasi dalam kisaran statistik 50%.

## 5. Output (sesuai "Output simulasi" Scope Paper)

| Output Scope Paper | Dihasilkan oleh |
|---|---|
| Waktu pembentukan commitment | S1 + `cargo bench` (Criterion, statistik rapi) |
| Waktu proof generation | S1 (VVer), S2 (IDEq) + `cargo bench` |
| Waktu proof verification | S1, S2, S3 + `cargo bench` |
| Ukuran proof | dicetak di ringkasan (commitment 32 B; proof 96 B) |
| Akurasi verifikasi ID equality | S2 |
| Akurasi verifikasi value consistency | S1 |
| Tingkat keberhasilan unlinkability | S4c, S4d |

File hasil ditulis ke `results/`:

- `results/summary.csv` — satu baris per metrik: `metric,value,target,status`
- `results/timings.csv` — data mentah latensi: `scenario,operation,iter,micros`
  (bahan histogram / boxplot di laporan)

## 6. Cara menjalankan

```
# Harness 4 skenario (angka akurasi + adversarial + timing kasar):
cargo run --release --example skenario_uji

# Opsional, ubah skala:
#   SKENARIO_USERS=1000 SKENARIO_TX=20 cargo run --release --example skenario_uji

# Statistik timing presisi (Criterion, HTML report):
cargo bench
```

> Jalankan dalam mode `--release`. Mode debug membuat semua angka waktu tidak
> representatif (bisa 10–50× lebih lambat).

## 7. Batasan

Sesuai "Batasan simulasi" Scope Paper: tidak mencakup compliance threshold tahunan,
update state histori, proof f(S(T)), NIZK aggregation, dan integrasi settlement bank
(semua itu di luar work package IBC).

# Log Implementasi: Pedersen + Shuffle Argument (Rust)

Catatan kerja per fase — bukan cuma rencana, tapi apa yang **benar-benar
sudah dikerjakan** di tiap fase, supaya bisa lanjut kapan saja tanpa perlu
mengulang dari awal atau lupa keputusan yang sudah diambil.

---

## Fase 0 — Keputusan desain

**Yang dikerjakan:**
- Diputuskan target skala `N = 10.000` ciphertext.
- Dipilih dekomposisi Bayer-Groth `m = n = 100` (`N = m·n`) supaya
  komunikasi minimal `O(m+n)`.
- Diputuskan **tidak** implementasi FFT/NTT — di skala N=10k, perkalian
  polinomial naive `O(m²)` sudah cukup murah dibanding biaya eksponensiasi
  grup. Dicatat sebagai future work, bukan kebutuhan sekarang.
- Diputuskan semua modul baru (`scalar_ops`, `vector_commitment`,
  `product_argument`, `multiexp_argument`, `shuffle_argument`) — tidak
  reuse `Commitment` (IBC 3-generator) yang sudah ada, karena beda bentuk
  (1 nilai vs vektor).

**Status: selesai.**

---

## Fase 1 — `src/scalar_ops.rs`

**Yang dikerjakan:**
- Dibuat file baru berisi 7 fungsi: `powers_of`, `inner_product`,
  `hadamard_product`, `vec_add`, `vec_scale`, `poly_eval`, `product_check`.
- Ditulis 9 unit test, termasuk `permutation_invariance` (bukti properti
  Schwartz-Zippel: `product_check` sama untuk dua vektor yang saling
  permutasi) dan `non_permutation_changes_product_check` (negative test).
- Modul didaftarkan di `lib.rs` (`pub mod scalar_ops;`).
- Semua fungsi diisi manual oleh user, lalu diverifikasi lewat `cargo
  check` dan `cargo test scalar_ops`.
- Ditemukan & diperbaiki bug di luar scope Fase 1: `Cargo.toml` sempat
  ter-bump `sha2 = "0.11.0"` yang bentrok dengan `curve25519-dalek`
  (butuh `digest 0.10`) — dikembalikan ke `sha2 = "0.10"`. Baris
  `cargo-features = ["edition2024"]` juga dihapus (sudah stabil sejak
  Rust 1.85, cuma menyebabkan warning).

**Hasil akhir: 9/9 test pass.**

---

## Fase 2 — `src/vector_commitment.rs`

**Yang dikerjakan:**
- Dibuat file baru: struct `VectorCommitParams { g: Vec<RistrettoPoint>,
  h: RistrettoPoint }` dan `VectorCommitment(RistrettoPoint)`.
- Fungsi `setup(n)`, `commit_vector`, `verify_vector` disediakan sebagai
  skeleton (`todo!()`), lalu diisi manual oleh user.
- Ditulis 9 unit test: determinism setup, generator distinct/non-identity,
  konsistensi prefix antar-n, commit/verify, panic saat length mismatch,
  blinding menyembunyikan pesan, homomorfisme aditif, round-trip
  serialisasi.
- Modul didaftarkan di `lib.rs`.
- **Review teori**: ditemukan komentar kode salah klaim "RFC 9380" pada
  fungsi `hash_to_ristretto` / `setup`. Dicek langsung ke source
  `curve25519-dalek 4.1.3` — `RistrettoPoint::from_hash` ternyata
  mengikuti konstruksi Ristretto/Decaf (Elligator2 atas 64-byte uniform,
  yang distandardisasi belakangan sebagai **RFC 9496**), bukan RFC 9380
  `hash_to_curve` (`expand_message_xmd` + isogeny map) — dan RFC 9380
  sendiri memang tidak punya ciphersuite untuk Ristretto. Komentar yang
  salah klaim dihapus/diperbaiki.
- Sempat dibahas alternatif implementasi `expand_message_xmd` (RFC 9380
  §5.3) sebagai pre-expansion sebelum Elligator2 — diputuskan **tidak
  dikerjakan**, karena threat model yang dilindungi `expand_message_xmd`
  (input panjang variabel dikontrol penyerang) tidak relevan di sini
  (semua label adalah konstanta publik saat compile-time).

**Hasil akhir: 9/9 test pass.**

---

## Fase 3 — Transcript extension (`src/transcript.rs`)

**Yang dikerjakan:**
- Ditambahkan 3 method baru ke trait `TranscriptProtocol` **tanpa
  mengubah method yang sudah ada** (`ibc_domain_sep`, `append_point`,
  `append_scalar`, `challenge_scalar` dibiarkan persis seperti semula):
  - `append_point_vec(label, points)`
  - `append_scalar_vec(label, scalars)`
  - `challenge_scalars(label, n)`
- Ketiganya masih `todo!()` — skeleton disediakan, badan fungsi belum
  diisi.
- Ditulis 10 unit test baru (determinism, non-collision saat panjang
  vektor beda, urutan berpengaruh, jumlah challenge sesuai request,
  pairwise distinct, kasus `n=0`) tanpa menyentuh test lama.

Semua 3 fungsi sudah diisi manual oleh user dan diverifikasi.

**Hasil akhir: 11/11 test pass (`cargo test transcript`).**

---

## Keputusan tambahan — Interaktif dulu, Fiat-Shamir belakangan

Ditemukan gap: diagram protokol di `papers/brief/Identity Binding
Commitment.pdf` (Protocol Identity Equality Proof, Value Verification
Proof, hal. 5-6) digambar sebagai **Sigma protocol interaktif murni**
("Verifier kirim challenges β" — verifier aktif kirim tantangan), sedangkan
kode yang sudah ada (`opening.rs`) sudah pakai **Fiat-Shamir**
(`transcript.challenge_scalar` — prover hitung sendiri `e` dari hash,
tidak butuh verifier online).

**Keputusan**: untuk Fase 4-6 (Product Argument, Multi-Exponentiation
Argument, Shuffle Argument) yang belum dikerjakan, dibangun **versi
interaktif dulu** (challenge dikirim manual, misal lewat parameter fungsi
atau disuplai test — bukan dari `transcript.challenge_scalar`), supaya:
- Logika matematika bisa diverifikasi independen dari mekanisme
  Fiat-Shamir (lebih gampang debug).
- Konsisten dengan diagram di paper (yang juga interaktif).

Fiat-Shamir (pakai `TranscriptProtocol` yang sudah dibangun di Fase 3)
ditambahkan **belakangan**, setelah versi interaktif tiap sub-protokol
terbukti benar — sebagai tahap konversi eksplisit, bukan dibangun sekaligus
dari awal.

`OpeningProof` yang sudah ada (di luar scope shuffle argument, sudah
selesai sebelum sesi ini) **tidak diubah** — tetap Fiat-Shamir seperti
semula.

---

## Keputusan tambahan — Urutan Fase 4/5 ditukar

Ditemukan saat mendesain Product Argument: `c_d` (vector commitment) cuma
1 elemen grup, dan `∏dᵢ = b` itu **relasi nonlinear** (perkalian n
variabel) di eksponen — Sigma protocol linear sederhana (pola
`OpeningProof`) tidak cukup untuk membuktikannya langsung.

Cara Bayer-Groth: pecah jadi partial product `bᵢ = d₁·...·dᵢ`, commit ke
`b`, lalu buktikan relasi `bᵢ = b_{i-1}·dᵢ` (Hadamard product) via random
challenge linearization — dan **setelah dilinearkan, yang tersisa untuk
dibuktikan adalah relasi multi-eksponensiasi**. Jadi Product Argument
**bergantung** pada Multi-Exponentiation Argument sebagai fondasi, bukan
sebaliknya.

Sebaliknya, Multi-Exponentiation Argument (`Y = ∏Xᵢ^{eᵢ}` untuk basis
publik `Xᵢ`, eksponen `e` yang sama dipakai di `c_e`) itu **relasi
linear** di eksponen — generalisasi langsung dari Schnorr protocol
(`opening.rs`) ke `n` generator, tidak butuh partial-product/Hadamard
trick apa pun. Jauh lebih sederhana untuk dibangun duluan.

**Keputusan**: tukar urutan — Fase 4 jadi Multi-Exponentiation Argument,
Fase 5 jadi Product Argument (dibangun di atas Fase 4).

---

## Fase 4 — Multi-Exponentiation Argument (interaktif dulu) *(belum dimulai)*

Rencana: `src/multiexp_argument.rs`. Buktikan pengetahuan `(e, r)` sehingga
sekaligus:
1. `c_e = commit_vector(pp, e, r)` — `e` konsisten dengan vector
   commitment yang sudah dipublikasikan.
2. `Y = ∏ᵢ Xᵢ^{eᵢ}` — eksponen yang sama, diterapkan ke basis publik
   `X₁..Xₙ`, menghasilkan target publik `Y`.

Tanpa membuka `e` atau `r`. Konstruksi langsung (bukan versi sublinear
`O(√N)` di paper — konsisten Fase 0), `O(n)` komunikasi: generalisasi
Schnorr 3-generator di `opening.rs` jadi `n+1` generator (`h, g₁..gₙ`
untuk `c_e`) + `n` basis (`X₁..Xₙ` untuk `Y`), berbagi witness `e` yang
sama di kedua persamaan.

**Versi interaktif** (dikerjakan dulu): `prove`/`verify` menerima
challenge sebagai parameter, bukan dari `Transcript`. Fiat-Shamir
menyusul belakangan.

**Status: selesai.** Diimplementasikan di `src/multiexp_argument.rs`
(bukan dipindah ke `src/shuffle/bayer_groth/` — file lama tetap di
root sesuai kesepakatan). 6/6 test pass (`cargo test multiexp_argument`).

---

## Keputusan tambahan — Ditemukan paper [13] (Groth 2009), Product Argument didesain ulang dari sana

Bayer-Groth 2012 Section 5 ternyata **bukan spesifikasi lengkap** — cuma
sketsa, sub-protokolnya dirujuk ke 2 paper lain:
- `[13]` Groth, "Linear Algebra with Sub-linear Zero-Knowledge Arguments"
  (CRYPTO 2009) — **berhasil didapat**, diunduh ke
  `papers/shuffle/Groth2009_LinearAlgebra_SublinearZK.pdf`.
- `[14]` Groth, "A verifiable secret shuffle of homomorphic encryptions"
  (J. Cryptology 2010) — tidak berhasil didapat, **tidak jadi
  diperlukan** karena solusi akhir cukup dibangun dari `[13]` saja.

Dari `[13]` Section 4.1 ("the minimal case") didapat formula **lengkap
dan konkret** untuk protokol `z = x·y` (bukti perkalian 2 skalar yang
di-commit) — dipakai sebagai gerbang perkalian untuk chain partial-product
Product Argument.

Satu komponen **tidak ada di kedua paper** dan didesain sendiri (bukan
transkripsi literal): kedua paper selalu meng-commit matriks per-baris
(tiap baris = 1 vector commitment terpisah), sedangkan `VectorCommitment`
kita meng-commit **seluruh** vektor `d` jadi **1 elemen grup kompak**. Jadi
dibutuhkan langkah tambahan "coordinate link" — bukti bahwa commitment
skalar segar untuk `dᵢ` konsisten dengan koordinat ke-i `c_d` — sebelum
partial-product chain bisa jalan. Ini spesialisasi dari argumen umum
`z = x·yᵀ` di `[13]` Section 4 untuk kasus `y = eᵢ` (basis vector publik),
yang runtuh jadi generalized Schnorr linear sederhana (mirip struktur
`MultiExpArgument`).

**Konsekuensi efisiensi**: konstruksi ini `O(n²)` komunikasi (n coordinate
link × O(n) skalar tiap link), bukan `O(n)` seperti Hadamard argument asli
paper (yang detailnya tidak tersedia). Diterima sesuai keputusan Fase 0
("naive cukup untuk skala pengembangan sekarang"), dicatat sebagai
keterbatasan constructive choice, bukan bug.

---

## Fase 5 — Product Argument (dibangun di atas Fase 4) *(selesai)*

Diimplementasikan di `src/shuffle/bayer_groth/` (folder baru):
- `scalar_commitment.rs` — Pedersen commitment 2-generator untuk 1 skalar
  (`com(v;r) = h·r + g·v`), dipakai gerbang perkalian & coordinate link.
- `scalar_product_gate.rs` — gerbang `z = x·y`, transkripsi langsung dari
  Groth[13] Section 4.1 (kasus `n=1`).
- `coordinate_link_argument.rs` — link koordinat ke-i `c_d` ↔ commitment
  skalar segar, desain sendiri (lihat catatan di atas).
- `product_argument.rs` — orkestrasi: extract tiap `dᵢ` via coordinate
  link, chain `n-1` gerbang perkalian atas partial product
  `pᵢ = p_{i-1}·dᵢ`, cek akhir `p_n` cocok publik `b`.

**Hasil akhir: 72/72 test pass di seluruh crate** (`cargo test`), termasuk
test positif, negative (target salah, commitment salah, gate di-tamper,
challenge salah saat verify, panic saat length mismatch), dan edge case
vektor 1-elemen.

---

## Fase 6 — Shuffle Argument gabungan — **permutation-binding core** *(selesai, scope dipersempit)*

**Keputusan scope**: Section 3 paper sebenarnya punya 2 bagian paralel:
(1) bukti permutasi sama dipakai di `c_A` dan `c_B` (Schwartz-Zippel, pakai
Product Argument) — (2) bukti hasil shuffle ciphertext ElGamal benar
(butuh Multi-Exp Argument atas ciphertext ElGamal asli). Project ini
**belum punya modul ElGamal sama sekali**, jadi diputuskan: **kerjakan
bagian (1) saja** untuk Fase 6. Bagian (2) jadi future work eksplisit
begitu ElGamal encryption module dibangun.

Diimplementasikan di `src/shuffle/bayer_groth/shuffle_argument.rs`:
- Commit `a = π(1..N)` (nilai 1-indexed, `π(i)+1`) → `c_A`.
- Challenge publik `x` → commit `b = x^{π(1..N)}` → `c_B`.
- Challenge publik `y, z` → hitung `d = y·a+b`, `t` (randomness gabungan
  via homomorfisme) → jalankan `ProductArgument` (Fase 5) pada `(d-z)`,
  target publik `∏(y·i + xⁱ - z)` untuk `i=1..N` (dihitung verifier
  sendiri, tidak permutasi).
- **Koreksi dari cheat sheet awal**: cheat sheet sesi ini sempat menulis
  `y^i` (pangkat) untuk suku linear challenge `y` — setelah baca paper
  asli langsung, formula yang benar adalah `y·i` (perkalian skalar `y`
  dengan index literal `i`), bukan `y` dipangkatkan. Kode & roadmap sudah
  konsisten pakai `y·i`.
- `c_Dz` (commitment ke `d-z`) diturunkan verifier secara homomorfik dari
  `c_A, c_B, y, z` tanpa prover perlu kirim apa pun tambahan.

**Hasil akhir: 79/79 test pass di seluruh crate** (`cargo test`), termasuk
`mismatched_permutations_between_a_and_b_fails` (permutasi beda dipakai di
`c_A` vs `c_B` → verify gagal) dan `not_a_permutation_fails` (vektor bukan
permutasi valid → verify gagal) — dua test ini yang membuktikan properti
inti Schwartz-Zippel benar-benar berfungsi.

**Catatan**: sempat ada bug pada `debug_assert_eq!` di
`ProductArgument::prove` yang mencegat skenario "prover curang" sebelum
sempat sampai ke `verify()` (sama seperti bug serupa yang ditemukan &
diperbaiki di `ScalarProductGate::prove` sebelumnya) — dihapus, karena
sifat Sigma protocol: `verify()` yang bertanggung jawab menolak proof
tidak sah, bukan `prove()` yang panic duluan.

---

## Keputusan tambahan — Batching coordinate link: O(n²) → O(n)

Benchmark pertama (lihat Fase 8) menunjukkan `O(n²)` benar-benar
impraktis: proyeksi N=10.000 adalah **~110 menit proof, ~82 menit
verify, ~3 GB proof size**. Ditemukan solusi tanpa perlu restrukturisasi
besar (dekomposisi matriks `m×n` ala paper) — pakai teknik **Groth[13]
Section 3.1** ("Reducing Many Equations to a Single Equation"): alih-alih
`n` bukti coordinate-link terpisah (tiap satu `O(n)` → total `O(n²)`),
gabung jadi **1 bukti batched** pakai bobot Vandermonde
`w = (1, e, e², ..., e^{n-1})` dari challenge baru `link_challenge`.
Soundness tetap terjamin Schwartz-Zippel (prover curang di 1 koordinat
lolos dengan probabilitas `≤(n-1)/q`, diabaikan).

**Perubahan**: `coordinate_link_argument.rs` ditulis ulang (1 instance,
bukan `Vec<CoordinateLinkArgument>`), `product_argument.rs` &
`shuffle_argument.rs` menyesuaikan (`coord_link` field tunggal, parameter
`link_challenge` baru ditambahkan ke `prove`/`verify`).

**Hasil**: 81/81 test pass. Benchmark ulang (`examples/shuffle_bench.rs`):

| N | Sebelum (`O(n²)`) | Sesudah (`O(n)`) |
|---|---|---|
| 1000 | 66.2 s proof / 30.98 MB | **0.45 s proof / 374.91 KB** |
| 10000 | proyeksi ~110 menit / ~3 GB | **4.63 s proof / 3.66 MB** |

Masih bukan `O(√N)` penuh sesuai paper (itu butuh dekomposisi matriks
`m×n` + reduksi rekursif Groth[13] Section 4.2/4.3 — restrukturisasi
besar, disepakati **tidak dikerjakan** untuk sekarang), tapi `O(n)` sudah
sangat praktis di skala N=10.000 dan sebanding dengan shuffle argument
non-sublinear lain di literatur (Table 1 paper Bayer-Groth: `O(N)` itu
level Furukawa-Sako dkk).

---

## Fase 7 — Testing & contoh end-to-end *(sebagian selesai)*

`examples/shuffle_bench.rs` — **selesai**. Mengukur waktu proof, waktu
verify, dan ukuran proof `ShuffleArgument` di beberapa N (default:
10, 50, 100, 500, 1000, 10.000), mencetak tabel format "Metriks" sesuai
`papers/brief/Identity Binding Commitment.pdf` (Shuffle proof time,
Shuffle verify time, proof size). Jalankan dengan
`cargo run --release --example shuffle_bench` (selalu pakai `--release`),
atau `-- 100 1000 10000` untuk N kustom.

`examples/shuffle_demo.rs` — **selesai**. Walkthrough naratif protokol
interaktif (N=4, biar trace-nya kebaca semua di layar): tiap round
di-`println!` sebagai "PayPay (Prover) ... → kirim ... ke Alipay+
(Verifier)" / "Alipay+ ... → kirim ...", termasuk penegasan eksplisit
bagian yang **tidak** dikirim (`c_{d-z}` diturunkan sendiri oleh
verifier, bukan diterima dari prover) — sesuai alur yang diverifikasi
manual bareng user di Fase 9. Ada 2 skenario: shuffle jujur (→ `SHUFFLE
DITERIMA`) dan shuffle curang (`C'` dikorup setelah proof dibuat →
`DITOLAK`, membuktikan soundness). Jalankan dengan
`cargo run --release --example shuffle_demo`.

Rencana sisa: `tests/shuffle_e2e.rs` (test integrasi terpisah dari unit
test, format assert bukan tabel/narasi) — belum dikerjakan, tapi
`shuffle_bench.rs` + `shuffle_demo.rs` sudah menutupi kebutuhan validasi
end-to-end secara praktis.

---

## Fase 8 — Benchmark *(selesai, jadi bagian dari Fase 7)*

Dikerjakan sebagai `examples/shuffle_bench.rs` (pakai `std::time::Instant`
manual, bukan `criterion` — tidak perlu dependency tambahan, cukup untuk
kebutuhan tabel metrik). Lihat hasil di atas.

---

## Fase 9 — Shuffle Consistency Argument ("Bagian 2", menutup celah) *(selesai)*

Ditemukan lewat review alur manual (diskusi step-by-step dengan user):
`ShuffleArgument` sebelumnya **hanya** membuktikan `c_A`/`c_B` konsisten
secara internal — tidak pernah terikat ke commitment transaksi asli
(`C_1..C_N`) atau hasil shuffle-nya (`C'_1..C'_N`). Signature
`ShuffleArgument::prove`/`verify` bahkan tidak punya parameter itu sama
sekali. Ini "celah fatal" kalau dianggap selesai tanpanya.

**Solusi (Pedersen-only, translasi dari `C' = C_π(i)·Epk(1;ρᵢ)` versi
ElGamal paper)**: `ShuffleConsistencyArgument` baru
(`shuffle_consistency_argument.rs`), generalisasi `MultiExpArgument`
dengan 1 term blinding tambahan di sisi target. Derivasi (diverifikasi
aljabar via reindexing `j=π(i)`, sah karena `π` bijeksi):

```
C'ᵢ = C_π(i) + h·ρᵢ           (rerandomisasi per-elemen)
L   = Σᵢ Cᵢ·xⁱ                 (target publik, verifier hitung sendiri)
=> L = Σᵢ C'ᵢ·bᵢ + h·ρ'        , ρ' = -Σᵢρᵢ·bᵢ   (witness prover)
```

`b` di sini SAMA PERSIS vektor yang sudah di-commit di `c_B` (Round 2),
jadi tidak perlu commitment baru — cukup 1 sub-argumen linear tambahan
(struktur identik `MultiExpArgument`, `O(n)`).

**Wiring ke `ShuffleArgument`**:
- `prove()` sekarang terima `c: &[RistrettoPoint]` (baseline),
  `c_prime: &[RistrettoPoint]` (hasil shuffle), `rho_prime: Scalar`
  (witness) — parameter baru.
- `verify()` terima `c`, `c_prime`, dan return `true` **hanya jika KEDUA**
  `product_proof.verify(...)` **dan** `consistency_proof.verify(...)`
  lolos (`valid₁ ∧ valid₂` sesuai analisis alur manual).
- `examples/shuffle_bench.rs` diupdate (`build_shuffle()` helper generate
  skenario `C`/`C'`/`ρ'` valid untuk tiap N).

**Hasil**: 87/87 test pass (naik dari 81 — 5 test baru
`shuffle_consistency_argument`, 1 test baru `wrong_shuffle_output_fails`
di `shuffle_argument`). Benchmark tetap cepat: N=10.000 masih ~4.6s
proof / ~4.4s verify / 3.97 MB (naik tipis dari 3.66 MB karena
`consistency_proof` tambahan, tapi tetap `O(n)` total).

---

## Cara run

```bash
cargo check                      # cek compile cepat
cargo test                       # semua test
cargo test <nama_modul>          # test satu modul, mis. cargo test scalar_ops
cargo test <nama_modul> -- --nocapture
cargo run --example shuffle_demo # setelah Fase 7
cargo bench                      # setelah Fase 8
```

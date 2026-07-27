# Catatan Implementasi: Sum Verification (Stage 3)

Dokumen ini mencatat implementasi Stage 3 ("Sum Verification") dari sistem
4-stage. Lebih pendek dari `persephone-implementation-notes.md` (Stage 4)
dan `complexity-analysis-notes.md` (Stage 1) karena — sesuai dugaan awal
sebelum dikerjakan — **stage ini memang tidak butuh protokol ZK baru**,
sekarang terkonfirmasi lewat implementasi + test, bukan cuma dugaan.

---

## Apa yang dibuktikan, dan kenapa itu "gratis"

`S^T` = jumlah nilai transaksi yang aktif dalam sliding window saat ini.
Setiap transaksi `i` sudah dikomit sebagai `c_i = Commit(v_i; r_i)`
(Pedersen, 2-generator, lihat di bawah). Karena Pedersen commitment
**additively homomorphic**, `c_1 + c_2 + ... + c_n = Commit(sum v_i;
sum r_i)` adalah **identitas matematis** — bukan klaim yang butuh
dibuktikan. Siapa pun (verifier) bisa menghitung `c_S^T = sum_i c_i`
langsung dari commitment publik, dan sifat *binding* tiap `c_i` sendiri
sudah menjamin tidak ada cara lain untuk membuka `c_S^T` selain ke
`sum v_i`. Ini persis yang dibuktikan oleh test
`sum_matches_individually_summed_witness` di `src/sum_verification/mod.rs`.

## Kenapa `ScalarCommitment`, bukan `Commitment` (3-generator) atau `VectorCommitment`

- [`crate::commitment::Commitment`] (dipakai fondasi IBC) mengikat
  `(identity, value, blinding)` jadi satu — menjumlahkan beberapa itu
  akan ikut menjumlahkan komponen identity, yang tidak punya makna di
  sini (stage ini menjumlahkan *value* transaksi seorang user, bukan
  identitas).
- [`crate::vector_commitment::VectorCommitment`] (dipakai Stage 1)
  didesain untuk commit SATU batch besar (`N` elemen jadi satu titik),
  bukan untuk menjumlahkan banyak commitment individual.
- [`crate::shuffle::bayer_groth::scalar_commitment::ScalarCommitment`]
  (2-generator, `g^v h^r`) — dipakai Stage 4 (Persephone) — cocok
  persis: satu nilai + satu randomness per commitment, dan penting,
  **generator yang SAMA dengan yang dipakai mesin Persephone**, jadi
  `c_S^T` hasil jumlah di sini langsung bisa dipakai sebagai `c_xt`
  Persephone tanpa konversi.

## Integrasi ke Stage 4 (BUKAN dibangun ke dalam `chain_argument.rs`)

`VerifyRangesStep::prove` menerima `(x_t, r_xt)` sebagai witness opaque —
dia tidak tahu dan tidak peduli itu datang dari mana. PayPay menghitung
`(S^T, r_sum)` lewat `sum_witness` dari `(value_i, randomness_i)` privat
miliknya sendiri, lalu memasukkannya LANGSUNG sebagai `(x_t, r_xt)`.
Kewajiban EKSTRA di sisi verifier — mengecek `step.c_xt` benar-benar
sama dengan `sum_commitments(&active_commitments)` yang dihitung sendiri
dari commitment transaksi publik, bukan sekadar nilai yang PayPay
karang — adalah pengecekan level APLIKASI yang dilapis DI ATAS (bukan
DI DALAM) `VerifyRangesStep::verify`. Ini meniru pola yang sama dengan
`f_update` yang juga dijaga tetap eksternal dari `chain_argument.rs`.

**Temuan penting saat membangun demo pipeline-nya**: `VerifyRangesStep::prove`
awalnya mengetik `r_xt` sebagai `u64` (mask kecil segar) — tapi `r_sum`
(hasil `sum_witness`, jumlah beberapa randomness Pedersen sembarang) pada
umumnya BUKAN `u64` yang kecil. Ini persis kelas bug yang sama yang sudah
diperbaiki di `mult_nnp_gate.rs`/`commitment_refresh.rs` sebelumnya
(randomness commitment ASLI/turunan harus `Scalar` penuh, bukan `u64`,
karena tidak ada alasan aljabar untuk membatasinya kecil — lihat
`persephone-implementation-notes.md`). Diperbaiki di `chain_argument.rs`
(`r_xt: u64` -> `r_xt: Scalar`), dan seluruh call-site lama
(`persephone_demo.rs`, `persephone_bench.rs`, `persephone_compare.rs`,
test `chain_argument.rs` sendiri) disesuaikan. Ini contoh konkret lain
kenapa membangun demo/pipeline INTEGRASI (bukan cuma unit test per modul)
berguna — bug ini baru ketahuan saat modul-modul yang sudah "selesai"
dipakai bersamaan dengan cara yang sedikit berbeda dari asumsi awal.

## Yang diimplementasikan

`src/sum_verification/mod.rs`:
- `sum_commitments(&[ScalarCommitment]) -> ScalarCommitment` — sisi
  verifier, murni penjumlahan titik EC, tidak ada bukti ZK.
- `sum_witness(&[u64], &[Scalar]) -> (u64, Scalar)` — sisi prover,
  menjumlahkan value & randomness privat.

5 test lolos di percobaan pertama (match dengan witness individual,
himpunan kosong, satu commitment, commitment yang di-tamper memutus
kecocokan, panic saat panjang input tidak sama).

`examples/sum_verification/demo.rs` — trace pseudocode+timer (format
sama dengan `persephone_demo.rs`) untuk pipa
LENGKAP: 4 transaksi masuk satu per satu, `S^T` dihitung ulang &
dicek ulang ke Persephone tiap kali (`f_update` = fungsi identitas di
sini — `l=0, u=threshold` TETAP tiap ronde, contoh valid paling
sederhana dari eq. 4/5 Persephone), plus demo negatif yang secara
eksplisit menunjukkan KENAPA pengecekan `step.c_xt == sum_commitments(...)`
penting: `step.Verify()` SENDIRI lolos untuk `x_t` yang dikarang PayPay
(1, bukan `S^T` sebenarnya) karena secara internal tetap konsisten —
cuma pengecekan eksternal yang menangkap kecurangannya. Total test
seluruh crate: **190/190**, 0 gagal.

## Yang masih bergantung pada Stage 2

"Aktif" di sini berarti apa pun yang nanti didefinisikan Stage 2
(Oblivious Verified Update, belum dikerjakan) sebagai keanggotaan
window saat ini. Modul ini menerima himpunan aktif sebagai
`&[ScalarCommitment]` polos, bukan menyelesaikan masalah pelacakannya
sendiri — scoping yang sama dengan `f_update`-nya Persephone.

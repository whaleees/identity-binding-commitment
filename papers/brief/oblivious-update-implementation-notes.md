# Catatan Implementasi: Oblivious Verified Update (Stage 2)

Dokumen ini mencatat implementasi Stage 2 dari sistem 4-stage. **Beda
dari Stage 1/3/4 dalam satu hal penting: ini BUKAN transkripsi paper.**
Kandidat paper aslinya (Solidus/PVORM) dibaca penuh, ternyata konstruksi
intinya tidak bisa ditranskripsi dari sumber yang tersedia — jadi
implementasi ini adalah desain baru yang MENGGUNAKAN KEMBALI mesin
Stage 1 & Stage 4 yang sudah ada, bukan derivasi dari paper manapun.
Dicatat sejujur mungkin, sesuai norma yang dipegang sepanjang proyek ini.

> **Model entitas**: `N` di seluruh dokumen ini adalah `N` TRANSAKSI
> milik SATU user yang sama (histori transaksinya sendiri di sliding
> window), BUKAN `N` user berbeda — sesuai `context.md` §0: "PayPay
> mengacak dan memperbarui histori transaksi user (tunggal) secara
> oblivious." Dan "usia" (dipakai `ExpiryUpdateArgument`) adalah usia
> TRANSAKSI (bulan sejak masuk window), bukan usia orang. Kedua istilah
> ini sempat salah kaprah di demo/dokumen awal — diperbaiki 2026-07-24.

---

## Kenapa bukan PVORM/Solidus

PVORM ([Solidus](../Solidus-Confidential-Distributed-Ledger-Transactions-via-PVORM.pdf))
dibaca penuh (bukan cuma abstrak), termasuk Appendix B (konstruksi
konkret) dan Appendix A.2-A.6 (primitif pendukung). Temuan:

1. **Circuit ORAM** (struktur pohon bucket + algoritma eviction
   deterministik) adalah lapisan STRUKTUR DATA/ALGORITMA, bukan cuma
   kriptografi — jauh lebih besar cakupannya dari apa pun yang dibangun
   di proyek ini sejauh ini.
2. **"Double ElGamal swap" GSP** — primitif kriptografi INTI yang
   membuktikan sebuah swap kondisional dua pasang ciphertext dilakukan
   benar — paper Solidus menunjukkan ALGORITMA swap-nya (Appendix A.4),
   tapi untuk BUKTI KEBENARANNYA secara eksplisit menyatakan "specified
   in [33]" — paper LAIN yang tidak ada di `papers/`.
3. Algoritma eviction Circuit ORAM sendiri juga dirujuk ke paper
   aslinya [62], juga tidak tersedia.

Ini PERSIS pola yang sama dengan Product Argument Bayer-Groth 2012 dulu
(rujuk "the full paper" yang tidak tersedia) — bedanya di sini DUA
komponen sekaligus (primitif kriptografi inti DAN struktur data
pendukungnya) merujuk ke sumber luar yang tidak kita punya, bukan cuma
satu sub-langkah kecil. User diberi pilihan (lihat riwayat percakapan)
dan memilih: **pakai ulang mesin shuffle Stage 1, bukan coba
merekonstruksi PVORM dari nol.**

## Desain: shuffle + update-satu-slot, bukan ORAM

Wawasan kunci: `ShuffleArgument`/`ShuffleArgumentPure` (Stage 1) SUDAH
membuktikan "C' adalah pengacakan sah dari C di bawah permutasi rahasia
π" — dan π yang rahasia & acak-baru-tiap-ronde itu SENDIRI sudah cukup
untuk menyembunyikan korespondensi index. Jadi:

1. PayPay memilih π sedemikian hingga `π(N-1) = k`, dengan `k` = index
   transaksi ASLI yang mau diperbarui (rahasia). Karena π rahasia & acak
   fresh tiap ronde, "yang diperbarui SELALU posisi N-1 di array hasil
   acak" TIDAK membocorkan `k` — pengamat yang tidak tahu π tidak bisa
   menghubungkan posisi N-1 balik ke index asli.
2. Jalankan `ShuffleArgument::prove`/`verify` **APA ADANYA, tanpa
   modifikasi** — separuh soal shuffle-nya murni pakai ulang Stage 1.
3. PayPay publikasikan `c_delta` (commitment segar ke delta rahasia).
   Verifier hitung `c_final = c_prime[N-1] + c_delta` — penjumlahan
   titik publik, BUKAN klaim baru yang perlu dibuktikan (homomorfisme
   Pedersen, sama semangatnya dengan Stage 3).
4. `ValueSwitchGate` (BARU, lihat di bawah) menghubungkan `c_final`
   (generator `VectorCommitParams`, konvensi Stage 1) ke
   `c_new_balance` segar (generator `ScalarCommitParams`, konvensi
   Stage 4).
5. `ZkrpGate::prove`/`verify` (Stage 4) — **APA ADANYA, tanpa
   modifikasi** — membuktikan `0 <= saldo_baru <= bound_b`.

Dari 5 langkah di atas, 2 (langkah 2 & 5) adalah pakai-ulang PERSIS dari
stage lain, tanpa perubahan sedikit pun — bukti nyata bahwa arah "pakai
ulang" yang dipilih user benar-benar menghemat usaha, bukan cuma slogan.

## `ValueSwitchGate` — satu-satunya derivasi kriptografi baru di stage ini

`src/oblivious_update/value_switch_gate.rs`: Sigma-protocol AND-composition
standar (bukan dari paper manapun, teknik buku-teks) yang berbagi SATU
variabel respons (`z_v`) di dua persamaan verifikasi sekaligus — itulah
yang mengikat dua commitment (generator beda) ke nilai rahasia yang
SAMA. Diverifikasi aljabar tangan sebelum implementasi (lihat doc
comment di file-nya untuk derivasi lengkap): kedua sisi persamaan
verifikasi terbukti cocok persis untuk prover jujur, dan ekstraksi
special-soundness standar (dua transcript diterima di challenge beda
menghasilkan `v` yang sama dari KEDUA persamaan, karena `z_v` dibagi
bersama) menjamin soundness. **5/5 test lolos di percobaan pertama.**

## Orkestrasi: `ObliviousUpdateArgument`

`src/oblivious_update/oblivious_update_argument.rs` — merangkai kelima
langkah di atas. **12/12 test lolos di percobaan pertama** (termasuk
compile bersih tanpa iterasi), mencakup:

- Update jujur, delta positif (deposit) dan negatif (penarikan).
- Prover panic saat hasil update akan negatif atau melebihi `bound_b`
  (pengaman prover, bukan properti yang diuji verifier).
- `c_delta` dikorup -> ditolak.
- Output shuffle (`c_prime`) dikorup -> ditolak (mengonfirmasi
  ke-oblivious-an tetap terjaga: memalsukan bagian shuffle mana pun
  merusak seluruh proof, bukan cuma bagian yang "kelihatan" berubah).
- Challenge salah -> ditolak.

Total test seluruh crate: **202/202**, 0 gagal, 0 warning baru.

## Yang sengaja TIDAK diklaim

- **Bukan O(log N)** seperti PVORM/ORAM asli — biaya mendominasi oleh
  `ShuffleArgument`, yang (seperti dicatat di
  `complexity-analysis-notes.md`) `O(N)` end-to-end. Untuk skala window
  kepatuhan (bukan skala jutaan transaksi seperti Solidus), ini trade-off
  yang masuk akal — dikonfirmasi lewat pilihan eksplisit user, bukan
  diasumsikan.
- **Hanya SATU slot per proof** — memperbarui banyak transaksi sekaligus
  butuh banyak proof terpisah (atau perluasan multi-slot yang belum
  dibangun).
- Konvensi "target selalu posisi N-1" itu sendiri TIDAK
  membocorkan apa pun (dijelaskan di atas).

## `ExpiryUpdateArgument` — bagian kedua Stage 2 ("verified to-do list"/expiry), file TERPISAH dari `ObliviousUpdateArgument`

`src/oblivious_update/expiry_update_argument.rs` — sengaja file BARU,
bukan modifikasi `oblivious_update_argument.rs` (yang tetap dipakai
apa adanya untuk update saldo bebas/tidak-bersyarat). Alasan sama
dengan `hadamard_product_gate.rs` dibiarkan berdampingan dengan
`hadamard_product_argument.rs` yang menggantikannya untuk
`ShuffleArgumentPure` — dua statement yang beda (update bebas vs.
"zeroing bersyarat usia") pantas jadi dua struct, bukan satu struct
dengan flag/cabang.

Bedanya dari `ObliviousUpdateArgument`: `delta` di sini **bukan pilihan
prover** — dipaksa `= -saldo_lama` (transaksi harus berakhir tepat di `0`),
dan pemaksaan itu HANYA valid kalau disertai bukti ZK bahwa usia transaksi
(bulan) `>= 12`. `range_proof: ZkrpGate` (batas dua sisi `[0,B]`) diganti
`age_proof: MultNnpGate` (batas satu sisi `>= 12`, dipanggil LANGSUNG,
bukan lewat `ZkrpGate`, karena `ZkrpGate` sendiri adalah wrapper
`MultNnpGate` khusus untuk kasus DUA sisi — lihat doc comment
`zkrp_gate.rs`).

**Verifikasi arsitektur sebelum implementasi** (diminta eksplisit untuk
bab metodologi skripsi): dibaca `shuffle_argument.rs` penuh untuk
memastikan — dari kode, bukan asumsi — apakah bagian permutation-binding
(`ProductArgument`) bisa dipisah dari bagian consistency-check
(`ShuffleConsistencyArgumentSqrt`). Ternyata YA: `ProductArgument` tidak
pernah menyentuh commitment baseline/output asli, hanya
`c_a_rows`/`c_b_rows`; `ShuffleConsistencyArgumentSqrt` menerima
`c_prime_rows`/`b_rows`/`s_b_rows` sebagai parameter independen di
`prove`/`verify`-nya sendiri. Bukti konkret: `shuffle_argument.rs` SUDAH
punya test (`mismatched_permutations_between_a_and_b_fails`) yang
memanggil kedua bagian ini terpisah, melewati wrapper `ShuffleArgument`.
Jadi desainnya: bangun `a`/`b`/`c_a_rows`/`c_b_rows` SATU KALI dari
permutasi rahasia, jalankan `ProductArgument::prove` SATU KALI, lalu
jalankan `ShuffleConsistencyArgumentSqrt::prove` DUA KALI — sekali untuk
array nilai (value), sekali untuk array usia (age) — keduanya memakai
`b_rows`/`s_b_rows`/`c_b_rows` yang SAMA. Berbagi `c_b_rows` yang sama
persis inilah yang mengikat value dan age ke permutasi rahasia yang
sama, tanpa perlu redesain commitment gabungan.

Dua kesenjangan desain di luar draf awal, ditemukan & diberitahukan ke
user sebelum implementasi:

1. **Age butuh `ValueSwitchGate` KEDUA** (`age_switch_proof`) — sama
   seperti value, usia juga hidup di domain generator
   `VectorCommitParams` di dalam grid shuffle, sementara `MultNnpGate`
   butuh domain `ScalarCommitParams`. `ValueSwitchGate` dipakai ulang
   dua kali (bukan sekali), bukan didesain ulang.
2. **Saldo akhir harus tepat `0`** — bukan cuma "di dalam batas" seperti
   `ObliviousUpdateArgument`. Daripada menambah gate kriptografi ketiga,
   `r_new_balance` (blinding `c_new_balance = commit_scalar(pp,0,r)`)
   cukup DIBUKA langsung — hasil "transaksi di-zero" bukan informasi sensitif
   untuk operasi expiry (itu memang definisi operasinya), jadi verifier
   tinggal cek `c_new_balance == h*r_new_balance` secara langsung.
   `switch_proof` tetap melakukan kerja nyatanya: mengikat `c_new_balance`
   publik ini ke `c_value_final` yang TERSEMBUNYI (transaksi mana & saldo
   lamanya tetap rahasia).

`w1 := age - 12`, `w2 := 1`, `c_w2 := commit_u64(scalar_pp, 1, 0)` (commit
publik ke konstanta 1) — persis spesifikasi user, dan `c_w1` diturunkan
homomorfik dari `c_age_scalar - 12*scalar_pp.g`, pola yang sama dengan
`c_{B-l}` di `chain_argument.rs`/`zkrp_gate.rs`.

**8/8 test lolos di percobaan pertama** (build+test bersih tanpa
iterasi), termasuk `premature_expiry_rejected_at_protocol_level` — bukan
cuma Rust panic: `c_age_scalar` jujur (usia 9 bulan) di-fix DULU, lalu
"prover curang" disimulasikan memanggil `MultNnpGate::prove` langsung
dengan `w1` palsu (`0`, klaim "usia>=12") dan `r_w1` yang TIDAK cocok
dengan binding asli — `verify()` terhadap `c_w1` ASLI menolak (hash
Lambda tidak cocok), membuktikan penolakan terjadi di level protokol
kriptografi, bukan sekadar guard Rust. Total test seluruh crate:
**265/265**, 0 gagal, 0 warning baru.
`oblivious_update_argument.rs`/`zkrp_gate.rs`/`mult_nnp_gate.rs` tetap
tidak tersentuh — semua reuse lewat fungsi publik yang sudah ada.

### Demo (`ExpiryUpdateArgument`)

`examples/oblivious_update/expiry_demo.rs` — format sama dengan
`demo.rs` (trace pseudocode + timer per step). SATU user dengan 5
transaksi miliknya sendiri (usia campuran, sebagian eligible sebagian
belum); satu transaksi eligible (dipilih rahasia) di-expire, plus dua
demo negatif: percobaan expire transaksi yang BELUM
eligible (ditolak di level protokol, bukan Rust panic — pola sama
dengan `premature_expiry_rejected_at_protocol_level`) dan `c_delta`
yang dikorup. Jalankan:

```sh
cargo run --release --example oblivious_update_expiry_demo
```

Angka terukur (N=5, sekali jalan, skala demo — bukan benchmark
T-scaling formal seperti stage lain): prove &asymp;5.7 ms, verify
&asymp;5.2 ms, ukuran proof &asymp;3.09 KB.

## Demo

`examples/oblivious_update/demo.rs` — trace pseudocode+timer (format
sama dengan demo stage lain); SATU user dengan 5 transaksi miliknya
sendiri di sliding window, satu di antaranya (dipilih rahasia PayPay)
menerima update nilai, plus demo negatif. Perlu diperhatikan:
`MultNnpParams::demo_scale()`'s `value_bound` (2^20) membatasi `bound_b`
harus <= itu (ZkrpGate butuh baik saldo baru maupun `bound_b - saldo_baru`
representable dalam batas itu) — demo memakai skala saldo yang
disesuaikan (ratusan ribu, bukan jutaan) supaya cocok dengan parameter
demo Persephone yang sudah ada.

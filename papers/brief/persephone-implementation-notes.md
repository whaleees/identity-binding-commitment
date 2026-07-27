# Catatan Implementasi: Persephone (Stage 4 — Threshold Check)

Dokumen ini mencatat implementasi Persephone (`papers/range-check/Persephone.pdf`,
"Zero-Knowledge Multiplicative Non-Negative Proof for Sequential Private
Range Verification") sebagai Stage 4 dari sistem 4-stage
("Verifiable Shuffle and Sliding-Window Compliance", lihat
`papers/brief/Identity Binding Commitment.pdf`). **Berbeda dari
`complexity-analysis-notes.md`, yang secara eksplisit hanya mencakup
Stage 1 (Product Argument shuffle)** — dokumen ini dipisah supaya scope
masing-masing tetap jelas.

---

## Konteks: kenapa Persephone

Stage 4 butuh membuktikan `F(S^T) <= threshold` (jumlah transaksi dalam
sliding window tidak melebihi limit) tanpa membuka `S^T` maupun
`threshold`nya — sebuah *zero-knowledge range proof*. Persephone dipilih
user secara eksplisit (bukan Bulletproofs/Bulletproofs++ yang juga ada di
`papers/`) karena kasus penggunaan proyek ini persis skenario yang
diformalkan paper: **sequential private range verification** — bukan
satu pengecekan range yang berdiri sendiri, melainkan serangkaian
pengecekan yang saling terhubung antar waktu (`t=0,1,2,...`), dengan hasil
verifikasi satu langkah dipakai sebagai basis langkah berikutnya. Ini
persis pola "sliding window": tiap transaksi baru perlu dicek terhadap
sisa limit yang tersisa dari transaksi-transaksi sebelumnya.

## Ekstraksi PDF: pola yang sama dengan Groth 2010

`pdftotext` merusak notasi matematika padat (subscript, superscript,
huruf Yunani) di formula Sigma-protocol Persephone — sama seperti Groth
2010 Figure 1 sebelumnya (lihat "Tahap 8" di `complexity-analysis-notes.md`).
User mengirim screenshot untuk 3 protokol (halaman 7, 9, 16), plus
Protocol 4 (halaman 17, versi ZKRP asli/CKLR yang jadi basis adaptasi
Persephone) untuk cross-check.

**Temuan penting**: verifikasi aljabar manual terhadap Protocol 2
(ZK-MultNNP) awalnya TIDAK cocok — ada selisih persis satu faktor
`gamma` di sisi eksponen-`g`, dan ekspresi 3-square (`y1²+y2²+y3² =
4w1w2+1`) tidak sepenuhnya terserap ke persamaan verifikasi. Setelah
membandingkan dengan Protocol 4 (struktur identik, lebih mudah dibaca
di screenshot), ditemukan ada faktor `g^gamma` tersendiri di baris
verifikasi (`f = h^tau * g^gamma * (c_w2)^(4z0) * prod c_yi^(-zi)`) yang
terlewat pada pembacaan pertama Protocol 2 — subscript kecil, gampang
tertukar dengan simbol di sebelahnya. Setelah faktor itu ditambahkan,
derivasi aljabar penuh cocok persis (baik sisi eksponen-`g` maupun
eksponen-`h`) untuk kedua protokol. Ini contoh konkret kenapa verifikasi
aljabar SEBELUM implementasi (norma yang dipegang sepanjang sesi ini)
penting — kalau langsung diimplementasikan dari pembacaan pertama,
hasilnya adalah kode yang lolos compile tapi punya bug soundness/
completeness yang sangat halus (proof valid dari prover jujur akan
ditolak verifier, atau lebih buruk, proof tidak valid malah diterima).

## Yang diimplementasikan

Modul baru: `src/range_check/persephone/`:

- **`mult_nnp_gate.rs`** — `MultNnpGate`, transkripsi Protocol 2
  (ZK-MultNNP), membuktikan `w1*w2 >= 0` via dekomposisi tiga-kuadrat
  Legendre (`4w1w2+1 = y1²+y2²+y3²`). 9 test lolos di percobaan pertama
  (termasuk kasus `w1*w2` dengan salah satu bernilai 0, nilai besar, dan
  randomness "negatif"/derived).
- **`commitment_refresh.rs`** — `CommitmentRefresh`, transkripsi
  Protocol 3 (`Com.Refresh`), membuktikan dua commitment beda-randomness
  membuka nilai yang sama. Derivasi aljabarnya cocok di percobaan
  PERTAMA (tidak seperti Protocol 2, tidak ada faktor tersembunyi). 7 test
  lolos.
- **`chain_argument.rs`** — `ChainInit` + `VerifyRangesStep`, transkripsi
  Protocol 1 (Chain of Verified Commitments): `ChainInit` membuktikan
  `0<=l0<=u0<=B` sekali di awal (2x `MultNnpGate`); `VerifyRangesStep`
  membuktikan tiap `x_t` berada di `[l_(t-1), u_(t-1)]` yang SUDAH
  terverifikasi sebelumnya (1x `MultNnpGate` + 2x `CommitmentRefresh`
  per langkah) — inilah sumber penghematan `3 ZK-MultNNP -> 1 ZK-MultNNP`
  per langkah yang diklaim abstrak paper. 8 test lolos, termasuk rantai
  3-langkah penuh end-to-end.

- **`zkrp_gate.rs`** — `ZkrpGate`, transkripsi Protocol 4 (ZKRP realisasi
  CKLR, Appendix B) — dibuktikan SECARA ALJABAR identik dengan Protocol 2
  hanya dengan `w1:=B-x` (komplemen, bukan `x` langsung) dan `w2:=x`,
  jadi diimplementasikan sebagai *thin wrapper* di atas `MultNnpGate`
  alih-alih menduplikasi & menguji ulang aljabar yang sama untuk ketiga
  kalinya. 7 test lolos di percobaan pertama.

**Total 31 test baru, semua lolos, 185/185 test seluruh crate tetap hijau.**

### Keputusan desain (bukan transkripsi paper, didokumentasikan jujur)

1. **`f_update`/`gupdate` (eq. 4) — pluggable BY THE PAPER'S OWN DESAIN,
   bukan celah implementasi.** Section III paper mendefinisikan
   `(l_t,u_t) = f_update(l_(t-1), x_t, u_(t-1))` sebagai "a publicly
   known function that returns a linear combination" dari nilai saat
   ini, dibatasi hanya harus menjaga `0<=l_t<=u_t<=B` (eq. 5) — paper
   sendiri TIDAK memberi satu formula numerik tunggal ("without loss of
   generality, we use the same update function at every timestamp").
   Protocol 1 menerapkan `f_update` yang SAMA tiga arah: ke nilai
   (`fupdate`), ke randomness (`fupdate` lagi, dipakai terpisah untuk
   `r_lt,r_ut`), dan secara homomorfik ke commitment (`gupdate`).
   `VerifyRangesStep` karena itu menerima bounds baru sebagai
   `BoundUpdate` (nilai + commitment turunan + randomness turunan) dari
   CALLER — ini PERSIS pemisahan `fupdate`(nilai)/`fupdate`(randomness)/
   `gupdate`(commitment) yang diminta paper, dengan kombinasi linear
   spesifiknya dibiarkan pluggable seperti memang diminta eq. 4. Contoh
   konkret dipakai di demo/bench: `l_t=0` tetap, `u_t=u_(t-1)-x_t`
   (limit pengeluaran menyusut) — kombinasi linear yang sah, konsisten
   dengan motivating example paper sendiri ("the payment is done and the
   user's balance is updated").
2. **Representasi integer vs `Scalar`**: nilai (`w1,w2,l,u,x_t,y1,y2,y3`)
   dan mask segar (`m_i,s_i,sigma`) direpresentasikan `u64` (perlu untuk
   pencarian three-square dan size-check `z_i`); randomness commitment
   ASLI (`r_w1,r_w2`, dan randomness commitment hasil turunan homomorfik
   di `chain_argument.rs` seperti `-r_l` untuk `c_{B-l}=g^B/c_l`)
   direpresentasikan `Scalar` penuh, BUKAN `u64` — karena bisa "negatif"
   (lewat modular wraparound) dan tidak ada alasan aljabar untuk
   membatasinya kecil.
3. **Parameter `S,B,C,L` disederhanakan** jadi bound generik/longgar
   (`MultNnpParams::demo_scale()`), bukan formula bit-presisi paper
   (Appendix C, terikat parameter keamanan `lambda`) — proyek ini demo
   kompleksitas/fungsionalitas, bukan implementasi hardened.
4. **Pencarian three-square** pakai exhaustive search `O(n)` — cukup
   cepat untuk skala demo (`value_bound<=2^20`), TIDAK scale ke skala
   penuh paper (`B=2^32`), sesuai temuan paper sendiri (Table III
   mereka: dekomposisi three-square adalah biaya dominan per langkah).
   Algoritma number-theoretic (mis. Cornacchia via Gaussian integer)
   dibutuhkan untuk skala produksi, di luar scope di sini.

## Hasil benchmark (`examples/range_check/persephone_bench.rs`)

| T | Prove time | Verify time | Proof size |
|---|---|---|---|
| 10 | 58.5 ms | 5.7 ms | 7.50 KB |
| 100 | 334.8 ms | 51.5 ms | 66.56 KB |
| 1000 | 1.544 s | 509.2 ms | 657.19 KB |

Fit linear dari data di atas: `size(T) ~ 672 B/langkah * T + 960 B`
(overhead `ChainInit` satu kali) — mengonfirmasi klaim kompleksitas paper
`O(1)` per langkah setelah inisialisasi (bukan skala dengan jumlah
langkah SEBELUMNYA, hanya sekali per langkah baru).

## Pembanding: chained vs baseline naif (`examples/range_check/persephone_compare.rs`)

Baseline naif = eq. 7 paper: tiap timestep dibuktikan MANDIRI dari nol,
4x `ZkrpGate` per langkah (`0<=l_t`, `0<=x_t-l_t`, `0<=u_t-x_t`,
`0<=B-u_t`), tanpa invarian yang dibawa dari langkah sebelumnya. Kedua
sisi memverifikasi urutan `(l_t,x_t,u_t)` yang SAMA persis per `T`
(skenario limit-menyusut yang sama dengan demo/bench).

| T | Prove (chained) | Verify (chained) | Size (chained) | Prove (naif) | Verify (naif) | Size (naif) |
|---|---|---|---|---|---|---|
| 10 | 59.4 ms | 5.9 ms | 7.50 KB | 227.7 ms | 18.4 ms | 17.50 KB |
| 100 | 340.8 ms | 56.3 ms | 66.56 KB | 6.782 s | 185.4 ms | 175.00 KB |
| 1000 | 1.508 s | 530.0 ms | 657.19 KB | 60.468 s | 1.848 s | 1.71 MB |

**Temuan**: di T=1000, chained ~40x lebih cepat prove dan ~2.6x lebih
kecil — JAUH lebih besar dari rasio "4 gerbang jadi 1 gerbang" (~4x)
yang diharapkan dari penghematan JUMLAH saja. Ini BUKAN artefak/bug —
persis efek yang paper sendiri laporkan di Section VII/VIII: nilai per
langkah di baseline naif berkisar dekat `B/2` (kasus terburuk untuk
dekomposisi three-square, karena `l_t,u_t` selalu dibuktikan dari
rentang PENUH `[0,B]`), sementara nilai per langkah di rantai
Persephone mengecil mengikuti jendela `[l_(t-1),u_(t-1)]` yang SUDAH
menyempit — dan biaya exhaustive-search dekomposisi three-square
(dipakai di implementasi ini, lihat poin 4 di atas) tumbuh dengan
MAGNITUDE input, bukan cuma jumlah panggilan. Paper sendiri melaporkan
efek yang sama secara terpisah ("three-square decomposition ~106x
lebih cepat", di luar penghematan jumlah gerbang 4→1).

## Belum dikerjakan (menyusul, sesuai urutan yang disepakati)

- **Slide PPT** (pseudocode + runtime per step) untuk Stage 4 — menyusul
  setelah konten/data lengkap.
- **Stage 3** (Sum Verification) dan **Stage 2** (Oblivious Verified
  Update / PVORM) — belum dimulai, sesuai urutan `Stage 4 -> 3 -> 2`
  yang dikonfirmasi user.

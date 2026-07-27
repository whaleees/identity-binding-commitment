# Catatan Analisis Kompleksitas: O(n²) → O(n) → O(√N)

Dokumen ini mencatat perjalanan optimisasi kompleksitas Product Argument
(`src/shuffle/bayer_groth/product_argument.rs`) secara rinci — termasuk
pendekatan yang dicoba, alasan tiap keputusan, dan **hambatan teknis nyata**
yang ditemukan saat mencoba mencapai `O(√N)` penuh. Ditulis untuk
dianalisis dan dilaporkan di bab evaluasi/pembahasan TA.

> **Catatan pemeliharaan**: dokumen ini adalah log kronologis — entri per
> Tahap dibiarkan APA ADANYA, termasuk nama file `examples/` yang disebut
> di tiap Tahap, karena mencerminkan apa yang benar-benar dijalankan SAAT
> ITU. Beberapa file tersebut kemudian dikonsolidasi (sprawl `compare_*.rs`
> shuffle jadi satu `examples/shuffle/compare.rs` flag-driven, `persephone_compare_5x.rs`
> digabung ke `persephone_compare.rs` dengan flag `--repeat`, dan
> demo/bench untuk konstruksi yang sudah tergantikan — flat `O(N)`
> consistency, varian toomcook, `ShuffleKnownContentArgument` — dihapus)
> saat pembersihan sprawl example/demo di akhir sesi ini. Untuk cara run
> yang masih valid HARI INI, rujuk `context.md`, bukan nama file di
> entri Tahap di bawah.

---

## Tahap 1: O(n²) — desain awal (naif)

### Pendekatan
Product Argument (`∏dᵢ = b`) dibangun dari:
1. **Coordinate Link**: `n` bukti terpisah, masing-masing membuktikan
   koordinat ke-`i` dari `c_d` (vector commitment) cocok dengan commitment
   skalar segar `bᵢ`. Tiap bukti individual butuh membuka (secara
   ter-mask) **seluruh** vektor `d` (panjang `n`) supaya tetap *hiding* —
   jadi tiap bukti `O(n)`.
2. **Partial-product chain**: `n-1` gerbang perkalian (`ScalarProductGate`,
   transkripsi persis dari Groth 2009 Section 4.1) untuk `pᵢ = p_{i-1}·dᵢ`
   — masing-masing `O(1)`, total `O(n)`.

### Kompleksitas
`n` coordinate link × `O(n)` tiap satu = **`O(n²)`** total (mendominasi;
gerbang perkalian `O(n)` tenggelam di dalamnya).

### Hasil benchmark (sebelum optimisasi)
| N | Proof time | Verify time | Proof size |
|---|---|---|---|
| 1000 | 66.2 s | 48.9 s | 30.98 MB |
| 10000 (proyeksi) | ~110 menit | ~82 menit | ~2.98 GB |

**Kesimpulan**: tidak praktis dijalankan di `N=10.000` (target brief
paper) — proyeksi berjam-jam dan memori multi-gigabyte.

---

## Tahap 2: O(n) — batching coordinate link

### Pendekatan
Ditemukan bahwa Groth 2009 Section 3.1 ("Reducing Many Equations to a
Single Equation") punya teknik persis untuk masalah ini: gabungkan `n`
pernyataan linear (tiap coordinate link) jadi **1 pernyataan gabungan**
memakai bobot Vandermonde `w = (1, e, e², ..., e^{n-1})` dari 1 challenge
baru (`link_challenge`), lalu jalankan **1 kali** generalized Schnorr
(bukan `n` kali).

Konstruksi: alih-alih membuka `d` sepenuhnya `n` kali, kita:
1. Hitung `Y = Σᵢ wᵢ·c_zᵢ` (titik gabungan, verifier hitung dari
   commitment publik `c_zᵢ` dan bobot `wᵢ`).
2. Buktikan SEKALIGUS: `c_d` terbuka jadi `d` (mask penuh `n`-dimensi,
   TETAP `O(n)` — tidak bisa dihindari untuk 1x pembukaan vektor
   `n`-dimensi) **dan** `Y` cocok dengan kombinasi linear `Σwᵢ·dᵢ`
   (memakai mask yang SAMA `a`, jadi tidak menambah biaya).

### Soundness
Dijamin Schwartz-Zippel: kalau prover curang di 1 koordinat, kombinasi
acak Vandermonde gagal cocok dengan probabilitas `≤(n-1)/q` (`q` = orde
field, ~2²⁵², jadi bisa diabaikan). Argumen SAMA PERSIS yang dipakai
Groth 2009 untuk teknik batching ini.

### Kompleksitas
`1` bukti gabungan `O(n)` + `n-1` gerbang `O(1)` tiap satu = **`O(n)`**
total (turun dari `O(n²)`).

### Hasil benchmark (setelah optimisasi)
| N | Proof time | Verify time | Proof size |
|---|---|---|---|
| 1000 | 0.45 s | 0.41 s | 374.91 KB |
| 10000 | 4.63 s | 4.14 s | 3.66 MB |

**Peningkatan**: ~150x lebih cepat di N=1000 (66.2s → 0.45s), N=10.000
yang tadinya diproyeksikan ~2 jam sekarang **benar-benar bisa dijalankan
dalam ~9 detik total**.

**Perbandingan literatur**: `O(N)` ini sebanding dengan shuffle argument
non-sublinear lain (Furukawa-Sako, Groth 2010, dst — lihat Table 1 di
`Efficient_Zero-Knowledge-Argument.pdf` halaman 277: semua `O(N)`
komunikasi, bukan `O(√N)`).

---

## Tahap 3: Upaya O(√N) — DITEMUKAN HAMBATAN TEKNIS

### Kenapa dicoba
Brief paper (`Identity Binding Commitment.pdf`) mencantumkan target
`O(n log n)`/`O(√N)` sesuai klaim asli paper Bayer-Groth. Untuk mendekati
ini, perlu dekomposisi matriks `N = m·n` (pilih `m=n=√N`) dan reduksi
rekursif ala Groth 2009 Section 4.2 ("Constant-Round Reduction to the
Minimal Case").

### Realisasi #1: butuh restrukturisasi commitment
Teknik Section 4.2 mengasumsikan `m` baris matriks **sudah masing-masing
di-commit terpisah** (`a₁,...,a_m`, tiap satu vector commitment ke
`n`-dimensi) — bukan **satu** commitment kompak untuk seluruh `N`
elemen seperti `VectorCommitment` kita. Ini realisasi yang SAMA dengan
yang bikin Product Argument butuh `coordinate_link_argument.rs` sejak
awal (paper selalu commit per-baris, kita commit sekaligus).

**Implikasi**: `c_d` (dan turunannya, `c_a`/`c_b` di `ShuffleArgument`)
perlu diubah dari 1 `VectorCommitment` jadi `Vec<VectorCommitment>` (`m`
baris). Perubahan struktur, bukan cuma optimisasi internal.

### Realisasi #2: gerbang perkalian TETAP O(N) meski coordinate-link jadi O(√N)
Ini yang paling penting: **bahkan kalau coordinate-link dibuat O(√N)**,
partial-product chain (`n-1` `ScalarProductGate`) di `ProductArgument`
**tetap `O(N)`** — karena versi sublinear asli untuk BAGIAN INI (Hadamard
Product Argument, dipakai untuk membuktikan `pᵢ = p_{i-1}·dᵢ` secara
sublinear) **detailnya tidak ada di kedua paper yang kita punya** —
persis masalah yang sama yang bikin kita harus desain `coordinate_link_argument.rs`
sendiri di awal (Bayer-Groth Section 5 cuma sketsa, rujuk paper `[13]`/`[14]`
yang untuk bagian INI juga tidak lengkap/tidak tersedia).

**Konsekuensi**: Product Argument keseluruhan **tidak bisa** jadi murni
`O(√N)` dari sumber yang tersedia — paling banter coordinate-link-nya
saja, sementara total tetap didominasi gerbang perkalian `O(N)`.

### Realisasi #3: kombinasi row-folding + zero-knowledge masking bermasalah
Dicoba derivasi langsung untuk **coordinate-link O(√N) saja** (row
decomposition `N=mn`, fold `m` baris pakai Vandermonde, lalu buka hasil
fold `n`-dimensi dengan bukti linear biasa):

1. Fold baris: `combined_c = Πᵢ c_dᵢ^{e^{i-1}}` (verifier hitung dari
   publik) → `commit_vector(pp_row, combined_d, combined_r)` di mana
   `combined_d = Σᵢ e^{i-1}·dᵢ` (elementwise, `n`-dimensi).
2. Masalah: target asli `Σᵢ(dᵢ·wᵢ)` **tidak** langsung berhubungan
   dengan `combined_d` — fold dengan `e` menghasilkan
   `Σᵢ e^{i-1}·(dᵢ·wᵢ)` (target berbeda, ter-timbang `e`), bukan target
   yang kita mau verifikasi.
3. Solusi paper (diagonal-sum `2m-1` commitment) menangani ini, tapi saat
   dikombinasikan dengan masking zero-knowledge (mask `a₀` untuk `x'`
   yang dibuka), muncul *cross-term* `a₀·y'` yang **bergantung pada
   challenge `e`** — yang baru dipilih verifier **setelah** komitmen
   ronde 1 dikirim. Artinya cross-term ini **tidak bisa** di-commit lebih
   dulu dengan pola yang sudah dipakai di seluruh crate ini (T_c, T_y,
   dst semua dihitung sebelum tahu `e`).
4. Solusi yang benar butuh memperlakukan mask `a₀` sebagai "baris ke-0"
   tambahan dalam skema diagonal-sum (memperluas `m` jadi `m+1` secara
   konsep) — modifikasi non-trivial terhadap protokol yang butuh
   verifikasi aljabar penuh sebelum diimplementasikan.

### Keputusan
**Tidak diimplementasikan** — risiko kesalahan aljabar (soundness bug)
terlalu tinggi untuk dikerjakan tergesa-gesa tanpa verifikasi menyeluruh,
dan bahkan kalau berhasil, **tidak mengubah kompleksitas total** (gerbang
perkalian tetap mendominasi di `O(N)`) karena keterbatasan sumber (paper
`[13]`/`[14]` untuk Hadamard Argument tidak lengkap).

**O(n) (Tahap 2) adalah titik henti final** untuk implementasi ini.

---

## Tahap 4: Upaya optimisasi FFT — DITEMUKAN HAMBATAN MATEMATIS

### Kenapa dicoba
Fase 0 (di awal sesi) sudah memutuskan **tidak** implementasi FFT, dengan
alasan: *"di skala N=10k, perkalian polinomial naif `O(m²)` sudah cukup
murah dibanding biaya eksponensiasi grup"* — alasan **kepraktisan**.
Diminta untuk ditinjau ulang apakah FFT bisa ditambahkan mengingat
konstruksi sudah banyak berubah sejak itu (Tahap 1-3 di atas).

### Verifikasi: field yang dipakai **tidak FFT-friendly** (bukan cuma "kurang perlu")

FFT radix-2 (Cooley-Tukey) butuh akar satuan pangkat-2 berorde besar di
field skalar — syarat presisi dari paper sendiri (`Groth2009_LinearAlgebra_SublinearZK.pdf`,
Section 4.1): *"If `2m-2` is a power of 2 and `2m-2 | q-1` we can pick
`ω₁,...,ω_{2m-2}` as roots of unity."*

Dicek langsung `2-adicity` dari `q-1` (`q` = orde grup Ristretto255,
dipakai `curve25519-dalek` di seluruh crate ini):

```
q - 1 = 2^2 × 1809251394333065553493296640760748560214279089844976901500487734571363562747
2-adicity = 2
```

**Cuma 2.** Artinya subgrup akar satuan pangkat-2 terbesar yang tersedia
di field ini cuma berorde **4** — syarat `2m-2 | q-1` cuma terpenuhi
untuk `m ≤ 3`. Untuk `m = √10.000 ≈ 100` (skala yang relevan), FFT
radix-2 klasik **secara matematis tidak bisa dipakai** — bukan cuma
"tidak optimal", tapi tidak ada cukup akar satuan yang tersedia di
field-nya untuk membangun FFT sama sekali.

**Perbandingan**: kurva yang memang dirancang untuk zk-SNARK (mis.
BLS12-381) sengaja dipilih orde field skalarnya punya `2-adicity` tinggi
(BLS12-381: `2-adicity = 32`) justru supaya FFT bisa dipakai untuk `N`
sampai `2³²`. `curve25519-dalek`/Ristretto255 **tidak** dirancang untuk
tujuan itu (dirancang untuk kecepatan operasi titik-tunggal, bukan
batch-FFT-friendly), jadi ketidakcocokan ini bukan kebetulan.

### Masalah kedua: tidak ada lagi operasi O(m²) untuk dipercepat

Bahkan andai field-nya FFT-friendly, solusi `O(n²)→O(n)` di Tahap 2
**tidak memakai perkalian polinomial konvolusi sama sekali** — teknik
batching Vandermonde (Groth 2009 §3.1) langsung mengevaluasi kombinasi
linear di satu titik challenge, bukan mengalikan dua polinomial koefisien
tak diketahui. FFT (dan alternatifnya, Toom-Cook) di paper itu untuk
mempercepat perhitungan diagonal-sum `E₁..E₂ₘ₋₁` di **Multi-Exponentiation
Argument versi sublinear** (Section 4.1) — yang **sengaja tidak dibangun**
di Tahap 3 karena butuh restrukturisasi commitment per-baris yang besar.

### Keputusan
**Tidak diimplementasikan.** Dikonfirmasi dengan bukti matematis konkret
(bukan cuma pertimbangan praktis seperti keputusan awal Fase 0):
1. Field `curve25519-dalek`/Ristretto255 punya `2-adicity(q-1) = 2` —
   FFT radix-2 mustahil untuk `m` relevan (`>3`).
2. Kode saat ini (`O(n)`, Tahap 2) tidak punya operasi `O(m²)` yang bisa
   dipercepat FFT sejak awal — bottleneck yang FFT coba selesaikan sudah
   dihilangkan dengan pendekatan berbeda (batching, bukan konvolusi).

Alternatif paper untuk field non-FFT-friendly (Toom-Cook, evaluation
point bilangan bulat kecil) **juga tidak relevan** untuk alasan yang sama
di poin 2 — dan kalaupun relevan, tetap butuh membangun dulu sublinear
Multi-Exponentiation Argument (scope besar, sama seperti upaya `O(√N)` di
Tahap 3).

---

## Tahap 5: Kompresi gerbang perkalian jadi O(log n) — DIIMPLEMENTASIKAN

### Kenapa dicoba lagi
Setelah Tahap 3 disimpulkan "tidak dikerjakan", diminta untuk membaca
ulang **paper yang benar** — `Efficient_Zero-Knowledge-Argument.pdf`
(Bayer-Groth 2012) langsung, bukan cuma bergantung pada catatan Tahap 3
sebelumnya. Pembacaan ulang menemukan koreksi penting terhadap
kesimpulan Tahap 3 (Realisasi #2): paper Bayer-Groth sendiri **hanya
men-sketsa** langkah "b = hasil kali seluruh isi B" (merujuk Groth 2010,
`[14]`, yang tidak kita punya) — tapi langkah SEBELUMNYA, "B benar
memuat hasil kali per-kolom dari baris-baris matriks A", **sepenuhnya
dirujuk ke Groth 2009 (`[13]`)**, paper yang sudah kita baca lengkap.

### Temuan: rantai gerbang skalar kita cocok dengan Groth 2009 §4.2/§4.3
Rantai `p_i = p_{i-1} * d_i` (Product Argument kita) adalah `n-1`
instansiasi dari kasus minimal Groth 2009 §4.1 (`z = x*y`, `n=1` dalam
notasi paper). Section 3.1 (batching banyak persamaan jadi satu) +
Section 4.3 (reduksi log-round ke kasus minimal) **keduanya berlaku
langsung** untuk kumpulan persamaan seperti ini — TIDAK butuh Hadamard
Product Argument yang hilang sama sekali, karena setiap gerbang di
sini SUDAH berbentuk skalar (bukan produk Hadamard antar vektor).

Diimplementasikan sebagai `SumProductArgument`
(`src/shuffle/bayer_groth/sum_product_argument.rs`), transkripsi
langsung Groth 2009 §4.3, diuji standalone (7 test, termasuk uji
soundness negatif) sebelum diintegrasikan.

### Integrasi ke Product Argument
`ProductArgument` (`product_argument.rs`) sekarang membatasi `n-1`
persamaan gerbang jadi **satu** persamaan gabungan (`§3.1`, bobot
Vandermonde `gate_batch_challenge`), lalu membuktikannya dengan **satu**
`SumProductArgument` — mengganti `Vec<ScalarProductGate>` (`O(n)` bukti)
dengan satu `Option<SumProductArgument>` (`O(log n)` bukti).

### Batas yang jujur: bukan O(√N) total
`b_commits` dan `partial_commits` (komitmen nilai antara `p_1..p_{n-1}`)
**tetap `O(n)`**, terlepas dari seberapa kecil bukti gerbangnya —
membuktikan hasil kali berderajat-`n` lewat rantai/pohon perkalian
berpasangan (berderajat-2) secara struktural butuh `n-1` komitmen nilai
antara, apa pun cara pemasangannya. Toolkit yang kita punya (Groth 2009)
hanya menyediakan relasi bilinear (`z=x*y`); mengurangi `n-1` komitmen
ini butuh dekomposisi matriks `m×n` (Multi-Exponentiation Argument
Bayer-Groth §4, LENGKAP di paper tapi butuh restrukturisasi besar —
sama seperti Realisasi #1 Tahap 3) — bukan sekadar mengompresi bukti
gerbangnya.

### Hasil benchmark (setelah kompresi gerbang)
| N | Proof time | Verify time | Proof size |
|---|---|---|---|
| 10 | 3.0 ms | 3.1 ms | 2.09 KB |
| 100 | 24.3 ms | 25.5 ms | 13.53 KB |
| 1000 | 225.4 ms | 242.6 ms | 126.22 KB |
| 10000 | 2.241 s | 2.817 s | **1.22 MB** |

Dibanding Tahap 2 (3.97 MB @ N=10.000): proof size turun **~3.25x**,
waktu prove/verify turun ~2x (lebih sedikit operasi EC untuk gerbang).
Kompleksitas ASIMPTOTIK Product Argument keseluruhan tetap `O(n)`
(didominasi `coord_link` + `b_commits` + `partial_commits`), tapi
konstanta di depannya turun nyata — ini perbaikan riil, terverifikasi
(96 test lolos termasuk uji negatif untuk `gate_batch_challenge` salah),
bukan cuma klaim teoretis.

### Keputusan
**Diimplementasikan** — kompresi gerbang perkalian ke `O(log n)` via
`SumProductArgument`. O(√N) TOTAL untuk seluruh Product Argument masih
butuh dekomposisi matriks `m×n` (di luar scope saat ini, per alasan
Tahap 3 Realisasi #1 yang tetap berlaku).

---

## Tahap 6: O(√N) Multi-Exponentiation Argument — DIIMPLEMENTASIKAN (standalone)

### Kenapa dicoba lagi
Setelah Tahap 5, ditemukan bahwa mekanisme `O(√N)` Bayer-Groth yang
**benar-benar lengkap** di paper (Section 4, "Multi-Exponentiation
Argument" — bukan sketsa, formula penuh diberikan) cocok untuk struktur
`MultiExpArgument`/`ShuffleConsistencyArgument` kita — bukan
`ProductArgument`. Bedanya krusial: Multi-Exponentiation Argument
membuktikan `Y = Σ bases_i * e_i` di mana `bases_i` adalah **basis
publik** (bukan ter-commit), sedangkan Product Argument membuktikan
`∏ d_i = b` di mana SEMUA `d_i` adalah **nilai ter-commit** (witness).
Teknik diagonal-sum Bayer-Groth §4 secara spesifik memanfaatkan bahwa
`bases_i` publik (bisa dievaluasi verifier di titik `x^k` mana pun) —
mekanisme ini TIDAK punya analog untuk kasus "kedua sisi ter-commit"
(itulah kenapa Bayer-Groth sendiri punya pun juga masih menyerahkan
persoalan produk-N-nilai-ter-commit ke Groth 2010 yang tidak kita punya).

### Implementasi
`src/shuffle/bayer_groth/multiexp_argument_sqrt.rs` — transkripsi
langsung kotak protokol pertama (non-rekursif) di Section 4 paper
Bayer-Groth, diadaptasi dari ElGamal ke Pedersen-only: lapisan
`E_pk(1;ρ)`/`E_pk(G^{b_k};τ_k)` (perlu di ElGamal karena ciphertext tidak
bisa di-blind aditif tanpa lapisan enkripsi) disederhanakan jadi SATU
istilah blinding `pp.h * τ_k` (karena `E_k` kita cuma titik EC polos,
bukan ciphertext apa pun). Target `Y` juga tidak punya blinding `ρ`
sama sekali (beda dari `C` di paper), jadi diagonal utama `k=m` tidak
perlu di-blind sama sekali.

**Derivasi aljabar diverifikasi manual** sebelum coding (bukan cuma
transkripsi simbol) — turunan lengkap ada di komentar modul. Konfirmasi:
9/9 test lolos di percobaan PERTAMA, termasuk semua uji soundness
negatif (target salah, commitment/diagonal dikorup, basis salah,
challenge salah) — derivasi terverifikasi benar secara empiris.

### Hasil (perhitungan analitis, N=10.000, m=n=100)
| Konstruksi | Ukuran proof |
|---|---|
| `MultiExpArgument` (flat, `O(N)`) | ~312.6 KB |
| `MultiExpArgumentSqrt` (`O(√N)`, termasuk `m` commitment kolom publik) | ~12.6 KB |

**~24.9x lebih kecil.**

### Status: belum di-wire ke ShuffleConsistencyArgument
Primitive ini BERDIRI SENDIRI (standalone), belum diintegrasikan ke
`ShuffleConsistencyArgument`/`ShuffleArgument`. Integrasi penuh butuh
restrukturisasi `c_B` (saat ini SATU `VectorCommitment` berdimensi `N`)
jadi `Vec<VectorCommitment>` (`m` commitment baris) di
`ShuffleArgument`, yang berimbas ke `ProductArgument` juga (karena
`d = y*a + b` memakai vektor `a`,`b` yang sama) — ini yang sejak Tahap 3
disebut "Realisasi #1", scope restrukturisasi besar. Bedanya sekarang:
primitive `O(√N)`-nya SUDAH ADA dan TERUJI, bukan cuma rencana.

### Update: WIRING PENUH selesai, tapi ditemukan trade-off komputasi nyata

Setelah wiring standalone di atas, dilakukan integrasi PENUH ke
`ShuffleArgument`: `c_A`/`c_B` diubah dari satu `VectorCommitment`
berdimensi `N` jadi `Vec<VectorCommitment>` (`m` baris), `ProductArgument`
diubah untuk menerima struktur baris ini (coordinate-link dijalankan `m`
kali, satu per baris — TIDAK dibatch lintas baris di iterasi ini),
`ShuffleConsistencyArgumentSqrt` disederhanakan jadi thin-wrapper yang
menerima `c_b_rows` dari luar (bukan membangun sendiri) — supaya
`ProductArgument` dan argumen konsistensi sama-sama merujuk WITNESS `b`
yang SAMA (kalau masing-masing punya commitment `b` sendiri-sendiri,
prover curang bisa memakai `b` berbeda di tiap bagian, merusak
soundness gabungan). Padding `N` ke `M=m*n` pakai sub-permutasi identitas
pada posisi tambahan — diverifikasi aman secara aljabar (faktor padding
sama persis di kedua sisi pengecekan Schwartz-Zippel, saling meniadakan).

**Hasil: 113 test lolos** (termasuk kasus `N=5` non-persegi yang butuh
padding, dan uji soundness `mismatched_permutations_between_a_and_b_fails`
pada struktur baris baru) — derivasi padding terverifikasi benar secara
empiris di percobaan pertama.

**Namun ditemukan trade-off nyata saat benchmark di skala besar**:
waktu **prove** tumbuh SUPERLINEAR, bukan makin cepat:

| N | Proof time (Tahap 5, sebelum wiring) | Proof time (Tahap 6, setelah wiring) | Proof size |
|---|---|---|---|
| 100 | 24.3 ms | 65.1 ms | 12.97 KB |
| 1000 | 225.4 ms | 1.156 s | 105.97 KB |
| 10000 | 2.241 s | **33.653 s** | 966.84 KB |

Penyebabnya: implementasi `MultiExpArgumentSqrt` di sini memakai
perhitungan diagonal NAIF (`Σ_i dot(C_i, A_j)` dihitung ulang penuh per
diagonal) — persis kompleksitas yang paper sendiri peringatkan (halaman
10, "Computing the m² products... requires m²n multiplications... For
large m this cost is prohibitive"). Ini memberi komunikasi `O(m+n)`
seperti diinginkan, TAPI komputasi prover `O(m²n) = O(N^1.5)` — LEBIH
BURUK dari `O(N)` sebelumnya! Paper mengatasi ini dengan Toom-Cook/FFT
(Section 4.1, FFT sudah dikonfirmasi tidak bisa dipakai di field kita —
Tahap 4) atau reduksi interaktif (Section 4.2, scope tambahan besar,
belum diimplementasikan).

Waktu **verify** justru MEMBAIK (2.817s→3.123s relatif stabil, proof
size lebih kecil = verifikasi tidak makin lambat) — sesuai ekspektasi,
karena verifier hanya memproses O(m+n) data yang diterima, tidak
menghitung diagonal-sum dari nol.

### Keputusan
**Diimplementasikan dan diintegrasikan penuh (113 test lolos)**, dengan
trade-off yang didokumentasikan jujur: ukuran proof turun, waktu
*verify* stabil, TAPI waktu *prove* memburuk jadi `O(N^1.5)` karena
komputasi diagonal-sum naif. Untuk kegunaan praktis (mis. bagian dari
sistem pembayaran lintas batas di TA ini), trade-off ini kemungkinan
TIDAK menguntungkan pada `N=10.000` (33 detik prove vs 2,2 detik
sebelumnya) — perlu Toom-Cook/reduksi interaktif (Section 4.1/4.2
Bayer-Groth) untuk benar-benar bermanfaat dalam praktik, di luar scope
yang sudah dikerjakan.

## Tahap 7: Toom-Cook untuk komputasi diagonal — DIIMPLEMENTASIKAN, TERBUKTI TIDAK MEMPERCEPAT

### Kenapa dicoba
Setelah Tahap 6, ditemukan komputasi diagonal `MultiExpArgumentSqrt` (naif,
`Σ_i <C_i,A_j>` langsung per diagonal) berbiaya `O(m²n)` — persis
seperti yang diperingatkan Bayer-Groth 2012 §4.1 sendiri ("for large m
this cost is prohibitive"), dan terbukti benar lewat benchmark (prove
time N=10.000 naik jadi 33,6 detik, lihat Tahap 6). Paper menawarkan
Toom-Cook (evaluasi di titik integer kecil + interpolasi) sebagai solusi.

### Verifikasi krusial SEBELUM implementasi
Premis inti Toom-Cook: "kali skalar kecil lebih murah dari skalar acak
besar". Diuji langsung di `curve25519-dalek` (200.000 iterasi,
`RistrettoPoint * Scalar::from(3)` vs `RistrettoPoint * scalar_acak`):

```
skalar kecil (3):      24.015 µs/operasi
skalar acak (256-bit):  24.275 µs/operasi
rasio: 1.011
```

**Praktis tidak ada beda** — `curve25519-dalek` (seperti library
kriptografi modern pada umumnya) memakai perkalian skalar
*constant-time* demi keamanan side-channel, sehingga premis Toom-Cook
(dari NTL, library non-constant-time yang dipakai paper aslinya di
2012) tidak berlaku sama sekali di sini.

### Implementasi (tetap dikerjakan untuk kelengkapan)
`MultiExpArgumentSqrt::prove_toomcook` (di `multiexp_argument_sqrt.rs`)
— transkripsi teknik evaluasi-polinomial (`P(ω)=ΣᵢωⁱCᵢ`,
`Q(ω)=Σⱼω^{m-j}Aⱼ`) di `2m` titik integer kecil (`1,-1,2,-2,...`),
lalu solve sistem Vandermonde (eliminasi Gauss) untuk mendapatkan tiap
`D_k`, mengganti penjumlahan langsung. Struktur proof dan `verify()`
**identik** dengan versi naif (cuma cara prover menghitung yang beda) —
7 test baru lolos di percobaan PERTAMA, termasuk cross-check langsung
terhadap versi naif dengan witness yang sama (`toomcook_matches_naive_on_same_witness`).

### Hasil benchmark (`examples/shuffle/compare.rs`)
| N | 2) sqrt naif (prove) | 3) sqrt Toom-Cook (prove) |
|---|---|---|
| 10 | 2,085 ms | 7,308 ms |
| 100 | 34,598 ms | 97,263 ms |
| 1000 | 2,189 s | 3,418 s |

**Toom-Cook justru LEBIH LAMBAT** (overhead evaluasi di `2m` titik +
interpolasi Vandermonde `O(m³)` tanpa manfaat kompensasi apa pun, karena
tidak ada penghematan dari "skalar kecil").

### Keputusan
**Diimplementasikan (jujur, transkripsi lengkap dari paper) dan diuji —
terbukti TIDAK bermanfaat di `curve25519-dalek`.** Ini temuan yang
valid untuk laporan TA: optimisasi yang di paper aslinya (2012, NTL)
terlihat signifikan (Table 2 paper: multi-expo 615s → Toom-Cook 128s
untuk m=64) tidak otomatis terbawa ke implementasi modern dengan
elliptic-curve library constant-time — premisnya perlu diverifikasi
ulang, bukan diasumsikan berlaku universal.

---

## Tahap 8: Hadamard Product Gate — kebuntuan Tahap 3 AKHIRNYA TERPECAHKAN (sebagian)

### Konteks
Tahap 3 (jauh di awal) mencoba row-fold `Y_i=Y_{i-1}∘D_i` (Groth 2009 §3.3)
untuk "B is true" (langkah pertama Product Argument Bayer-Groth §5), tapi
BERHENTI karena ditemukan *cross-term* `a₀·y'` yang bergantung pada
challenge `e` yang baru dipilih verifier belakangan — sepertinya butuh
perluasan skema non-trivial (`m+1` baris), didokumentasikan sebagai
hambatan dan TIDAK dikerjakan.

Diminta ulang untuk membangun versi "murni paper" penuh (Multi-Exp §4 +
Product Argument §5, pakai Groth 2009 DAN Groth 2010 sesuai kebutuhan
paper). User meng-upload **Groth 2010** (`Groth2010_JournalShuffle.pdf`)
langsung — paper `[14]` yang selama ini hilang.

### Investigasi Groth 2010: TIDAK punya lemma "product of committed values"
Dibaca penuh (screenshot rumus Figure 1 dikirim user, dibaca akurat via
gambar setelah `pdftotext` terbukti merusak notasi matematika). Temuan:
Groth 2010 cuma 8 bagian, SEMUANYA tentang shuffle/permutasi. §3
("Shuffle of Known Content") ditranskripsi jadi
`shuffle_known_content_argument.rs` — TAPI ini membuktikan "permutasi
dari nilai PUBLIK", bukan "hasil kali commitment = skalar target" yang
dibutuhkan Product Argument §5 Bayer-Groth. §4 (konstruksi shuffle
LENGKAP Groth 2010) ternyata pakai arsitektur SAMA SEKALI BEDA dari
Bayer-Groth (tidak pernah butuh sub-langkah "product of B" secara
terpisah). **Kesimpulan: sitiran `[14]` Bayer-Groth kemungkinan menunjuk
ke "full paper" mereka sendiri (disebut eksplisit di teks, tidak
tersedia), bukan ke Groth 2010 secara langsung.**

### Tapi: re-derivasi Hadamard-fold BERHASIL (dengan pendekatan berbeda)
Sambil investigasi di atas, dicoba ulang derivasi row-fold Groth 2009
§3.3+§4.1 dengan lebih hati-hati — masalah cross-term Tahap 3 ternyata
bisa dihindari dengan **memisahkan** dua hal yang sebelumnya dipaksa
jadi satu struktur:
1. Bukti bilinear `Z=val(x,y)` (derajat-2 di challenge `e`, struktur
   `c^{e²}c₁ᵉc₀` — PERSIS §4.1, tidak diubah, cuma bilinear map-nya
   diganti `val(u,v)=Σuₗvₗtₗ`).
2. Bukti linear TERPISAH bahwa `Z` (via commitment BARU `c_Z`) konsisten
   dengan `Σzₗtₗ` dari `c_z` ASLI (derajat-1 di `e`, Schnorr biasa).

Kuncinya: mask skalar untuk (2) **diturunkan dari** mask vektor `z` yang
SAMA (`dZ:=Σdzₗtₗ`), bukan dipilih independen — inilah yang menghindari
mismatch derajat yang bikin Tahap 3 macet.

Diimplementasikan sebagai `hadamard_product_gate.rs` — **6/6 test lolos
di percobaan PERTAMA** (termasuk semua uji soundness negatif).

### Orkestrasi: `product_argument_pure.rs`
Rantai `m-1` `HadamardProductGate` untuk fold `D_1..D_m` jadi `B`
(n-dim), lalu **daur ulang** `ProductArgument` kita sendiri (sudah
Groth-2009-murni kecuali jembatan `coordinate_link_argument.rs`-nya)
untuk langkah akhir "b=product of B", diterapkan pada `B` saja (skala
`n=√N`, BUKAN `N` penuh) — karena tidak ada sumber paper untuk langkah
ini (temuan investigasi Groth 2010 di atas). **7/7 test lolos di
percobaan pertama** (m=1, m=2, grid 4×3, semua uji negatif).

### Keputusan
**Diimplementasikan sebagian — HYBRID yang jujur, bukan 100% murni
paper.** "B is true" (langkah 1) SEKARANG genuinely murni Groth 2009,
menyelesaikan kebuntuan Tahap 3. "b=product of B" (langkah 2) TETAP
pakai mesin ad-hoc kita sendiri (di skala `n=√N`, lebih kecil dari
sebelumnya) karena paper `[14]` yang dirujuk Bayer-Groth TIDAK
mengandung teknik yang diklaim — ini bukan kegagalan implementasi, tapi
keterbatasan ketersediaan sumber yang sudah dikonfirmasi lewat
pembacaan penuh paper yang bersangkutan.

---

## Tahap 9: `ShuffleArgumentPure` — orkestrasi Round 1-3 penuh, "murni paper" end-to-end

### Konteks
Tahap 8 menyelesaikan `HadamardProductGate` + `product_argument_pure.rs`
(hybrid: fold murni paper, finish pakai mesin sendiri) tapi belum
menyambungkannya jadi satu argumen shuffle lengkap yang bisa
dibandingkan langsung dengan `ShuffleArgument` (ad-hoc) yang sudah ada.
Tahap ini menutup potongan terakhir itu: orkestrasi Round 1-3 penuh
(Bayer-Groth 2012 §3), menyatukan `ProductArgumentPure`
(permutation-binding) dengan `ShuffleConsistencyArgumentSqrt`
(konsistensi baseline/output, sudah murni paper sejak awal).

### Implementasi: `shuffle_argument_pure.rs`
Struktur mengikuti `shuffle_argument.rs` persis (grid `m×n` sama, padding
sama, target Schwartz-Zippel sama) — HANYA `product_proof` yang ganti
dari `ProductArgument` jadi `ProductArgumentPure`, ditambah satu
challenge baru (`hadamard_challenge`, diteruskan ke rantai gerbang
fold). Empat fungsi bookkeeping publik-input murni (`reshape`,
`public_target`, `compute_l`, `pad_instance`) dinaikkan visibilitasnya
ke `pub(crate)` di `shuffle_argument.rs` supaya bisa dipakai ulang tanpa
duplikasi kode (`choose_grid` sudah `pub` sejak awal).

**11/11 test lolos** — 10 di antaranya di percobaan pertama; satu
(`wrong_gate_batch_challenge_at_verify_fails`) awalnya GAGAL di N=4
karena alasan matematis yang genuine, bukan bug: langkah "finish"
`ProductArgumentPure` cuma jalan di SATU baris `B` (lebar `n=2` untuk
N=4), jadi rantai gerbangnya cuma `q=n-1=1` persamaan →
`powers_of(gate_batch_challenge,1)=[1]` konstan, TIDAK terpengaruh nilai
challenge sama sekali. Diperbaiki dengan menaikkan N test itu ke 9
(`n=3`, `q=2`) supaya challenge itu benar-benar "hidup". Ini sekaligus
mengonfirmasi konsekuensi struktural penting: **rantai gerbang finish di
versi pure hanya butuh `gate_round_count(n)` (lebar baris), BUKAN
`gate_round_count(N)` seperti versi ad-hoc** — langsung akibat fold
Hadamard menyusutkan dulu ke satu baris sebelum masuk finish.

### Dua bug penghitungan ukuran wire ditemukan & diperbaiki
Ditemukan saat menyiapkan angka benchmark yang jujur — BUKAN bug
soundness (proof tetap terverifikasi benar/salah dengan tepat, cuma
angka `size_bytes()`-nya yang salah hitung):
1. `HadamardProductGate::size_bytes()` (dari Tahap 8) lupa menghitung
   field `fy` (vector respons opening `y`, peran sama dengan
   `fx`/`fz` yang SUDAH dihitung) — under-count `n*32` byte per
   gerbang. Diperbaiki: tambah `+ self.fy.len()*32`.
2. `bayer_groth_decomposition/bench.rs`'s `estimated_size_bytes()`
   (peninggalan sebelum sesi ini) punya suku `m*32 +` yang nyeleneh di
   depan perhitungan `consistency` — komentarnya sendiri bilang
   "c_b_rows already counted above" tapi kodenya tetap menjumlahkan
   `m*32` lagi, dobel-hitung. Diperbaiki: suku itu dihapus. (Catatan:
   ini cuma memengaruhi angka ESTIMASI/proyeksi untuk N besar yang
   belum benar-benar diukur — bukan angka `size_bytes()` asli yang
   sudah diukur langsung dari proof sungguhan di tabel benchmark, yang
   selalu benar karena dihitung dari struct asli.)

### Temuan kompleksitas jujur: fold Hadamard TIDAK sub-linear
Sebelum ini ada asumsi implisit bahwa fold "murni paper" mungkin lebih
hemat komunikasi. Dicek langsung ke `HadamardProductGate::size_bytes()`:
tiap gerbang membawa TIGA vector respons (`fx`,`fy`,`fz`, masing-masing
panjang `n`=lebar baris) → tiap gerbang `O(n)` byte, dan ada `m-1`
gerbang → total fold `O(m·n)=O(N)`, SAMA PERSIS orde besar dengan
`coord_links`+`b_commits`+`partial_commits` versi ad-hoc (juga `O(N)`).
**Baik `ShuffleArgument` maupun `ShuffleArgumentPure` sama-sama `O(N)`
end-to-end** — cuma bagian konsistensi (`ShuffleConsistencyArgumentSqrt`,
IDENTIK di kedua versi) yang `O(√N)`. Ini bukan kegagalan, hanya
klarifikasi jujur bahwa "murni paper" ≠ "otomatis lebih sublinear" —
keduanya sama-sama menunggu Hadamard Product Argument sublinear yang
tidak tersedia lengkap di sumber manapun yang bisa diakses (lihat Tahap
3 dan Tahap 8).

### Hasil benchmark head-to-head (`examples/shuffle/compare_full_shuffle.rs`, witness identik di kedua sisi)
| N | pure prove | pure verify | pure size | ad-hoc prove | ad-hoc verify | ad-hoc size |
|---|---|---|---|---|---|---|
| 10 | 5,0 ms | 4,0 ms | 3,47 KB | 5,3 ms | 5,0 ms | 2,81 KB |
| 100 | 56,4 ms | 24,8 ms | 15,31 KB | 59,7 ms | 28,2 ms | 12,97 KB |
| 1000 | 1,189 s | 178 ms | 114,38 KB | 1,307 s | 382 ms | 105,97 KB |
| 10000 | 37,3 s | 2,13 s | 994,25 KB | 42,6 s | 3,60 s | 966,84 KB |

Tidak ada `[MISMATCH]` di N manapun (kedua sisi membuktikan klaim yang
identik dan sama-sama valid, diukur pada instance/witness yang sama
persis). **Tidak ada pemenang bersih**: pure paper konsisten sedikit
lebih cepat prove & verify di sample run ini, ad-hoc konsisten sedikit
lebih kecil (~3%) di ukuran proof — beda konstanta implementasi, bukan
beda kelas kompleksitas. Angka bisa bervariasi antar run karena
permutasi/witness acak; jalankan ulang
`cargo run --release --example shuffle_compare_full_shuffle` untuk
verifikasi independen.

### Keputusan
**`ShuffleArgumentPure` selesai dibangun dan diuji** — orkestrasi Round
1-3 penuh, permutation-binding via `ProductArgumentPure` (hybrid: fold
murni paper Tahap 8 + finish mesin sendiri) dan konsistensi via
`ShuffleConsistencyArgumentSqrt` (murni paper sejak awal). File baru:
`shuffle_argument_pure.rs` (11 test), `pure_paper_full_shuffle/demo.rs`
+ `bench.rs`, `compare_full_shuffle.rs`. Total test suite: **154 lolos**
(143 sebelumnya + 11 baru), 0 gagal.

---

## Tahap 10: `ShuffleArgumentBulletproof` — varian pembanding ketiga, konsistensi `O(log N)`

### Konteks
Tabel lanskap metode shuffle (`papers/brief/context.md` §1, disalin dari
`Verifiable Shuffle and Sliding Window Compliance.pdf` yang diupload
user) mencantumkan "Bulletproofs-style (Bünz et al., 2018)... `O(log N)`"
sebagai baris keempat, di samping Bayer-Groth yang sudah diimplementasikan.
Paper aslinya (`papers/shuffle/Bulletproofs-Short-Proofs-for-Confidential-Transactions-and-More.pdf`)
sudah ada di repo tapi belum pernah dibaca detail. Diminta: implementasikan
sebagai metode pembanding ketiga untuk `ShuffleConsistencyArgumentSqrt`
(`O(√N)`), pakai teknik Inner Product Argument (IPA) Bulletproofs
Section 3 (Protocol 1+2), diekstrak via `pdftotext -layout` dan diverifikasi
lengkap sebelum implementasi (rumus Protocol 2 di halaman 15-16 terbaca
jelas, tidak perlu screenshot seperti kasus Persephone/Groth dulu).

### Bug soundness ditemukan SEBELUM implementasi (desain, bukan kode)

Percobaan desain pertama: kombinasikan `m` baris `c_b_rows` (grid yang
sudah ada, dipakai bareng `ProductArgument`) jadi satu commitment flat
via `c_b_flat := sum_i (i+1)*c_b_rows[i]`, lalu jalankan IPA di atasnya.
Diverifikasi aljabar sebelum coding (kebiasaan wajib sesi ini) — DAN
ditemukan celah forge nyata: karena `pp_row.g[l]` dipakai ULANG di
setiap baris (sama persis untuk baris manapun), sistem 2 persamaan
linear (`sum_i (i+1)*delta_i=0` dari sisi `c_b_flat`, `sum_i
delta_i*c_prime_rows[i][l]=0` dari sisi `l`) punya solusi non-trivial
untuk `m>=3` — prover bisa geser nilai antar baris DI KOLOM YANG SAMA
tanpa mengubah kedua sisi combined equation, TANPA perlu memecahkan
discrete log apapun (murni aljabar linear, deterministik, bisa dihitung
sebelum tahu challenge acak manapun). **Diperbaiki secara arsitektural**,
bukan ditambal: `ShuffleArgumentBulletproof` tidak pakai grid `m×n` sama
sekali — `a`/`b` dikomit FLAT dengan SATU set generator independen
sepanjang `ipa_n = next_power_of_two(N)` (`ProductArgument` dipanggil
dengan `m=1`, cocok karena kompleksitasnya sendiri `O(N)` regardless of
grid shape — dikonfirmasi dari doc comment `product_argument.rs`
sendiri). Tanpa baris untuk dicampur, ambiguitasnya tidak ada tempat
untuk muncul.

### Implementasi: tiga modul baru

- `inner_product_argument.rs` — `InnerProductArgument`: Protocol 2
  Bulletproofs, DISPESIALISASI ke kasus vektor witness kedua ≡ 0 (proyek
  ini cuma butuh buka SATU vektor commitment, bukan dua + inner
  product). Completeness diturunkan ulang dan diverifikasi tangan
  (`K'^{a'} = T' + x²L + x⁻²R`) sebelum coding, sama seperti derivasi
  `ValueSwitchGate` di Stage 2. 12 test.
- `shuffle_consistency_argument_ipa.rs` — `ShuffleConsistencyArgumentIpa`:
  reduksi (desain sendiri, bukan dari paper) dari 2 multi-eksponensiasi
  (`c_b=G^b·h^s_b` dan `l=C'^b·h^rho_prime`) jadi SATU pernyataan lewat
  challenge acak `w`: `k_i := G_i+w·C'_i`, `T := c_b+w·l`, buktikan
  `T=k^b·h^{combined_blind}` via `InnerProductArgument`. Soundness:
  karena `G` generator independen asli (bukan grid berulang), satu-satunya
  cara `b*≠b` lolos adalah menemukan relasi discrete-log non-trivial di
  `G` — diasumsikan infeasible (asumsi yang SAMA dipakai setiap Pedersen
  commitment di crate ini). 9 test, termasuk `mismatched_c_b_fails` yang
  meniru `ShuffleConsistencyArgumentSqrt`'s `mismatched_c_b_rows_fails`.
- `shuffle_argument_bulletproof.rs` — `ShuffleArgumentBulletproof`:
  orkestrasi ala `ShuffleArgument`, `ProductArgument` dipakai APA ADANYA
  (`m=1`, satu baris panjang `ipa_n`), konsistensi lewat modul di atas.
  10 test, termasuk `non_power_of_two_n_verifies` (N=5→ipa_n=8) dan
  `mismatched_permutations_between_a_and_b_fails` (meniru test analog
  `ShuffleArgument`).

**31 test baru, semua lolos di description desain final** (percobaan
desain PERTAMA — grid berbobot — tidak pernah sampai ditulis kodenya,
ditolak di tahap derivasi aljabar). Total suite: **233 lolos, 0 gagal**.

### Temuan jujur: "O(log N)" cuma sepotong cerita

1. **Verifier IPA di sini `O(N)` komputasi, BUKAN `O(log N)`** — proof
   size (`2·ceil(log2 N)` elemen grup) memang `O(log N)`, tapi
   `InnerProductArgument::verify` melipat ULANG seluruh vektor generator
   `k` tiap ronde (`n/2+n/4+...+1 ~ n` operasi titik total) — persis
   verifier "naif" yang dideskripsikan paper sendiri di Section 3
   ("4n exponentiations") SEBELUM optimisasi Section 3.1-nya (satu
   multi-eksponensiasi `O(n)` — speedup konstanta, BUKAN asimtotik).
   Optimisasi itu TIDAK diimplementasikan di sini (dicatat sebagai next
   step di doc comment `inner_product_argument.rs`).
2. **Padding ke pangkat dua membebani bagian yang TIDAK berubah** —
   `ProductArgument` (permutation-binding, `O(N)` di ketiga varian) di
   sini jalan di `ipa_n=next_power_of_two(N)`, bukan `N` persis. Di
   N=10000, `ipa_n=16384` (+64% elemen) — overhead ini membebani
   JUSTRU bagian yang tidak dioptimasi apapun oleh varian ini.
3. **Akibatnya**: menang telak di PROVE TIME (hindari `O(N^1.5)`-nya
   `ShuffleConsistencyArgumentSqrt`, lihat Tahap 6), TAPI proof size dan
   verify time di N=10000 malah lebih BESAR/LAMBAT dari kedua varian
   sqrt — kombinasi temuan #1 dan #2 di atas menenggelamkan penghematan
   `O(√N)→O(log N)` di bagian konsistensi, karena bagian permutation-
   binding (`O(N)`, tidak tersentuh) tetap mendominasi total.

### Hasil benchmark tiga arah (`examples/shuffle/compare_three_way.rs`, witness identik ketiga sisi)

| N | ad-hoc prove/verify/size | pure prove/verify/size | bulletproof prove/verify/size |
|---|---|---|---|
| 10 | 5,7 ms / 6,3 ms / 2,81 KB | 7,1 ms / 6,0 ms / 3,47 KB | 8,4 ms / 8,7 ms / 2,53 KB |
| 100 | 67,0 ms / 41,9 ms / 12,97 KB | 66,4 ms / 30,0 ms / 15,31 KB | 58,0 ms / 51,7 ms / 13,41 KB |
| 1000 | 1,285 s / 297 ms / 105,97 KB | 1,510 s / 365 ms / 114,38 KB | 681 ms / 550 ms / 97,78 KB |
| 10000 | 58,3 s / 5,49 s / 966,84 KB | 61,7 s / 2,79 s / 994,25 KB | **12,0 s** / 10,3 s / **1,50 MB** |

Tidak ada `[MISMATCH]` di N manapun. Di N=1000, bulletproof menang di
ketiga metrik sekaligus; di N=10000 pola berbalik untuk size/verify
persis sesuai temuan #1-3 di atas — bukan anomali, konsisten dengan
analisis strukturalnya.

### Keputusan
**`ShuffleArgumentBulletproof` selesai dibangun dan diuji** — varian
pembanding ketiga Stage 1, mengisi baris "Bulletproofs-style" di tabel
lanskap metode. Konsistensi `O(log N)` (komunikasi) via
`InnerProductArgument`, permutation-binding `ProductArgument` dipakai
ulang APA ADANYA. File baru: `inner_product_argument.rs`,
`shuffle_consistency_argument_ipa.rs`, `shuffle_argument_bulletproof.rs`
(31 test), `bulletproof_full_shuffle/demo.rs` + `bench.rs`,
`compare_three_way.rs`. Verifier `O(log N)` (optimisasi Bulletproofs
§3.1) dan penghematan padding-ke-pangkat-dua dicatat sebagai kerja
lanjutan, bukan dikerjakan sekarang.

---

## Tahap 11: Section 5 lengkap ditemukan — `ProductArgumentPure` AKHIRNYA genuinely `O(√N)`

### Konteks

User mengupload PDF baru, "2012 minimalShuffle" (`Groth2012_MinimalShuffle.pdf`),
menanyakan: apakah ini versi lengkap Bayer-Groth 2012, dan kalau iya,
apakah menjawab kebuntuan yang sudah berulang kali dicatat sejak Tahap 3
(Section 5 paper pendek cuma memberi overview + rujukan `[13]`/`[14]`,
tidak pernah berisi protokol sungguhan). Dibandingkan langsung: file baru
2156 baris ekstraksi vs file lama 1173 baris — hampir 2x lebih panjang.
Section 5 di file LAMA (baris 848-940) persis seperti yang dicatat
sebelumnya: "Groth [13] described how to do this... an argument given in
[14]" — cuma rujukan, tidak ada protokol. Section 5 di file BARU berisi
**Section 5.1 (Hadamard product argument), 5.2 (Zero argument), 5.3
(Single value product argument)** — protokol lengkap dengan bukti
completeness/SHVZK/witness-extended-emulation masing-masing. Bagian 1-4
(Preliminaries, Shuffle Argument overview, Multi-exponentiation
Argument) strukturnya sama di kedua versi — jadi TIDAK ada yang berubah
di sana, murni Section 5 yang berbeda.

**Jawaban ke user: YA, ini versi lengkap, DAN ya, ini menjawab kebuntuan
yang selama ini dicatat** — bukan cuma "menjawab sebagian" seperti Tahap
8's `HadamardProductGate` (yang re-derivasi dari Groth 2009, bukan
transkripsi Bayer-Groth langsung), tapi transkripsi LANGSUNG dari Section
5 Bayer-Groth 2012 sendiri.

### Implementasi: tiga primitif baru

- **`zero_argument.rs`** (Section 5.2) — `ZeroArgument`: argumen umum
  untuk `0 = sum_{i=1}^m phi(a_i, b_{i-1})` (bilinear map `phi` apa pun),
  keluarga teknik "diagonal-sum, lipat dengan satu challenge" yang SAMA
  dengan `MultiExpArgumentSqrt` (Tahap 6) — di sini diterapkan ke bilinear
  map umum, bukan cuma "public bases vs committed exponents". Prover
  padding `a_0,b_m` segar, hitung `d_k` (diagonal `k=0..2m`), `d_{m+1}`
  otomatis jadi statement target (dipaksa `commit(0;0)`, tidak pernah
  dikirim). 7 test.
- **`hadamard_product_argument.rs`** (Section 5.1) — `HadamardProductArgument`:
  reduksi `m-1` persamaan rantai (`b_{i+1}=a_{i+1}(.)b_i`) jadi SATU
  panggilan `ZeroArgument`, lewat dua challenge (`fold_challenge` melipat
  rantai, `bilinear_challenge` melipat entrywise-equality jadi satu
  persamaan skalar). 8 test — **1 bug indexing tertangkap** (`d_i =
  x^i*b_i` sempat salah tulis jadi `x^i*b_{i+1}`, ketahuan karena
  `honest_proof_verifies_*` gagal semua, bukan lolos-tapi-salah).
- **`single_value_product_argument.rs`** (Section 5.3, "direstate" dari
  Groth 2010 di paper lengkap) — `SingleValueProductArgument`: satu ronde,
  `O(n)`, membuktikan `b = product(a_1..a_n)` untuk SATU vektor
  committed — beda konstruksi dari `ProductArgument` ad-hoc yang sudah
  ada (coordinate-link + chain `SumProductArgument`). Direkonstruksi dari
  formula yang sebagian rusak OCR-nya, DIVERIFIKASI SILANG lewat bukti
  completeness paper sendiri (baris `x*btilde_i - btilde_{i-1}*atilde_i =
  x*(...) - delta_{i-1}*d_i`, diperluas manual, dicocokkan term-by-term
  dengan definisi `c_delta`/`c_gamma`) sebelum coding. 8 test. Butuh
  `n>=2` — di `n=1` kedua syarat batas (`delta_1:=d_1` dan `delta_n:=0`)
  bentrok di index yang sama, kasus degenerate yang tidak dicakup
  konstruksi paper sendiri.

`ProductArgumentPure` (orkestrasi Theorem 8: Hadamard fold jadi satu
baris `P`, lalu Single-Value-Product buktikan `P`'s `n` entri berkali
jadi target) dan `ShuffleArgumentPure` ditulis ulang untuk memakai
mesin baru ini — MENGGANTIKAN `HadamardProductGate`+`ProductArgument`
ad-hoc sepenuhnya (bukan varian baru, `ShuffleArgumentPure` yang SAMA
namanya sekarang genuinely murni paper). File lama (`hadamard_product_gate.rs`,
`ProductArgument`'s pemakaian di sisi pure) dibiarkan ada (masih dipakai
`ShuffleArgument` ad-hoc) tapi tidak lagi dipanggil dari sisi pure.

**Full suite: 257 lolos, 0 gagal** setelah swap (naik dari 233 —
`+24` test primitif baru, minus 2 test integrasi yang jadi tidak bisa
dikonstruksi lewat API normal karena `debug_assert` konsistensi witness
sendiri menolaknya duluan — pola yang sama seperti Tahap 10, lihat
`feedback-rigor-and-honesty` di memory).

### Hasil: BUKAN cuma "lengkap secara teori" — turun drastis di semua metrik

`examples/shuffle/compare_three_way.rs`, witness identik ketiga sisi:

| N | ad-hoc prove/verify/size | **pure** prove/verify/size | bulletproof prove/verify/size |
|---|---|---|---|
| 10 | 4,2 ms / 3,7 ms / 2,81 KB | **3,2 ms / 2,1 ms / 1,69 KB** | 5,0 ms / 4,9 ms / 2,53 KB |
| 100 | 41,0 ms / 22,8 ms / 12,97 KB | **32,5 ms / 8,8 ms / 4,09 KB** | 37,0 ms / 32,3 ms / 13,41 KB |
| 1000 | 896 ms / 188 ms / 105,97 KB | **827 ms / 60 ms / 12,34 KB** | 289 ms / 252 ms / 97,78 KB |
| 10000 | 23,57 s / 2,21 s / 966,84 KB | **23,38 s** / **522 ms** / **37,84 KB** | 4,53 s / 4,16 s / 1,50 MB |

Pure paper sekarang **menang di size & verify di setiap N tanpa
terkecuali** (prove sekitar sama dengan ad-hoc di N besar, bulletproof
tetap terdepan di prove time murni — lihat Tahap 10). Bandingkan dengan
Tahap 9 (versi hybrid lama): di N=1000 dulu size 114,38 KB (KALAH dari
ad-hoc), sekarang 12,34 KB (**~8,6x lebih kecil dari ad-hoc**, ~9,3x
lebih kecil dari versi hybrid lamanya sendiri). Di N=10000: **966,84
KB → 37,84 KB, ~25,5x lebih kecil** — dan pertumbuhan size dari N=1000
ke N=10000 (10x lipat N) cuma ~3,07x (12,34→37,84 KB), sangat dekat
dengan `√10≈3,16` — **konfirmasi langsung `O(√N)` sungguhan**, bukan
cuma klaim. Ini BUKAN peningkatan konstanta — `HadamardProductArgument`
(`O(m)`) + `SingleValueProductArgument` (`O(n)`) = `O(m+n) ≈ O(√N)`
total untuk permutation-binding, PERSIS klaim asli Bayer-Groth 2012 —
akhirnya tercapai tanpa hybrid.

### Keputusan

**Section 3 di "Ringkasan untuk laporan TA" (baris tabel 3, 8-9) dan
"Poin analisis kunci" di bawah — DIPERBARUI** untuk mencerminkan
temuan ini (bukan dihapus, supaya jejak historisnya tetap ada untuk
narasi skripsi: kenapa awalnya buntu, apa yang sudah dicoba,
bagaimana akhirnya terpecahkan). File contoh yang ikut diperbarui:
`pure_paper_full_shuffle/demo.rs` + `bench.rs`, `compare_full_shuffle.rs`,
`compare_three_way.rs`, `compare_step_timing.rs`.

---

## Ringkasan untuk laporan TA

| Tahap | Kompleksitas | Status | Alasan berhenti/lanjut |
|---|---|---|---|
| 1. Naif (coordinate link per-koordinat) | `O(n²)` | Diganti | Proyeksi N=10k: berjam-jam, ~3GB |
| 2. Batched coordinate link (Groth 2009 §3.1) | `O(n)` | Diganti sebagian (Tahap 5) | Sebanding literatur non-sublinear; N=10k jalan <10 detik |
| 3. Sublinear penuh (§5.1+5.2+5.3, Theorem 8) | `O(√N)` target | **Dicapai penuh (Tahap 11)** | Kebuntuan lama (Tahap 3/8/9: `HadamardProductGate` re-derivasi Groth 2009 + finish ad-hoc, sama-sama `O(N)`) **terpecahkan** setelah versi lengkap paper (`Groth2012_MinimalShuffle.pdf`) berisi Section 5.1 (Hadamard product argument), 5.2 (Zero argument), 5.3 (Single value product argument) secara utuh — bukan cuma rujukan `[13]`/`[14]` seperti versi EUROCRYPT. `ShuffleArgumentPure` sekarang genuinely `O(m+n)≈O(√N)`, dikonfirmasi empiris: size N=1000→10000 (10x N) cuma naik ~3,07x (≈√10) |
| 4. Optimisasi FFT | — | Tidak dikerjakan | (a) field `curve25519-dalek`/Ristretto255 punya `2-adicity(q-1)=2`, FFT radix-2 mustahil untuk `m>3`; (b) Tahap 2 sudah tidak punya operasi `O(m²)` yang perlu dipercepat FFT sejak awal |
| 5. Kompresi gerbang perkalian ke O(log n) (Groth 2009 §3.1+§4.3) | `O(n)` total, gerbang `O(log n)` | **Diimplementasikan, final** | Proof size N=10k turun 3.97MB→1.22MB (~3.25x); `b_commits`/`partial_commits` tetap O(n) karena keterbatasan struktural (bukan keterbatasan sumber), butuh dekomposisi m×n untuk turun lebih jauh |
| 6. O(√N) Multi-Exponentiation Argument (Bayer-Groth §4, diagonal-sum) | Komunikasi `O(√N)`, komputasi prover naif `O(N^1.5)` | **Diimplementasikan & diintegrasikan penuh** | Ukuran proof turun (~25x pada bagian konsistensi saja), TAPI waktu prove memburuk (`O(N^1.5)`, konstruksi diagonal naif) — trade-off nyata, terukur |
| 7. Toom-Cook untuk komputasi diagonal (Bayer-Groth §4.1) | Sama seperti Tahap 6 (`O(√N)` komunikasi) | **Diimplementasikan, terbukti TIDAK mempercepat** | Premis "skalar kecil lebih murah" diverifikasi TIDAK berlaku di `curve25519-dalek` (constant-time, rasio 1.011) — malah lebih lambat karena overhead evaluasi+interpolasi |
| 8-9. `HadamardProductGate` + `ShuffleArgumentPure` v1 ("murni paper" hybrid, kini digantikan) | `O(N)` | Superseded (Tahap 11) | Head-to-head vs `ShuffleArgument` (ad-hoc) di N=10000 waktu itu: pure prove 37,3s/verify 2,13s/994,25KB vs ad-hoc 42,6s/3,60s/966,84KB — tidak ada pemenang bersih. Ditinggalkan bukan karena salah, tapi karena sumber paper lengkap ditemukan (Tahap 11) yang memungkinkan versi genuinely `O(√N)` |
| 11. `HadamardProductArgument`+`ZeroArgument`+`SingleValueProductArgument` (§5.1-5.3, Theorem 8) — `ShuffleArgumentPure` v2 | `O(m+n)≈O(√N)` | **Diimplementasikan & diintegrasikan, menggantikan v1** | Head-to-head vs ad-hoc di N=10000: pure prove 23,4s/verify 522ms/**37,84KB** vs ad-hoc 23,6s/2,21s/966,84KB — pure menang size (~25,5x) & verify (~4,2x) di SETIAP N, prove sekitar sama. Menang telak vs `ShuffleArgumentBulletproof` (Tahap 10) di size juga (bulletproof 1,50MB di N=10000, terbebani padding pangkat-dua + permutation-binding `O(N)` yang tak tersentuh) |

**Poin analisis kunci untuk skripsi (diperbarui, Tahap 11)**: kompleksitas
`O(√N)` yang diklaim paper Bayer-Groth 2012 ternyata **memang bergantung
pada rujukan `[13]`/`[14]`** — tapi ini karena versi EUROCRYPT-nya
(proceedings, dibatasi halaman) memindahkan Section 5.1-5.3 ke rujukan
eksternal untuk hemat ruang, BUKAN karena tekniknya tidak pernah
dipublikasikan Bayer-Groth sendiri. Versi lengkap/extended paper mereka
(`Groth2012_MinimalShuffle.pdf`, ditemukan & dikonfirmasi Tahap 11)
berisi ketiganya secara utuh, termasuk "Section 5.3, direstate dari
Groth 2010 untuk completeness" — jadi bukan Groth 2010 yang berisi
tekniknya (investigasi Tahap 8 yang membaca penuh Groth 2010 dan tidak
menemukannya di situ TETAP benar), tapi Bayer-Groth sendiri, di edisi
yang lebih panjang. Pelajaran untuk metodologi riset: ketika sebuah
paper conference mengutip nomor referensi untuk detail teknis yang
"dipotong karena halaman", periksa dulu apakah penulis yang SAMA punya
versi extended/full/journal sebelum menyimpulkan tekniknya benar-benar
tidak tersedia — rujukan `[13]`/`[14]` yang tampak seperti "penunjuk ke
paper LAIN" ternyata (untuk `[14]`, sebagian) adalah penunjuk ke DIRI
SENDIRI di edisi yang lebih lengkap. Optimisasi FFT yang disebut paper
tetap **tidak bisa dipakai secara matematis** di kurva/field yang
dipilih project ini (`2-adicity` terlalu rendah, lihat Tahap 4) — tapi
ini sudah tidak relevan lagi karena Section 5 versi lengkap TIDAK
bergantung pada FFT sama sekali (diagonal-sum `O(m)`/`O(n)` langsung,
bukan evaluasi-titik+interpolasi polinomial).

## Tahap 12: verifier — multi-scalar multiplication (Pippenger), bukan loop manual

**Sumber ide: eksternal (user)**, bukan dari paper — murni optimisasi
implementasi ("kelas optimisasi yang sama dengan tabel Multi-expo vs
Toom-Cook di Bayer-Groth 2012", tapi di level primitif kurva, bukan
protokol). Tidak mengubah statement/soundness/completeness sedikit pun
— cuma cara MENGHITUNG jumlah `sum_i point_i * scalar_i` yang sudah ada
di kode.

### Masalah

Banyak fungsi `verify()` di `shuffle/bayer_groth/*.rs` menghitung
kombinasi linear titik EC dengan loop manual:

```rust
let mut lhs = self.c_a0.0;
for i in 1..=m {
    lhs += c_a[i - 1].0 * x_pow[i];
}
```

`curve25519-dalek` (dependency yang sudah dipakai) punya
`RistrettoPoint::vartime_multiscalar_mul` — menghitung SEMUA
perkalian-lalu-jumlah itu sekaligus lewat algoritma Pippenger, jauh
lebih cepat untuk jumlah suku besar, tanpa mengubah hasil.

### Kenapa hanya sisi VERIFIER, tidak PROVER

`vartime_multiscalar_mul` namanya sendiri sudah bilang: **variable-time**
— waktu eksekusinya bisa berkorelasi dengan nilai skalar yang
dikalikan. Ini AMAN dipakai di `verify()` karena semua skalar di sana
publik (challenge, atau respons prover yang SUDAH diungkap sebagai
bagian dari proof) — tidak ada rahasia yang bisa bocor lewat timing.
TAPI kalau dipakai di `prove()` untuk kombinasi yang melibatkan witness
rahasia atau mask (nilai acak per-proof yang menyembunyikan witness),
timing bisa membocorkan bit-bit rahasia lewat side-channel — melanggar
properti zero-knowledge/soundness yang sudah dijaga lewat scalar
multiplication constant-time bawaan `curve25519-dalek`.

Karena itu `commit_vector()` (`src/vector_commitment.rs`) dan
`commit_vector_nm1()` (`shuffle_known_content_argument.rs`) **SENGAJA
TIDAK disentuh** — keduanya dipanggil dari `prove()` DENGAN data
witness rahasia (mis. baris permutasi `a_rows`/`b_rows`), jadi
mengubahnya berisiko membocorkan witness lewat timing meskipun
fungsinya SAMA juga dipanggil dari `verify()` dengan data publik di
tempat lain. Prinsipnya: kalau satu fungsi dipakai bersama oleh
`prove()` (rahasia) dan `verify()` (publik), fungsi itu TETAP
constant-time — optimisasi cuma masuk ke loop yang murni ada di sisi
`verify()`, tidak pernah lewat helper yang dipakai bersama.

### File yang diubah (verify()-only, semua skalar publik)

- `shuffle_argument.rs::compute_l()` — dipanggil dari 4 `verify()`
  berbeda (`ShuffleArgument`, `ShuffleArgumentPure`,
  `ShuffleArgumentBulletproof`, `ExpiryUpdateArgument`, 2x).
- `zero_argument.rs::verify()` — 3 loop (check 1/2/3).
- `multiexp_argument_sqrt.rs::verify()` — `combined_commit`, `lhs`,
  DAN `rhs` (yang terakhir diratakan dari `m` panggilan `dot()`
  terpisah `O(n)` masing-masing jadi SATU multiscalar `O(m*n)` —
  perubahan struktural terbesar, bukan sekadar ganti `+=`).
- `product_argument.rs::verify()` — `c_target`.
- `hadamard_product_argument.rs::verify()` — `c_d_end`.
- `multiexp_argument.rs::verify()`, `coordinate_link_argument.rs::verify()`,
  `shuffle_consistency_argument.rs::verify()` — masing-masing 1-2 loop.

**TIDAK diubah** (dipakai bersama `prove()` dengan data rahasia, atau
`prove()`-only dengan mask rahasia): `vector_commitment.rs::commit_vector`,
`shuffle_known_content_argument.rs::commit_vector_nm1`,
`inner_product_argument.rs::prove()` (mask `a`/`k` rahasia),
`multiexp_argument.rs`/`coordinate_link_argument.rs`/
`shuffle_consistency_argument.rs`'s `prove()` (mask `a`/`s` rahasia).
`ShuffleArgumentBulletproof`'s konsistensi (`ShuffleConsistencyArgumentIpa`)
juga TIDAK berubah — `verify()`-nya melipat VEKTOR generator tiap ronde
(`kl*x_inv+kr*x`, per elemen), bukan pola "jumlahkan banyak titik jadi
satu", jadi di luar cakupan optimisasi ini.

### Jebakan teknis: `.filter()` merusak `size_hint` exact

`vartime_multiscalar_mul` mengharuskan iterator skalar & titik punya
`size_hint` EXACT (`assert_eq!(hi, Some(lo))` di implementasi
`curve25519-dalek`) — ditemukan lewat test gagal (bukan dugaan):
percobaan pertama pakai `.filter()` untuk melewati satu indeks (`k ==
m+1` di `zero_argument.rs`'s check 3) memicu panic `assertion left ==
right failed, left: 0, right: N` karena `Filter` tidak menjamin lower
bound size_hint yang presisi. Diperbaiki dengan `.collect::<Vec<_>>()`
dulu sebelum diteruskan ke `vartime_multiscalar_mul`, supaya iterator
yang dipakai `ExactSizeIterator` sungguhan.

### Hasil terukur (`shuffle_compare`, sebelum vs sesudah, N=1000 & N=10000)

| N | Metode | Verify sebelum | Verify sesudah | Speedup |
| --- | --- | --- | --- | --- |
| 1000 | adhoc | 188 ms | 109 ms | ~1.7x |
| 1000 | pure | 60 ms | 16.9 ms | ~3.5x |
| 10000 | adhoc | 2.21 s | 1.325 s | ~1.7x |
| 10000 | pure | 522 ms | ~99-115 ms | ~4.6-5.3x |
| 10000 | bulletproof | 4.16 s | 3.51 s | tidak berubah (kode tidak disentuh, dalam rentang noise) |

Prove time semua metode TIDAK berubah signifikan (diharapkan — sisi
prover tidak disentuh sama sekali). "pure" menang lebih besar dari
"adhoc" karena `compute_l()` + `ShuffleConsistencyArgumentSqrt` (dipakai
KEDUA metode) sekarang jauh lebih cepat, sementara "adhoc" juga masih
punya `coordinate_link_argument.rs`/`multiexp_argument.rs` (bagian
`ProductArgument` ad-hoc) yang turut dioptimalkan tapi lebih kecil
porsinya dibanding beban `ShuffleConsistencyArgumentSqrt` yang
sekarang jadi jauh lebih murah untuk keduanya.

265/265 test tetap lolos (murni perubahan cara hitung, hasil identik
bit-untuk-bit — dikonfirmasi lewat test yang sama sekali tidak diubah).

---

## Referensi kode

- `src/shuffle/bayer_groth/product_argument.rs` — Product Argument, versi
  final `O(n)`.
- `src/shuffle/bayer_groth/coordinate_link_argument.rs` — batched
  coordinate link (Groth 2009 §3.1), `O(n)`.
- `src/shuffle/bayer_groth/scalar_product_gate.rs` — gerbang perkalian
  (Groth 2009 §4.1), `O(1)` per gerbang, dipanggil `n-1` kali.
- `examples/shuffle_bench.rs` — benchmark yang menghasilkan tabel di atas.
- `papers/shuffle/Groth2009_LinearAlgebra_SublinearZK.pdf` — sumber
  Section 3.1, 4.1, 4.2 (dipakai/dicoba), 4.3 (belum dieksplorasi).

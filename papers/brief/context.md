# Identity-Binding Commitment — Referensi Protokol

> Transkrip Markdown dari artifact HTML (`thesis-reference.html`, live di `https://claude.ai/code/artifact/5a3602be-f003-4df6-84ad-6945a1501c1b`) dan dari deck `Identity-Binding-Commitment-Referensi-Protokol.pptx`. Isinya sama, format portable/git-friendly. Sistem "Verifiable Shuffle and Sliding-Window Compliance", empat stage — bagaimana tiap protokol bekerja langkah demi langkah, siapa mengirim apa ke siapa, dan angka yang benar-benar terukur dari implementasinya.

Status: Stage 1 — Verifiable Shuffle ✓ · Stage 2 — Oblivious Verified Update ✓ · Stage 3 — Sum Verification ✓ · Stage 4 — Threshold Check (Persephone) ✓

---

## §0 — Sistem 4-Stage

PayPay (server) mengacak dan memperbarui histori transaksi user secara oblivious; Alipay+ (client) memverifikasi kepatuhan sliding-window tanpa pernah melihat histori mentahnya.

```mermaid
flowchart LR
    classDef done fill:#e4f3f0,stroke:#1e7a6e,color:#14403a,stroke-width:1.5px
    S1["Stage 1\nVerifiable Shuffle\n(Bayer-Groth 2012)"]:::done
    S2["Stage 2\nOblivious Verified Update\n(shuffle + update, bukan ORAM)"]:::done
    S3["Stage 3\nSum Verification\n(homomorfik Pedersen)"]:::done
    S4["Stage 4\nThreshold Check\n(Persephone)"]:::done
    S1 --> S2 --> S3 --> S4
```

*Urutan pengerjaan disepakati: Stage 4 → 3 → 2 (kebalikan dari urutan alur data) karena Persephone paling siap dikerjakan lebih dulu.*

### Alur satu ronde, lengkap

1. **Shuffle** — begitu transaksi baru masuk, seluruh commitment diacak dulu untuk memutus keterikatan (*linkability*) antar transaksi — supaya tidak ketahuan mana yang sudah kedaluwarsa dan mana yang belum.
2. **Update + expire** — setelah diacak, status transaksi yang sudah lewat 12 bulan diubah dari Aktif ke Kedaluwarsa, transaksi baru ditambahkan, dan SEMUA commitment di-refresh ulang (supaya tidak ketahuan mana yang benar-benar berubah).
3. **Sum** — total nilai transaksi aktif (`S^T`) dihitung ulang langsung dari commitment yang ada, tanpa membuka nilai satu pun.
4. **Threshold check** — dibuktikan `S^T` masih di bawah limit (anti structuring/smurfing); verifier cuma tahu lolos/tidak, nilai aslinya tetap rahasia.

---

## §1 — Stage 1: Verifiable Shuffle

PayPay mengacak `N` commitment dengan permutasi rahasia `π`, lalu membuktikan ke Alipay+ secara zero-knowledge bahwa hasil acakan valid — tanpa membuka `π` maupun isi commitment-nya.

### Dua implementasi, satu statement

Statement yang dibuktikan sama persis di kedua versi: `c'` adalah hasil shuffle + re-randomisasi valid dari `c` di bawah permutasi rahasia. Yang beda cuma konstruksi bagian permutation-binding-nya.

- **ShuffleArgument (ad-hoc)** — coordinate-link bridge, dibangun lebih dulu karena Section 5 Bayer-Groth (versi EUROCRYPT pendek) awalnya cuma berisi rujukan `[13]`/`[14]`, bukan protokol (Tahap 3). `O(N)` untuk permutation-binding.
- **ShuffleArgumentPure** — sejak Tahap 11, genuinely murni Bayer-Groth 2012 Section 5 (Theorem 8) end-to-end, setelah versi lengkap paper (`Groth2012_MinimalShuffle.pdf`) ditemukan berisi Section 5.1/5.2/5.3 secara utuh. `O(m+n)≈O(√N)` untuk permutation-binding — **menang telak di size & verify di setiap N terukur** (lihat tabel di bawah), bukan lagi cuma "beda konstanta" dari ad-hoc.

### Lanskap metode verifiable shuffle

| Metode | Deskripsi | Kompleksitas |
| --- | --- | --- |
| Neff (2001) | Invariansi polinomial terhadap permutasi akar | O(N) |
| Groth & Ishai (2008) | Shuffle argument pertama dgn komunikasi sub-linear, dikombinasi teknik PCP | O(m²+n) |
| **Bayer-Groth (2012)** | Multi-exponentiation argument "in the exponent" — **ini yang diimplementasikan** | **O(m+n) ≈ O(√N)** |
| Bulletproofs-style (Bünz et al., 2018) | Inner-product argument, dilipat log N ronde seperti proses Divide-and-Conquer | O(log N) |

### Dekomposisi Bayer-Groth, secara intuitif

Trik yang sama dipakai `MultiExpArgumentSqrt` (bagian konsistensi baseline/output, `O(√N)`) DAN — sejak Tahap 11 — `ZeroArgument` (Bayer-Groth §5.2, dipakai `HadamardProductArgument` untuk permutation-binding juga):

1. `N` angka dipecah jadi `m` blok kolom, tiap kolom (panjang `n`) dikomit TERPISAH → hasilnya `m` commitment (`c_A_1..c_A_m`), bukan 1 commitment untuk semua.
2. Prover hitung produk sepanjang diagonal matriks `m×n` (`E_0..E_{2m-1}`) — cuma `2m-1` nilai dikirim, bukan seluruh `N`.
3. Pembuktian nilai `x` BUKAN dengan mencocokkan ke permutasi, tapi lewat satu persamaan aljabar gabungan yang dicek pakai pangkat `x^k`, memanfaatkan sifat homomorfik commitment.

> **Temuan dari step-timing trace (diperbarui Tahap 11)** — Di N=100, argumen konsistensi (baseline/output, `ShuffleConsistencyArgumentSqrt`) mendominasi waktu prove `ShuffleArgumentPure` (~72%: ~24,7 ms dari ~34,5 ms total) — kini LEBIH dominan proporsinya dari sebelumnya, karena permutation-binding sendiri jadi jauh lebih murah setelah Tahap 11 (`O(√N)`, bukan `O(N)` lagi). `ShuffleConsistencyArgumentSqrt` tetap `O(N^1.5)` komputasi prover (konstruksi diagonal naif) — kandidat optimisasi paling jelas untuk kerja lanjutan Stage 1.

### Alur pesan (Round 1–3)

```mermaid
sequenceDiagram
    participant P as PayPay (Prover)
    participant V as Alipay+ (Verifier)
    Note over P,V: Prasyarat: baseline C_1..C_N sudah dipegang bersama
    rect rgba(43,63,140,0.06)
    Note over P,V: Round 1
    P->>V: c_A_rows — commit ke π(1)..π(N), grid m×n
    end
    rect rgba(30,122,110,0.06)
    Note over P,V: Round 2
    V->>P: x (challenge acak)
    P->>V: c_B_rows — commit ke x^π(i)
    end
    rect rgba(43,63,140,0.06)
    Note over P,V: Round 3
    V->>P: y, z, link_challenge, gate_batch_challenge, challenge
    Note over P: jalankan ProductArgument / ProductArgumentPure<br/>jalankan ShuffleConsistencyArgumentSqrt
    P->>V: proof = (c_A_rows, c_B_rows, product_proof, consistency_proof)
    end
    Note over V: turunkan c_Dz_rows & L secara homomorfik (bukan dari prover)<br/>terima iff product_proof.Verify ∧ consistency_proof.Verify
```

*Alur Round 1–3 (Bayer-Groth 2012 §3) — sama untuk kedua implementasi, hanya isi "jalankan ProductArgument" yang beda konstruksi (ad-hoc: coordinate-link; pure: `HadamardProductArgument`+`SingleValueProductArgument`, §5.1-5.3).*

### Algorithm 1 — `ShuffleArgument.Prove` (ad-hoc)

*`src/shuffle/bayer_groth/shuffle_argument.rs`*

```text
1. (m,n) ← choose_grid(N); pad π, C, C' → M = m·n
2. a_i ← π(i)+1;  c_A_rows ← Commit(a_rows; r_a_rows)
3. b_i ← x^π(i)+1;  c_B_rows ← Commit(b_rows; s_b_rows)
4. d_i ← y·a_i + b_i − z;  target ← ∏(y·i + x^i − z)
5. product_proof ← ProductArgument.Prove(d_rows, target)   // coordinate-link + O(log N) gate chain
6. consistency_proof ← ConsistencySqrt.Prove(C'_rows, b_rows)
7. kirim (c_A_rows, c_B_rows, product_proof, consistency_proof)
```

### Algorithm 2 — `ShuffleArgumentPure.Prove` (Bayer-Groth §5, Theorem 8 — genuinely murni sejak Tahap 11)

*`src/shuffle/bayer_groth/shuffle_argument_pure.rs` + `product_argument_pure.rs`*

```text
1–4. identik dengan Algorithm 1
5a. P ← D_1 ⊙ D_2 ⊙ ... ⊙ D_m                              // fold entrywise, aritmetika murni
5b. hadamard_proof ← HadamardProductArgument.Prove(D_rows, P)   // §5.1, SATU panggilan ZeroArgument (§5.2), O(m)
5c. single_value_proof ← SingleValueProductArgument.Prove(P, target)   // §5.3, n=√N, satu ronde, O(n)
6.  consistency_proof ← ConsistencySqrt.Prove(C'_rows, b_rows)   // sama persis Algorithm 1
    kirim (c_A_rows, c_B_rows, {c_P, hadamard_proof, single_value_proof}, consistency_proof)
```

*Permutation-binding total: `O(m)+O(n)=O(m+n)≈O(√N)` — bandingkan Algorithm 1's `O(N)` (chain `coord_links`+`b_commits`+`partial_commits`).*

### Data benchmark — tiga arah, witness identik

*`cargo run --release --example shuffle_compare` (consolidated flag-driven comparator, `examples/shuffle/compare.rs`)*

| N | Prove (ad-hoc) | Verify (ad-hoc) | Size (ad-hoc) | Prove (pure) | Verify (pure) | Size (pure) |
| --- | --- | --- | --- | --- | --- | --- |
| 10 | 4.8 ms | 3.3 ms | 2.81 KB | 4.6 ms | **1.7 ms** | **1.69 KB** |
| 100 | 55.3 ms | 16.9 ms | 12.97 KB | 40.6 ms | **5.2 ms** | **4.09 KB** |
| 1000 | 1.01 s | 109 ms | 105.97 KB | 899 ms | **16.9 ms** | **12.34 KB** |
| 10000 | 27.5 s | 1.33 s | 966.84 KB | 28.7 s | **115 ms** | **37.84 KB** |

*Pure menang size & verify di SETIAP N tanpa terkecuali (prove sekitar sama). Di N=10000: size 966.84 KB → 37.84 KB (~25.5× lebih kecil), verify 1.33 s → 115 ms (~11.5× lebih cepat). Pertumbuhan size dari N=1000→10000 (10× N) cuma ~3.07× — dekat dengan `√10≈3.16`, konfirmasi langsung `O(√N)` sungguhan, bukan cuma klaim asimtotik. Bandingkan versi hybrid lama (Tahap 9, sebelum sumber lengkap ditemukan): di N=1000 size-nya 114.38 KB, KALAH dari ad-hoc — sekarang 12.34 KB, ~9.3× lebih kecil dari versi lamanya sendiri. Angka verify di tabel ini SUDAH termasuk optimisasi multi-scalar-mul Tahap 12 (Pippenger, sisi verifier saja) — lihat catatan itu untuk perbandingan sebelum/sesudah.*

### Ketiga: Bulletproofs-style (konsistensi `O(log N)`)

Varian pembanding ketiga, mengisi baris "Bulletproofs-style (Bünz et al., 2018)" di tabel lanskap metode di atas. Statement sama persis dengan dua varian lain; `ProductArgument` (permutation-binding) dipakai **apa adanya** — yang diganti hanya `ShuffleConsistencyArgumentSqrt` (`O(√N)`) menjadi `ShuffleConsistencyArgumentIpa` (`O(log N)`), lewat `InnerProductArgument` (Bulletproofs Protocol 2, `papers/shuffle/Bulletproofs-Short-Proofs-for-Confidential-Transactions-and-More.pdf`, dispesialisasi ke kasus vektor witness kedua ≡ 0).

> **Bug soundness ditemukan sebelum implementasi (di tahap desain)** — Percobaan pertama mengombinasikan `m` baris `c_b_rows` (grid yang sudah ada) jadi satu commitment via `c_b_flat := Σ(i+1)·c_b_rows[i]`. Diverifikasi aljabar dulu (kebiasaan wajib) — dan ternyata karena generator baris dipakai ulang di setiap baris grid, ada solusi non-trivial yang membiarkan prover menggeser nilai antar baris **tanpa memecahkan discrete log apa pun**, murni aljabar linear. Diperbaiki secara arsitektural, bukan ditambal: `ShuffleArgumentBulletproof` tidak memakai grid sama sekali — `a`/`b` dikomit **flat** dengan satu set generator independen sepanjang `ipa_n = next_power_of_two(N)` (`ProductArgument` jalan dengan `m=1`, valid karena kompleksitasnya sendiri `O(N)` terlepas dari bentuk grid). Detail lengkap: `papers/brief/complexity-analysis-notes.md` Tahap 10.

```text
InnerProductArgument.Prove(k, a, challenges):     // k, a panjang n=2^d
  jika n=1: kirim a[0]
  selainnya, untuk tiap challenge x (d ronde):
    L ← <a_kiri, k_kanan>,  R ← <a_kanan, k_kiri>     kirim L, R
    k ← k_kiri·x⁻¹ + k_kanan·x
    a ← a_kiri·x + a_kanan·x⁻¹
  // proof = (L_1,R_1)..(L_d,R_d), a_final — 2d+1 elemen, bukan 2n
```

*membuktikan `t = <a,k>` — dispesialisasi dari Bulletproofs Protocol 2 (vektor witness kedua paper aslinya ≡ 0 di sini). Completeness diverifikasi tangan sebelum coding: `K'^{a'} = T' + x²L + x⁻²R`.*

| N | ad-hoc prove/verify/size | pure prove/verify/size | **bulletproof** prove/verify/size |
| --- | --- | --- | --- |
| 10 | 4.8 ms / 3.3 ms / 2.81 KB | 4.6 ms / **1.7 ms** / **1.69 KB** | 6.9 ms / 6.3 ms / 2.53 KB |
| 100 | 55.3 ms / 16.9 ms / 12.97 KB | 40.6 ms / **5.2 ms** / **4.09 KB** | 45.3 ms / 29.4 ms / 13.41 KB |
| 1000 | 1.01 s / 109 ms / 105.97 KB | 899 ms / 16.9 ms / **12.34 KB** | **343 ms** / 215 ms / 97.78 KB |
| 10000 | 27.5 s / 1.33 s / 966.84 KB | 28.7 s / **115 ms** / **37.84 KB** | **5.64 s** / 3.51 s / 1.50 MB |

*`shuffle_compare` (semua 3 metode, flag `--methods=adhoc,pure,bulletproof`), witness identik ketiga sisi, tidak ada `[MISMATCH]`. Angka pure di sini pakai konstruksi Tahap 11 (genuinely `O(√N)`, bukan hybrid lama Tahap 9) — lihat catatan di atas. Kolom verify SUDAH termasuk optimisasi Tahap 12 (multi-scalar-mul/Pippenger, verifier-only) untuk ad-hoc & pure; bulletproof TIDAK tersentuh Tahap 12 (`ShuffleConsistencyArgumentIpa::verify` melipat vektor generator per ronde, bukan pola "jumlah banyak titik" yang dioptimalkan) — angkanya di sini tidak berubah secara sistematis dari sebelumnya, dalam rentang noise antar-run.*

> **Temuan jujur, diperbarui Tahap 11 & 12: "O(log N)" cuma sepotong cerita, dan sekarang ada pembanding yang lebih kuat** — (1) Verifier di sini `O(N)` **komputasi**, bukan `O(log N)`: `InnerProductArgument::verify` melipat ulang seluruh vektor generator tiap ronde (lihat detail sebelumnya). (2) Padding ke `next_power_of_two(N)` membebani `ProductArgument` yang TIDAK diubah apa pun. (3) **Sejak `ShuffleArgumentPure` genuinely `O(√N)` (Tahap 11) DAN verify-nya dioptimalkan multi-scalar-mul (Tahap 12), bulletproof-style HANYA menang di prove time** (tetap tercepat di N besar, ~5× dari pure di N=10000) — di size DAN verify, pure paper sekarang menang JAUH lebih telak dari bulletproof (37.84 KB vs 1.50 MB, ~40× lebih kecil; 115 ms vs 3.51 s, ~30× lebih cepat, di N=10000 — margin verify ini melebar dari Tahap 11 karena Tahap 12 hanya mempercepat pure/ad-hoc, bukan bulletproof). Bulletproof-style tetap relevan sebagai pilihan kalau prove time di sisi server adalah bottleneck utama, bukan bandwidth/verify di sisi client.

---

## §2 — Stage 2: Oblivious Verified Update

`N` di sini adalah `N` **transaksi milik SATU user yang sama** (histori transaksinya sendiri di sliding window) — bukan `N` user berbeda, sesuai §0: "PayPay mengacak dan memperbarui histori transaksi user (tunggal) secara oblivious." Perbarui SATU transaksi di antara `N` transaksi milik user tersebut, tanpa membuka transaksi mana yang berubah. **Beda dari stage lain: ini BUKAN transkripsi paper** — kandidat paper-nya (Solidus/PVORM) dibaca penuh, dan konstruksi intinya ("double swap" GSP) ternyata dirujuk ke paper LAIN yang tidak tersedia, persis kasus Product Argument Bayer-Groth dulu. Dipilih: pakai ulang mesin shuffle Stage 1, bukan membangun ORAM dari nol.

### Wawasan kunci

`ShuffleArgument` SUDAH membuktikan "C′ adalah pengacakan sah dari C di bawah permutasi rahasia π" — dan π yang rahasia & baru-acak-tiap-ronde itu SENDIRI sudah cukup menyembunyikan korespondensi index. PayPay tinggal memilih π sedemikian hingga transaksi yang mau diperbarui SELALU berakhir di posisi `N−1` — karena π rahasia, ini tidak membocorkan transaksi mana yang dipilih.

```mermaid
flowchart LR
    classDef reuse fill:#e8ebf7,stroke:#2b3f8c,color:#141d40
    classDef new fill:#f5eedc,stroke:#8c6a1f,color:#3d2e0d
    classDef reuse2 fill:#f7e9ec,stroke:#8c2a3f,color:#4a1420
    C["C_1..C_N\n(baseline)"]:::reuse
    SH["ShuffleArgument\n(Stage 1, APA ADANYA)"]:::reuse
    CP["C'_1..C'_(N-1) tak berubah\nC'_N = target tersembunyi"]:::reuse
    DELTA["+ c_delta\n(commitment ke delta rahasia)"]:::new
    SWITCH["ValueSwitchGate\n(BARU: link generator Shuffle <-> Persephone)"]:::new
    RANGE["ZkrpGate\n(Stage 4, APA ADANYA)\n0<=saldo_baru<=B?"]:::reuse2
    C --> SH --> CP --> DELTA --> SWITCH --> RANGE
```

*Dari 5 blok di atas, 2 (biru & garnet) adalah pakai-ulang PERSIS dari stage lain — cuma `ValueSwitchGate` (kuning) yang benar-benar baru.*

### Algorithm 6 — `ValueSwitchGate`

*satu-satunya derivasi baru di stage ini — bukan dari paper, teknik Sigma-protocol standar. `src/oblivious_update/value_switch_gate.rs`*

```text
1. d_v,d_rA,d_rB ← acak
2. T_A ← d_v·g_A + d_rA·h_A,  T_B ← d_v·g_B + d_rB·h_B     // d_v SAMA di keduanya
   kirim T_A, T_B  — verifier kirim challenge e
3. z_v ← d_v+e·v,  z_rA ← d_rA+e·r_A,  z_rB ← d_rB+e·r_B
   kirim z_v, z_rA, z_rB
4. terima iff  z_v·g_A+z_rA·h_A = T_A+e·P_A  DAN  z_v·g_B+z_rB·h_B = T_B+e·P_B
```

> **Yang verifier tahu vs tidak tahu** — Tahu: satu dari `N` transaksi diperbarui; saldo hasilnya berada di `[0,B]`. Tidak tahu: transaksi mana, berapa delta-nya, atau saldo lama/barunya. Diuji eksplisit lewat `tampered_shuffle_output_fails`: mengorup C′ di posisi MANA PUN (bukan cuma posisi target) merusak seluruh proof — mengonfirmasi ke-oblivious-annya bukan sekadar "posisi terakhir kebetulan tidak dicek."

### "Verified To-Do List" — `ExpiryUpdateArgument` (file terpisah, `ObliviousUpdateArgument` tetap apa adanya)

Bagian kedua Stage 2 dari brief: sebuah transaksi boleh "dinolkan" saldonya HANYA jika usianya `>=12` bulan — dibuktikan ZK, bukan sekadar diklaim. `src/oblivious_update/expiry_update_argument.rs`, sengaja file BARU (bukan modifikasi `oblivious_update_argument.rs`) — pola yang sama dengan `hadamard_product_gate.rs` dibiarkan berdampingan dengan penggantinya di Stage 1: dua statement beda pantas jadi dua struct.

```mermaid
flowchart LR
    classDef reuse fill:#e8ebf7,stroke:#2b3f8c,color:#141d40
    classDef new fill:#f5eedc,stroke:#8c6a1f,color:#3d2e0d
    V["c_1..c_N (saldo)"]:::reuse
    A["c_age_1..c_age_N (usia)"]:::new
    PB["ProductArgument\n(permutation-binding, SATU KALI)"]:::reuse
    CV["ShuffleConsistencyArgumentSqrt\n(value)"]:::reuse
    CA["ShuffleConsistencyArgumentSqrt\n(age, b_rows SAMA dgn value)"]:::new
    DELTA["c_delta = -saldo_lama\n(dipaksa, bukan pilihan prover)"]:::new
    AGE["MultNnpGate: usia-12 >= 0"]:::new
    V --> PB
    A --> PB
    PB --> CV
    PB --> CA
    CV --> DELTA
    CA --> AGE
```

Verifikasi arsitektur dari kode (bukan asumsi, diminta eksplisit untuk bab metodologi): `ProductArgument` (permutation-binding) tidak pernah menyentuh commitment baseline/output asli — hanya `c_a_rows`/`c_b_rows`. `ShuffleConsistencyArgumentSqrt` menerima `c_prime_rows`/`b_rows`/`s_b_rows` independen di `prove`/`verify`-nya sendiri, dan `shuffle_argument.rs` SUDAH punya test yang memanggil keduanya terpisah, melewati wrapper `ShuffleArgument`. Karena itu: bangun permutasi SATU KALI, jalankan `ProductArgument` SATU KALI, tapi jalankan `ShuffleConsistencyArgumentSqrt` DUA KALI (value dan age) memakai `b_rows`/`c_b_rows` yang SAMA — kesamaan itulah yang mengikat value dan age ke permutasi rahasia yang sama.

`w1 := usia-12`, `w2 := 1`, `c_w2 := commit_u64(pp,1,0)` (komit publik ke konstanta 1); `c_w1` diturunkan homomorfik dari `c_age_scalar - 12·g` — pola sama dengan `c_{B-l}` di `chain_argument.rs`. Dua kesenjangan di luar draf awal, dilaporkan ke user sebelum implementasi: (1) age butuh `ValueSwitchGate` KEDUA (dipakai ulang, tidak didesain ulang), (2) saldo akhir harus TEPAT `0` — diselesaikan dengan membuka `r_new_balance` langsung (tidak sensitif untuk operasi expiry) alih-alih gate ketiga.

> **`premature_expiry_rejected_at_protocol_level`** — bukan cuma Rust panic. Commitment usia JUJUR (9 bulan) di-fix dulu; "prover curang" disimulasikan memanggil `MultNnpGate::prove` langsung dengan `w1` palsu (klaim usia>=12) yang tidak cocok dengan binding asli — `verify()` terhadap commitment usia yang ASLI menolak (hash Lambda tidak cocok). Penolakan terjadi di level protokol kriptografi, bukan sekadar guard di kode. 8/8 test lolos; `oblivious_update_argument.rs`/`zkrp_gate.rs`/`mult_nnp_gate.rs` tidak tersentuh.

---

## §3 — Stage 3: Sum Verification

`S^T` = jumlah nilai transaksi yang aktif dalam window saat ini. Dugaan awal sebelum dikerjakan: stage ini tidak butuh protokol ZK baru sama sekali — sekarang terkonfirmasi lewat implementasi + test, bukan cuma dugaan.

### Kenapa "gratis"

Tiap transaksi sudah dikomit sebagai `c_i = Commit(v_i;r_i)` (Pedersen, 2-generator — `ScalarCommitment`, generator SAMA dengan yang dipakai Persephone). Karena additively homomorphic, `c_1+c_2+...+c_n = Commit(∑v_i; ∑r_i)` adalah **identitas matematis**, bukan klaim yang perlu dibuktikan — verifier hitung `c_S^T` langsung dari commitment publik, sifat *binding* tiap `c_i` sudah menjamin sisanya.

```mermaid
flowchart LR
    classDef sum fill:#e4f3f0,stroke:#1e7a6e,color:#14403a
    classDef pers fill:#f7e9ec,stroke:#8c2a3f,color:#4a1420
    TX["Transaksi c_1..c_n\n(ScalarCommitment)"]:::sum
    SUM["Stage 3\nsum_commitments (verifier)\nsum_witness (prover)\ntanpa ZK, murni homomorfik"]:::sum
    RC["Stage 4\nVerifyRangesStep\n0<=S^T<=threshold?"]:::pers
    TX --> SUM --> RC
```

*Stage 3 murni "lem" — tidak menambah bukti baru, cuma menyiapkan `(S^T, r_sum)`/`c_S^T` yang dikonsumsi Stage 4.*

### Algorithm 5 — Integrasi Stage 3 → Stage 4

*`src/sum_verification/mod.rs`*

```text
Prover (PayPay)
1. (S^T, r_sum) ← sum_witness(values, randomness)          // privat
2. (step, ...) ← VerifyRangesStep.Prove(x_t:=S^T, r_xt:=r_sum, ...)
   kirim step

Verifier (Alipay+)
1. c_S^T ← sum_commitments(c_1..c_n)     // independen, dari commitment publik
2. jika step.c_xt ≠ c_S^T maka TOLAK     // KUNCI: mengikat proof ke transaksi asli
3. jika ¬step.Verify(...) maka TOLAK
4. terima
```

> **Kenapa langkah 2 (verifier) tidak boleh dilewat** — `step.Verify(...)` SENDIRI cuma memeriksa konsistensi internal `step` — dia tidak tahu apakah `x_t` yang dipakai prover benar-benar jumlah transaksi asli atau angka karangan. Demo negatif (`examples/sum_verification/demo.rs`): PayPay bikin proof untuk `x_t=1` (bukan `S^T` sebenarnya) — `step.Verify()` tetap **lolos**, dan hanya pengecekan `step.c_xt == sum_commitments(...)` yang menangkap kecurangannya. Pola yang sama seperti Stage 1: tanpa pengecekan eksternal ini, proof cuma membuktikan konsisten dengan dirinya sendiri — tidak pernah membuktikan berhubungan dengan data transaksi yang nyata.

---

## §4 — Stage 4: Threshold Check (Persephone)

Membuktikan serangkaian nilai `x_1..x_T` masing-masing berada dalam batas `[l,u]` yang *berubah tiap waktu* — tanpa membuka nilainya maupun batasnya. Skenario dalam repo ini: limit pengeluaran `B` yang menyusut tiap transaksi tervalidasi.

### Lanskap metode range/non-negativity proof

| Metode | Deskripsi | Kompleksitas |
| --- | --- | --- |
| Bulletproofs (Bünz et al., 2018) | Bit-decomposition + Inner-Product Argument, tanpa trusted setup | O(log n) |
| Bulletproofs++ (Eagen et al., 2022) | Bit-decomposition + Norm Argument (bukan inner-product), commit tiap digit sekali | O(log n), konstanta lebih kecil |
| Square-Decomp. ZKRP (Couteau, Kloß, Lin, Reichle, 2021) | Non-negativity via dekomposisi 3-kuadrat (Legendre) — basis realisasi ZK-MultNNP | O(1)/check, tapi 4 ZKRP per verifikasi sekuensial |
| **Persephone / ZK-MultNNP (2026)** | Non-negativity `(x−a)(b−x)≥0` + chain of verified commitments lintas ronde — **ini yang diimplementasikan**, khusus verifikasi SEQUENTIAL | **O(1)/ronde (amortized)** |

*Persephone dibangun DI ATAS baris ketiga (Couteau et al. 2021 = paper `[6]` yang dirujuk `mult_nnp_gate.rs`) — bedanya cuma chaining lintas ronde, itulah sumber turun dari 4× jadi 1× ZKRP/langkah.*

> **Reduksi biaya: 3 → 1 ZK-MultNNP per langkah** — `0 ≤ l ≤ x ≤ u ≤ B` naif butuh 4 pengecekan range independen. Lemma 1 (`x≤z≤y ⇔ (z−x)(y−z)≥0`) mereduksinya jadi 3 produk non-negatif. `ChainInit` membuktikan 2 di antaranya (validitas batas) **sekali di awal**; tiap `VerifyRanges` berikutnya cuma perlu membuktikan 1 sisanya (keanggotaan `x_t`), karena invarian batas sudah terverifikasi dan dibawa terus dari langkah sebelumnya.

```mermaid
flowchart LR
    classDef init fill:#f7e9ec,stroke:#8c2a3f,color:#4a1420
    classDef step fill:#e4f3f0,stroke:#1e7a6e,color:#14403a
    I["ChainInit (t=0)\n2x ZK-MultNNP\nl0(B-l0)>=0\n(u0-l0)(B-u0)>=0"]:::init
    T1["VerifyRanges (t=1)\n1x ZK-MultNNP + 2x Refresh\n(u0-x1)(x1-l0)>=0"]:::step
    T2["VerifyRanges (t=2)\n1x ZK-MultNNP + 2x Refresh"]:::step
    T3["VerifyRanges (t=3)\n1x ZK-MultNNP + 2x Refresh"]:::step
    I --> T1 --> T2 --> T3 --> More(["..."])
```

*Protocol 1 — invarian `0≤l_(t−1)≤u_(t−1)≤B` dibawa terus, tak pernah diturunkan ulang dari nol.*

### Algorithm 3 — `MultNnpGate` (ZK-MultNNP, Protocol 2)

*membuktikan `w₁·w₂ ≥ 0`, `src/range_check/persephone/mult_nnp_gate.rs`*

```text
Initialization (Prover)
1.   (y1,y2,y3) ← ThreeSquareDecomp(4w1w2+1)      // Legendre
2–3. c_yi ← Commit(yi; r_yi),  i=1,2,3
4–6. mi,si ← mask acak;  bi ← Commit(mi; si),  i=0..3
7.   σ ← acak
8.   ƒ ← h^σ · (c_w2)^4m0 · c_y1^−m1 · c_y2^−m2 · c_y3^−m3
9.   Λ ← H(b0‖b1‖b2‖b3‖ƒ)
     kirim c_y1, c_y2, c_y3, Λ

Challenge (Verifier)
1.   γ ← acak — kirim γ

Response (Prover)
1.   zi ← mi+γyi,  ti ← si+γr_yi   (y0:=w1),  i=0..3
2.   τ ← σ + γ(∑ yi·r_yi − 4·r_w2·w1)
     kirim z0..z3, t0..t3, τ

Verification (Verifier)
1–3. tolak jika zi (i=1,2,3) tidak cukup kecil
4–6. fi ← g^zi·h^ti·c_yi^−γ   (c_y0:=c_w1),   ƒ ← h^τ·g^γ·(c_w2)^4z0·∏ c_yi^−zi
7.   terima iff Λ = H(f0‖f1‖f2‖f3‖ƒ)
```

```mermaid
sequenceDiagram
    participant P as Prover
    participant V as Verifier
    Note over P: hitung (y1,y2,y3) via 3-square decomposition
    P->>V: c_y1, c_y2, c_y3, Λ
    V->>P: γ (challenge acak)
    P->>V: z0..z3, t0..t3, τ
    Note over V: cek z1,z2,z3 cukup kecil
    Note over V: rekonstruksi f0..f3, f
    V->>V: terima iff Λ = H(f0..f3, f)
```

*4-fase Sigma-protocol standar — hanya Λ (satu hash) yang dikirim di Initialization, bukan `b0..b3,ƒ` langsung.*

### Algorithm 4 — `CommitmentRefresh` (Com.Refresh, Protocol 3)

*membuktikan `c` dan `c'` membuka nilai sama, `src/range_check/persephone/commitment_refresh.rs`*

```text
1. α ← acak;  t ← h^α  — kirim t
2. β ← acak            — kirim β
3. γ ← β(r−r') + α      — kirim γ
4. terima iff h^γ = t · (c/c')^β
```

### Data benchmark — T-scaling

*ChainInit + T× VerifyRangesStep, `examples/range_check/persephone_bench.rs`*

| T (langkah) | Prove time | Verify time | Proof size |
| --- | --- | --- | --- |
| 10 | 58.5 ms | 5.7 ms | 7.50 KB |
| 100 | 334.8 ms | 51.5 ms | 66.56 KB |
| 1000 | 1.544 s | 509.2 ms | 657.19 KB |

*Fit linear: `ukuran(T) ≈ 672 B/langkah × T + 960 B` (overhead ChainInit sekali) — mengonfirmasi biaya `O(1)` per langkah baru, bukan tumbuh dengan jumlah langkah sebelumnya.*

### Pembanding: chained vs baseline naif

Baseline naif = eq. 7 paper: tiap langkah dibuktikan mandiri dari nol lewat **4× `ZkrpGate`** (Protocol 4 — thin wrapper di atas `MultNnpGate`, sama aljabar hanya `w1:=B−x`) — `0≤l_t`, `0≤x_t−l_t`, `0≤u_t−x_t`, `0≤B−u_t` — tanpa invarian yang dibawa dari langkah sebelumnya. Kedua sisi memverifikasi urutan `(l_t,x_t,u_t)` yang sama persis per `T`.

| T | Prove (chained) | Verify (chained) | Size (chained) | Prove (naif) | Verify (naif) | Size (naif) |
| --- | --- | --- | --- | --- | --- | --- |
| 10 | **59.4 ms** | **5.9 ms** | **7.50 KB** | 227.7 ms | 18.4 ms | 17.50 KB |
| 100 | **340.8 ms** | **56.3 ms** | **66.56 KB** | 6.782 s | 185.4 ms | 175.00 KB |
| 1000 | **1.508 s** | **530.0 ms** | **657.19 KB** | 60.468 s | 1.848 s | 1.71 MB |

> **Kenapa ~40×, bukan cuma ~4×** — Di T=1000, chained ~40× lebih cepat prove — jauh di atas rasio "4 gerbang jadi 1 gerbang" (~4×) yang diharapkan dari penghematan jumlah saja. Ini persis efek yang dilaporkan paper sendiri (Section VII–VIII), bukan anomali: nilai per langkah di baseline naif berkisar dekat `B/2` (kasus terburuk untuk dekomposisi three-square, karena `l_t,u_t` selalu dibuktikan atas rentang *penuh* `[0,B]`), sementara nilai per langkah di rantai Persephone mengecil mengikuti jendela `[l_(t−1),u_(t−1)]` yang sudah menyempit — dan pencarian three-square (exhaustive-search di implementasi ini) tumbuh dengan *magnitude* input, bukan cuma jumlah panggilan.

---

## Cara run

Semua perintah `cargo run --release --example <nama>` (selalu `--release`,
Sigma-protocol constant-time terlalu lambat di debug build).

**Pipeline lengkap, kedua alur sekaligus** (1→3→4 dan 1→2→3→4, satu
proof/verify sungguhan per langkah, timing per langkah). `--n=<N>`
mengatur jumlah transaksi (default 5) — data transaksi disintesis
otomatis, total nilai dijaga tetap terbatas berapa pun N supaya tetap
di bawah `value_bound` Persephone. `--expire=<K>` meng-expire `K`
transaksi sekaligus di Alur B — `K` PROOF TERPISAH (`ExpiryUpdateArgument`
hanya menzero-kan satu transaksi per proof, bukan kemampuan baru;
lihat `full_pipeline_demo.rs`'s doc comment "Expiring MORE than one
transaction"), dibatasi otomatis ke jumlah transaksi yang benar-benar
eligible (usia >=12 bulan) kalau `K` diminta lebih besar:

```sh
cargo run --release --example full_pipeline_demo -- --n=1000
cargo run --release --example full_pipeline_demo -- --n=100 --expire=8
```

*Biaya: Stage 1 (`ShuffleArgumentPure`) jalan DUA KALI (satu per alur)
`O(N)` prove; Stage 2's `ProductArgument` (ad-hoc) juga `O(N)` prove.
N=10/100/1000 semua di bawah beberapa detik; N=10000 sekitar semenit
untuk kedua alur.*

**Per stage** (demo naratif pseudocode+timer, satu metode):

| Stage | Command |
| --- | --- |
| 1 (ad-hoc) | `shuffle_argument_adhoc_demo` |
| 1 (pure paper) | `shuffle_argument_pure_demo` |
| 1 (Bulletproofs-style) | `shuffle_argument_bulletproof_demo` |
| 2 (update bebas) | `oblivious_update_demo` |
| 2 (verified expiry) | `oblivious_update_expiry_demo` |
| 3→4 (sum + threshold) | `sum_verification_demo` |
| 4 (Persephone, chain vs naif) | `persephone_demo` |

**Perbandingan N-scaling** (flag-driven, satu file per stage yang punya
>1 metode — bukan lagi banyak file `compare_*` terpisah):

```sh
# Stage 1: pilih metode & jumlah trial via flag
cargo run --release --example shuffle_compare -- --methods=pure,bulletproof --repeat=5 1000 10000

# Stage 4: chained vs naif, dengan averaging opsional
cargo run --release --example persephone_compare -- --repeat=5 100 1000
```

`cargo test --release` menjalankan seluruh test suite (265 test + 1 doctest).

## Belum dikerjakan

- Stage 1: verifier `InnerProductArgument` masih `O(N)` komputasi (fold ulang tiap ronde) — optimisasi Bulletproofs §3.1 (satu multi-eksponensiasi) belum diimplementasikan.
- Stage 2: hanya 1 slot per proof (baik `ObliviousUpdateArgument` maupun `ExpiryUpdateArgument`) — update/expire banyak transaksi sekaligus butuh proof terpisah.

## Sumber

- Stage 1: `papers/brief/complexity-analysis-notes.md`, Bayer-Groth 2012 + Bulletproofs 2018 (`papers/shuffle/`)
- Stage 2: `papers/brief/oblivious-update-implementation-notes.md`
- Stage 3: `papers/brief/sum-verification-implementation-notes.md`
- Stage 4: `papers/brief/persephone-implementation-notes.md`, `papers/range-check/Persephone.pdf`
- Tabel lanskap metode & "Alur satu ronde, lengkap": `papers/brief/Verifiable Shuffle and Sliding Window Compliance.pdf` + `...(1).pptx`

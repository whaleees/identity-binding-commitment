// protocol-alur.typ — "Protocol Alur" (Stage 1 → 3/4, tanpa dan dengan
// verified-expiry) as publication-style protocol figures, in the same
// visual language as docs/protocols.typ (thin rules, role columns,
// numbered steps, arrows).
//
// NOTE: this is the shuffle / expiry / threshold system flow (Azka's work
// package) — kept in its own file so it never mixes with the IBC-scope
// figures in protocols.typ.
//
// Two figures in this file:
//   - Protocol Alur A: Stage 1 → Stage 3 → Stage 4 (tanpa verified-expiry)
//   - Protocol Alur B: Stage 1 → Stage 2 → Stage 3 → Stage 4 (dengan verified-expiry)
//
// Standalone: `typst compile protocol-alur.typ`

#set page(
  width: 17cm,
  height: auto,
  margin: (x: 1.1cm, y: 1cm),
  fill: white,
)
#set text(font: "Libertinus Serif", size: 9.5pt, fill: black)
#set par(leading: 0.6em)

// ---------------------------------------------------------------------------
// Helpers (same family as protocols.typ)
// ---------------------------------------------------------------------------

// Two side-by-side column cells (prover left, verifier right).
#let duo(l, r) = grid(columns: (1fr, 1fr), column-gutter: 18pt, l, r)

// Numbered cell: the number sits in a narrow gutter so wrapped lines align.
#let ncell(no, body) = grid(
  columns: (1.4em, 1fr),
  column-gutter: 5pt,
  align: (right + top, left + top),
  text(size: 8.5pt)[#no:],
  body,
)

#let pstep(no, body) = duo(ncell(no, body), [])
#let vstep(no, body) = duo([], ncell(no, body))

// Message arrow with its label centered above the rule.
#let msg(dir, label) = block(
  above: 8pt,
  below: 8pt,
  align(
    center,
    box(
      width: 76%,
      {
        align(center, text(size: 8.8pt, label))
        v(1.5pt)
        block(width: 100%, height: 4.5pt, {
          place(horizon, line(length: 100%, stroke: 0.45pt))
          if dir == ltr {
            place(
              right + horizon,
              polygon(fill: black, (0pt, 0pt), (0pt, 4.8pt), (6.5pt, 2.4pt)),
            )
          } else {
            place(
              left + horizon,
              polygon(fill: black, (6.5pt, 0pt), (6.5pt, 4.8pt), (0pt, 2.4pt)),
            )
          }
        })
      },
    ),
  ),
)

#let role(label) = block(
  width: 100%,
  below: 3pt,
  underline(strong(label), offset: 2pt),
)

// Stage separator: thin rule + italic stage title + fresh role headers.
#let stage(title) = {
  v(4pt)
  line(length: 100%, stroke: 0.4pt)
  block(above: 6pt, below: 5pt, emph(strong(title)))
  block(above: 4pt, below: 7pt, duo(role([Prover]), role([Verifier])))
}

// Inline pointer remark (the small right-pointing triangle in the source).
#let rem(body) = text(size: 8.5pt, style: "italic")[▸ #body]

// Full-width side note (spans both columns).
#let wide-note(body) = block(above: 7pt, below: 4pt, width: 100%, body)

// ---------------------------------------------------------------------------
// Protocol Alur A
// ---------------------------------------------------------------------------

#block(breakable: false, width: 100%, {
  set block(above: 3pt, below: 3pt)
  line(length: 100%, stroke: 0.9pt)
  block(above: 4.5pt, below: 4pt)[
    *Protocol Alur A* #h(5pt) (Stage 1 → Stage 3 → Stage 4,
    tanpa verified-expiry)
  ]
  line(length: 100%, stroke: 0.4pt)

  // --- Common input & witness --------------------------------------------
  block(above: 6pt, below: 5pt, emph(strong[Common input & witness]))
  block(above: 4pt, below: 7pt, duo(role([Prover]), role([Verifier])))
  {
    set block(above: 5.5pt, below: 5.5pt)
    duo(
      [Witness (privat): $v_1 .. v_N$, $r_1 .. r_N$, permutasi rahasia
        $pi$ (Stage 1).],
      [Input publik: $c_1 .. c_N$ (VectorCommitParams), $c_1^s .. c_N^s$
        (ScalarCommitParams), threshold, params.],
    )
  }

  // --- Stage 1 -------------------------------------------------------------
  stage[Stage 1 — Verifiable Shuffle]
  {
    set block(above: 5.5pt, below: 5.5pt)
    pstep(1)[$pi <- "acak"$, #h(2pt) $rho_i <- ZZ_q$; #h(2pt)
      $c'_i := c_(pi(i)) + h dot rho_i$]
    pstep(2)[$pi_"shuf" <- "ShuffleArgumentPure"(c, c';$
      $pi, rho; x, y, z, "fold",$ $"bilinear", "zero", "single", e)$]
    msg(ltr)[$c', pi_"shuf"$]
    vstep(1)[$b_1 <- "Verify_ShuffleArgumentPure"(c, c', pi_"shuf"; dots)$]
  }

  // --- Stage 3 -------------------------------------------------------------
  stage[Stage 3 — Sum Verification]
  {
    set block(above: 5.5pt, below: 5.5pt)
    duo(
      ncell(1)[$(S^T, r_"sum") <-$
        $"sum_witness"(v_1 .. v_N, "scalar_randomness"_1 .. "scalar_randomness"_N)$],
      ncell(1)[$c_(S^T) <- "sum_commitments"(c_1^s, dots, c_N^s)$],
    )
  }

  // --- Stage 4 -------------------------------------------------------------
  stage[Stage 4 — Threshold Check (Persephone)]
  {
    set block(above: 5.5pt, below: 5.5pt)
    duo(
      ncell(1)[$("init", "state") <- "ChainInit"("threshold", 0, l_0,
        "threshold", u_0; e_l, e_u)$],
      ncell(1)[$(c_l, c_u) <- "Verify_ChainInit"("init", "threshold";
        e_l, e_u)$],
    )
    pstep(2)[$("step", "next") <- "VerifyRangesStep"("state",$
      $S^T, r_"sum", "new_l", "new_u";$ $"mc", "rcl", "rcu")$]
    msg(ltr)[step (memuat $"step.c"_"xt"$)]
    vstep(2)[$"tied" := ["step.c"_"xt" = c_(S^T)]$]
    vstep(3)[$b_2 <- "Verify_VerifyRangesStep"("step",$
      $c_l, c_u, "new_l.c", "new_u.c";$ $"mc", "rcl", "rcu")$]
  }

  // --- Decision --------------------------------------------------------------
  stage[Decision]
  {
    set block(above: 5.5pt, below: 5.5pt)
    duo(
      [],
      [TERIMA $<==> b_1 and "tied" and b_2$],
    )
  }

  v(3pt)
  line(length: 100%, stroke: 0.6pt)
})

#v(14pt)

// ---------------------------------------------------------------------------
// Protocol Alur B
// ---------------------------------------------------------------------------

#block(breakable: false, width: 100%, {
  set block(above: 3pt, below: 3pt)
  line(length: 100%, stroke: 0.9pt)
  block(above: 4.5pt, below: 4pt)[
    *Protocol Alur B* #h(5pt) (Stage 1 → Stage 2 → Stage 3 → Stage 4,
    dengan verified-expiry)
  ]
  line(length: 100%, stroke: 0.4pt)

  // --- Common input & witness --------------------------------------------
  block(above: 6pt, below: 5pt, emph(strong[Common input & witness]))
  block(above: 4pt, below: 7pt, duo(role([Prover]), role([Verifier])))
  {
    set block(above: 5.5pt, below: 5.5pt)
    duo(
      [Witness (privat): $v_1 .. v_N$, $r_1 .. r_N$, $"age"_1 .. "age"_N$,
        $"ra"_1 .. "ra"_N$, permutasi rahasia $pi$ (Stage 1) dan $pi_2$
        (Stage 2, $pi_2 (N-1) =$ posisi target).],
      [Input publik: $c_1 .. c_N$, $c_("age",1) .. c_("age",N)$
        (VectorCommitParams), $c_1^s .. c_N^s$ (ScalarCommitParams),
        threshold, $T = 12$, params.],
    )
  }

  // --- Stage 1 -------------------------------------------------------------
  stage[Stage 1 — Verifiable Shuffle (sama seperti Alur A)]
  {
    set block(above: 5.5pt, below: 5.5pt)
    pstep(1)[$pi <- "acak"$, #h(2pt) $rho_i <- ZZ_q$; #h(2pt)
      $c'_i := c_(pi(i)) + h dot rho_i$]
    pstep(2)[$pi_"shuf" <- "ShuffleArgumentPure"(c, c';$
      $pi, rho; x, y, z, "fold",$ $"bilinear", "zero", "single", e)$]
    msg(ltr)[$c', pi_"shuf"$]
    vstep(1)[$b_1 <- "Verify_ShuffleArgumentPure"(c, c', pi_"shuf"; dots)$]
  }

  // --- Stage 2 -------------------------------------------------------------
  stage[Stage 2 — Verified Expiry Update]
  {
    set block(above: 5.5pt, below: 5.5pt)
    pstep(1)[\[privat\] Prover tandai satu Tx target $k$ dengan
      $"age"_k >= T$ untuk di-expire (posisinya setelah Stage 1 TIDAK
      diberi tahu ke Verifier)]
    pstep(2)[Reindex $"age"_i, c_("age",i)$ mengikuti $pi$ dari Stage 1
      (bookkeeping Prover sendiri)]
    pstep(3)[$pi_2 <- "acak"$ dengan $pi_2 (N-1) =$ posisi target]
    pstep(4)[$(pi_"exp", c'', c'_"age") <-$
      $"ExpiryUpdateArgument"(c', c_"age";$ $pi_2, v, r, "age", "ra";$
      $x_2, y_2, z_2, "link", "batch",$
      $"{round}", e_2, "switch", "agesw", gamma)$
      #linebreak()
      #rem[protokol lengkap: lihat kotak ExpiryUpdateArgument]]
    msg(ltr)[$c'', c'_"age", pi_"exp"$ (memuat c_new_value,
      r_new_value TERBUKA)]
    vstep(1)[$b_"1b" <- "Verify_ExpiryUpdateArgument"(c',$
      $c'', c_"age", c'_"age", pi_"exp";$ $x_2, y_2, z_2, "link",$
      $"batch", "{round}", e_2,$ $"switch", "agesw", gamma)$]
    wide-note[NB: Prover perbarui bookkeeping SENDIRI untuk Stage 3:
      $v_k := 0$, $r_k :=$ r_new_value, $c_k^s :=$ c_new_value
      (diambil dari $pi_"exp"$, bukan klaim baru — sudah diikat
      switch_proof). "Nilai" di sini adalah nilai TRANSAKSI ke-$k$
      milik satu user, bukan saldo akun.]
  }

  // --- Stage 3 -------------------------------------------------------------
  stage[Stage 3 — Sum Verification (Tx target sudah 0 di $c^s$)]
  {
    set block(above: 5.5pt, below: 5.5pt)
    duo(
      ncell(1)[$(S^T, r_"sum") <-$
        $"sum_witness"(v', "scalar_randomness"')$
        #linebreak()
        #rem[#box($v'_k = 0$)]],
      ncell(1)[$c_(S^T) <- "sum_commitments"(c_1^(s') .. c_N^(s'))$
        #linebreak()
        #rem[$c_k^(s') =$ c_new_value]],
    )
  }

  // --- Stage 4 -------------------------------------------------------------
  stage[Stage 4 — Threshold Check (Persephone)]
  {
    set block(above: 5.5pt, below: 5.5pt)
    duo(
      ncell(1)[$("init", "state") <- "ChainInit"("threshold", 0, l_0,
        "threshold", u_0; e_l, e_u)$],
      ncell(1)[$(c_l, c_u) <- "Verify_ChainInit"("init", "threshold";
        e_l, e_u)$],
    )
    pstep(2)[$("step", "next") <- "VerifyRangesStep"("state",$
      $S^T, r_"sum", "new_l", "new_u";$ $"mc", "rcl", "rcu")$]
    msg(ltr)[step (memuat $"step.c"_"xt"$)]
    vstep(2)[$"tied" := ["step.c"_"xt" = c_(S^T)]$]
    vstep(3)[$b_2 <- "Verify_VerifyRangesStep"("step",$
      $c_l, c_u, "new_l.c", "new_u.c";$ $"mc", "rcl", "rcu")$]
  }

  // --- Decision --------------------------------------------------------------
  stage[Decision]
  {
    set block(above: 5.5pt, below: 5.5pt)
    duo(
      [],
      [TERIMA $<==> b_1 and b_"1b" and "tied" and b_2$],
    )
  }

  v(3pt)
  line(length: 100%, stroke: 0.6pt)
})

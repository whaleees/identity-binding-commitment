// protocols.typ — Π.IDEq and Π.VVer as compact, publication-ready protocols.
// The monochrome layout follows the visual language of cryptography papers:
// thin rules, dense metadata, aligned roles, and minimal message arrows.
//
// Standalone: `typst compile protocols.typ`
// To embed in a larger document, delete the #set rules below and
// #include the file (or copy the helpers + the two #protocol calls).

#set page(
  width: 17cm,
  height: auto,
  margin: (x: 1.1cm, y: 1cm),
  fill: white,
)
#set text(font: "Libertinus Serif", size: 9.5pt, fill: black)
#set par(leading: 0.6em)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Staggered exponent: attaches `e` to the top-right of the *whole* base
// (base + its subscript), instead of stacking the exponent directly above
// the subscript — i.e.  (g_val)^a  rendered without the parentheses.
// The hair-space inside the box pushes the exponent clearly past the
// subscript so the two never visually overlap.
#let ex(base, e) = math.attach(box(base + h(0.1em)), tr: e)

// One numbered line in the prover (left) or verifier (right) column.
// The number occupies a narrow gutter so wrapped text remains aligned.
#let step(side, no, body) = {
  let cell = grid(
    columns: (1.4em, 1fr),
    column-gutter: 5pt,
    align: (right + top, left + top),
    text(size: 8.5pt)[#no:],
    body,
  )
  if side == left {
    grid(columns: (1fr, 1fr), column-gutter: 18pt, cell, [])
  } else {
    grid(columns: (1fr, 1fr), column-gutter: 18pt, [], cell)
  }
}
#let pstep(no, body) = step(left, no, body)
#let vstep(no, body) = step(right, no, body)

// Message arrow with its label centered above the rule.
// dir: ltr = Prover -> Verifier, rtl = Verifier -> Prover.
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

// Paper-style right-aligned outcome comment.
#let why(body) = [
  #h(1fr)
  #text(size: 8pt, style: "italic")[(#body)]
]

#let info-row(label, body) = block(
  above: 9.5pt,
  below: 9.5pt,
  [#strong(label): #body],
)

#let role(label) = block(
  width: 100%,
  below: 3pt,
  underline(strong(label), offset: 2pt),
)

// A step body of the form "Verb  eq1, eq2, ..." with the equations stacked
// and left-aligned in their own column, so multi-equation steps stay tidy.
#let compute(verb, ..eqs) = grid(
  columns: (auto, auto),
  column-gutter: 0.45em,
  row-gutter: 0.5em,
  align: (left + top, left + top),
  verb,
  grid(row-gutter: 0.5em, ..eqs.pos()),
)

// Publication-style protocol: ruled heading, dense metadata, and interaction.
#let protocol(no, name, parameter: none, input: none, output: none, body) = block(
  breakable: false,
  width: 100%,
  {
    set block(above: 3pt, below: 3pt)
    line(length: 100%, stroke: 0.9pt)
    block(above: 4.5pt, below: 4pt)[
      *Protocol #no* #h(5pt) #name
    ]
    line(length: 100%, stroke: 0.4pt)
    v(1pt)
    if parameter != none { info-row([Parameter], parameter) }
    if input != none { info-row([Input], input) }
    if output != none { info-row([Output], output) }
    v(2pt)
    line(length: 100%, stroke: 0.4pt)
    block(above: 5pt, below: 5pt)[*Interactive Proof*]
    block(above: 5pt, below: 7pt, {
      grid(
        columns: (1fr, 1fr),
        column-gutter: 18pt,
        role([Prover]),
        role([Verifier]),
      )
    })
    {
      set block(above: 5.5pt, below: 5.5pt)
      body
    }
    v(3pt)
    line(length: 100%, stroke: 0.6pt)
  },
)

// ---------------------------------------------------------------------------
// Protocol 1 — Π.IDEq (identity-equality proof)
// ---------------------------------------------------------------------------

#protocol(1, [$Pi$.IDEq (Identity-Equality Proof)],
  parameter: [Security parameter $lambda$. Group parameters: a group $GG$ of
    prime order $p$ with three pairwise-distinct generators
    $g_"iden", g_"val", g_"ran" in GG$ whose mutual discrete-log relations are
    unknown.],
  input: [(ID, value) commitments
    $c_b = ex(g_"iden", "id"_b) dot ex(g_"val", v_b) dot ex(g_"ran", r_b)$
    for $b = 0, 1$.
    The prover holds the openings $(v_0, r_0)$ and $(v_1, r_1)$; the verifier
    holds $c_0, c_1$.],
  output: [If $"id"_0 = "id"_1$, the verifier accepts with probability 1;
    if $"id"_0 eq.not "id"_1$, it rejects except with probability $1 \/ p$.],
)[
  #pstep(1)[Randomly sample $alpha_"val", alpha_"ran" in ZZ_p$]
  #pstep(2)[Compute $t = ex(g_"val", alpha_"val") dot ex(g_"ran", alpha_"ran")$]
  #msg(ltr)[$t$]
  #vstep(3)[Randomly sample $beta in ZZ_p$]
  #msg(rtl)[$beta$]
  #pstep(4)[#compute([Compute],
    $z_"val" = beta (v_0 - v_1) + alpha_"val"$,
    $z_"ran" = beta (r_0 - r_1) + alpha_"ran"$,
  )]
  #msg(ltr)[$z_"val", z_"ran"$]
  #vstep(5)[*if* $ex(g_"val", z_"val") dot ex(g_"ran", z_"ran") = t dot (c_0 \/ c_1)^beta$ *then*]
  #vstep(6)[#h(1.2em) Return 1 #why[accept]]
  #vstep(7)[*else*]
  #vstep(8)[#h(1.2em) Return 0 #why[reject]]
]

#v(16pt)

// ---------------------------------------------------------------------------
// Protocol 2 — Π.VVer (value-verification proof)
// ---------------------------------------------------------------------------

#protocol(2, [$Pi$.VVer (Value-Verification Proof)],
  parameter: [Security parameter $lambda$; group parameters as in Protocol 1.],
  input: [The prover holds $"id", v, r$ and
    $c = ex(g_"iden", "id") dot ex(g_"val", v) dot ex(g_"ran", r)$; the
    verifier holds the public value $v'$ and $c$.],
  output: [If $v = v'$, the verifier accepts with probability 1;
    if $v eq.not v'$, it rejects except with probability $1 \/ p$.],
)[
  #pstep(1)[Randomly sample $alpha_"iden", alpha_"ran" in ZZ_p$]
  #pstep(2)[Compute $t = ex(g_"iden", alpha_"iden") dot ex(g_"ran", alpha_"ran")$]
  #msg(ltr)[$t$]
  #vstep(3)[Randomly sample $beta in ZZ_p$]
  #msg(rtl)[$beta$]
  #pstep(4)[#compute([Compute],
    $z_"iden" = beta dot "id" + alpha_"iden"$,
    $z_"ran" = beta dot r + alpha_"ran"$,
  )]
  #msg(ltr)[$z_"iden", z_"ran"$]
  #vstep(5)[*if* $ex(g_"iden", z_"iden") dot ex(g_"ran", z_"ran") = t dot (c dot ex(g_"val", -v'))^beta$ *then*]
  #vstep(6)[#h(1.2em) Return 1 #why[accept]]
  #vstep(7)[*else*]
  #vstep(8)[#h(1.2em) Return 0 #why[reject]]
]

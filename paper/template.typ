// NeurIPS / "Attention Is All You Need" exact academic paper template in Typst

#let thm-counter = counter("theorem")
#let alg-counter = counter("algorithm")

#let neurips-paper(
  title: "",
  subtitle: none,
  author: "",
  affiliation: "",
  email: "",
  collab: "",
  date: "",
  abstract: [],
  body,
) = {
  set document(title: title, author: author)
  set page(
    paper: "us-letter",
    margin: (left: 1.45in, right: 1.45in, top: 0.98in, bottom: 0.98in),
    header: context {
      if counter(page).get().first() > 1 {
        set text(size: 8.5pt, fill: luma(95))
        grid(
          columns: (1fr, auto),
          align: (left, right),
          [Cobalt: Artin–Schreier NTRU-LWR Key Encapsulation],
          [#counter(page).display()],
        )
        v(-6pt)
        line(length: 100%, stroke: 0.4pt + luma(180))
      }
    },
    footer: context {
      if counter(page).get().first() == 1 {
        set text(size: 8.5pt, fill: luma(95))
        align(center)[Preprint · Technical Report · #date]
      }
    },
  )

  set text(
    font: ("New Computer Modern", "DejaVu Serif"),
    size: 10pt,
    fill: luma(18),
    lang: "en",
  )
  show raw: set text(font: "DejaVu Sans Mono", size: 8.3pt)
  set par(justify: true, leading: 0.62em, spacing: 0.85em)
  set heading(numbering: "1.1")
  set math.equation(numbering: "(1)")

  show heading.where(level: 1): it => {
    v(1.15em, weak: true)
    set text(size: 12pt, weight: "bold")
    set par(justify: false)
    block(sticky: true, it)
    v(0.45em, weak: true)
  }
  show heading.where(level: 2): it => {
    v(0.95em, weak: true)
    set text(size: 10.5pt, weight: "bold")
    set par(justify: false)
    block(sticky: true, it)
    v(0.38em, weak: true)
  }
  show heading.where(level: 3): it => {
    v(0.8em, weak: true)
    set text(size: 9.8pt, weight: "bold")
    set par(justify: false)
    block(sticky: true, it)
    v(0.32em, weak: true)
  }

  show figure.caption: it => {
    set text(size: 9pt, fill: luma(35))
    pad(x: 0.15in, it)
  }

  show link: it => text(fill: rgb("#1a4d8f"), it)

  // Iconic NeurIPS / Attention Is All You Need title block
  line(length: 100%, stroke: 2.0pt + black)
  v(0.65em)
  align(center)[
    #set par(justify: false, leading: 0.45em)
    #text(size: 16.5pt, weight: "bold", hyphenate: false)[#title]
    #if subtitle != none {
      v(0.35em)
      text(size: 10.5pt, fill: luma(60))[#subtitle]
    }
  ]
  v(0.55em)
  line(length: 100%, stroke: 0.75pt + black)
  v(0.9em)

  align(center)[
    #set par(justify: false)
    #text(size: 10.5pt, weight: "bold")[#author] \
    #v(0.2em)
    #text(size: 9.5pt)[#affiliation] \
    #text(size: 9pt, font: "DejaVu Sans Mono")[#email] \
    #v(0.35em)
    #text(size: 8.5pt, style: "italic", fill: luma(70))[#collab] \
    #v(0.25em)
    #text(size: 8.5pt, fill: luma(90))[#date · Protocol & Artifacts: `https://chony.si`]
  ]

  v(1.1em)

  // Indented Abstract (exact NeurIPS style)
  pad(x: 0.42in)[
    #align(center)[#text(size: 10.5pt, weight: "bold")[Abstract]]
    #v(0.25em)
    #set text(size: 9.4pt)
    #set par(leading: 0.58em)
    #abstract
  ]

  v(0.9em)
  body
}

// Formal environments: Theorem, Lemma, Definition, Corollary, Remark, Proof
#let env-box(kind, name: none, body) = {
  thm-counter.step()
  v(0.45em, weak: true)
  block(
    width: 100%,
    inset: (left: 8pt, right: 6pt, top: 5pt, bottom: 5pt),
    stroke: (left: 1.5pt + rgb("#1a4d8f")),
    fill: luma(249),
    breakable: true,
  )[
    #context {
      let n = thm-counter.display()
      let title-str = if name != none { [#kind #n (#name).] } else { [#kind #n.] }
      [*#title-str* ]
    }
    #emph(body)
  ]
  v(0.45em, weak: true)
}

#let theorem(name: none, body) = env-box("Theorem", name: name, body)
#let lemma(name: none, body) = env-box("Lemma", name: name, body)
#let definition(name: none, body) = {
  thm-counter.step()
  v(0.45em, weak: true)
  block(
    width: 100%,
    inset: (left: 8pt, right: 6pt, top: 5pt, bottom: 5pt),
    stroke: (left: 1.5pt + luma(120)),
    fill: luma(251),
    breakable: true,
  )[
    #context {
      let n = thm-counter.display()
      let title-str = if name != none { [Definition #n (#name).] } else { [Definition #n.] }
      [*#title-str* ]
    }
    #body
  ]
  v(0.45em, weak: true)
}
#let remark(name: none, body) = {
  v(0.35em, weak: true)
  block(width: 100%, breakable: true)[
    #let hdr = if name != none { [*Remark (#name).* ] } else { [*Remark.* ] }
    #hdr #body
  ]
  v(0.35em, weak: true)
}

#let proof(body) = {
  v(0.2em, weak: true)
  block(width: 100%, breakable: true)[
    _Proof._ #body #h(1fr) $square$
  ]
  v(0.5em, weak: true)
}

// Formal Algorithm block (booktabs style)
#let algorithm(title, inputs: none, outputs: none, body) = {
  alg-counter.step()
  v(0.6em, weak: true)
  block(width: 100%, breakable: false)[
    #line(length: 100%, stroke: 0.9pt + black)
    #v(-5pt)
    #context [
      #text(size: 9.3pt, weight: "bold")[Algorithm #alg-counter.display(): #title]
    ]
    #v(-5pt)
    #line(length: 100%, stroke: 0.45pt + black)
    #set text(size: 8.9pt)
    #set par(leading: 0.52em, spacing: 0.35em)
    #if inputs != none [ *Input:* #inputs \ ]
    #if outputs != none [ *Output:* #outputs \ ]
    #v(0.15em)
    #body
    #v(-3pt)
    #line(length: 100%, stroke: 0.9pt + black)
  ]
  v(0.6em, weak: true)
}

// Booktabs table helper
#let booktabs(columns: auto, align: auto, header: (), rows: ()) = {
  set text(size: 8.6pt)
  table(
    columns: columns,
    align: align,
    stroke: (_, y) => (
      top: if y == 0 { 0.9pt + black } else if y == 1 { 0.45pt + black } else { none },
      bottom: if y == rows.len() { 0.9pt + black } else { none },
    ),
    inset: (x: 5pt, y: 4pt),
    ..header.map(h => [*#h*]),
    ..rows.flatten(),
  )
}

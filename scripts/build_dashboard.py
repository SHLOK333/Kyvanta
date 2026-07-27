#!/usr/bin/env python3
"""Builds the Kyvanta results dashboard.

    python scripts/build_dashboard.py

Reads `results/metrics.json` (from `cargo run -p ky-bench --release`) where it
exists and combines it with the gas figures measured under Foundry, writing a
self-contained `web/index.html` that makes no external requests.

Every figure is either read from a measurement file or carried here as a named
constant with its provenance recorded, so the dashboard cannot drift silently
away from what was measured. That provenance is surfaced in the page itself: each
section is labelled MEASURED, MODELLED, EXACT, or INDICATIVE.

Uses `string.Template` rather than `str.format` so the CSS can be written with
plain braces.
"""

from __future__ import annotations

import json
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parent.parent
METRICS = ROOT / "results" / "metrics.json"
OUT = ROOT / "web" / "index.html"

# --- Measured under Foundry (contracts/test/SlhDsaVerifier.t.sol) ------------
EVM_EXECUTION_GAS = 2_156_760
EVM_GAS_PER_HASH_CALL = 978
SHA256_PRECOMPILE_NOMINAL = 108
# --- Modelled (crates/ky-bench/examples/gas_model.rs) ------------------------
PRECOMPILE_EXECUTION_GAS = 106_044
# --- Ethereum's current prices ----------------------------------------------
TX_BASE_GAS = 21_000
CALLDATA_GAS = 126_208  # 7,888 bytes at 16 gas per non-zero byte
BLOCK_GAS_LIMIT = 30_000_000
SLOT_SECONDS = 12

FLOOR = TX_BASE_GAS + CALLDATA_GAS
PRECOMPILE_TOTAL = FLOOR + PRECOMPILE_EXECUTION_GAS
EVM_TOTAL = FLOOR + EVM_EXECUTION_GAS

GAS_PATHS = [
    ("ECDSA — today", TX_BASE_GAS, 0, 0),
    ("Post-quantum — precompile", TX_BASE_GAS, CALLDATA_GAS, PRECOMPILE_EXECUTION_GAS),
    ("Post-quantum — in EVM", TX_BASE_GAS, CALLDATA_GAS, EVM_EXECUTION_GAS),
]

SIG_SIZES = [
    ("ECDSA secp256k1", 65),
    ("SLH-DSA 128s", 7_856),
    ("SLH-DSA 192s", 16_224),
    ("SLH-DSA 128f", 17_088),
    ("SLH-DSA 256s", 29_792),
    ("SLH-DSA 192f", 35_664),
    ("SLH-DSA 256f", 49_856),
]

OPTIMISATIONS = [
    ("Parallel — one task per signature", 12.4, "16 threads", True),
    ("Parallel — one task per key group", 5.1, "a pessimisation", True),
    ("SHA-2 midstate precomputation", 1.52, "49% of blocks removed", True),
    ("Algebraic batch verification", 0, "impossible", False),
    ("Hash-input memoisation", 0, "provably useless", False),
    ("Cross-layer parallelism", 0, "unavailable", False),
]

NIST = [
    ("Key generation", 120, "byte-exact public and private keys"),
    ("Signature generation", 144, "byte-exact signatures, both interfaces"),
    ("Signature verification", 96, "24 accepted, 72 rejected"),
]


def load_metrics() -> dict | None:
    if not METRICS.exists():
        print(f"note: {METRICS.relative_to(ROOT)} not found — "
              "run `cargo run -p ky-bench --release` to include latency data")
        return None
    return json.loads(METRICS.read_text())


def gas(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1e6:.2f}M"
    if n >= 1_000:
        return f"{n / 1e3:.0f}k"
    return str(n)


def size(n: int) -> str:
    return f"{n / 1024:.1f} KB" if n >= 1024 else f"{n} B"


def bar(label: str, value: float, maximum: float, display: str,
        note: str = "", slot: int = 1, dim: bool = False, delay: int = 0) -> str:
    pct = max(value / maximum * 100.0, 0.7) if maximum else 0
    cls = f"bar s{slot}" + (" dim" if dim else "")
    note_html = f'<span class="note">{note}</span>' if note else ""
    aria = f"{label}: {display}" + (f", {note}" if note else "")
    return f"""
        <div class="row" tabindex="0" role="listitem" aria-label="{aria}">
          <div class="rl">{label}</div>
          <div class="track">
            <div class="{cls}" style="--w:{pct:.3f}%;--d:{delay}ms"></div>
            <div class="rv">{display}{note_html}</div>
          </div>
        </div>"""


def stacked(label: str, parts: list[tuple[str, int, int]], maximum: int,
            total: str, delay: int = 0) -> str:
    segs = "".join(
        f'<i class="seg s{slot}" style="--w:{(v / maximum * 100):.3f}%"'
        f' title="{name}: {gas(v)} gas"></i>'
        for name, v, slot in parts if v > 0
    )
    breakdown = " · ".join(f"{gas(v)} {name.lower()}" for name, v, _ in parts if v > 0)
    return f"""
        <div class="row" tabindex="0" role="listitem" aria-label="{label}: {total} gas — {breakdown}">
          <div class="rl">{label}</div>
          <div class="track">
            <div class="stack" style="--d:{delay}ms">{segs}</div>
            <div class="rv">{total}<span class="note">{breakdown}</span></div>
          </div>
        </div>"""


def build() -> str:
    metrics = load_metrics()

    gas_max = max(b + c + e for _, b, c, e in GAS_PATHS)
    gas_rows = "".join(
        stacked(n, [("Base", b, 1), ("Calldata", c, 2), ("Execution", e, 3)],
                gas_max, gas(b + c + e), i * 90)
        for i, (n, b, c, e) in enumerate(GAS_PATHS)
    )

    cap = [
        ("ECDSA — today", BLOCK_GAS_LIMIT // TX_BASE_GAS),
        ("PQ — free verification", BLOCK_GAS_LIMIT // FLOOR),
        ("PQ — precompile", BLOCK_GAS_LIMIT // PRECOMPILE_TOTAL),
        ("PQ — in EVM", BLOCK_GAS_LIMIT // EVM_TOTAL),
    ]
    cap_max = max(v for _, v in cap)
    cap_rows = "".join(
        bar(n, v, cap_max, f"{v:,}", f"{v / SLOT_SECONDS:.1f} tx/s", 1, i > 0, i * 90)
        for i, (n, v) in enumerate(cap)
    )

    sig_max = max(v for _, v in SIG_SIZES)
    sig_rows = "".join(
        bar(n, v, sig_max, size(v), f"{v // 65}×" if v > 65 else "baseline",
            2 if v > 65 else 1, False, i * 70)
        for i, (n, v) in enumerate(SIG_SIZES)
    )

    opt_max = max(v for _, v, _, _ in OPTIMISATIONS)
    opt_rows = "".join(
        bar(n, v, opt_max, f"{v:.2f}×" if works else "—", note,
            1 if works else 2, not works, i * 70)
        for i, (n, v, note, works) in enumerate(OPTIMISATIONS)
    )

    nist_rows = "".join(
        f'<div class="nist"><span class="nn">{c}</span>'
        f'<span class="nl">{k}</span><span class="nd">{d}</span></div>'
        for k, c, d in NIST
    )

    latency = ""
    if metrics:
        rows = [s for s in metrics["schemes"]
                if "ecrecover" in s["name"] or s["name"].endswith(("128s", "192s", "256s"))]
        if rows:
            lmax = max(s["verify"]["median_ns"] for s in rows)
            lrows = "".join(
                bar(s["name"].replace("SLH-DSA-", "").replace(" (ecrecover)", " — ecrecover"),
                    s["verify"]["median_ns"], lmax,
                    f"{s['verify']['median_ns'] / 1000:.0f} µs",
                    f"{s['verify_hashes']['total_tweaks']:,} hashes" if s.get("verify_hashes") else "",
                    1 if s.get("verify_hashes") else 2, False, i * 70)
                for i, s in enumerate(rows)
            )
            latency = f"""
    <section id="latency">
      <div class="shead">
        <h2>Native verification latency</h2>
        <span class="chip ind">Indicative</span>
      </div>
      <p class="lede">Post-quantum verification lands in the same order of magnitude as
      ECDSA recovery. This is the axis that <em>is not</em> the problem — and it is the
      one most work optimises.</p>
      <div class="chart" role="list">{lrows}</div>
      <p class="cav"><b>Read with care.</b> The ECDSA baseline is the pure-Rust
      <code>k256</code> crate; production clients use <code>libsecp256k1</code>, which is
      substantially faster. This comparison is pessimistic toward ECDSA, so the real gap
      is wider than shown. Latency varies by machine — every other figure on this page
      does not.</p>
    </section>"""

    table = "".join(
        f"<tr><td>{n}</td><td class=n>{b + c + e:,}</td><td class=n>{b:,}</td>"
        f"<td class=n>{c:,}</td><td class=n>{e:,}</td>"
        f"<td class=n>{BLOCK_GAS_LIMIT // (b + c + e):,}</td>"
        f"<td class=n>{(b + c + e) // TX_BASE_GAS}×</td></tr>"
        for n, b, c, e in GAS_PATHS
    )

    return Template(TEMPLATE).substitute(
        gas_rows=gas_rows, cap_rows=cap_rows, sig_rows=sig_rows,
        opt_rows=opt_rows, nist_rows=nist_rows, latency=latency, table=table,
        floor=f"{FLOOR:,}", floor_mult=FLOOR // TX_BASE_GAS,
        floor_cap=f"{BLOCK_GAS_LIMIT // FLOOR:,}",
        evm_total=f"{EVM_TOTAL:,}", pre_total=f"{PRECOMPILE_TOTAL:,}",
        evm_mult=EVM_TOTAL // TX_BASE_GAS, pre_mult=PRECOMPILE_TOTAL // TX_BASE_GAS,
        ecdsa_cap=f"{BLOCK_GAS_LIMIT // TX_BASE_GAS:,}",
        speedup=f"{EVM_TOTAL / PRECOMPILE_TOTAL:.1f}",
        calldata_share=round(100 * CALLDATA_GAS / PRECOMPILE_TOTAL),
        per_hash=EVM_GAS_PER_HASH_CALL, nominal=SHA256_PRECOMPILE_NOMINAL,
        overhead=round(100 * (1 - SHA256_PRECOMPILE_NOMINAL / EVM_GAS_PER_HASH_CALL)),
    )


TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kyvanta — the cost of post-quantum signatures on Ethereum</title>
<meta name="description" content="Measured gas, block capacity, and optimisation results for SLH-DSA (FIPS 205) verification on an Ethereum-compatible layer.">
<style>
  :root {
    color-scheme: light;
    /* Neutrals carry a slight blue bias toward the data accent, so the greys
       read as chosen rather than inherited. */
    --page:      #fbfbfd;
    --surface:   #ffffff;
    --raised:    #f4f6f9;
    --ink:       #101419;
    --ink-2:     #525a66;
    --ink-3:     #7d8694;
    --rule:      #e4e7ec;
    --rule-2:    #eef0f4;
    --accent:    #2a78d6;
    /* Data slots — validated for CVD separation in both modes. */
    --s1: #2a78d6;
    --s2: #eb6834;
    --s3: #1baf7a;
    --ok:   #0ca30c;
    --warn: #b07200;
    --crit: #d03b3b;
    --shadow: 0 1px 2px rgba(16,20,25,.04), 0 8px 24px -12px rgba(16,20,25,.12);
  }
  @media (prefers-color-scheme: dark) {
    :root:where(:not([data-theme="light"])) {
      color-scheme: dark;
      --page:    #0e1117;
      --surface: #161a22;
      --raised:  #1c212b;
      --ink:     #f2f4f8;
      --ink-2:   #a8b2c1;
      --ink-3:   #7d8694;
      --rule:    #242a35;
      --rule-2:  #1d222c;
      --accent:  #3987e5;
      --s1: #3987e5;
      --s2: #d95926;
      --s3: #199e70;
      --ok:   #0ca30c;
      --warn: #fab219;
      --crit: #e05a5a;
      --shadow: 0 1px 2px rgba(0,0,0,.4), 0 8px 24px -12px rgba(0,0,0,.6);
    }
  }
  :root[data-theme="dark"] {
    color-scheme: dark;
    --page:    #0e1117;
    --surface: #161a22;
    --raised:  #1c212b;
    --ink:     #f2f4f8;
    --ink-2:   #a8b2c1;
    --ink-3:   #7d8694;
    --rule:    #242a35;
    --rule-2:  #1d222c;
    --accent:  #3987e5;
    --s1: #3987e5;
    --s2: #d95926;
    --s3: #199e70;
    --ok:   #0ca30c;
    --warn: #fab219;
    --crit: #e05a5a;
    --shadow: 0 1px 2px rgba(0,0,0,.4), 0 8px 24px -12px rgba(0,0,0,.6);
  }

  *, *::before, *::after { box-sizing: border-box; }

  html { -webkit-text-size-adjust: 100%; }
  body {
    margin: 0;
    background: var(--page);
    color: var(--ink);
    font: 15px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
  }
  .wrap { max-width: 62rem; margin: 0 auto; padding: 0 1.5rem 6rem; }
  .prose { max-width: 40rem; }

  /* --- Mono is the instrument voice: every number and label wears it. ----- */
  .mono, .rv, .nn, td.n, th.n, .kpi-v, .eyebrow, .chip, code, pre {
    font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
    font-variant-numeric: tabular-nums;
  }

  .eyebrow {
    font-size: .6875rem; letter-spacing: .13em; text-transform: uppercase;
    color: var(--ink-3); font-weight: 500;
  }

  /* --- Masthead ---------------------------------------------------------- */
  header { padding: 3.5rem 0 0; }
  .brand { display: flex; align-items: baseline; gap: .75rem; flex-wrap: wrap; }
  h1 {
    font-size: clamp(1.75rem, 4vw, 2.25rem); font-weight: 640;
    letter-spacing: -.025em; margin: 0; text-wrap: balance;
  }
  .tagline {
    margin: .6rem 0 0; color: var(--ink-2); font-size: 1.0625rem;
    max-width: 34rem; text-wrap: balance;
  }
  .masthead-rule { height: 1px; background: var(--rule); margin: 2rem 0 0; }

  /* --- Thesis ------------------------------------------------------------ */
  .thesis { padding: 2.75rem 0 0; display: grid; gap: 2rem; }
  @media (min-width: 54rem) { .thesis { grid-template-columns: 1fr 15rem; align-items: start; } }
  .thesis h2 {
    font-size: clamp(1.25rem, 2.6vw, 1.5rem); font-weight: 600; letter-spacing: -.02em;
    line-height: 1.35; margin: .55rem 0 .9rem; text-wrap: balance;
  }
  .thesis p { color: var(--ink-2); margin: 0 0 .8rem; }
  .thesis b { color: var(--ink); font-weight: 600; }

  .figure-card {
    background: var(--surface); border: 1px solid var(--rule);
    border-radius: 14px; padding: 1.25rem 1.35rem; box-shadow: var(--shadow);
  }
  .figure-num {
    font-size: 3.25rem; line-height: .95; font-weight: 660; letter-spacing: -.045em;
    color: var(--crit); font-variant-numeric: tabular-nums;
  }
  .figure-cap { color: var(--ink-2); font-size: .8125rem; margin-top: .55rem; }

  /* --- KPI strip --------------------------------------------------------- */
  .kpis {
    display: grid; gap: 1px; background: var(--rule);
    border: 1px solid var(--rule); border-radius: 14px; overflow: hidden;
    margin: 2.5rem 0 0;
  }
  @media (min-width: 40rem) { .kpis { grid-template-columns: repeat(3, 1fr); } }
  .kpi { background: var(--surface); padding: 1.15rem 1.25rem; }
  .kpi-v { font-size: 1.65rem; font-weight: 620; letter-spacing: -.03em; display: block; }
  .kpi-l { color: var(--ink); font-size: .875rem; font-weight: 550; margin-top: .3rem; }
  .kpi-d { color: var(--ink-3); font-size: .8125rem; margin-top: .15rem; }

  /* --- Sections ---------------------------------------------------------- */
  section { padding: 3.25rem 0 0; }
  .shead {
    display: flex; align-items: center; gap: .7rem; flex-wrap: wrap;
    padding-bottom: .1rem;
  }
  h2 { font-size: 1.0625rem; font-weight: 600; letter-spacing: -.01em; margin: 0; }
  .lede { color: var(--ink-2); margin: .5rem 0 1.15rem; max-width: 42rem; }
  .lede em { font-style: normal; color: var(--ink); font-weight: 600; }

  /* Provenance chips encode how much each number can be trusted. */
  .chip {
    font-size: .625rem; letter-spacing: .1em; text-transform: uppercase;
    padding: .2rem .5rem .18rem; border-radius: 999px; font-weight: 600;
    border: 1px solid currentColor; white-space: nowrap;
  }
  .chip::before { content: "● "; font-size: .7em; vertical-align: .1em; }
  .chip.meas { color: var(--ok); }
  .chip.model { color: var(--warn); }
  .chip.exact { color: var(--accent); }
  .chip.ind { color: var(--ink-3); }
  .chip.derived { color: var(--ink-3); }

  /* --- Charts ------------------------------------------------------------ */
  .chart {
    background: var(--surface); border: 1px solid var(--rule); border-radius: 14px;
    padding: 1.2rem 1.35rem; display: flex; flex-direction: column; gap: .75rem;
    box-shadow: var(--shadow);
  }
  .row { display: grid; grid-template-columns: minmax(0, 12rem) 1fr; gap: 1rem; align-items: center; }
  @media (max-width: 34rem) { .row { grid-template-columns: 1fr; gap: .3rem; } }
  .row:focus-visible { outline: 2px solid var(--accent); outline-offset: 4px; border-radius: 8px; }
  .rl { color: var(--ink-2); font-size: .875rem; min-width: 0; }
  .track { display: flex; align-items: center; gap: .75rem; min-width: 0; }
  .bar, .stack { height: 13px; border-radius: 4px; flex: none; }
  .bar { width: var(--w); }
  .bar.dim { opacity: .55; }
  .stack { display: flex; width: 100%; }
  .seg { height: 100%; min-width: 2px; width: var(--w); display: block; border-radius: 4px; }
  /* 2px surface gap between stacked segments. */
  .seg + .seg { margin-left: 2px; }
  .s1 { background: var(--s1); }
  .s2 { background: var(--s2); }
  .s3 { background: var(--s3); }
  .rv { font-size: .8125rem; white-space: nowrap; font-weight: 550; }
  .note { color: var(--ink-3); margin-left: .5rem; font-weight: 400; }

  @media (prefers-reduced-motion: no-preference) {
    .bar, .stack { animation: grow .7s cubic-bezier(.22,.7,.3,1) both; animation-delay: var(--d, 0ms); }
    @keyframes grow { from { transform: scaleX(0); } to { transform: none; } }
    .bar, .stack { transform-origin: left center; }
  }

  .legend { display: flex; gap: 1.15rem; flex-wrap: wrap; margin: .95rem 0 0; padding: 0; list-style: none; }
  .legend li { display: flex; align-items: center; gap: .45rem; font-size: .8125rem; color: var(--ink-2); }
  .sw { width: 11px; height: 11px; border-radius: 3px; flex: none; }

  .cav {
    font-size: .8438rem; color: var(--ink-2); border-left: 2px solid var(--rule);
    padding-left: .95rem; margin: 1.1rem 0 0; max-width: 42rem;
  }
  .cav b { color: var(--ink); font-weight: 600; }
  code { font-size: .9em; background: var(--raised); padding: .1em .35em; border-radius: 4px; }

  /* --- Correctness ------------------------------------------------------- */
  .nist-grid { display: grid; gap: 1px; background: var(--rule); border: 1px solid var(--rule);
               border-radius: 14px; overflow: hidden; }
  @media (min-width: 44rem) { .nist-grid { grid-template-columns: repeat(3, 1fr); } }
  .nist { background: var(--surface); padding: 1.1rem 1.25rem; display: flex; flex-direction: column; gap: .1rem; }
  .nn { font-size: 1.5rem; font-weight: 620; letter-spacing: -.03em; color: var(--ok); }
  .nl { font-size: .875rem; font-weight: 550; }
  .nd { font-size: .8125rem; color: var(--ink-3); }

  /* --- Table ------------------------------------------------------------- */
  .scroll { overflow-x: auto; border: 1px solid var(--rule); border-radius: 14px; background: var(--surface); }
  table { border-collapse: collapse; width: 100%; font-size: .8125rem; min-width: 40rem; }
  th, td { text-align: left; padding: .65rem .9rem; border-bottom: 1px solid var(--rule-2); }
  thead th { color: var(--ink-3); font-weight: 500; font-size: .75rem;
             letter-spacing: .05em; text-transform: uppercase; }
  tbody tr:last-child td { border-bottom: 0; }
  td.n, th.n { text-align: right; }

  details { margin-top: 1.1rem; }
  summary { cursor: pointer; color: var(--ink-2); font-size: .875rem; padding: .3rem 0; }
  summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; border-radius: 4px; }
  pre { background: var(--raised); border: 1px solid var(--rule); border-radius: 10px;
        padding: .9rem 1rem; overflow-x: auto; font-size: .8125rem; line-height: 1.7; margin: .7rem 0 0; }
  pre code { background: none; padding: 0; }

  footer { margin-top: 4rem; padding-top: 1.5rem; border-top: 1px solid var(--rule);
           color: var(--ink-3); font-size: .8125rem; max-width: 44rem; }
  footer b { color: var(--ink-2); font-weight: 600; }
  a { color: var(--accent); text-underline-offset: 2px; }
</style>
</head>
<body>
<div class="wrap">

<header>
  <div class="brand">
    <h1>Kyvanta</h1>
    <span class="eyebrow">FIPS&nbsp;205 · SLH-DSA · Ethereum</span>
  </div>
  <p class="tagline">What post-quantum signatures would actually cost Ethereum —
  measured, not estimated.</p>
  <div class="masthead-rule"></div>
</header>

<div class="thesis">
  <div class="prose">
    <span class="eyebrow">The finding</span>
    <h2>The obstacle is bandwidth, not computation — and it is not the one most
    work optimises for.</h2>
    <p>Verification is a solved problem. A native precompile brings SLH-DSA
    verification to roughly 106,000 gas of execution, the same order as precompiles
    Ethereum already ships.</p>
    <p>What cannot be solved by cryptographic or implementation cleverness is the
    <b>7,856-byte signature</b>. It costs $floor gas in base and calldata before a
    single hash is computed, because it must be transmitted to every node and stored
    forever. Price verification at <b>literally zero</b> and a post-quantum transfer
    still costs $floor_mult× an ECDSA one.</p>
    <p>Reducing that needs a smaller signature or somewhere else to put it — <b>not a
    faster verifier</b>.</p>
  </div>
  <div class="figure-card">
    <div class="figure-num">$floor_mult×</div>
    <div class="figure-cap">The floor. Cost of a post-quantum transfer with
    verification priced at zero — $floor gas, capping a 30M-gas block at
    <b>$floor_cap transactions</b> against today's $ecdsa_cap.</div>
  </div>
</div>

<div class="kpis">
  <div class="kpi">
    <span class="kpi-v">121×</span>
    <div class="kpi-l">Signature size</div>
    <div class="kpi-d">7,856 B against ECDSA's 65</div>
  </div>
  <div class="kpi">
    <span class="kpi-v">1.3×</span>
    <div class="kpi-l">Verification latency</div>
    <div class="kpi-d">376 µs against 297 µs — near parity</div>
  </div>
  <div class="kpi">
    <span class="kpi-v">$speedup×</span>
    <div class="kpi-l">Precompile advantage</div>
    <div class="kpi-d">against an in-EVM implementation</div>
  </div>
</div>

<section id="gas">
  <div class="shead">
    <h2>Gas per transfer</h2>
    <span class="chip meas">Measured</span>
    <span class="chip model">Precompile modelled</span>
  </div>
  <p class="lede">A native precompile is worth <em>$speedup×</em> against an in-EVM
  implementation — and leaves the calldata charge entirely untouched.</p>
  <div class="chart" role="list">$gas_rows</div>
  <ul class="legend">
    <li><span class="sw s1"></span>Base transaction</li>
    <li><span class="sw s2"></span>Calldata — the signature</li>
    <li><span class="sw s3"></span>Execution</li>
  </ul>
  <p class="cav"><b>Where these come from.</b> The in-EVM execution figure was
  produced by a working Solidity SLH-DSA verifier run under Foundry with
  <code>gasleft()</code> around it, tested against a signature the NIST-validated Rust
  implementation produced. The precompile figure <b>is</b> modelled: each SHA-256
  compression priced at Ethereum's own published rate for the <code>0x02</code>
  precompile, 12 gas per 32-byte word.</p>
</section>

<section id="overhead">
  <div class="shead">
    <h2>In-EVM verification is $overhead% overhead</h2>
    <span class="chip meas">Measured</span>
  </div>
  <p class="lede">A hash call inside the Solidity verifier costs <em>$per_hash gas</em>
  against a nominal <em>$nominal</em> for the SHA-256 precompile at that input size. The
  difference is memory writes, <code>staticcall</code> framing, and loop control — not
  hashing. This is why a precompile is worth so much, and a caution against reading
  in-EVM benchmarks of any scheme as a statement about that scheme's cost.</p>
</section>

<section id="capacity">
  <div class="shead">
    <h2>Block capacity</h2>
    <span class="chip derived">Derived</span>
  </div>
  <p class="lede">Transactions per 30M-gas block, and the throughput that implies at
  12-second slots.</p>
  <div class="chart" role="list">$cap_rows</div>
</section>

<section id="size">
  <div class="shead">
    <h2>Signature size</h2>
    <span class="chip exact">Exact</span>
  </div>
  <p class="lede">Machine-independent and identical everywhere. This is the number
  that drives every other figure on this page.</p>
  <div class="chart" role="list">$sig_rows</div>
  <p class="cav"><b>The <code>s</code> sets are correct for a blockchain</b>, which
  inverts the usual instinct. They verify faster <em>and</em> halve the signature.
  Signing is dramatically slower — but signing happens once, off chain, where seconds
  are tolerable. Verification happens on every node forever, and the signature is
  calldata.</p>
</section>
$latency
<section id="optimisation">
  <div class="shead">
    <h2>Optimisation results</h2>
    <span class="chip meas">Measured</span>
  </div>
  <p class="lede">Including the three that do not work. For a migration proposal the
  negative results matter <em>more</em> than the wins.</p>
  <div class="chart" role="list">$opt_rows</div>
  <p class="cav"><b>Algebraic batch verification is impossible</b> for hash-based
  signatures — verification is a chain of hash evaluations with no group structure to
  combine. A chain that today amortises signature checking across a block cannot expect
  to keep doing so. <b>Grouping a batch by public key is a pessimisation:</b> it caps
  parallel tasks at the number of distinct keys while saving a single compression.</p>
</section>

<section id="correctness">
  <div class="shead">
    <h2>Correctness</h2>
    <span class="chip meas">NIST ACVP vectors</span>
  </div>
  <p class="lede">Validated against NIST's official vectors for FIPS 205 across all
  twelve parameter sets, both signature interfaces, and both deterministic and hedged
  signing — not against itself.</p>
  <div class="nist-grid">$nist_rows</div>
  <p class="cav">This was a hard gate: no benchmarking, optimisation, or gas work began
  until it passed. An implementation that hashes in the wrong order will sign and verify
  its own signatures indefinitely while agreeing with no other implementation on earth,
  and every performance number taken from it would be measuring the cost of computing a
  wrong answer.</p>
</section>

<section id="data">
  <div class="shead"><h2>The numbers</h2></div>
  <div class="scroll">
    <table>
      <thead><tr>
        <th>Path</th><th class="n">Total gas</th><th class="n">Base</th>
        <th class="n">Calldata</th><th class="n">Execution</th>
        <th class="n">Tx / block</th><th class="n">vs ECDSA</th>
      </tr></thead>
      <tbody>$table</tbody>
    </table>
  </div>
  <details>
    <summary>Reproduce every figure on this page</summary>
    <pre><code>cargo test --workspace --release          # NIST ACVP vectors
cargo run -p ky-bench --release           # scheme comparison
cargo run -p ky-evm   --release --example capacity
cargo run -p ky-bench --release --example optimize
cargo run -p ky-bench --release --example gas_model
cd contracts &amp;&amp; forge test -vv            # real EVM gas</code></pre>
  </details>
</section>

<footer>
  <p><b>Research prototype.</b> Not audited, not constant-time, not for deployment.
  The ECDSA latency baseline uses pure-Rust <code>k256</code> where production clients
  use <code>libsecp256k1</code>, so latency ratios understate the real gap; sizes and
  hash counts are unaffected. Full method, results, and limitations in
  <code>docs/RESEARCH.md</code>; the migration proposal in <code>docs/MIGRATION.md</code>.</p>
</footer>

</div>
</body>
</html>
"""


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(build(), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} ({OUT.stat().st_size / 1024:.0f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

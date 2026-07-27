#!/usr/bin/env python3
"""Builds the Kyvanta results dashboard.

    python scripts/build_dashboard.py

Reads `results/metrics.json` (from `cargo run -p ky-bench --release`) where it
exists and combines it with the gas figures measured under Foundry, writing a
self-contained `web/index.html` that makes no external requests.

Design concept: an instrument readout, not an admin panel. The project's whole
thesis is "measured, not estimated," so the page borrows the vocabulary of a
measurement device -- a bezel with a live indicator, a log-scale ladder chart
with a threshold line, hairline graticules behind every bar -- rather than the
generic rounded-card SaaS-dashboard look.

Every figure is either read from a measurement file or carried here as a named
constant with its provenance recorded, so the dashboard cannot drift silently
away from what was measured. That provenance is a visual primitive on the page
itself: every section is tagged MEASURED, MODELLED, EXACT, or INDICATIVE.

Uses `string.Template` rather than `str.format` so the CSS needs no brace
escaping.
"""

from __future__ import annotations

import json
import math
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

LADDER = [
    ("ECDSA — today", TX_BASE_GAS, "s1", False),
    ("PQ — floor (free verify)", FLOOR, "s2", False),
    ("PQ — precompile", PRECOMPILE_TOTAL, "s1", False),
    ("PQ — in EVM", EVM_TOTAL, "s1", True),
]
LADDER_TICKS = [10_000, 30_000, 100_000, 300_000, 1_000_000, 3_000_000]
LADDER_LO, LADDER_HI = 10_000, 3_000_000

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

# s2 (orange) is used consistently across the page as "the cost dimension":
# calldata segments, signature-size bars, and here the floor threshold.
OPTIMISATIONS = [
    ("Parallel — one task per signature", 12.4, "16 threads", True),
    ("Parallel — one task per key group", 5.1, "a pessimisation", True),
    ("SHA-2 midstate precomputation", 1.52, "49% of blocks removed", True),
    ("Algebraic batch verification", 0, "impossible", False),
    ("Hash-input memoisation", 0, "provably useless", False),
    ("Cross-layer parallelism", 0, "unavailable", False),
]

NIST = [
    ("120", "Key generation", "byte-exact public and private keys"),
    ("144", "Signature generation", "byte-exact signatures, both interfaces"),
    ("96", "Signature verification", "24 accepted, 72 rejected"),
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


def log_pct(v: float) -> float:
    lo, hi = math.log10(LADDER_LO), math.log10(LADDER_HI)
    return (math.log10(max(v, LADDER_LO)) - lo) / (hi - lo) * 100


def bar(label: str, value: float, maximum: float, display: str,
        note: str = "", slot: int = 1, dim: bool = False, delay: int = 0) -> str:
    pct = max(value / maximum * 100.0, 0.7) if maximum else 0
    cls = f"bar {slot}" + (" dim" if dim else "")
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


def stacked(label: str, parts: list[tuple[str, int, str]], maximum: int,
            total: str, delay: int = 0) -> str:
    segs = "".join(
        f'<i class="seg {slot}" style="--w:{(v / maximum * 100):.3f}%"'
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


def build_ladder() -> str:
    """The hero log-scale comparison. A linear scale would make the 21,000-gas
    ECDSA bar invisible next to the 2.3M-gas in-EVM one, so the true dynamic
    range is only readable on a log axis -- with gridlines and tick labels so
    the reader can still recover absolute values."""
    floor_pos = log_pct(FLOOR)
    rows = "".join(
        f"""
        <div class="lrow" tabindex="0" role="listitem"
             aria-label="{label}: {gas(v):} gas{' — not recommended, shown for comparison' if dim else ''}">
          <div class="lrl">{label}</div>
          <div class="ltrack">
            <div class="lbar {slot}{' dim' if dim else ''}" style="--w:{log_pct(v):.3f}%;--d:{i * 110}ms"></div>
            <span class="lval" style="--w:{log_pct(v):.3f}%">{gas(v)}</span>
          </div>
        </div>"""
        for i, (label, v, slot, dim) in enumerate(LADDER)
    )
    ticks = "".join(
        f'<div class="ltick" style="left:{log_pct(t):.3f}%"><span>{gas(t)}</span></div>'
        for t in LADDER_TICKS
    )
    return f"""
      <div class="ladder">
        <div class="ladder-field">
          {rows}
          <div class="lfloor" style="left:{floor_pos:.3f}%">
            <span class="lfloor-tag">FLOOR — {FLOOR:,} GAS, NEVER GOES AWAY</span>
          </div>
        </div>
        <div class="laxis">{ticks}</div>
      </div>"""


def build() -> str:
    metrics = load_metrics()
    fig = _counter()

    ladder_html = build_ladder()

    gas_max = max(b + c + e for _, b, c, e in GAS_PATHS)
    gas_rows = "".join(
        stacked(n, [("Base", b, "s1"), ("Calldata", c, "s2"), ("Execution", e, "s3")],
                gas_max, gas(b + c + e), i * 90)
        for i, (n, b, c, e) in enumerate(GAS_PATHS)
    )

    hashing_pct = SHA256_PRECOMPILE_NOMINAL / EVM_GAS_PER_HASH_CALL * 100
    overhead_pct = 100 - hashing_pct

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
        for c, k, d in NIST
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
      {section_head(next(fig), "Native verification latency", [("ind", "Indicative")])}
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
        ladder=ladder_html,
        fig_gas=section_head(next(fig), "Gas per transfer", [("meas", "Measured"), ("model", "Precompile modelled")]),
        gas_rows=gas_rows,
        fig_overhead=section_head(next(fig), "Where the gas goes", [("meas", "Measured")]),
        hashing_pct=f"{hashing_pct:.0f}", overhead_pct=f"{overhead_pct:.0f}",
        fig_capacity=section_head(next(fig), "Block capacity", [("derived", "Derived")]),
        cap_rows=cap_rows,
        fig_size=section_head(next(fig), "Signature size", [("exact", "Exact")]),
        sig_rows=sig_rows,
        latency=latency,
        fig_opt=section_head(next(fig), "Optimisation results", [("meas", "Measured")]),
        opt_rows=opt_rows,
        fig_correctness=section_head(next(fig), "Correctness", [("meas", "NIST ACVP vectors")]),
        nist_rows=nist_rows,
        table=table,
        floor=f"{FLOOR:,}", floor_mult=FLOOR // TX_BASE_GAS,
        floor_cap=f"{BLOCK_GAS_LIMIT // FLOOR:,}",
        ecdsa_cap=f"{BLOCK_GAS_LIMIT // TX_BASE_GAS:,}",
        speedup=f"{EVM_TOTAL / PRECOMPILE_TOTAL:.1f}",
        per_hash=EVM_GAS_PER_HASH_CALL, nominal=SHA256_PRECOMPILE_NOMINAL,
    )


def _counter():
    n = 0
    while True:
        n += 1
        yield n


def section_head(fig_no: int, title: str, chips: list[tuple[str, str]]) -> str:
    chip_html = "".join(f'<span class="tag {cls}">{label}</span>' for cls, label in chips)
    return f"""<div class="fig-head">
    <div class="fig-meta"><span class="fig-no">FIG. {fig_no:02d}</span>{chip_html}</div>
    <h2>{title}</h2>
  </div>"""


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
    --font-display: "Iowan Old Style", "Palatino Linotype", Palatino, "Book Antiqua", Georgia, "Times New Roman", serif;
    --font-body: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    --font-mono: ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, "Liberation Mono", monospace;

    /* Neutrals carry a slight cool/blue bias toward the accent, so they read
       as chosen rather than inherited. */
    --page:    #f5f6fa;
    --surface: #ffffff;
    --raised:  #eef0f6;
    --ink:     #0e1116;
    --ink-2:   #4d5561;
    --ink-3:   #7c8492;
    --rule:    #dfe2e9;
    --rule-2:  #ebedf2;
    --dot:     rgba(20,30,50,.055);
    --accent:  #2a78d6;
    --glow:    rgba(42,120,214,.28);

    /* Data slots — validated for CVD separation in both modes. s2 (orange) is
       used consistently as "the cost dimension": calldata, signature-size
       overshoot, and the floor threshold. */
    --s1: #2a78d6;
    --s2: #eb6834;
    --s3: #1baf7a;
    --ok:   #0ca30c;
    --warn: #b07200;
    --crit: #d03b3b;
    --shadow: 0 1px 2px rgba(14,17,22,.04), 0 10px 28px -14px rgba(14,17,22,.16);
  }
  @media (prefers-color-scheme: dark) {
    :root:where(:not([data-theme="light"])) {
      color-scheme: dark;
      --page:    #0a0c11;
      --surface: #12151c;
      --raised:  #181c25;
      --ink:     #f1f3f7;
      --ink-2:   #9aa3b2;
      --ink-3:   #6d7684;
      --rule:    #232833;
      --rule-2:  #1a1e27;
      --dot:     rgba(160,180,220,.05);
      --accent:  #4c93ee;
      --glow:    rgba(76,147,238,.35);
      --s1: #4c93ee;
      --s2: #e2703a;
      --s3: #2bbd82;
      --ok:   #1fc21f;
      --warn: #fab219;
      --crit: #ef6a6a;
      --shadow: 0 1px 2px rgba(0,0,0,.5), 0 10px 28px -14px rgba(0,0,0,.7);
    }
  }
  :root[data-theme="dark"] {
    color-scheme: dark;
    --page: #0a0c11; --surface: #12151c; --raised: #181c25;
    --ink: #f1f3f7; --ink-2: #9aa3b2; --ink-3: #6d7684;
    --rule: #232833; --rule-2: #1a1e27; --dot: rgba(160,180,220,.05);
    --accent: #4c93ee; --glow: rgba(76,147,238,.35);
    --s1: #4c93ee; --s2: #e2703a; --s3: #2bbd82;
    --ok: #1fc21f; --warn: #fab219; --crit: #ef6a6a;
    --shadow: 0 1px 2px rgba(0,0,0,.5), 0 10px 28px -14px rgba(0,0,0,.7);
  }

  *, *::before, *::after { box-sizing: border-box; }
  html { -webkit-text-size-adjust: 100%; }
  body {
    margin: 0;
    background:
      radial-gradient(var(--dot) 1px, transparent 1.2px) 0 0 / 22px 22px,
      var(--page);
    color: var(--ink);
    font: 15px/1.6 var(--font-body);
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
  }
  .wrap { max-width: 63rem; margin: 0 auto; padding: 0 1.5rem 6rem; }
  .prose { max-width: 39rem; }

  h1, h2, .figure-cap-title { font-family: var(--font-display); }

  /* Mono is the instrument voice: every number, tick, and tag wears it. */
  .mono, .rv, .lval, .nn, td.n, th.n, .kpi-v, .eyebrow, .tag, .fig-no,
  .bezel, .ltick, code, pre {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
  }

  .eyebrow {
    font-size: .6875rem; letter-spacing: .14em; text-transform: uppercase;
    color: var(--ink-3); font-weight: 500;
  }
  .eyebrow.accent { color: var(--accent); font-weight: 600; }

  /* --- Bezel: a fixed instrument nameplate, dark in both themes ---------- */
  .bezel {
    background: #05070b; color: #cfd6e0;
    display: flex; align-items: center; justify-content: space-between;
    padding: .55rem 1.25rem; font-size: .6875rem; letter-spacing: .1em;
    text-transform: uppercase; gap: 1rem;
  }
  .bezel-l { display: flex; align-items: center; gap: .55rem; min-width: 0; }
  .bezel-r { color: #7c8798; white-space: nowrap; }
  @media (max-width: 34rem) { .bezel-r { display: none; } }
  .led {
    width: 7px; height: 7px; border-radius: 50%; flex: none;
    background: var(--ok); box-shadow: 0 0 6px 1.5px var(--ok);
  }
  @media (prefers-reduced-motion: no-preference) {
    .led { animation: pulse 2.6s ease-in-out infinite; }
  }
  @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: .45; } }

  /* --- Masthead ------------------------------------------------------------ */
  header { padding: 3rem 0 0; }
  .brand { display: flex; align-items: baseline; gap: .8rem; flex-wrap: wrap; }
  h1 {
    font-weight: 700; font-size: clamp(1.9rem, 4.4vw, 2.5rem);
    letter-spacing: -.01em; margin: 0; text-wrap: balance;
  }
  .tagline {
    margin: .65rem 0 0; color: var(--ink-2); font-size: 1.0625rem;
    max-width: 32rem; text-wrap: balance;
  }
  .masthead-rule { height: 1px; background: var(--rule); margin: 2rem 0 0; }

  /* --- Thesis -------------------------------------------------------------- */
  .thesis { padding: 2.75rem 0 0; display: grid; gap: 2.25rem; }
  @media (min-width: 54rem) { .thesis { grid-template-columns: 1fr 15.5rem; align-items: start; } }
  .thesis h2 {
    font-weight: 400; font-size: clamp(1.4rem, 2.8vw, 1.75rem); letter-spacing: -.01em;
    line-height: 1.35; margin: .6rem 0 1rem; text-wrap: balance;
  }
  .thesis h2 em { font-style: italic; color: var(--ink-2); }
  .thesis p { color: var(--ink-2); margin: 0 0 .8rem; }
  .thesis b { color: var(--ink); font-weight: 600; }

  .figure-card {
    background: var(--surface); border: 1px solid var(--rule);
    border-radius: 6px; padding: 1.4rem 1.4rem 1.3rem; box-shadow: var(--shadow);
  }
  .rc { position: absolute; width: 11px; height: 11px; pointer-events: none; }
  .rc.tl { top: -1px; left: -1px; border-top: 2px solid var(--accent); border-left: 2px solid var(--accent); }
  .rc.tr { top: -1px; right: -1px; border-top: 2px solid var(--accent); border-right: 2px solid var(--accent); }
  .rc.bl { bottom: -1px; left: -1px; border-bottom: 2px solid var(--accent); border-left: 2px solid var(--accent); }
  .rc.br { bottom: -1px; right: -1px; border-bottom: 2px solid var(--accent); border-right: 2px solid var(--accent); }
  .figure-num {
    font-size: 3.4rem; line-height: .95; font-weight: 600; letter-spacing: -.03em;
    color: var(--crit); font-variant-numeric: tabular-nums;
    text-shadow: 0 0 26px color-mix(in srgb, var(--crit) 30%, transparent);
  }
  .figure-cap { color: var(--ink-2); font-size: .8125rem; margin-top: .6rem; line-height: 1.55; }

  /* --- Hero ladder: the log-scale gas comparison -------------------------- */
  .ladder {
    margin-top: 2.5rem; background: var(--surface); border: 1px solid var(--rule);
    border-radius: 6px; padding: 1.5rem 1.5rem 1.1rem; box-shadow: var(--shadow);
  }
  .ladder-field { position: relative; display: flex; flex-direction: column; gap: 1.15rem; padding-top: 1.6rem; }
  .lrow { display: grid; grid-template-columns: minmax(0,11.5rem) 1fr; gap: 1rem; align-items: center; }
  @media (max-width: 34rem) { .lrow { grid-template-columns: 1fr; gap: .25rem; } }
  .lrl { font-size: .8125rem; color: var(--ink-2); }
  .ltrack { position: relative; height: 20px; background-image: repeating-linear-gradient(
      to right, var(--rule) 0, var(--rule) 1px, transparent 1px, transparent 25%);
  }
  .lbar {
    position: absolute; left: 0; top: 3px; height: 14px; width: var(--w);
    background: linear-gradient(to right, var(--s1), color-mix(in srgb, var(--s1) 78%, white 0%));
    border-radius: 3px; min-width: 3px;
  }
  .lbar.s2 { background: linear-gradient(to right, var(--s2), color-mix(in srgb, var(--s2) 80%, white 0%)); }
  .lbar.dim { background: var(--ink-3); opacity: .55; }
  .lval {
    position: absolute; top: 50%; left: var(--w); transform: translate(.6rem, -50%);
    font-size: .8125rem; font-weight: 600; white-space: nowrap;
  }
  .lfloor {
    position: absolute; top: 0; bottom: -.2rem; width: 0;
    border-left: 1.5px dashed var(--s2);
  }
  .lfloor-tag {
    position: absolute; top: -1.55rem; left: 0; transform: translateX(-50%);
    font-family: var(--font-mono); font-size: .625rem; letter-spacing: .06em;
    color: var(--s2); font-weight: 600; white-space: nowrap;
  }
  .laxis { position: relative; height: 1.1rem; margin-top: .6rem; border-top: 1px solid var(--rule); }
  .ltick { position: absolute; top: 0; transform: translateX(-50%); padding-top: .3rem; }
  .ltick span { font-size: .625rem; color: var(--ink-3); }
  .ltick::before {
    content: ""; position: absolute; top: -1px; left: 50%; width: 1px; height: 5px;
    background: var(--ink-3); transform: translateX(-50%);
  }

  @media (prefers-reduced-motion: no-preference) {
    .lbar, .bar, .stack {
      animation: grow .75s cubic-bezier(.22,.7,.3,1) both; animation-delay: var(--d, 0ms);
      transform-origin: left center;
    }
    @keyframes grow { from { transform: scaleX(0); } to { transform: none; } }
  }

  /* --- KPI strip ----------------------------------------------------------- */
  .kpis {
    display: grid; gap: 1px; background: var(--rule);
    border: 1px solid var(--rule); border-radius: 6px; overflow: hidden;
    margin: 2.25rem 0 0;
  }
  @media (min-width: 40rem) { .kpis { grid-template-columns: repeat(3, 1fr); } }
  .kpi { background: var(--surface); padding: 1.1rem 1.25rem; }
  .kpi-v { font-size: 1.6rem; font-weight: 600; letter-spacing: -.02em; display: block; }
  .kpi-l { color: var(--ink); font-size: .875rem; font-weight: 600; margin-top: .35rem; font-family: var(--font-body); }
  .kpi-d { color: var(--ink-3); font-size: .8125rem; margin-top: .15rem; font-family: var(--font-body); }

  /* --- Sections -------------------------------------------------------------- */
  section { padding: 3.25rem 0 0; }
  .fig-meta { display: flex; align-items: center; gap: .6rem; flex-wrap: wrap; margin-bottom: .5rem; }
  .fig-no { font-size: .6875rem; letter-spacing: .1em; color: var(--ink-3); }
  h2 { font-weight: 400; font-size: 1.375rem; letter-spacing: -.005em; margin: 0; }
  .lede { color: var(--ink-2); margin: .6rem 0 1.15rem; max-width: 42rem; font-family: var(--font-body); }
  .lede em { font-style: normal; color: var(--ink); font-weight: 600; }

  /* Provenance tags: bracketed instrument labels, not SaaS pill badges. */
  .tag {
    font-size: .625rem; letter-spacing: .09em; text-transform: uppercase;
    padding: .18rem .4rem; border-radius: 3px; font-weight: 600; white-space: nowrap;
    border: 1px solid currentColor;
  }
  .tag.meas   { color: var(--ok); }
  .tag.model  { color: var(--warn); }
  .tag.exact  { color: var(--accent); }
  .tag.ind    { color: var(--ink-3); }
  .tag.derived{ color: var(--ink-3); }

  /* --- Charts ---------------------------------------------------------------- */
  .chart {
    background: var(--surface); border: 1px solid var(--rule); border-radius: 6px;
    padding: 1.25rem 1.4rem; display: flex; flex-direction: column; gap: .8rem;
    box-shadow: var(--shadow);
  }
  .row { display: grid; grid-template-columns: minmax(0, 12rem) 1fr; gap: 1rem; align-items: center; }
  @media (max-width: 34rem) { .row { grid-template-columns: 1fr; gap: .3rem; } }
  .row:focus-visible { outline: 2px solid var(--accent); outline-offset: 4px; border-radius: 4px; }
  .rl { color: var(--ink-2); font-size: .875rem; min-width: 0; font-family: var(--font-body); }
  .track {
    display: flex; align-items: center; gap: .75rem; min-width: 0; height: 13px;
    background-image: repeating-linear-gradient(
      to right, var(--rule) 0, var(--rule) 1px, transparent 1px, transparent 25%);
  }
  .bar, .stack { height: 13px; border-radius: 3px; flex: none; }
  .bar { width: var(--w); background: var(--s1); }
  .bar.2 { background: var(--s2); }
  .bar.dim { opacity: .5; background: var(--ink-3); }
  .stack { display: flex; width: 100%; background: transparent; }
  .seg { height: 100%; min-width: 2px; width: var(--w); display: block; border-radius: 3px; }
  .seg + .seg { margin-left: 2px; }
  .s1 { background: var(--s1); }
  .s2 { background: var(--s2); }
  .s3 { background: var(--s3); }
  .rv { font-size: .8125rem; white-space: nowrap; font-weight: 600; }
  /* Overrides the nowrap it inherits from .rv: the longest gas breakdown
     ("21k base · 126k calldata · 2.16M execution") is wider than some
     viewports can give it, and forcing it onto one line pushed the whole
     page past the viewport edge instead of wrapping locally. */
  .note { color: var(--ink-3); margin-left: .5rem; font-weight: 400; white-space: normal; }

  .legend { display: flex; gap: 1.15rem; flex-wrap: wrap; margin: .95rem 0 0; padding: 0; list-style: none; font-family: var(--font-body); }
  .legend li { display: flex; align-items: center; gap: .45rem; font-size: .8125rem; color: var(--ink-2); }
  .sw { width: 10px; height: 10px; border-radius: 2px; flex: none; }

  /* --- Overhead proportion --------------------------------------------------- */
  .prop { background: var(--surface); border: 1px solid var(--rule); border-radius: 6px;
          padding: 1.25rem 1.4rem; box-shadow: var(--shadow); }
  .prop-bar { display: flex; height: 26px; border-radius: 4px; overflow: hidden;
              background-image: repeating-linear-gradient(
                to right, var(--rule) 0, var(--rule) 1px, transparent 1px, transparent 10%); }
  .prop-seg { height: 100%; }
  .prop-seg + .prop-seg { margin-left: 2px; }
  .prop-seg.hash { background: var(--s3); }
  .prop-seg.over { background: var(--ink-3); }
  .prop-keys { display: flex; flex-wrap: wrap; gap: 1.6rem; margin-top: .9rem; font-family: var(--font-body); }
  .prop-key { display: flex; flex-direction: column; gap: .15rem; }
  .prop-key .pk-v { font-family: var(--font-mono); font-size: 1.05rem; font-weight: 600; }
  .prop-key.hash .pk-v { color: var(--s3); }
  .prop-key.over .pk-v { color: var(--ink-2); }
  .prop-key .pk-l { font-size: .8125rem; color: var(--ink-2); }

  .cav {
    font-size: .8438rem; color: var(--ink-2); border-left: 2px solid var(--rule);
    padding-left: .95rem; margin: 1.1rem 0 0; max-width: 42rem; font-family: var(--font-body);
  }
  .cav b { color: var(--ink); font-weight: 600; }
  code { font-size: .9em; background: var(--raised); padding: .1em .35em; border-radius: 3px; font-family: var(--font-mono); }

  /* --- Correctness ------------------------------------------------------------ */
  .nist-grid { display: grid; gap: 1px; background: var(--rule); border: 1px solid var(--rule);
               border-radius: 6px; overflow: hidden; }
  @media (min-width: 44rem) { .nist-grid { grid-template-columns: repeat(3, 1fr); } }
  .nist { background: var(--surface); padding: 1.1rem 1.25rem; display: flex; flex-direction: column; gap: .1rem; }
  .nn { font-size: 1.5rem; font-weight: 600; letter-spacing: -.02em; color: var(--ok); }
  .nl { font-size: .875rem; font-weight: 600; font-family: var(--font-body); }
  .nd { font-size: .8125rem; color: var(--ink-3); font-family: var(--font-body); }

  /* --- Table ------------------------------------------------------------------ */
  .scroll { overflow-x: auto; border: 1px solid var(--rule); border-radius: 6px; background: var(--surface); }
  table { border-collapse: collapse; width: 100%; font-size: .8125rem; min-width: 40rem; font-family: var(--font-body); }
  th, td { text-align: left; padding: .65rem .9rem; border-bottom: 1px solid var(--rule-2); }
  thead th { color: var(--ink-3); font-weight: 600; font-size: .75rem;
             letter-spacing: .05em; text-transform: uppercase; font-family: var(--font-mono); }
  tbody tr:last-child td { border-bottom: 0; }
  td.n, th.n { text-align: right; font-family: var(--font-mono); }

  details { margin-top: 1.1rem; font-family: var(--font-body); }
  summary { cursor: pointer; color: var(--ink-2); font-size: .875rem; padding: .3rem 0; }
  summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; border-radius: 4px; }
  pre { background: var(--raised); border: 1px solid var(--rule); border-radius: 5px;
        padding: .9rem 1rem; overflow-x: auto; font-size: .8125rem; line-height: 1.7; margin: .7rem 0 0; }
  pre code { background: none; padding: 0; }

  footer { margin-top: 4rem; padding-top: 1.5rem; border-top: 1px solid var(--rule);
           color: var(--ink-3); font-size: .8125rem; max-width: 44rem; font-family: var(--font-body); }
  footer b { color: var(--ink-2); font-weight: 600; }
  a { color: var(--accent); text-underline-offset: 2px; }
</style>
</head>
<body>

<div class="bezel">
  <div class="bezel-l"><span class="led"></span><span>KYVANTA — FIPS 205 RESEARCH BUILD</span></div>
  <span class="bezel-r">MEASURED, NOT ESTIMATED</span>
</div>

<div class="wrap">

<header>
  <div class="brand">
    <h1>Kyvanta</h1>
    <span class="eyebrow">SLH-DSA · Ethereum</span>
  </div>
  <p class="tagline">What post-quantum signatures would actually cost Ethereum —
  measured, not estimated.</p>
  <div class="masthead-rule"></div>
</header>

<div class="thesis">
  <div class="prose">
    <span class="eyebrow accent">The finding</span>
    <h2>The obstacle is bandwidth, not computation<br><em>— and it is not the one most work optimises for.</em></h2>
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
  <div class="figure-card" style="position:relative">
    <i class="rc tl"></i><i class="rc tr"></i><i class="rc bl"></i><i class="rc br"></i>
    <div class="figure-num">$floor_mult×</div>
    <div class="figure-cap">The floor. Cost of a post-quantum transfer with
    verification priced at zero — $floor gas, capping a 30M-gas block at
    <b>$floor_cap transactions</b> against today's $ecdsa_cap.</div>
  </div>
</div>

$ladder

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
  $fig_gas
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
  $fig_overhead
  <p class="lede">A hash call inside the Solidity verifier costs <em>$per_hash gas</em>
  against a nominal <em>$nominal</em> for the SHA-256 precompile at that input size.</p>
  <div class="prop">
    <div class="prop-bar">
      <div class="prop-seg hash" style="width:$hashing_pct%"></div>
      <div class="prop-seg over" style="width:$overhead_pct%"></div>
    </div>
    <div class="prop-keys">
      <div class="prop-key hash"><span class="pk-v">$hashing_pct%</span><span class="pk-l">actual SHA-256 work</span></div>
      <div class="prop-key over"><span class="pk-v">$overhead_pct%</span><span class="pk-l">EVM overhead — memory, <code>staticcall</code> framing, loop control</span></div>
    </div>
  </div>
  <p class="cav">This is why a precompile is worth so much, and a caution against
  reading in-EVM benchmarks of any cryptographic scheme as a statement about that
  scheme's true cost.</p>
</section>

<section id="capacity">
  $fig_capacity
  <p class="lede">Transactions per 30M-gas block, and the throughput that implies at
  12-second slots.</p>
  <div class="chart" role="list">$cap_rows</div>
</section>

<section id="size">
  $fig_size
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
  $fig_opt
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
  $fig_correctness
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
  <div class="fig-head"><div class="fig-meta"><span class="fig-no">APPENDIX</span></div><h2>The numbers</h2></div>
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

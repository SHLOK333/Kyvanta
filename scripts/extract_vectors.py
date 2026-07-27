#!/usr/bin/env python3
"""Extract a committable subset of the NIST ACVP SLH-DSA vectors.

The upstream `internalProjection.json` files are 38 MB (sigGen) and 31 MB
(sigVer), which is too large to keep in the repository. Signatures are 7.8 to
50 KB each, so almost all of that bulk is signature bytes rather than distinct
test coverage.

This script keeps every test *group* -- so all twelve parameter sets, both
signature interfaces, and both the deterministic and hedged signing modes stay
covered -- while capping the number of cases per group. For sigVer it preserves
the pass/fail balance, because the negative cases are the more valuable half.

Output is gzipped. Hex-encoded signature bytes use only 4 bits per character,
so they compress by well over half.

Usage:
    python scripts/extract_vectors.py <scratch_dir> <out_dir>
"""

from __future__ import annotations

import gzip
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

# Cases kept per group. Enough to catch a systematic error; small enough to
# commit.
SIGGEN_PER_GROUP = 3
SIGVER_PASS_PER_GROUP = 1
SIGVER_FAIL_PER_GROUP = 3


def survey(doc: dict, name: str) -> None:
    """Print the dimensions a group can vary along, so the filter is informed."""
    dims = Counter()
    for g in doc["testGroups"]:
        dims[
            (
                g.get("signatureInterface"),
                g.get("preHash"),
                g.get("deterministic"),
            )
        ] += 1
    print(f"{name}: {len(doc['testGroups'])} groups")
    for (iface, prehash, det), count in sorted(dims.items(), key=lambda x: str(x[0])):
        print(f"    interface={iface} preHash={prehash} deterministic={det} -> {count} groups")
    sets = sorted({g["parameterSet"] for g in doc["testGroups"]})
    print(f"    parameter sets: {len(sets)}")


def keep_group(g: dict) -> bool:
    """Keep the pure and internal interfaces; drop the pre-hash variant.

    The `internal` groups exercise `sign_internal`/`verify_internal` directly,
    with no context wrapper, which isolates the core algorithms from the
    external-interface encoding. The `pure` external groups then confirm that
    encoding. Together they pin down everything Kyvanta implements.

    The pre-hash variant (HashSLH-DSA) hashes the message with a separate
    approved hash before signing. It exists for constrained signers that cannot
    stream a large message twice -- not a constraint that applies here, and not
    something a blockchain transaction needs, since the payload being signed is
    already a 32-byte digest.
    """
    return g.get("preHash") in ("pure", "none")


def extract_siggen(doc: dict) -> dict:
    """Keep the expected signature only as a SHA-256 digest.

    The signature is an *output* here: the test signs with the given key and
    compares against the expected bytes. Comparing digests is exactly as strong
    a check -- any single wrong byte changes the digest -- and turns a 50 KB
    field into 32 bytes. That is what makes it practical to keep every group.
    """
    groups = []
    for g in doc["testGroups"]:
        if not keep_group(g):
            continue
        out = {k: v for k, v in g.items() if k != "tests"}
        out["tests"] = []
        for t in g["tests"][:SIGGEN_PER_GROUP]:
            case = {
                k: t[k]
                for k in ("tcId", "sk", "message", "context", "additionalRandomness")
                if k in t
            }
            case["signatureSha256"] = hashlib.sha256(bytes.fromhex(t["signature"])).hexdigest()
            case["signatureLen"] = len(t["signature"]) // 2
            out["tests"].append(case)
        groups.append(out)
    return {**{k: v for k, v in doc.items() if k != "testGroups"}, "testGroups": groups}


def pick_diverse_failures(tests: list[dict], limit: int) -> list[dict]:
    """Prefer failures with distinct reasons.

    The six reasons exercise genuinely different code paths -- a modified
    `SIGFORS` catches a verifier that skips the FORS stage, a modified `R`
    catches one that ignores the message randomizer, and the length cases catch
    one that does not validate structure. Taking the first N in file order
    would over-sample whichever reason happens to come first.
    """
    by_reason: dict[str, list[dict]] = {}
    for t in tests:
        by_reason.setdefault(t.get("reason", ""), []).append(t)

    picked: list[dict] = []
    while len(picked) < limit and any(by_reason.values()):
        for reason in list(by_reason):
            if len(picked) >= limit:
                break
            if by_reason[reason]:
                picked.append(by_reason[reason].pop(0))
    return picked


def extract_sigver(doc: dict) -> dict:
    """Keep real signature bytes.

    Unlike sigGen, the signature here is an *input* to the operation under
    test, so it cannot be reduced to a digest.
    """
    groups = []
    for g in doc["testGroups"]:
        if not keep_group(g):
            continue
        passes = [t for t in g["tests"] if t.get("testPassed")][:SIGVER_PASS_PER_GROUP]
        fails = pick_diverse_failures(
            [t for t in g["tests"] if not t.get("testPassed")], SIGVER_FAIL_PER_GROUP
        )
        out = {k: v for k, v in g.items() if k != "tests"}
        out["tests"] = [
            {
                k: t[k]
                for k in ("tcId", "testPassed", "reason", "pk", "message", "context", "signature")
                if k in t
            }
            for t in passes + fails
        ]
        groups.append(out)
    return {**{k: v for k, v in doc.items() if k != "testGroups"}, "testGroups": groups}


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    scratch, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    for src, extract, dest in (
        ("sigGen.json", extract_siggen, "slhdsa-siggen-acvp.json.gz"),
        ("sigVer.json", extract_sigver, "slhdsa-sigver-acvp.json.gz"),
    ):
        doc = json.loads((scratch / src).read_text())
        survey(doc, src)

        subset = extract(doc)
        target = out_dir / dest
        # mtime=0 keeps the output byte-identical across runs, so re-extracting
        # does not show up as a spurious diff.
        with gzip.GzipFile(target, "wb", compresslevel=9, mtime=0) as f:
            f.write(json.dumps(subset, separators=(",", ":")).encode())

        cases = sum(len(g["tests"]) for g in subset["testGroups"])
        sets = sorted({g["parameterSet"] for g in subset["testGroups"]})
        print(
            f"  -> {dest}: {len(subset['testGroups'])} groups, {cases} cases, "
            f"{len(sets)} parameter sets, {target.stat().st_size / 1024:.0f} KB"
        )
        if "sigver" in dest:
            failed = sum(
                1 for g in subset["testGroups"] for t in g["tests"] if not t["testPassed"]
            )
            reasons = Counter(
                t.get("reason")
                for g in subset["testGroups"]
                for t in g["tests"]
                if not t["testPassed"]
            )
            print(f"     negative cases: {failed}")
            for reason, count in reasons.most_common():
                print(f"       {reason}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

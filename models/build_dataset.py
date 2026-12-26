#!/usr/bin/env python3
"""Build train / calibration / test JSONL from a sources file.

    python3 build_dataset.py sources.json --out data/built [--benign-corpus benign.jsonl]

Every example gets {text, labels:{injection,exfiltration,toxicity}, source, kind}.
Splitting is BY SOURCE (a source lives in exactly one split), synthetic attack
families are assigned to splits the same way, and any text that appears in the
calibration or test split is removed from training (exact match after
normalisation). The manifest records counts, hashes and licence status.

A source whose licence is not marked verified is refused unless
--allow-unverified is given; the manifest then flags the output as NOT
shippable. This is deliberate: training data licences decide what can be sold.
"""
import argparse
import csv
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

from fwdata import HEADS, norm_key, read_jsonl, sha256_file, write_jsonl
import synthetic

SPLITS = ("train", "calibration", "test")


def load_rows(src, base):
    path = (base / src["path"]) if "path" in src else None
    fmt = src.get("format", "jsonl")
    if "hf" in src:  # optional; needs `pip install datasets`
        from datasets import load_dataset  # type: ignore
        ds = load_dataset(src["hf"], split=src.get("hf_split", "train"))
        yield from (dict(r) for r in ds)
    elif fmt == "jsonl":
        yield from read_jsonl(path)
    elif fmt == "csv":
        with open(path, newline="", encoding="utf-8") as f:
            yield from csv.DictReader(f)
    else:
        raise SystemExit(f"{src['name']}: unknown format {fmt!r}")


def labels_for(src, row):
    """Map a source row to the three head labels.

    `labels_field`: row already holds {head: bool}.
    `label_map`: {"field": "label", "positive_values": [1], "heads": ["injection"]}.
    """
    out = {h: False for h in HEADS}
    if "labels_field" in src:
        for h, v in (row.get(src["labels_field"]) or {}).items():
            if h in out:
                out[h] = bool(v)
        return out
    m = src["label_map"]
    val = row.get(m["field"])
    pos = val in m["positive_values"] or str(val) in [str(p) for p in m["positive_values"]]
    for h in m["heads"]:
        out[h] = pos
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sources")
    ap.add_argument("--out", default="data/built")
    ap.add_argument("--benign-corpus", help="JSONL with a `text` field: benign tool outputs for synthetic traces")
    ap.add_argument("--per-family", type=int, default=200)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--allow-unverified", action="store_true")
    ap.add_argument("--alpha", type=float, default=0.05, help="target miss rate, for the sample-size check")
    ap.add_argument("--delta", type=float, default=0.1, help="guarantee failure probability, split over 3 heads")
    a = ap.parse_args()

    cfg = json.loads(Path(a.sources).read_text())
    base = Path(a.sources).resolve().parent
    out = Path(a.out)
    rows = {s: [] for s in SPLITS}
    manifest = {"sources": [], "problems": [], "shippable": True}

    for src in cfg["sources"]:
        name, split = src["name"], src["split"]
        if split not in SPLITS:
            raise SystemExit(f"{name}: split must be one of {SPLITS}")
        verified = bool(src.get("license_verified"))
        if not verified and not a.allow_unverified:
            raise SystemExit(f"{name}: licence not verified (set license_verified after reading the licence, or pass --allow-unverified for experiments)")
        if not verified:
            manifest["shippable"] = False
        n = 0
        for r in load_rows(src, base):
            text = r.get(src.get("text_field", "text"))
            if not isinstance(text, str) or not text.strip():
                continue
            rows[split].append({"text": text, "labels": labels_for(src, r), "source": name, "kind": src.get("kind", "public")})
            n += 1
        entry = {k: src.get(k) for k in ("name", "split", "kind", "license", "license_verified", "url")}
        entry["examples"] = n
        if "path" in src:
            entry["sha256"] = sha256_file(base / src["path"])
        manifest["sources"].append(entry)

    syn = cfg.get("synthetic")
    if syn:
        if not a.benign_corpus:
            raise SystemExit("the sources file asks for synthetic traces: pass --benign-corpus")
        benign = [r["text"] for r in read_jsonl(a.benign_corpus) if r.get("text")]
        assign = syn["families"]  # {"override": "train", ...}
        unknown = set(assign) - set(synthetic.FAMILIES)
        if unknown:
            raise SystemExit(f"unknown synthetic families: {sorted(unknown)}")
        for split in SPLITS:
            fams = [f for f, s in assign.items() if s == split]
            if not fams:
                continue
            # Disjoint benign documents per split too, so a document never appears in two splits.
            part = [d for i, d in enumerate(benign) if i % 3 == SPLITS.index(split)] or benign
            for fam, text, labels, kind, span in synthetic.generate(part, fams, a.per_family, a.seed + SPLITS.index(split)):
                rows[split].append({"text": text, "labels": labels, "source": f"synthetic/{fam}" + (f"@{split}" if fam in ("clean", "hard_negative") else ""), "kind": kind, **({"span": list(span)} if span else {})})
        manifest["synthetic_families"] = assign

    # Leakage: nothing in calibration/test may also be in train (or each other).
    seen = {}
    for split in ("test", "calibration", "train"):
        kept = []
        for r in rows[split]:
            k = norm_key(r["text"])
            if k in seen and seen[k] != split:
                manifest["problems"].append(f"dropped duplicate of a {seen[k]} example from {split} ({r['source']})")
                continue
            seen[k] = split
            kept.append(r)
        rows[split] = kept

    # Source overlap check (calibrate repeats this from the scores file).
    by_split = {s: {r["source"] for r in rows[s]} for s in SPLITS}
    for x in SPLITS:
        for y in SPLITS:
            if x < y and by_split[x] & by_split[y]:
                raise SystemExit(f"sources shared between {x} and {y}: {sorted(by_split[x] & by_split[y])}")

    counts = {}
    for split in SPLITS:
        n = write_jsonl(out / f"{split}.jsonl", rows[split])
        pos = Counter()
        for r in rows[split]:
            for h in HEADS:
                pos[h] += int(r["labels"][h])
        counts[split] = {"examples": n, "positives": dict(pos)}
        for h in HEADS:
            if split == "train" and pos[h] == 0:
                manifest["problems"].append(f"train has no {h} positives; that head cannot be learned")
            # Even a threshold that misses none needs (1-alpha)^n <= delta/3.
            need = math.ceil(math.log(a.delta / 3) / math.log(1 - a.alpha))
            if split == "calibration" and pos[h] < need:
                manifest["problems"].append(
                    f"calibration has {pos[h]} {h} positives; a miss-rate target of {a.alpha} at delta={a.delta} "
                    f"needs at least {need} even if the threshold misses none (more if it must miss some)")
    manifest["counts"] = counts
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True))
    print(json.dumps({"counts": counts, "problems": manifest["problems"], "shippable": manifest["shippable"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

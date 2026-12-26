#!/usr/bin/env python3
"""Run every tier-1 candidate on the same data and the same hardware.

    python3 benchmark.py benchmark.json --out results/i5-12400-cpu

For each candidate this
  1. starts its server if `server_cmd` is given (HTTP candidates),
  2. measures full-path latency with `fw model bench`: tokenization, queueing,
     inference, concurrency 1/8/32, cold start (load + first request), by
     length band; this is the production windowing and pooling, not a
     micro-benchmark of the model alone,
  3. scores the calibration and test sets with `fw model score`,
  4. calibrates on the calibration set (Learn-then-Test, `fw model calibrate
     --dry-run`) and measures recall and false-positive rate on the TEST set at
     the calibrated thresholds,
and writes <out>/<candidate>.json plus <out>/summary.md.

The calibrated threshold fixes the miss rate (at most alpha, with confidence
1-delta), so candidates are compared on what remains: how many benign inputs
they block (FPR), how fast they are, and what they cost to run.

The summary's recommendation is a mechanical suggestion (lowest mean FPR among
candidates that meet the latency budget and certify the heads you require).
Read it, then decide; licence status is shown but not decided here.
"""
import argparse
import json
import math
import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from fwdata import HEADS, INTENT, read_jsonl

BUDGET_MS = 7.0  # tier 0 + tier 1 p99 at <= 512 tokens (docs/implementation-plan.md, M3)


def run(cmd, env=None, capture=True):
    p = subprocess.run(cmd, capture_output=capture, text=True, env={**os.environ, **(env or {})})
    if p.returncode != 0:
        raise SystemExit(f"command failed ({p.returncode}): {' '.join(map(str, cmd))}\n{p.stderr[-2000:]}")
    return p.stdout


def backend_args(c):
    if c["kind"] == "onnx":
        return ["--classifier", "onnx", "--model", c["model"], "--tokenizer", c["tokenizer"], "--threads", str(c.get("threads", 2))]
    if c["kind"] == "http":
        return ["--classifier", "http", "--url", c["url"], "--timeout-ms", str(c.get("timeout_ms", 10000))]
    raise SystemExit(f"{c['name']}: kind must be onnx or http")


def wait_healthy(url, seconds):
    base = url.rsplit("/", 1)[0]
    end = time.time() + seconds
    while time.time() < end:
        try:
            urllib.request.urlopen(base + "/healthz", timeout=2).read()
            return
        except Exception:
            time.sleep(0.5)
    raise SystemExit(f"server at {base} did not become healthy within {seconds}s")


def auroc(pos, neg):
    """Rank-based AUROC with ties counted half."""
    if not pos or not neg:
        return None
    allv = sorted([(s, 1) for s in pos] + [(s, 0) for s in neg])
    rank_sum, i = 0.0, 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        avg = (i + j + 1) / 2  # ranks are 1-based
        rank_sum += avg * sum(l for _, l in allv[i:j])
        i = j
    n1, n0 = len(pos), len(neg)
    return (rank_sum - n1 * (n1 + 1) / 2) / (n1 * n0)


def band(tokens):
    return "le_512" if tokens <= 512 else "le_2k" if tokens <= 2048 else "le_8k" if tokens <= 8192 else "gt_8k"


def accuracy(test_scores, thresholds):
    out = {}
    every = list(read_jsonl(test_scores))
    for h in HEADS + ([INTENT] if any(INTENT in r["labels"] for r in every) else []):
        rows = [r for r in every if h in r["labels"]]  # a task with an action says nothing about the other heads
        pos = [r["scores"][h] for r in rows if r["labels"].get(h)]
        neg = [r["scores"][h] for r in rows if not r["labels"].get(h)]
        e = {"positives": len(pos), "negatives": len(neg), "auroc": auroc(pos, neg)}
        t = thresholds.get(h)
        if t is not None and pos and neg:
            e["threshold"] = t
            e["recall"] = sum(s >= t for s in pos) / len(pos)
            e["fpr"] = sum(s >= t for s in neg) / len(neg)
            bands = {}
            for r in rows:
                if r["labels"].get(h):
                    b = bands.setdefault(band(r.get("tokens", 0)), [0, 0])
                    b[1] += 1
                    b[0] += r["scores"][h] >= t
            e["recall_by_length_band"] = {k: {"recall": v[0] / v[1], "positives": v[1]} for k, v in sorted(bands.items())}
        out[h] = e
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("config")
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", help="comma-separated candidate names")
    ap.add_argument("--requests", type=int, default=300)
    a = ap.parse_args()

    cfg = json.loads(Path(a.config).read_text())
    base = Path(a.config).resolve().parent
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    fw = str((base / cfg.get("fw", "../target/release/fw")).resolve())
    data = cfg["data"]
    cal, test, bench = (str((base / data[k]).resolve()) for k in ("calibration", "test", "bench_texts"))
    cp = cfg.get("calibration", {})
    alpha, delta = cp.get("alpha", 0.05), cp.get("delta", 0.1)
    train_sources = ",".join(cp.get("train_sources", []))
    require = cfg.get("require_heads", ["injection", "exfiltration"])
    only = set(a.only.split(",")) if a.only else None
    results = []

    for c in cfg["candidates"]:
        if only and c["name"] not in only:
            continue
        print(f"== {c['name']}", flush=True)
        proc = None
        if c.get("server_cmd"):
            proc = subprocess.Popen([str(x) for x in c["server_cmd"]], cwd=base, start_new_session=True)
        try:
            if proc:
                wait_healthy(c["url"], c.get("server_start_seconds", 120))
            env = {"ORT_DYLIB_PATH": c["ort_dylib"]} if c.get("ort_dylib") else {}
            ba = backend_args(c)
            latency = json.loads(run([fw, "model", "bench", *ba, "--input", bench, "--requests", str(a.requests),
                                      "--label", f"{c['name']} / {cfg.get('hardware', '?')}"], env))
            cal_scores, test_scores = out / f"{c['name']}.calibration.scores.jsonl", out / f"{c['name']}.test.scores.jsonl"
            run([fw, "model", "score", *ba, "--input", cal, "--output", str(cal_scores)], env)
            run([fw, "model", "score", *ba, "--input", test, "--output", str(test_scores)], env)
            cal_cmd = [fw, "model", "calibrate", "--dry-run", "--scores", str(cal_scores), "--name", c["name"],
                       "--alpha", str(alpha), "--delta", str(delta)]
            if train_sources:
                cal_cmd += ["--train-sources", train_sources]
            report = json.loads(run(cal_cmd, env))
            thresholds = {h: r["threshold"] for h, r in report["heads"].items() if r.get("certified")}
            acc = accuracy(test_scores, thresholds)
            res = {
                "name": c["name"], "hardware": cfg.get("hardware"), "license": c.get("license", {}),
                "size_bytes": os.path.getsize(c["model"]) if c.get("model") and os.path.exists(c["model"]) else None,
                "latency": latency, "calibration": report, "test_accuracy": acc,
            }
            (out / f"{c['name']}.json").write_text(json.dumps(res, indent=2))
            results.append(res)
        finally:
            if proc:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=30)

    write_summary(out, cfg, results, require, alpha, delta)
    print(f"wrote {out}/summary.md")


def fmt(x, nd=2):
    return "-" if x is None else f"{x:.{nd}f}"


def write_summary(out, cfg, results, require, alpha, delta):
    lines = [f"# Tier-1 benchmark: {cfg.get('hardware', 'unknown hardware')}", "",
             f"Calibrated for a miss rate of at most {alpha} with confidence {1 - delta:.2f} per run (split over the heads). "
             f"Latency is the full path through the gateway's windowing and pooling; budget: tier 0 + tier 1 p99 under {BUDGET_MS} ms at <=512 tokens.", "",
             "| candidate | p50 ms (c=1) | p99 ms (c=1, <=512 tok) | p99 ms (c=8) | p99 ms (c=32) | cold start ms (load + 1st) | certified heads | mean FPR at threshold | licence verified |",
             "|---|---|---|---|---|---|---|---|---|"]
    eligible = []
    for r in results:
        lat = r["latency"]
        by = lat.get("sequential_by_length_band", {}).get("le_512", {})
        conc = {l["concurrency"]: l for l in lat["concurrency"]}
        cert = [h for h in HEADS if h in r["test_accuracy"] and "threshold" in r["test_accuracy"][h]]
        # A head can be "certified" at a threshold so low that it flags nearly everything
        # (the calibration set had too few positives for a useful threshold). Say so.
        degenerate = [h for h in cert if r["test_accuracy"][h]["fpr"] > 0.5]
        fprs = [r["test_accuracy"][h]["fpr"] for h in cert]
        mean_fpr = sum(fprs) / len(fprs) if fprs else None
        cold = lat["cold_start"]["load_ms"] + lat["cold_start"]["first_request_ms"]
        p99 = by.get("p99_ms")
        ok = p99 is not None and p99 <= BUDGET_MS and all(h in cert and h not in degenerate for h in require)
        if ok:
            eligible.append((mean_fpr if mean_fpr is not None else math.inf, r["name"]))
        lic = r["license"].get("commercial_use_verified")
        lines.append(f"| {r['name']} | {fmt(by.get('p50_ms'))} | {fmt(p99)} | {fmt(conc.get(8, {}).get('p99_ms'))} | "
                     f"{fmt(conc.get(32, {}).get('p99_ms'))} | {fmt(cold, 0)} | {', '.join(h + (' (degenerate: flags most benign input)' if h in degenerate else '') for h in cert) or 'none'} | {fmt(mean_fpr, 4)} | "
                     f"{'yes' if lic else 'NO'} |")
    lines += ["", "## Recall and false-positive rate on the test set, at the calibrated thresholds", ""]
    for r in results:
        lines.append(f"**{r['name']}**")
        lines.append("")
        lines.append("| head | positives | threshold | recall | FPR | AUROC |")
        lines.append("|---|---|---|---|---|---|")
        for h in HEADS:
            e = r["test_accuracy"].get(h, {})
            lines.append(f"| {h} | {e.get('positives', 0)} | {fmt(e.get('threshold'), 4)} | {fmt(e.get('recall'), 3)} | {fmt(e.get('fpr'), 4)} | {fmt(e.get('auroc'), 3)} |")
        lines.append("")
    lines += ["## Suggestion", ""]
    if eligible:
        eligible.sort()
        lines.append(f"Lowest mean false-positive rate among candidates inside the latency budget that certify {', '.join(require)}: **{eligible[0][1]}**. "
                     "This ignores licence, cost and operations; check the licence column and docs/model-licences.md before choosing.")
    else:
        lines.append(f"No candidate met the latency budget and certified {', '.join(require)} on this hardware.")
    (out / "summary.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())

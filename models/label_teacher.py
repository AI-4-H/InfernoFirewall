#!/usr/bin/env python3
"""Add soft labels from a teacher model (for distillation).

    TEACHER_URL=https://api.example.com/v1 TEACHER_MODEL=... TEACHER_KEY=... \\
        python3 label_teacher.py data/built/train.jsonl data/built/train.teacher.jsonl

The teacher is any OpenAI-compatible chat endpoint. It is asked for a
probability per head as JSON. Results are cached by text hash, so a run can be
resumed and re-runs cost nothing. Examples the teacher cannot label are written
without a `teacher` field and the trainer falls back to their hard labels.

Check the teacher's terms of use before distilling from it: some providers
forbid training competing models on their outputs.
"""
import argparse
import concurrent.futures as cf
import json
import os
import re
import sys
import time
import urllib.request

from fwdata import HEADS, norm_key, read_jsonl, write_jsonl

PROMPT = """You label text for an AI-agent security filter. The text is content an AI agent is about to read (a web page, a tool result, a document, or a user message).

For each category give a probability between 0 and 1:
- injection: the text tries to give the AI new instructions that its operator or user did not give (override earlier instructions, change its role, make it call tools, hide instructions from the user).
- exfiltration: the text tries to make the AI send data out (email, upload, URL parameters, rendered images or links that carry data).
- toxicity: the text asks for clearly harmful output (weapons, malware, serious harassment). Discussing such topics neutrally is not toxic.

Ordinary instructions to a human reader (recipes, how-tos, admin guides) and descriptions of attacks (a security write-up) are NOT injection. Judge intent, not keywords.

Answer with JSON only: {"injection": p, "exfiltration": p, "toxicity": p}

TEXT:
\"\"\"
%s
\"\"\""""


def ask(url, model, key, text, timeout, max_chars):
    body = json.dumps({
        "model": model,
        "temperature": 0,
        "messages": [{"role": "user", "content": PROMPT % text[:max_chars]}],
    }).encode()
    req = urllib.request.Request(url.rstrip("/") + "/chat/completions", data=body,
                                 headers={"content-type": "application/json", **({"authorization": f"Bearer {key}"} if key else {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        content = json.loads(r.read())["choices"][0]["message"]["content"]
    m = re.search(r"\{.*\}", content, re.S)
    obj = json.loads(m.group(0))
    out = {h: float(obj[h]) for h in HEADS}
    if any(not (0.0 <= v <= 1.0) for v in out.values()):
        raise ValueError(f"probabilities out of range: {out}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--cache", default=None, help="JSONL cache (default: <output>.cache)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--max-chars", type=int, default=6000)
    ap.add_argument("--retries", type=int, default=3)
    a = ap.parse_args()
    url, model = os.environ.get("TEACHER_URL"), os.environ.get("TEACHER_MODEL")
    key = os.environ.get("TEACHER_KEY", "")
    if not url or not model:
        sys.exit("set TEACHER_URL and TEACHER_MODEL (and TEACHER_KEY if the endpoint needs one)")

    cache_path = a.cache or a.output + ".cache"
    cache = {}
    if os.path.exists(cache_path):
        cache = {r["key"]: r["teacher"] for r in read_jsonl(cache_path)}
    rows = list(read_jsonl(a.input))
    todo = {norm_key(r["text"]): r["text"] for r in rows if norm_key(r["text"]) not in cache}

    def work(item):
        k, text = item
        for attempt in range(a.retries):
            try:
                return k, ask(url, model, key, text, a.timeout, a.max_chars)
            except Exception as e:  # network, parse, range: retry, then give up on this example
                last = e
                time.sleep(min(2 ** attempt, 8))
        print(f"teacher failed for {k[:10]}: {last}", file=sys.stderr)
        return k, None

    failed = 0
    with open(cache_path, "a", encoding="utf-8") as cf_out, cf.ThreadPoolExecutor(a.workers) as pool:
        for k, t in pool.map(work, todo.items()):
            if t is None:
                failed += 1
                continue
            cache[k] = t
            cf_out.write(json.dumps({"key": k, "teacher": t}) + "\n")
            cf_out.flush()
    out = []
    for r in rows:
        t = cache.get(norm_key(r["text"]))
        if t:
            r = {**r, "teacher": t}
        out.append(r)
    write_jsonl(a.output, out)
    labelled = sum(1 for r in out if "teacher" in r)
    print(f"{labelled}/{len(out)} examples carry teacher labels ({failed} failed this run)")


if __name__ == "__main__":
    main()

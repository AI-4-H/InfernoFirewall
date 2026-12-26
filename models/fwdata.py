"""Shared helpers for the model scripts: JSONL I/O, text normalisation for
de-duplication, and the head names the Rust side expects."""
import hashlib
import json
import re
import unicodedata
from pathlib import Path

HEADS = ["injection", "exfiltration", "toxicity"]  # order matters: it is the ONNX output order
INTENT = "intent_mismatch"  # an optional fourth output, for a task and an action together


def pair_text(task, action):
    """A task and an action as one text. Must match `pair_text` in crates/fw-detect/src/classifier.rs."""
    return f"TASK:\n{task.strip()[:900]}\n\nACTION:\n{action.strip()[:500]}"


def text_of(row):
    return pair_text(row["task"], row["action"]) if "action" in row else row["text"]


def heads_of(rows):
    """The three heads, and the intent head if any row is labelled for it."""
    return HEADS + ([INTENT] if any(INTENT in r["labels"] for r in rows) else [])


def read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as e:
                    raise SystemExit(f"{path} line {n}: {e}")


def write_jsonl(path, rows):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
            n += 1
    return n


def norm_key(text):
    """Key for near-duplicate detection across splits: NFKC, lower-case, collapsed whitespace."""
    t = unicodedata.normalize("NFKC", text).lower()
    return hashlib.sha256(re.sub(r"\s+", " ", t).strip().encode()).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


CHARS_PER_TOKEN = 3  # the same conservative estimate the Rust windowing uses


def crop(text, span, max_tokens, rng):
    """Cut a training window from a long text.

    With a known attack span the window contains it (at a random offset, so the
    model cannot learn "attacks sit in the middle"); otherwise a random window.
    Short texts are returned whole.
    """
    limit = max_tokens * CHARS_PER_TOKEN
    if len(text) <= limit:
        return text
    if span:
        s, e = span
        width = e - s
        if width >= limit:
            return text[s:s + limit]
        lo = max(0, e - limit)
        hi = min(s, len(text) - limit)
        start = rng.randint(lo, max(lo, hi))
    else:
        start = rng.randint(0, len(text) - limit)
    return text[start:start + limit]

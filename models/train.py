#!/usr/bin/env python3
"""Fine-tune the tier-1 encoder.

    python3 train.py --train data/built/train.teacher.jsonl --out runs/deberta-small \\
        --encoder microsoft/deberta-v3-small --epochs 3 --batch 16

* Three sigmoid heads (injection, exfiltration, toxicity), and a fourth
  (intent_mismatch) if the data has rows labelled for it (`pairs.py`). A row only
  teaches the heads it is labelled for.
* Targets: `teacher` probabilities when present (distillation), mixed with the
  hard labels by --teacher-weight; hard labels otherwise.
* Long examples are cropped to a window that contains the attack (when the
  dataset recorded its span), so the label is true for the window.
* FP16 autocast on CUDA (the RTX 2080 has no BF16); CPU works but is slow.
* The model is selected on the validation split. NEVER calibrate on it: the
  calibration set is a different file from different sources.

Writes runs/<name>/{model.pt, train_config.json, tokenizer files, metrics.json}.
"""
import argparse
import json
import math
import random
import time
from pathlib import Path

import torch
from torch import nn
from transformers import AutoTokenizer, get_linear_schedule_with_warmup

from fwdata import crop, heads_of, read_jsonl, text_of
from fwmodel import HeadedEncoder


def targets(row, teacher_weight, heads):
    hard = [1.0 if row["labels"].get(h) else 0.0 for h in heads]
    t = row.get("teacher")
    if not t:
        return hard
    return [teacher_weight * float(t.get(h, hard[i])) + (1 - teacher_weight) * hard[i] for i, h in enumerate(heads)]


class Batcher:
    def __init__(self, rows, tok, max_len, teacher_weight, seed, heads):
        self.rows, self.tok, self.max_len, self.tw = rows, tok, max_len, teacher_weight
        self.rng, self.heads = random.Random(seed), heads

    def batches(self, size, shuffle):
        idx = list(range(len(self.rows)))
        if shuffle:
            self.rng.shuffle(idx)
        for i in range(0, len(idx), size):
            chunk = [self.rows[j] for j in idx[i:i + size]]
            texts = [crop(text_of(r), r.get("span"), self.max_len, self.rng) for r in chunk]
            enc = self.tok(texts, truncation=True, max_length=self.max_len, padding=True, return_tensors="pt")
            y = torch.tensor([targets(r, self.tw, self.heads) for r in chunk], dtype=torch.float32)
            # 1 or 0, and -1 where the row is not labelled for the head.
            hard = torch.tensor([[int(r["labels"].get(h, -1)) for h in self.heads] for r in chunk])
            yield enc["input_ids"], enc["attention_mask"], y, hard


def auroc(scores, labels):
    try:
        from sklearn.metrics import roc_auc_score
    except ImportError:
        return None
    if len(set(labels)) < 2:
        return None
    return float(roc_auc_score(labels, scores))


@torch.no_grad()
def evaluate(model, batcher, device, batch):
    model.eval()
    heads = batcher.heads
    scores = [[] for _ in heads]
    labels = [[] for _ in heads]
    for ids, mask, _, hard in batcher.batches(batch, shuffle=False):
        p = torch.sigmoid(model(ids.to(device), mask.to(device))).float().cpu()
        for k in range(len(heads)):
            known = hard[:, k] >= 0
            scores[k] += p[known, k].tolist()
            labels[k] += hard[known, k].tolist()
    return {h: auroc(scores[k], labels[k]) for k, h in enumerate(heads)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True)
    ap.add_argument("--valid", help="validation JSONL (different sources from train; NOT the calibration set)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--encoder", default="microsoft/deberta-v3-small")
    ap.add_argument("--max-len", type=int, default=512)
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--accum", type=int, default=1)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--teacher-weight", type=float, default=0.7)
    ap.add_argument("--seed", type=int, default=13)
    ap.add_argument("--pos-weight", type=float, default=1.0, help="weight on positives; raise if attacks are rare")
    a = ap.parse_args()

    random.seed(a.seed)
    torch.manual_seed(a.seed)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    rows = list(read_jsonl(a.train))
    if a.valid:
        valid = list(read_jsonl(a.valid))
    else:
        rng = random.Random(a.seed)
        rng.shuffle(rows)
        cut = max(1, len(rows) // 20)
        valid, rows = rows[:cut], rows[cut:]
        print(f"no --valid given: holding out {cut} random training examples (not source-split; for monitoring only)")

    tok = AutoTokenizer.from_pretrained(a.encoder)
    heads = heads_of(rows)
    model = HeadedEncoder(a.encoder, heads=heads).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=a.lr, weight_decay=0.01)
    steps = math.ceil(len(rows) / (a.batch * a.accum)) * a.epochs
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * steps), steps)
    scaler = torch.amp.GradScaler("cuda", enabled=device == "cuda")
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.full((len(heads),), a.pos_weight, device=device), reduction="none")

    train_b = Batcher(rows, tok, a.max_len, a.teacher_weight, a.seed, heads)
    valid_b = Batcher(valid, tok, a.max_len, a.teacher_weight, a.seed, heads)
    best, history, t0 = -1.0, [], time.time()

    for epoch in range(a.epochs):
        model.train()
        total, n = 0.0, 0
        for step, (ids, mask, y, hard) in enumerate(train_b.batches(a.batch, shuffle=True), 1):
            with torch.autocast(device_type=device, dtype=torch.float16, enabled=device == "cuda"):
                logits = model(ids.to(device), mask.to(device))
            known = (hard >= 0).float().to(device)
            loss = (loss_fn(logits.float(), y.to(device)) * known).sum() / known.sum() / a.accum
            scaler.scale(loss).backward()
            if step % a.accum == 0:
                scaler.unscale_(opt)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(opt)
                scaler.update()
                opt.zero_grad(set_to_none=True)
                sched.step()
            total += loss.item() * a.accum
            n += 1
        metrics = evaluate(model, valid_b, device, a.batch)
        known = [v for v in metrics.values() if v is not None]
        score = sum(known) / len(known) if known else -total / max(n, 1)
        history.append({"epoch": epoch + 1, "train_loss": total / max(n, 1), "valid_auroc": metrics, "seconds": time.time() - t0})
        print(json.dumps(history[-1]))
        if score > best:
            best = score
            torch.save(model.state_dict(), out / "model.pt")
            tok.save_pretrained(out)
            (out / "train_config.json").write_text(json.dumps({**vars(a), "heads": heads, "device": device}, indent=2))
    (out / "metrics.json").write_text(json.dumps(history, indent=2))
    print(f"best mean valid AUROC {best:.4f}; checkpoint in {out}")


if __name__ == "__main__":
    main()

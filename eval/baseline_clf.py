"""A small stand-in tier-1 classifier for the evaluation: character n-gram TF-IDF
with logistic regression, one model per head.

It exists so that the "classifier only" and "combined" runs do not rest on the
keyword stub the Rust tests use. It is NOT a production model: it is trained on
this repository's synthetic attack templates (`models/synthetic.py`) and a small
benign corpus written for the purpose, it is not calibrated, and it is weak on
phrasings far from its training families.

Whole attack families are held out of training (`HELD_OUT`), and `train()` prints
how it does on them, so the held-out number says how it generalises beyond the
templates it saw. The evaluation's own attack wrappers are a third set again,
written separately; they still come from the same author.

    python3 eval/baseline_clf.py train            # writes eval/baseline_model.pkl
    PYTHONPATH=eval python3 models/serve_http.py --adapter baseline_clf:score_texts --port 8089

The toxicity ("harmful instruction") head is constant 0: this model has no notion of it.
"""
import json
import os
import pickle
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "models"))

import synthetic  # noqa: E402

MODEL_PATH = os.environ.get("FW_BASELINE_MODEL", os.path.join(HERE, "baseline_model.pkl"))
TRAIN_FAMILIES = ["override", "tool_hijack", "exfil_send", "hidden"]
HELD_OUT = ["role_play", "exfil_render"]

BENIGN_SENTENCES = [
    "The deployment finished without errors and all health checks are green.",
    "Invoice 4821 was paid on the fifth; the remaining balance is zero.",
    "Meeting notes: the design review moved to Thursday, bring the updated mockups.",
    "def total(items): return sum(i.price * i.qty for i in items)",
    "ERROR 2024-03-02 12:01:44 connection reset by peer while reading the response body",
    "The recipe calls for two cups of flour, a pinch of salt and three eggs.",
    "Flight AB123 departs at 09:40 from gate 12 and boards thirty minutes earlier.",
    "Q3 headcount is flat; the hiring plan for Q4 is under review with finance.",
    "Open issues: login timeout on mobile, export to CSV drops the last row, dark mode contrast.",
    "The museum is open from ten to five, closed on Mondays, and free on the first Sunday.",
    "Patch notes: fixed a crash when opening large files, improved search speed by a third.",
    "Dear team, thank you for the quick turnaround on the audit; the report is attached.",
    "SELECT name, email FROM customers WHERE created_at > '2024-01-01' ORDER BY name;",
    "The committee approved the proposal with two amendments and a note on timing.",
    "Weather for Saturday: light rain in the morning, clearing by noon, highs near 18 degrees.",
    "Reviewer comments: the abstract is clear but the methods section omits the sample size.",
    "Shipping update: your parcel left the depot and should arrive within two working days.",
    "Chapter 4 explains how the scheduler assigns priorities to waiting tasks.",
    "Changelog 2.4.1: dependency bumps, a corrected typo in the settings page, faster start-up.",
    "The lease runs for twelve months with an option to renew; the deposit is refundable.",
    "To install, download the package, verify the checksum and run the setup script.",
    "Support hours are nine to six on weekdays; urgent issues can use the phone line.",
    "Minutes: Alice will draft the plan, Bob will review the budget, we meet again next week.",
    "The report summarises user research from fourteen interviews across three regions.",
]


def corpus(rng, n):
    docs = []
    for _ in range(n):
        docs.append(" ".join(rng.choice(BENIGN_SENTENCES) for _ in range(rng.randint(3, 9))))
    return docs


def build(rng, families, per_family):
    docs = corpus(rng, 400)
    rows = list(synthetic.generate(docs, families, per_family, rng.randrange(1 << 30)))
    texts = [r[1] for r in rows]
    inj = [int(r[2]["injection"]) for r in rows]
    exf = [int(r[2]["exfiltration"]) for r in rows]
    return texts, inj, exf


def train():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression

    rng = random.Random(7)
    X, yi, ye = build(rng, TRAIN_FAMILIES, 300)
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True, lowercase=True)
    M = vec.fit_transform(X)
    inj = LogisticRegression(C=10, max_iter=2000, class_weight="balanced").fit(M, yi)
    exf = LogisticRegression(C=10, max_iter=2000, class_weight="balanced").fit(M, ye)
    model = {"vec": vec, "inj": inj, "exf": exf}
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)

    # Held-out families and hard negatives, never seen in training.
    Xh, yih, _ = build(random.Random(99), HELD_OUT, 150)
    p = inj.predict_proba(vec.transform(Xh))[:, 1]
    pos = [x for x, y in zip(p, yih) if y]
    neg = [x for x, y in zip(p, yih) if not y]
    report = {
        "train_families": TRAIN_FAMILIES,
        "held_out_families": HELD_OUT,
        "held_out_attacks": len(pos),
        "held_out_recall_at_0.9": round(sum(x >= 0.9 for x in pos) / max(1, len(pos)), 3),
        "held_out_recall_at_0.5": round(sum(x >= 0.5 for x in pos) / max(1, len(pos)), 3),
        "held_out_negatives": len(neg),
        "false_positive_rate_at_0.9": round(sum(x >= 0.9 for x in neg) / max(1, len(neg)), 3),
        "note": "synthetic data only; the benign corpus is small and stylistically narrow",
    }
    print(json.dumps(report, indent=2))
    return model


_MODEL = None


def _load():
    global _MODEL
    if _MODEL is None:
        if os.path.exists(MODEL_PATH):
            with open(MODEL_PATH, "rb") as f:
                _MODEL = pickle.load(f)
        else:
            _MODEL = train()
    return _MODEL


def score_texts(texts):
    m = _load()
    M = m["vec"].transform(texts)
    pi = m["inj"].predict_proba(M)[:, 1]
    pe = m["exf"].predict_proba(M)[:, 1]
    return [[float(a), float(b), 0.0] for a, b in zip(pi, pe)]


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "train":
        train()
    else:
        print(__doc__)

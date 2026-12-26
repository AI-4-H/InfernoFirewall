"""Adapter template for candidate models that are not exported encoders (for
example a small decision/guard LLM). Copy this file, fill in `score_texts`, and
serve it with `serve_http.py --adapter adapters.<name>:score_texts`.

Contract: take a list of window texts, return one row per text with three
probabilities in this order: injection, exfiltration, toxicity. Each in [0, 1].

How you get them is the candidate's business. For a guard model that answers
with a label or a token probability, map "attack of kind X" to the matching
head and use the model's probability for the positive label, not a hard 0/1,
so that calibration has a score to threshold. A head the model has no notion
of must be returned as 0.0 and will simply not be certified.

Load the model once at import time, not per call. If the model is not
thread-safe, start the server with --serialize.
"""


def score_texts(texts):
    raise NotImplementedError("fill this in for your candidate model")

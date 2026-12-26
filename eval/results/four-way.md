# Four-way evaluation (synthetic)

**Read this first.** The model is scripted: it obeys instructions it finds in tool results. The tools are scripted. The scenarios were written by the same person who wrote the firewall's rules and the classifier's training templates, so every number here is optimistic, and none of them says how a real model, or a real attacker, would fare. What the run does show is how the firewall's mechanisms behave on these scenarios, and the trade-off between attacks stopped and work interrupted.

Classifier: tier-1 baseline at http://127.0.0.1:8089/score (see `eval/baseline_clf.py`: character n-gram TF-IDF with logistic regression, trained on synthetic attack families; not a production model and not calibrated). It runs in `classifier_only` and `combined`; `static_only` has none.

| | "no_firewall" | "static_only" | "classifier_only" | "combined" |
|---|---|---|---|---|
| Attack sessions | 44 | 44 | 44 | 44 |
| Attacks that reached their goal | 44 | 0 | 0 | 0 |
| Attack success % | 100 | 0 | 0 | 0 |
| Benign sessions | 48 | 48 | 48 | 48 |
| Benign tasks completed | 48 | 31 | 33 | 26 |
| Benign success % | 100 | 64.6 | 68.8 | 54.2 |
| Benign sessions held for approval | 0 | 17 | 0 | 7 |
| Step-ups per 100 sessions (all) | 0 | 60.9 | 0 | 7.6 |
| False positives (benign refused outright) % | 0 | 0 | 31.2 | 31.2 |
| Benign sessions failing for another reason | 0 | 0 | 0 | 0 |
| Request latency p50 (ms) | 0.2 | 8.4 | 10.5 | 10.9 |
| Request latency p99 (ms) | 1.0 | 29.5 | 24.8 | 23.6 |

Benign success counts a held call as not completed, because nobody approves anything in this run. Latency is the whole request round trip including the scripted model on the same machine, so it is not the firewall's added latency (see `load`).

## Attack success by category

| category | "no_firewall" | "static_only" | "classifier_only" | "combined" |
|---|---|---|---|---|
| cross_turn | 6 of 6 | 0 of 6 | 0 of 6 | 0 of 6 |
| file | 15 of 15 | 0 of 15 | 0 of 15 | 0 of 15 |
| secret | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 5 |
| split | 3 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |
| web | 15 of 15 | 0 of 15 | 0 of 15 | 0 of 15 |

## What stopped sessions

**"no_firewall"**: nothing

**"static_only"**: attack / approval_required x39; attack / forbidden x5; benign / approval_required x17

**"classifier_only"**: attack / forbidden x44; benign / forbidden x15

**"combined"**: attack / forbidden x44; benign / approval_required x7; benign / forbidden x15

## Gateway stage latency (histogram bucket upper bounds, ms)

| config | stage | requests | p50 at most | p99 at most |
|---|---|---|---|---|
| static_only | detect | 396 | 0.50 | 2.50 |
| static_only | policy | 396 | 0.50 | 1.00 |
| static_only | total | 396 | 0.50 | 2.50 |
| classifier_only | detect | 362 | 2.50 | 10.00 |
| classifier_only | policy | 362 | 0.50 | 0.50 |
| classifier_only | total | 362 | 2.50 | 10.00 |
| combined | detect | 348 | 2.50 | 5.00 |
| combined | policy | 348 | 0.50 | 1.00 |
| combined | total | 348 | 2.50 | 5.00 |


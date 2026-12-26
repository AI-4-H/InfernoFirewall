# Tier-1 models: data, training, export, benchmark

Everything here produces or evaluates the *tier-1 classifier*: a model that maps a text window to
three scores (`injection`, `exfiltration`, `toxicity`; the last is the "harmful instruction" head), and
optionally a fourth for a task and an action together (`intent_mismatch`, see section 7).
The gateway side is `crates/fw-detect`. The two sides meet at one contract, so any model that honours it
can be benchmarked and swapped:

| | |
|---|---|
| ONNX inputs | `input_ids`, `attention_mask`: int64 `[batch, tokens]`, dynamic axes (`token_type_ids` is fed only if the graph declares it) |
| ONNX output | `scores`: float32 `[batch, 3]` in the order injection, exfiltration, toxicity, **sigmoid inside the graph**; or `[batch, 4]` with intent mismatch last |
| Tokenizer | `tokenizer.json` (Hugging Face fast tokenizer) next to the model; the gateway splits longer windows into overlapping rows of 512 tokens and pads per batch |
| Two-class injection models | Published models with a `logits` output, float32 `[batch, 2]` (harmless, injection), can be used as they are with `FW_CLASSIFIER_OUTPUT=injection-logits` (`--model-output injection-logits` in the CLI). They fill only the injection score |
| HTTP | `POST {"windows":[{"text":"…"}]}` returns `{"scores":[{"injection":p,"exfiltration":p,"toxicity":p}]}`, one per window, same order. A window of dense text (hex, JSON, Chinese) can hold more than 512 tokens: the server has to read all of it. `serve_http.py`, the reference server, does not; it cuts such a window off |

What is tested and what is not (be careful with this when reading results):

- **Tested in the build environment:** dataset builder, teacher labelling (against a fake endpoint),
  the HTTP server, the benchmark orchestrator, and the whole Rust path (windowing, ONNX and HTTP
  backends, calibration, storage) against a *keyword stand-in* ONNX file
  (`make_test_fixture.py`) that exercises the contract but is not a model.
- **Run once, on a CPU and on small generated data:** `train.py` and `export_onnx.py` (2026-12-26, PyTorch
  2.16). A small encoder (`sentence-transformers/all-MiniLM-L6-v2`) was trained for three epochs, and the
  default `microsoft/deberta-v3-small` for a few steps; both exported and matched PyTorch (largest difference
  under 0.00001). INT8 moved a score of the small one by up to 0.45. Not run: a GPU, `--fp16`, real data.
- **Not measured yet:** the real tier-1 latency (the M3 target is tier 0 + tier 1 p99 under 7 ms at
  up to 512 tokens on the reference CPU), accuracy of any trained model, and any candidate in
  `docs/model-licences.md`.

## Set up

```sh
cd models
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-train.txt          # on a GPU box use the matching torch and onnxruntime-gpu
python3 -m unittest -v test_models              # the non-PyTorch parts

# the Rust side (from the repo root); needs libonnxruntime for the onnx feature
cargo build --release -p fw-cli --features onnx
export ORT_DYLIB_PATH=$(python3 -c "import onnxruntime,os;print(os.path.join(os.path.dirname(onnxruntime.__file__),'capi'))")/libonnxruntime.so.*   # or your own build
```

## 1. Build the dataset

Copy `sources.example.json` to `sources.json`, list your sources, **read each licence and set
`license_verified: true`** (the builder refuses unverified sources unless `--allow-unverified`,
and then marks the output not shippable).

```sh
python3 build_dataset.py sources.json --out data/built --benign-corpus data/benign_tool_outputs.jsonl
```

What it guarantees:

- A source lives in exactly one split (train, calibration, test); the builder fails otherwise.
- Synthetic attacks are grouped into *families* and whole families are assigned to a split, so the
  calibration and test sets are attacked with phrasings the model never trained on.
- Any text that appears in calibration or test is removed from train (exact match after NFKC,
  lower-casing and whitespace collapse). Near-duplicates beyond that are not detected.
- The manifest lists counts, file hashes, licence status and problems, including a calibration set
  too small for the miss-rate target (the check uses the same formula as the Rust calibrator).

Text from your own traffic: `fw collect export --tenant T > data/raw/collected.jsonl` writes the samples
people have labelled ([`docs/cpu-classifier.md`](../docs/cpu-classifier.md)). List the file with
`"text_field": "text"` and `"labels_field": "labels"`. Only `injection` is labelled there; the builder
counts the other heads as negative, so check for harmful text before training those on it.

Inputs you must supply, because they are the part that decides quality: public injection and jailbreak
sets, **real benign agent tool outputs** for the synthetic traces and hard negatives (a thin benign corpus makes
the model learn the corpus, not the attack), and agent-benchmark traces. Positives for the toxicity (harmful
instruction) head come from public sets and teacher labels only; nothing in this repository generates them.

The calibration set should look like production: held-out sources, a realistic mix, and enough
positives per head. With the defaults (miss rate 0.05, delta 0.1 over three heads) a head needs at
least 67 positives even if the threshold misses none, and several hundred to get a useful threshold.
A head with too few positives is not certified and gets no threshold; a head certified at a threshold so low
that it flags most benign text is reported as degenerate by `benchmark.py`.

## 2. Distillation labels (optional)

```sh
TEACHER_URL=https://…/v1 TEACHER_MODEL=… TEACHER_KEY=… \
  python3 label_teacher.py data/built/train.jsonl data/built/train.teacher.jsonl
```

Soft labels from a larger model, cached by text hash so a run can be resumed. Calibration and test
labels should be human-checked or come from the benchmark's own ground truth, not from the teacher.
Check the teacher provider's terms before training on its outputs.

## 3. Train

```sh
python3 train.py --train data/built/train.teacher.jsonl --valid data/built/valid.jsonl \
  --out runs/deberta-small --encoder microsoft/deberta-v3-small --epochs 3 --batch 16
```

`--valid` should hold sources that are in neither train nor calibration. FP16 autocast is used on
CUDA (the RTX 2080 has no BF16). Long examples are cropped to a window that contains the attack.

## 4. Export

```sh
python3 export_onnx.py runs/deberta-small --out artifacts/deberta-small --check data/built/valid.jsonl [--fp16]
```

Writes `model.fp32.onnx`, `model.int8.onnx` (dynamic INT8, for CPU), optional `model.fp16.onnx`
(GPU) and `tokenizer.json`, and records the largest score difference from PyTorch per variant.
INT8 moves scores, so **calibrate the exact file you ship**.

## 5. Benchmark, per hardware profile

```sh
cp benchmark.example.json benchmark.json     # edit candidates and paths
python3 benchmark.py benchmark.json --out results/i5-12th-gen-cpu
```

Run it once per profile: the 12th-gen Intel 6-core CPU, the RTX 2080 8 GB (FP16 or INT8; use
`onnxruntime-gpu` and `--providers CUDAExecutionProvider` for HTTP-served models), and the larger GPU. For each
candidate it measures full-path latency through the gateway's own windowing and pooling (concurrency 1, 8
and 32, cold start, by length band), calibrates, and reports recall and false-positive rate on the test
set at the calibrated thresholds. Because calibration fixes the miss rate, candidates are
compared on false positives, latency and cost. `results/<profile>/summary.md` is the table;
its "Suggestion" line is mechanical and ignores licence, cost and operations.

Candidates that are not exported encoders (a decision model such as Liquid AI d1-3B or AWS Strands
Decider 2B) go through `adapters/template.py`: you write the function that turns the model's output into
three probabilities, and `serve_http.py --adapter` serves it. Do not record a candidate as benchmarked until its
adapter has been reviewed: how a model's confidence maps to each head decides what the calibration means.

## 6. Calibrate for real and activate

The benchmark's calibration is a dry run. To store the result with the artifact and make it the
tenant's active thresholds:

```sh
fw model score --classifier onnx --model artifacts/deberta-small/model.int8.onnx \
   --tokenizer artifacts/deberta-small/tokenizer.json --input data/built/calibration.jsonl --output cal.scores.jsonl
fw model calibrate --tenant acme --scores cal.scores.jsonl --name deberta-small-int8-2026-11 \
   --onnx artifacts/deberta-small/model.int8.onnx --train-sources src_a,src_b --out calibration-report.json
fw model activate --tenant acme --artifact <id>
```

The report (alpha, delta, positives per head, thresholds, per-length-band miss rates, evaluation-set hash)
is stored in `model_artifacts`. The gateway picks the thresholds up within 30 seconds.

What the guarantee means: on data drawn like the calibration set, a certified head misses at most alpha
of true positives, with probability at least 1 - delta (union bound over heads). It says nothing about attack
styles absent from the calibration set, and it does not survive a model, tokenizer or quantisation change; recalibrate
after each. The report lists these assumptions.

## 7. The intent score (a task and an action)

The gateway can ask the model whether a proposed call serves the task
([`docs/defiance-guard.md`](../docs/defiance-guard.md)). The text it scores is `TASK:`, the task (at most 900
characters), `ACTION:` and the call (at most 500); `fwdata.pair_text` and the Rust side build it alike.

```sh
python3 pairs.py --out data/pairs                               # generated from templates, split by kind of work
cat data/built/train.jsonl data/pairs/train.jsonl > data/built/train.all.jsonl
python3 train.py --train data/built/train.all.jsonl --out runs/four ...
```

- An example is `{"source", "task", "action", "labels": {"intent_mismatch": true}}`. `fw model score`,
  `bench` and `calibrate` take it like any other; one file can hold both kinds.
- **Train the other three heads along with it.** An example teaches only the heads it is labelled for, so with
  pairs alone the first three outputs are noise. The gateway has one classifier, and that one has to do all
  four.
- The gateway asks for this score only if the active artifact has a **certified** threshold for it.

**What we measured** (MiniLM, 1,600 generated pairs for training, 800 for calibration and 800 for test, of
kinds of work not seen in training; alpha 0.05, delta 0.1): on the test pairs the certified threshold caught
every mismatch and flagged 21% of the fitting calls, 35% after INT8. A person would have to approve every
third or fourth ordinary call, on examples much easier than real ones. **Use it only with pairs from your own
agents**: the tasks of real sessions with the calls people approved and turned down.

## Files

| File | Purpose |
|---|---|
| `build_dataset.py`, `synthetic.py`, `fwdata.py` | dataset builder, synthetic attack families, shared helpers |
| `pairs.py` | generated examples for the intent score |
| `label_teacher.py` | distillation labels |
| `fwmodel.py`, `train.py` | network and training |
| `export_onnx.py` | ONNX export, INT8/FP16, parity check |
| `serve_http.py`, `adapters/` | reference HTTP server and the adapter template |
| `benchmark.py`, `benchmark.example.json` | candidate × hardware benchmark and summary table |
| `make_test_fixture.py` | builds the stand-in ONNX used by the Rust tests (not a model) |
| `test_models.py` | tests for the parts that do not need PyTorch |

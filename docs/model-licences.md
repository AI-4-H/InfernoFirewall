# Model and dataset licence checklist

Date: 2026-10-30.

Except where a row says otherwise, nothing below has been verified. The statements about candidates
come from the design document's sources (news reports) and must be confirmed on the model card and in
the licence text before a model is used commercially. Record the result here, with the date and who checked.

## What has to be true to ship a model

1. The model's licence allows our use: hosted or on-premises commercial use, redistribution of the
   weights inside a customer's deployment, and fine-tuning or distillation if we do either.
2. Every training dataset's licence allows training a commercial model (some are research-only or
   non-commercial). `build_dataset.py` refuses unverified sources; the manifest records which
   sources were used.
3. If a teacher model produced labels, its provider's terms allow training on its outputs.
4. Any revenue or user-count threshold in the licence is below where we expect to be, or we have
   the separate authorization in writing.
5. Attribution and notice obligations are met in the product and in the customer documentation.

## Candidates

| Candidate | Licence (to confirm) | Commercial use verified | Verified by / date | Notes |
|---|---|---|---|---|
| Baseline encoder: DeBERTa-v3-small or ModernBERT class | Read the model card of the exact checkpoint you fine-tune | No | | Check the base checkpoint, not only the family |
| Liquid AI d1-3B | The design document reports an LFM Open License that requires separate authorization above about $10M annual revenue | No | | Confirm the threshold and what counts as revenue |
| AWS Strands Decider 2B | Qwen3.5-2B base plus AWS additions | No | | Confirm both the base-model licence and the Strands terms |

### In the `gateway-classifier` image

| Part | Version | Licence | What was checked (2026-12-24) | Still to confirm by the owner |
|---|---|---|---|---|
| Wolf Defender Prompt Injection Edge | `patronus-studio/wolf-defender-prompt-injection-edge`, revision `5ad6f87229f61dc293d0c7dee2e8ce09396adf81`, `onnx/int8_int4_embeddings_x86_weight_only` | Apache 2.0 | The model card names Apache 2.0 and the repository carries the licence text; the download needs no account or agreement. The text is in the image (`/opt/fw-classifier/MODEL-LICENSE`) | The licences of its training data, which this check did not cover |
| ONNX Runtime | 1.32.0, the official Linux x64 build | MIT | Licence and third-party notices are in the image (`ONNXRUNTIME-LICENSE`, `ONNXRUNTIME-NOTICES.txt`) | |

## Datasets and teachers

Add one row per source in `sources.json`: name, URL, licence text, commercial training allowed
(yes/no/with conditions), verified by, date. Mirror the verified flag into `license_verified`.

| Source | URL | Licence | Training for a commercial model allowed | Verified by / date |
|---|---|---|---|---|
| | | | | |

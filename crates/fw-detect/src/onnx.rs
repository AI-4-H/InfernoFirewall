//! ONNX encoder backend (feature `onnx`).
//!
//! Model contract (what `models/export_onnx.py` produces):
//! - inputs: `input_ids` and `attention_mask`, int64 `[batch, tokens]`
//!   (`token_type_ids` is fed zeros if the graph declares it);
//! - output `scores`: float32 `[batch, 3]`, probabilities in the order
//!   `injection`, `exfiltration`, `toxicity` (the sigmoid is part of the graph),
//!   or `[batch, 4]` with `intent_mismatch` last;
//! - a `tokenizer.json` next to the model.
//!
//! A published two-class prompt-injection model can be used as it is, with its
//! own file and hash: [`ModelOutput::InjectionLogits`] reads float32 `logits`
//! `[batch, 2]` (harmless, injection) and leaves the other two heads at zero.
//!
//! Nothing is cut off silently. Windows are sized by an estimate, and text
//! without spaces, code, hex and some languages need more tokens than it says;
//! what does not fit the model's context becomes further rows that count
//! towards the same window.
//!
//! `libonnxruntime` is loaded at run time: set `ORT_DYLIB_PATH` to the shared
//! library. Inference runs on a blocking thread so the async runtime is never
//! stalled, a few rows at a time: callers take turns between batches, so a long
//! document does not hold up a short message, and a caller that gives up
//! (a timeout) leaves at most one batch of work behind.

use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use ndarray::Array2;
use ort::environment::Environment;
use ort::session::Session;
use ort::value::Tensor;
use tokenizers::Tokenizer;
use tokio::sync::Semaphore;

use crate::classifier::{pool, Classifier, ClassifierError, HeadScores, ModelOutput, Window};

/// Rows scored in one run of the model.
const BATCH: usize = 4;

/// Tokens repeated between consecutive rows of one window that did not fit.
const ROW_OVERLAP: usize = 64;

struct Inner {
    session: Mutex<Session>,
    tokenizer: Tokenizer,
    /// What the model expects around every row (`[CLS]` ... `[SEP]`).
    prefix: Vec<i64>,
    suffix: Vec<i64>,
    /// Text tokens per row.
    room: usize,
    wants_token_types: bool,
    output: ModelOutput,
}

/// One row for the model: the window it belongs to and its token IDs.
struct Row {
    window: usize,
    ids: Vec<i64>,
}

pub struct OnnxClassifier {
    name: String,
    inner: Arc<Inner>,
    /// First come, first served, one batch at a time.
    turn: Arc<Semaphore>,
}

fn unavailable<E: std::fmt::Display>(e: E) -> ClassifierError {
    ClassifierError::Unavailable(e.to_string())
}

/// ONNX Runtime allows one environment per process; every classifier shares it.
fn environment() -> Result<&'static Environment, ClassifierError> {
    static ENV: OnceLock<Result<Environment, String>> = OnceLock::new();
    ENV.get_or_init(|| {
        let lib = std::env::var("ORT_DYLIB_PATH").unwrap_or_else(|_| "libonnxruntime.so".into());
        ort::init_from(&lib)
            .map_err(|e| {
                format!("cannot load ONNX Runtime from `{lib}` (set ORT_DYLIB_PATH): {e}")
            })?
            .with_name("fw-detect")
            .with_telemetry(false)
            .build()
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| ClassifierError::Unavailable(e.clone()))
}

/// Kept here so callers through the ONNX module still resolve; the check itself
/// lives in `hash` so it runs without the `onnx` feature.
pub use crate::hash::check_sha256;

impl OnnxClassifier {
    /// `model` is the `.onnx` file; `tokenizer` the matching `tokenizer.json`.
    /// `expected_sha256`, when given, is the hash recorded when the model was
    /// approved: a file swapped on disk changes what scores and nothing
    /// downstream would notice, so the hash is verified before the load.
    pub fn load(
        name: impl Into<String>,
        model: &Path,
        tokenizer: &Path,
        max_tokens: usize,
        threads: usize,
        expected_sha256: Option<&str>,
        output: ModelOutput,
    ) -> Result<Self, ClassifierError> {
        if let Some(expected) = expected_sha256 {
            check_sha256(model, expected)?;
        }
        let mut tok =
            Tokenizer::from_file(tokenizer).map_err(|e| unavailable(format!("tokenizer: {e}")))?;
        // Text is cut into rows, and rows are padded, here: the library's own
        // truncation drops what does not fit.
        tok.with_truncation(None)
            .map_err(|e| unavailable(format!("tokenizer: {e}")))?;
        tok.with_padding(None);
        let (prefix, suffix) = frame(&tok)?;
        let room = max_tokens
            .checked_sub(prefix.len() + suffix.len())
            .filter(|r| *r > ROW_OVERLAP)
            .ok_or_else(|| unavailable("the model's context is too short"))?;
        let session = Session::builder(environment()?)
            .map_err(unavailable)?
            .with_intra_threads(threads.max(1))
            .map_err(unavailable)?
            .commit_from_file(model)
            .map_err(unavailable)?;
        let wants_token_types = session
            .inputs()
            .iter()
            .any(|i| i.name() == "token_type_ids");
        Ok(Self {
            name: name.into(),
            inner: Arc::new(Inner {
                session: Mutex::new(session),
                tokenizer: tok,
                prefix,
                suffix,
                room,
                wants_token_types,
                output,
            }),
            turn: Arc::new(Semaphore::new(1)),
        })
    }
}

/// The special tokens the tokenizer puts before and after a text.
fn frame(tok: &Tokenizer) -> Result<(Vec<i64>, Vec<i64>), ClassifierError> {
    let probe = tok
        .encode("a", true)
        .map_err(|e| unavailable(format!("tokenizer: {e}")))?;
    let special = probe.get_special_tokens_mask();
    let ids: Vec<i64> = probe.get_ids().iter().map(|i| i64::from(*i)).collect();
    let before = special.iter().take_while(|m| **m == 1).count();
    let after = special[before..]
        .iter()
        .rev()
        .take_while(|m| **m == 1)
        .count();
    Ok((ids[..before].to_vec(), ids[ids.len() - after..].to_vec()))
}

impl Inner {
    /// Token IDs of every window. A window that does not fit the model's
    /// context gives several rows.
    fn rows(&self, texts: Vec<String>) -> Result<Vec<Row>, ClassifierError> {
        let enc = self
            .tokenizer
            .encode_batch(texts, false)
            .map_err(|e| ClassifierError::BadResponse(format!("tokenize: {e}")))?;
        let mut rows = Vec::with_capacity(enc.len());
        for (window, e) in enc.iter().enumerate() {
            let ids = e.get_ids();
            let mut at = 0;
            loop {
                let end = (at + self.room).min(ids.len());
                let text = ids[at..end].iter().map(|i| i64::from(*i));
                rows.push(Row {
                    window,
                    ids: (self.prefix.iter().copied())
                        .chain(text)
                        .chain(self.suffix.iter().copied())
                        .collect(),
                });
                if end == ids.len() {
                    break;
                }
                at = end - ROW_OVERLAP;
            }
        }
        // Rows of similar length together, so little of a batch is padding.
        rows.sort_by_key(|r| std::cmp::Reverse(r.ids.len()));
        Ok(rows)
    }

    /// Score one batch: `(window, scores)` per row.
    fn run(&self, rows: &[Row]) -> Result<Vec<(usize, HeadScores)>, ClassifierError> {
        let batch = rows.len();
        let len = rows.iter().map(|r| r.ids.len()).max().unwrap_or(0);
        let mut ids = Array2::<i64>::zeros((batch, len));
        let mut mask = Array2::<i64>::zeros((batch, len));
        for (i, r) in rows.iter().enumerate() {
            for (j, id) in r.ids.iter().enumerate() {
                ids[[i, j]] = *id;
                mask[[i, j]] = 1;
            }
        }
        let mut session = self
            .session
            .lock()
            .map_err(|_| unavailable("session lock poisoned"))?;
        let ids_t = Tensor::from_array(ids).map_err(unavailable)?;
        let mask_t = Tensor::from_array(mask).map_err(unavailable)?;
        let outputs = if self.wants_token_types {
            let types =
                Tensor::from_array(Array2::<i64>::zeros((batch, len))).map_err(unavailable)?;
            session.run(ort::inputs![
                "input_ids" => ids_t,
                "attention_mask" => mask_t,
                "token_type_ids" => types,
            ])
        } else {
            session.run(ort::inputs!["input_ids" => ids_t, "attention_mask" => mask_t])
        }
        .map_err(unavailable)?;
        let (name, columns): (_, &[usize]) = match self.output {
            ModelOutput::Heads => ("scores", &[3, 4]),
            ModelOutput::InjectionLogits => ("logits", &[2]),
        };
        let out = outputs
            .get(name)
            .ok_or_else(|| ClassifierError::BadResponse(format!("the model has no `{name}`")))?
            .try_extract_array::<f32>()
            .map_err(|e| ClassifierError::BadResponse(e.to_string()))?;
        if out.ndim() != 2 || out.shape()[0] != batch || !columns.contains(&out.shape()[1]) {
            return Err(ClassifierError::BadResponse(format!(
                "expected {name} of shape [{batch}, one of {columns:?}], got {:?}",
                out.shape()
            )));
        }
        Ok(rows
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let at = |j: usize| f64::from(out[[i, j]]);
                let s = match self.output {
                    ModelOutput::Heads => HeadScores {
                        injection: at(0),
                        exfiltration: at(1),
                        toxicity: at(2),
                        intent_mismatch: (out.shape()[1] == 4).then(|| at(3)),
                    },
                    // Softmax over two classes. Not finite in, not finite out:
                    // `pool` reads that as the worst score.
                    ModelOutput::InjectionLogits => HeadScores {
                        injection: 1.0 / (1.0 + (at(0) - at(1)).exp()),
                        ..HeadScores::default()
                    },
                };
                (r.window, s)
            })
            .collect())
    }
}

#[async_trait]
impl Classifier for OnnxClassifier {
    fn name(&self) -> &str {
        &self.name
    }

    fn output(&self) -> ModelOutput {
        self.inner.output
    }

    async fn score(&self, windows: &[Window]) -> Result<Vec<HeadScores>, ClassifierError> {
        if windows.is_empty() {
            return Ok(vec![]);
        }
        let failed = |e| unavailable(format!("inference task failed: {e}"));
        let texts: Vec<String> = windows.iter().map(|w| w.text.clone()).collect();
        let inner = self.inner.clone();
        let mut rows = tokio::task::spawn_blocking(move || inner.rows(texts))
            .await
            .map_err(failed)??;
        let mut per: Vec<Vec<HeadScores>> = vec![Vec::new(); windows.len()];
        while !rows.is_empty() {
            let rest = rows.split_off(BATCH.min(rows.len()));
            let batch = std::mem::replace(&mut rows, rest);
            // Dropping this future (a timeout) stops here, before the next batch.
            let turn = self
                .turn
                .clone()
                .acquire_owned()
                .await
                .map_err(unavailable)?;
            let inner = self.inner.clone();
            let scored = tokio::task::spawn_blocking(move || {
                let _turn = turn;
                inner.run(&batch)
            })
            .await
            .map_err(failed)??;
            for (w, s) in scored {
                per[w].push(s);
            }
        }
        Ok(per.iter().map(|s| pool(s)).collect())
    }
}

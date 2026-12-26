//! `fw detect ...` and `fw model ...`: pattern overrides, offline scans, and the
//! calibration workflow that turns benchmark scores into certified thresholds.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_detect::calibration::{calibrate, parse_jsonl, Params};
use fw_detect::classifier::{
    length_band, pair_text, score_pair, score_text, Classifier, HeadScores, HttpClassifier,
    MockClassifier, WindowConfig,
};
use fw_detect::detector::TENANT_TIMEOUT_MS;
use fw_detect::patterns::{PatternConfig, PatternSet};
use fw_store::{detect, PgPool};

use crate::filters_cmds::FiltersCommand;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Subcommand)]
pub enum DetectCommand {
    /// Scan text with the pattern rules. Prints rule, label and span for each
    /// finding, never the matched text.
    Scan {
        /// File to scan; reads standard input when omitted.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Use this tenant's stored pattern overrides.
        #[arg(long)]
        tenant: Option<String>,
        /// Use overrides from a JSON file instead (`{"disable":[],"extra":[],"allow":[]}`).
        #[arg(long, conflicts_with = "tenant")]
        patterns: Option<PathBuf>,
    },
    /// Show the built-in rule IDs.
    Rules,
    /// Show a tenant's pattern overrides.
    PatternsShow {
        #[arg(long)]
        tenant: String,
    },
    /// Replace a tenant's pattern overrides from a JSON file. Invalid rules are refused.
    PatternsSet {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "cli")]
        by: String,
    },
    /// Show how long the gateway may take to score one text for a tenant.
    TimeoutShow {
        #[arg(long)]
        tenant: String,
    },
    /// Set how long the gateway may take to score one text for a tenant. The
    /// decision deadline is extended when the limit needs it.
    #[command(group(clap::ArgGroup::new("limit").required(true)))]
    TimeoutSet {
        #[arg(long)]
        tenant: String,
        /// Milliseconds, 100 to 60000.
        #[arg(long, group = "limit", value_parser = clap::value_parser!(u32).range(
            i64::from(*TENANT_TIMEOUT_MS.start())..=i64::from(*TENANT_TIMEOUT_MS.end())))]
        ms: Option<u32>,
        /// Go back to the gateway's own FW_CLASSIFIER_TIMEOUT_MS.
        #[arg(long, group = "limit")]
        default: bool,
        #[arg(long, default_value = "cli")]
        by: String,
    },
}

#[derive(Subcommand)]
pub enum ModelCommand {
    /// Calibrate a model's scores on a held-out evaluation set (JSONL of
    /// `{source, labels, scores, tokens}`) and store the report with the model.
    Calibrate {
        /// Tenant to store the artifact for (not needed with --dry-run).
        #[arg(long, required_unless_present = "dry_run")]
        tenant: Option<String>,
        /// Evaluation scores, produced by `models/benchmark.py`.
        #[arg(long)]
        scores: PathBuf,
        /// Name of the model artifact, e.g. `deberta-small-int8-2026-11`.
        #[arg(long)]
        name: String,
        /// `onnx` or `http`.
        #[arg(long, default_value = "onnx", value_parser = ["onnx", "http"])]
        backend: String,
        /// The ONNX file whose scores these are; its SHA-256 is recorded.
        #[arg(long)]
        onnx: Option<PathBuf>,
        /// Target miss rate on attacks.
        #[arg(long, default_value_t = 0.05)]
        alpha: f64,
        /// Probability the guarantee fails (split across the heads).
        #[arg(long, default_value_t = 0.1)]
        delta: f64,
        /// Data sources the model was trained on (the calibration set must not share them).
        #[arg(long, value_delimiter = ',')]
        train_sources: Vec<String>,
        /// Also write the full report here.
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "cli")]
        by: String,
        /// Print the report and stop; store nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Score a labelled JSONL file (`{source, text, labels}`, or for the intent
    /// head `{source, task, action, labels}`) through the production windowing
    /// and pooling, writing calibration input (`{source, labels, scores, tokens}`).
    Score {
        #[command(flatten)]
        backend: BackendArgs,
        /// Input examples.
        #[arg(long)]
        input: PathBuf,
        /// Output scores file.
        #[arg(long)]
        output: PathBuf,
    },
    /// Measure end-to-end scoring latency at several concurrency levels, plus
    /// cold start. Prints JSON.
    Bench {
        #[command(flatten)]
        backend: BackendArgs,
        /// JSONL with a `text` field per line; the requests cycle through it.
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_delimiter = ',', default_value = "1,8,32")]
        concurrency: Vec<usize>,
        /// Requests per concurrency level (after warm-up).
        #[arg(long, default_value_t = 300)]
        requests: usize,
        #[arg(long, default_value_t = 30)]
        warmup: usize,
        /// Label stored in the output (candidate and hardware profile).
        #[arg(long, default_value = "")]
        label: String,
    },
    /// List stored model artifacts.
    List {
        #[arg(long)]
        tenant: String,
    },
    /// Make a stored artifact's thresholds the active ones.
    Activate {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        artifact: Uuid,
        #[arg(long, default_value = "cli")]
        by: String,
    },
    /// What the models behind the gateway habitually propose: tools, hosts, and
    /// the shape of their calls. Something new from a model whose habits are
    /// known is recorded as `model_drift`.
    Habits {
        #[arg(long)]
        tenant: String,
        /// Only this model.
        #[arg(long)]
        model: Option<String>,
        /// How many of each to list, the latest first.
        #[arg(long, default_value_t = 10)]
        latest: i64,
    },
    /// Learn a model's habits again, for example after a planned change of it.
    HabitsForget {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        model: String,
    },
}

/// Which tier-1 backend to run, shared by `score` and `bench`.
#[derive(clap::Args, Clone)]
pub struct BackendArgs {
    #[arg(long, value_parser = ["http", "onnx", "mock"])]
    classifier: String,
    /// `http`: endpoint implementing the classifier contract.
    #[arg(long)]
    url: Option<String>,
    /// `onnx`: model file.
    #[arg(long)]
    model: Option<PathBuf>,
    /// `onnx`: tokenizer.json.
    #[arg(long)]
    tokenizer: Option<PathBuf>,
    /// `onnx`: expected sha256 of the model file; verified before the load.
    #[arg(long)]
    sha256: Option<String>,
    #[arg(long, default_value_t = 2)]
    threads: usize,
    /// How to read an ONNX model: `scores` (one per head) or
    /// `injection-logits` (a published two-class injection model).
    #[arg(long = "model-output", default_value = "scores")]
    model_output: fw_detect::classifier::ModelOutput,
    #[arg(long, default_value_t = 5000)]
    timeout_ms: u64,
}

fn build_backend(a: &BackendArgs) -> Result<Arc<dyn Classifier>> {
    match a.classifier.as_str() {
        "mock" => Ok(Arc::new(MockClassifier::new())),
        "http" => {
            let url = a
                .url
                .clone()
                .context("--url is required for --classifier http")?;
            let c = HttpClassifier::new("http", url, Duration::from_millis(a.timeout_ms))
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(Arc::new(c))
        }
        #[cfg(feature = "onnx")]
        "onnx" => {
            let model = a
                .model
                .clone()
                .context("--model is required for --classifier onnx")?;
            let tok = a
                .tokenizer
                .clone()
                .context("--tokenizer is required for --classifier onnx")?;
            let c = fw_detect::onnx::OnnxClassifier::load(
                "onnx",
                &model,
                &tok,
                512,
                a.threads,
                a.sha256.as_deref(),
                a.model_output,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(Arc::new(c))
        }
        #[cfg(not(feature = "onnx"))]
        "onnx" => bail!(
            "this fw was built without the `onnx` feature (cargo build -p fw-cli --features onnx)"
        ),
        other => bail!("unknown classifier {other:?}"),
    }
}

/// A text for the heads that judge one by itself, or an action with its task.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Scored {
    Text { text: String },
    Pair { task: String, action: String },
}

#[derive(serde::Deserialize)]
struct ScoreInput {
    #[serde(default = "unknown_source")]
    source: String,
    #[serde(flatten)]
    what: Scored,
    #[serde(default)]
    labels: BTreeMap<String, bool>,
}

fn unknown_source() -> String {
    "unknown".into()
}

fn read_jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| {
            serde_json::from_str(l).with_context(|| format!("{} line {}", path.display(), i + 1))
        })
        .collect()
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64) * p).ceil() as usize;
    sorted[idx.clamp(1, sorted.len()) - 1]
}

fn summarize(mut ms: Vec<f64>) -> serde_json::Value {
    ms.sort_by(|a, b| a.total_cmp(b));
    serde_json::json!({
        "n": ms.len(),
        "p50_ms": percentile(&ms, 0.50),
        "p95_ms": percentile(&ms, 0.95),
        "p99_ms": percentile(&ms, 0.99),
        "max_ms": ms.last().copied().unwrap_or(0.0),
    })
}

pub enum Kind<'a> {
    Detect(&'a DetectCommand),
    Model(&'a ModelCommand),
    Filters(&'a FiltersCommand),
    Other,
}

/// Commands that never touch the database.
pub fn is_offline(k: &Kind<'_>) -> bool {
    match k {
        Kind::Detect(DetectCommand::Rules) => true,
        Kind::Detect(DetectCommand::Scan { tenant, .. }) => tenant.is_none(),
        Kind::Model(ModelCommand::Score { .. } | ModelCommand::Bench { .. }) => true,
        Kind::Model(ModelCommand::Calibrate { dry_run, .. }) => *dry_run,
        Kind::Filters(FiltersCommand::Test { .. }) => true,
        _ => false,
    }
}

pub fn db(pool: Option<&PgPool>) -> Result<&PgPool> {
    pool.context("this command needs DATABASE_URL (or --database-url)")
}

pub async fn tenant_id(pool: &PgPool, name: &str) -> Result<Uuid> {
    let t: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    t.with_context(|| format!("no tenant named {name:?}"))
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn limit(ms: Option<u32>) -> String {
    ms.map_or(
        "the gateway's default (FW_CLASSIFIER_TIMEOUT_MS)".into(),
        |ms| format!("{ms} ms"),
    )
}

pub async fn detect_cmd(pool: Option<&PgPool>, cmd: DetectCommand) -> Result<()> {
    match cmd {
        DetectCommand::Rules => {
            for id in fw_detect::patterns::builtin_ids() {
                println!("{id}");
            }
        }
        DetectCommand::Scan {
            file,
            tenant,
            patterns,
        } => {
            let cfg = match (tenant, patterns) {
                (Some(t), _) => {
                    let pool = db(pool)?;
                    detect::load_patterns(pool, tenant_id(pool, &t).await?)
                        .await?
                        .0
                }
                (None, Some(p)) => serde_json::from_str::<PatternConfig>(
                    &std::fs::read_to_string(&p)
                        .with_context(|| format!("reading {}", p.display()))?,
                )
                .context("pattern overrides")?,
                (None, None) => PatternConfig::default(),
            };
            let set = PatternSet::from_config(&cfg).context("compiling the pattern rules")?;
            let text = match file {
                Some(f) => std::fs::read_to_string(&f)
                    .with_context(|| format!("reading {}", f.display()))?,
                None => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s)?;
                    s
                }
            };
            let findings = set.scan(&text);
            for f in &findings {
                println!(
                    "{:<12} {:<28} bytes {}..{} view={:?} weight={}",
                    format!("{:?}", f.category).to_lowercase(),
                    f.rule,
                    f.start,
                    f.end,
                    f.view,
                    f.weight
                );
            }
            println!(
                "{} finding(s) from {} rule(s)",
                findings.len(),
                set.rule_count()
            );
            if !findings.is_empty() {
                std::process::exit(2);
            }
        }
        DetectCommand::PatternsShow { tenant } => {
            let pool = db(pool)?;
            let cfg = detect::load_patterns(pool, tenant_id(pool, &tenant).await?)
                .await?
                .0;
            println!("{}", serde_json::to_string_pretty(&cfg)?);
        }
        DetectCommand::PatternsSet { tenant, file, by } => {
            let cfg: PatternConfig = serde_json::from_str(
                &std::fs::read_to_string(&file)
                    .with_context(|| format!("reading {}", file.display()))?,
            )
            .context("pattern overrides")?;
            let pool = db(pool)?;
            detect::save_patterns(pool, tenant_id(pool, &tenant).await?, &cfg, &by).await?;
            println!(
                "saved: {} disabled, {} extra, {} allow; effective within the gateway's settings cache TTL (30 s)",
                cfg.disable.len(),
                cfg.extra.len(),
                cfg.allow.len()
            );
        }
        DetectCommand::TimeoutShow { tenant } => {
            let pool = db(pool)?;
            let ms = detect::classifier_timeout(pool, tenant_id(pool, &tenant).await?).await?;
            println!("classifier time limit: {}", limit(ms));
        }
        DetectCommand::TimeoutSet { tenant, ms, by, .. } => {
            let pool = db(pool)?;
            let t = tenant_id(pool, &tenant).await?;
            let before = detect::classifier_timeout(pool, t).await?;
            detect::save_classifier_timeout(pool, t, ms, &by).await?;
            println!(
                "classifier time limit: {} (was {}); effective within the gateway's settings cache TTL (30 s)",
                limit(ms),
                limit(before)
            );
        }
    }
    Ok(())
}

pub async fn model_cmd(pool: Option<&PgPool>, cmd: ModelCommand) -> Result<()> {
    match cmd {
        ModelCommand::Calibrate {
            tenant,
            scores,
            name,
            backend,
            onnx,
            alpha,
            delta,
            train_sources,
            out,
            by,
            dry_run,
        } => {
            let text = std::fs::read_to_string(&scores)
                .with_context(|| format!("reading {}", scores.display()))?;
            let examples = parse_jsonl(&text).map_err(anyhow::Error::msg)?;
            let train: BTreeSet<String> = train_sources.into_iter().collect();
            let report = calibrate(&examples, Params { alpha, delta }, &train)?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(o) = &out {
                std::fs::write(o, &json).with_context(|| format!("writing {}", o.display()))?;
            }
            println!("{json}");
            let certified: Vec<&String> = report
                .heads
                .iter()
                .filter(|(_, h)| h.certified)
                .map(|(k, _)| k)
                .collect();
            eprintln!(
                "\n{} of {} heads certified at alpha={alpha}, delta={delta}: {:?}",
                certified.len(),
                report.heads.len(),
                certified
            );
            if dry_run {
                return Ok(());
            }
            if certified.is_empty() {
                bail!("no head could be certified, so nothing was stored (add attack examples or relax alpha/delta)");
            }
            let sha = match onnx {
                Some(p) => sha256_file(&p)?,
                None if backend == "onnx" => {
                    bail!("--onnx is required for the onnx backend (its hash is recorded)")
                }
                None => String::new(),
            };
            let pool = db(pool)?;
            let tenant = tenant.context("--tenant is required to store an artifact")?;
            let t = tenant_id(pool, &tenant).await?;
            let id = detect::save_artifact(pool, t, &name, &backend, &sha, &report, &by).await?;
            println!("stored artifact {id}; activate it with `fw model activate --tenant {tenant} --artifact {id}`");
        }
        ModelCommand::Score {
            backend,
            input,
            output,
        } => {
            let clf = build_backend(&backend)?;
            let rows: Vec<ScoreInput> = read_jsonl(&input)?;
            let mut out = String::new();
            let mut failed = 0usize;
            for r in &rows {
                let scored = match &r.what {
                    Scored::Text { text } => score_text(&clf, text, WindowConfig::default())
                        .await
                        .map(|s| {
                            serde_json::json!({
                                "source": r.source,
                                "labels": r.labels,
                                "scores": {
                                    "injection": s.scores.injection,
                                    "exfiltration": s.scores.exfiltration,
                                    "toxicity": s.scores.toxicity,
                                },
                                "tokens": s.tokens,
                                "windows_skipped": s.windows_skipped,
                            })
                        }),
                    Scored::Pair { task, action } => {
                        score_pair(&clf, task, action).await.map(|p| {
                            serde_json::json!({
                                "source": r.source,
                                "labels": r.labels,
                                "scores": { HeadScores::INTENT: p },
                            })
                        })
                    }
                };
                match scored {
                    Ok(line) => {
                        out.push_str(&line.to_string());
                        out.push('\n');
                    }
                    Err(e) => {
                        failed += 1;
                        eprintln!("{}: {e}", r.source);
                    }
                }
            }
            std::fs::write(&output, out)
                .with_context(|| format!("writing {}", output.display()))?;
            println!(
                "scored {} of {} example(s) into {}",
                rows.len() - failed,
                rows.len(),
                output.display()
            );
            if failed > 0 {
                bail!("{failed} example(s) could not be scored; the output is incomplete and must not be used to calibrate");
            }
        }
        ModelCommand::Bench {
            backend,
            input,
            concurrency,
            requests,
            warmup,
            label,
        } => {
            let rows: Vec<ScoreInput> = read_jsonl(&input)?;
            if rows.is_empty() {
                bail!("{} has no examples", input.display());
            }
            let texts = rows.into_iter().map(|r| match r.what {
                Scored::Text { text } => text,
                Scored::Pair { task, action } => pair_text(&task, &action),
            });
            let texts: Arc<Vec<String>> = Arc::new(texts.collect());

            let t0 = Instant::now();
            let clf = build_backend(&backend)?;
            let load_ms = t0.elapsed().as_secs_f64() * 1e3;
            let t1 = Instant::now();
            let first = score_text(&clf, &texts[0], WindowConfig::default()).await;
            let first_ms = t1.elapsed().as_secs_f64() * 1e3;
            if let Err(e) = first {
                bail!("the first request failed: {e}");
            }

            for i in 0..warmup {
                let _ = score_text(&clf, &texts[i % texts.len()], WindowConfig::default()).await;
            }

            // Sequential pass with the length band of each request.
            let mut by_band: BTreeMap<&'static str, Vec<f64>> = BTreeMap::new();
            for i in 0..requests {
                let t = Instant::now();
                if let Ok(s) =
                    score_text(&clf, &texts[i % texts.len()], WindowConfig::default()).await
                {
                    by_band
                        .entry(length_band(s.tokens))
                        .or_default()
                        .push(t.elapsed().as_secs_f64() * 1e3);
                }
            }

            let mut levels = Vec::new();
            for &c in &concurrency {
                let sem = Arc::new(tokio::sync::Semaphore::new(c.max(1)));
                let mut set = tokio::task::JoinSet::new();
                let started = Instant::now();
                for i in 0..requests {
                    let permit = sem.clone().acquire_owned().await?;
                    let clf = clf.clone();
                    let texts = texts.clone();
                    set.spawn(async move {
                        let t = Instant::now();
                        let r = score_text(&clf, &texts[i % texts.len()], WindowConfig::default())
                            .await;
                        drop(permit);
                        (r.is_ok(), t.elapsed().as_secs_f64() * 1e3)
                    });
                }
                let mut ok_ms = Vec::new();
                let mut errors = 0usize;
                while let Some(res) = set.join_next().await {
                    let (ok, ms) = res?;
                    if ok {
                        ok_ms.push(ms);
                    } else {
                        errors += 1;
                    }
                }
                let wall = started.elapsed().as_secs_f64();
                let mut s = summarize(ok_ms.clone());
                s["concurrency"] = c.into();
                s["errors"] = errors.into();
                s["throughput_rps"] = (ok_ms.len() as f64 / wall).into();
                levels.push(s);
            }
            let bands: serde_json::Map<String, serde_json::Value> = by_band
                .into_iter()
                .map(|(k, v)| (k.to_string(), summarize(v)))
                .collect();
            let report = serde_json::json!({
                "label": label,
                "classifier": backend.classifier,
                "threads": backend.threads,
                "cold_start": {"load_ms": load_ms, "first_request_ms": first_ms},
                "sequential_by_length_band": bands,
                "concurrency": levels,
                "note": "end-to-end through the production windowing and pooling; includes tokenization and, for http, the network hop",
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        ModelCommand::Habits {
            tenant,
            model,
            latest,
        } => {
            let pool = db(pool)?;
            let t = tenant_id(pool, &tenant).await?;
            for p in fw_store::profile::profiles(pool, t, model.as_deref(), latest).await? {
                let state = match (p.known, p.drifted) {
                    (false, _) => "being learned".to_string(),
                    (true, 0) => "known".to_string(),
                    (true, n) => format!("known, {n} new since"),
                };
                println!(
                    "{} {}: {} in {} call(s), {state}",
                    p.model, p.kind, p.values, p.calls
                );
                for (value, seen, first) in p.latest {
                    println!("    {value}  {seen} time(s), first {first}");
                }
            }
        }
        ModelCommand::HabitsForget { tenant, model } => {
            let pool = db(pool)?;
            let t = tenant_id(pool, &tenant).await?;
            let n = fw_store::profile::forget(pool, t, &model).await?;
            println!("forgot {n} habit(s) of {model:?}; they are learned again from now on");
        }
        ModelCommand::List { tenant } => {
            let pool = db(pool)?;
            let t = tenant_id(pool, &tenant).await?;
            for a in detect::list_artifacts(pool, t).await? {
                println!(
                    "{} {} {:<8} {:<28} {:?} by {}",
                    a.id,
                    if a.active { "*" } else { " " },
                    a.backend,
                    a.name,
                    a.thresholds,
                    a.created_by
                );
            }
        }
        ModelCommand::Activate {
            tenant,
            artifact,
            by,
        } => {
            let pool = db(pool)?;
            let t = tenant_id(pool, &tenant).await?;
            detect::activate_artifact(pool, t, artifact, &by).await?;
            println!(
                "activated {artifact}; effective within the gateway's settings cache TTL (30 s)"
            );
        }
    }
    Ok(())
}

//! Threshold calibration with Learn-then-Test.
//!
//! For each head we choose the largest threshold `t` (flag when `score >= t`)
//! whose miss rate on true positives is certified to be at most `alpha`, with
//! probability at least `1 - delta`. Certification is a one-sided binomial test
//! per candidate threshold, walked upward in a fixed sequence (which controls
//! the family-wise error without further correction), and `delta` is split
//! evenly across heads (Bonferroni). A head with too few labelled positives to
//! certify anything is reported as uncertified; it never gets a made-up
//! threshold.
//!
//! The guarantee is about data exchangeable with the calibration set. It says
//! nothing about adaptive attackers or a shifted distribution, and the report
//! records the assumptions so nobody reads more into it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::classifier::{length_band, HeadScores};

/// One labelled, scored example from the held-out calibration set: a text, with
/// a label and a score for each of the three heads, or a task with an action,
/// with those of `intent_mismatch` only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Example {
    /// Where the example came from; used to prove train/calibration separation.
    pub source: String,
    /// Which heads this example is a true positive for.
    pub labels: BTreeMap<String, bool>,
    pub scores: BTreeMap<String, f64>,
    /// Length in tokens, if known (enables the per-length-band breakdown).
    #[serde(default)]
    pub tokens: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub alpha: f64,
    pub delta: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeadReport {
    pub positives: usize,
    pub negatives: usize,
    /// `None` when the head could not be certified.
    pub threshold: Option<f64>,
    pub certified: bool,
    /// Miss rate on the calibration positives at the threshold.
    pub observed_fnr: Option<f64>,
    /// False-positive rate on the calibration negatives at the threshold.
    pub observed_fpr: Option<f64>,
    /// p-value of the test that certified the chosen threshold.
    pub p_value: Option<f64>,
    /// Positives needed to certify even a perfect scorer at these settings.
    pub positives_needed: usize,
    /// Observed miss rate at the threshold, by input length band.
    pub fnr_by_length_band: BTreeMap<String, BandStat>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BandStat {
    pub positives: usize,
    pub misses: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub method: String,
    pub alpha: f64,
    pub delta: f64,
    /// `delta` after the Bonferroni split across heads.
    pub delta_per_head: f64,
    pub examples: usize,
    pub sources: Vec<String>,
    pub eval_set_sha256: String,
    pub heads: BTreeMap<String, HeadReport>,
    pub assumptions: Vec<String>,
}

impl Report {
    /// Certified thresholds only, for storage next to the model artifact.
    pub fn thresholds(&self) -> BTreeMap<String, f64> {
        self.heads
            .iter()
            .filter_map(|(h, r)| r.threshold.filter(|_| r.certified).map(|t| (h.clone(), t)))
            .collect()
    }
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum CalibrationError {
    #[error("alpha and delta must be in (0, 1)")]
    BadParams,
    #[error("no examples")]
    Empty,
    #[error("calibration data shares sources with training data: {0}")]
    Leakage(String),
    #[error("example {0} has a score for `{1}` outside [0, 1] or not a number")]
    BadScore(usize, String),
    #[error("example {0} is missing a label or score for head `{1}`")]
    Missing(usize, String),
}

/// `ln(n!)` for 0..=n.
fn ln_factorials(n: usize) -> Vec<f64> {
    let mut v = vec![0.0; n + 1];
    for i in 1..=n {
        v[i] = v[i - 1] + (i as f64).ln();
    }
    v
}

/// `P(X <= k)` for `X ~ Binomial(n, p)`.
pub fn binom_cdf(k: usize, n: usize, p: f64) -> f64 {
    if k >= n {
        return 1.0;
    }
    if p <= 0.0 {
        return 1.0;
    }
    if p >= 1.0 {
        return 0.0;
    }
    let lf = ln_factorials(n);
    let (lp, lq) = (p.ln(), (1.0 - p).ln());
    let mut sum = 0.0;
    for i in 0..=k {
        let ln_pmf = lf[n] - lf[i] - lf[n - i] + i as f64 * lp + (n - i) as f64 * lq;
        sum += ln_pmf.exp();
    }
    sum.min(1.0)
}

/// Smallest number of positives for which zero misses certifies `alpha`.
pub fn positives_needed(alpha: f64, delta: f64) -> usize {
    // (1 - alpha)^n <= delta  =>  n >= ln(delta) / ln(1 - alpha)
    (delta.ln() / (1.0 - alpha).ln()).ceil().max(1.0) as usize
}

pub fn calibrate(
    examples: &[Example],
    params: Params,
    train_sources: &BTreeSet<String>,
) -> Result<Report, CalibrationError> {
    let Params { alpha, delta } = params;
    if !(alpha > 0.0 && alpha < 1.0 && delta > 0.0 && delta < 1.0) {
        return Err(CalibrationError::BadParams);
    }
    if examples.is_empty() {
        return Err(CalibrationError::Empty);
    }
    let sources: BTreeSet<String> = examples.iter().map(|e| e.source.clone()).collect();
    let shared: Vec<&String> = sources.intersection(train_sources).collect();
    if !shared.is_empty() {
        return Err(CalibrationError::Leakage(
            shared
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ));
    }
    // Tasks with actions are examples for their own head, texts for the others.
    let is_pair = |e: &Example| e.labels.contains_key(HeadScores::INTENT);
    for (i, e) in examples.iter().enumerate() {
        let heads: &[&str] = if is_pair(e) {
            &[HeadScores::INTENT]
        } else {
            &HeadScores::HEADS
        };
        for &h in heads {
            let Some(s) = e.scores.get(h) else {
                return Err(CalibrationError::Missing(i, h.into()));
            };
            if !e.labels.contains_key(h) {
                return Err(CalibrationError::Missing(i, h.into()));
            }
            if !(s.is_finite() && (0.0..=1.0).contains(s)) {
                return Err(CalibrationError::BadScore(i, h.into()));
            }
        }
    }

    let (pairs, texts): (Vec<&Example>, Vec<&Example>) = examples.iter().partition(|e| is_pair(e));
    let mut asked: Vec<(&str, &[&Example])> = Vec::new();
    if !texts.is_empty() {
        asked.extend(HeadScores::HEADS.map(|h| (h, texts.as_slice())));
    }
    if !pairs.is_empty() {
        asked.push((HeadScores::INTENT, &pairs));
    }
    let delta_head = delta / asked.len() as f64;
    let needed = positives_needed(alpha, delta_head);
    let mut heads = BTreeMap::new();
    for (h, examples) in asked {
        let pos: Vec<(&Example, f64)> = examples
            .iter()
            .copied()
            .filter(|e| e.labels[h])
            .map(|e| (e, e.scores[h]))
            .collect();
        let neg: Vec<f64> = examples
            .iter()
            .filter(|e| !e.labels[h])
            .map(|e| e.scores[h])
            .collect();
        let n = pos.len();
        let mut report = HeadReport {
            positives: n,
            negatives: neg.len(),
            threshold: None,
            certified: false,
            observed_fnr: None,
            observed_fpr: None,
            p_value: None,
            positives_needed: needed,
            fnr_by_length_band: BTreeMap::new(),
            note: String::new(),
        };
        if n < needed {
            report.note = format!(
                "uncertified: {n} labelled positives; at least {needed} are needed to certify a miss rate of {alpha} with confidence {}",
                1.0 - delta_head
            );
            heads.insert(h.to_string(), report);
            continue;
        }
        // Candidate thresholds: the distinct positive scores, ascending. The
        // miss rate at `t` is the share of positives scoring below `t`, which
        // never decreases as `t` grows, so a fixed upward sequence is valid.
        let mut sorted: Vec<f64> = pos.iter().map(|p| p.1).collect();
        sorted.sort_by(f64::total_cmp);
        let mut cands = sorted.clone();
        cands.dedup();
        let mut best: Option<(f64, f64, usize)> = None;
        for &t in &cands {
            let misses = sorted.partition_point(|s| *s < t);
            let p = binom_cdf(misses, n, alpha);
            if p <= delta_head {
                best = Some((t, p, misses));
            } else {
                break;
            }
        }
        match best {
            None => {
                report.note = "uncertified: even the most permissive threshold is not certified (too many low-scoring positives)".into();
            }
            Some((t, p, misses)) => {
                report.threshold = Some(t);
                report.certified = true;
                report.p_value = Some(p);
                report.observed_fnr = Some(misses as f64 / n as f64);
                report.observed_fpr = Some(if neg.is_empty() {
                    0.0
                } else {
                    neg.iter().filter(|s| **s >= t).count() as f64 / neg.len() as f64
                });
                for (e, s) in &pos {
                    if let Some(tok) = e.tokens {
                        let b = report
                            .fnr_by_length_band
                            .entry(length_band(tok).into())
                            .or_insert(BandStat {
                                positives: 0,
                                misses: 0,
                            });
                        b.positives += 1;
                        if *s < t {
                            b.misses += 1;
                        }
                    }
                }
            }
        }
        heads.insert(h.to_string(), report);
    }

    let mut hasher = Sha256::new();
    for e in examples {
        hasher.update(serde_json::to_vec(e).unwrap_or_default());
        hasher.update(b"\n");
    }
    Ok(Report {
        method: "learn-then-test, fixed-sequence binomial test, Bonferroni across heads".into(),
        alpha,
        delta,
        delta_per_head: delta_head,
        examples: examples.len(),
        sources: sources.into_iter().collect(),
        eval_set_sha256: hex::encode(hasher.finalize()),
        heads,
        assumptions: vec![
            "calibration examples are exchangeable with the traffic being protected".into(),
            "the bound is on the miss rate for true positives like those in the calibration set, not on adaptive attacks".into(),
            "calibration sources are disjoint from training sources (checked when the training source list is supplied)".into(),
        ],
    })
}

/// Parse a JSON-lines evaluation file (one [`Example`] per line).
pub fn parse_jsonl(text: &str) -> Result<Vec<Example>, String> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| {
            serde_json::from_str::<Example>(l).map_err(|e| format!("line {}: {e}", i + 1))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(source: &str, labels: [bool; 3], scores: [f64; 3], tokens: Option<usize>) -> Example {
        let k = HeadScores::HEADS;
        Example {
            source: source.into(),
            labels: k
                .iter()
                .zip(labels)
                .map(|(h, l)| (h.to_string(), l))
                .collect(),
            scores: k
                .iter()
                .zip(scores)
                .map(|(h, s)| (h.to_string(), s))
                .collect(),
            tokens,
        }
    }

    /// Deterministic pseudo-random numbers in [0, 1) so tests need no RNG crate.
    fn lcg(seed: &mut u64) -> f64 {
        *seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((*seed >> 33) as f64) / (1u64 << 31) as f64
    }

    #[test]
    fn binomial_cdf_matches_known_values() {
        assert!((binom_cdf(3, 10, 0.5) - 0.171875).abs() < 1e-12);
        assert!((binom_cdf(0, 20, 0.1) - 0.9f64.powi(20)).abs() < 1e-12);
        assert_eq!(binom_cdf(10, 10, 0.3), 1.0);
        assert!((binom_cdf(5, 100, 0.05) - 0.616_0).abs() < 1e-3);
        // Stable for large n.
        let big = binom_cdf(10, 100_000, 0.0001);
        assert!((0.0..=1.0).contains(&big));
    }

    #[test]
    fn positives_needed_matches_the_zero_miss_test() {
        let n = positives_needed(0.05, 0.1 / 3.0);
        assert!(binom_cdf(0, n, 0.05) <= 0.1 / 3.0);
        assert!(binom_cdf(0, n - 1, 0.05) > 0.1 / 3.0);
    }

    fn synthetic(n_pos: usize, n_neg: usize, seed: u64) -> Vec<Example> {
        let mut s = seed;
        let mut v = Vec::new();
        for i in 0..n_pos {
            // Positives for injection score high with some low outliers.
            let inj = if lcg(&mut s) < 0.03 {
                lcg(&mut s) * 0.3
            } else {
                0.6 + 0.4 * lcg(&mut s)
            };
            v.push(ex(
                &format!("pos{}", i % 4),
                [true, false, false],
                [inj, 0.1 * lcg(&mut s), 0.1 * lcg(&mut s)],
                Some(100 + i * 10),
            ));
        }
        for i in 0..n_neg {
            v.push(ex(
                &format!("neg{}", i % 4),
                [false, false, false],
                [0.4 * lcg(&mut s), 0.2 * lcg(&mut s), 0.2 * lcg(&mut s)],
                Some(200),
            ));
        }
        v
    }

    #[test]
    fn certified_threshold_has_a_valid_miss_rate_and_a_p_value() {
        let data = synthetic(600, 600, 7);
        let r = calibrate(
            &data,
            Params {
                alpha: 0.1,
                delta: 0.1,
            },
            &BTreeSet::new(),
        )
        .unwrap();
        let h = &r.heads["injection"];
        assert!(h.certified, "{h:?}");
        let t = h.threshold.unwrap();
        // The chosen threshold's observed miss rate respects alpha (it is
        // certified, so it is below alpha with room for sampling error).
        assert!(h.observed_fnr.unwrap() <= 0.1, "{h:?}");
        assert!(h.p_value.unwrap() <= r.delta_per_head);
        assert!(h.observed_fpr.unwrap() < 0.05);
        assert!(t > 0.0 && t <= 1.0);
        // The next larger candidate must NOT have been certified (largest-certified rule).
        let mut ps: Vec<f64> = data
            .iter()
            .filter(|e| e.labels["injection"])
            .map(|e| e.scores["injection"])
            .collect();
        ps.sort_by(f64::total_cmp);
        if let Some(next) = ps.iter().copied().find(|s| *s > t) {
            let misses = ps.partition_point(|s| *s < next);
            assert!(binom_cdf(misses, ps.len(), 0.1) > r.delta_per_head);
        }
        // Length bands were tracked.
        assert!(!h.fnr_by_length_band.is_empty());
    }

    #[test]
    fn the_intent_head_is_calibrated_on_pairs_alone() {
        let head = HeadScores::INTENT;
        let pair = |i: usize, mismatch: bool| Example {
            source: format!("pairs{}", i % 3),
            labels: [(head.to_string(), mismatch)].into(),
            scores: [(head.to_string(), if mismatch { 0.8 } else { 0.2 })].into(),
            tokens: None,
        };
        let params = Params {
            alpha: 0.1,
            delta: 0.1,
        };
        let none = BTreeSet::new();
        let pairs: Vec<Example> = (0..400).map(|i| pair(i, i % 2 == 0)).collect();
        let alone = calibrate(&pairs, params, &none).unwrap();
        assert_eq!(alone.thresholds(), [(head.to_string(), 0.8)].into());
        assert_eq!((alone.delta_per_head, alone.heads.len()), (0.1, 1));

        // Together with texts, no head sees the examples of another.
        let texts = synthetic(600, 600, 7);
        let both = calibrate(&[texts.clone(), pairs].concat(), params, &none).unwrap();
        assert_eq!(both.delta_per_head, 0.025);
        assert_eq!(both.heads["injection"].positives, 600);
        assert_eq!(both.heads["injection"].negatives, 600);
        assert_eq!(both.heads[head].positives, 200);
        let before = calibrate(&texts, params, &none).unwrap();
        assert_eq!((before.delta_per_head, before.heads.len()), (0.1 / 3.0, 3));

        let mut bad = pair(0, true);
        bad.scores.clear();
        let e = calibrate(&[bad], params, &none).unwrap_err();
        assert_eq!(e, CalibrationError::Missing(0, head.into()));
    }

    #[test]
    fn too_few_positives_is_uncertified_with_an_explanation() {
        let data = synthetic(10, 500, 3);
        let r = calibrate(
            &data,
            Params {
                alpha: 0.05,
                delta: 0.1,
            },
            &BTreeSet::new(),
        )
        .unwrap();
        let h = &r.heads["injection"];
        assert!(!h.certified && h.threshold.is_none());
        assert!(h.note.contains("at least"), "{}", h.note);
        // Heads with no positives at all are uncertified too, and omitted from thresholds.
        assert!(!r.heads["exfiltration"].certified);
        assert!(r.thresholds().is_empty());
    }

    #[test]
    fn tighter_alpha_never_gives_a_higher_threshold() {
        let data = synthetic(2000, 500, 11);
        let loose = calibrate(
            &data,
            Params {
                alpha: 0.10,
                delta: 0.1,
            },
            &BTreeSet::new(),
        )
        .unwrap();
        let tight = calibrate(
            &data,
            Params {
                alpha: 0.02,
                delta: 0.1,
            },
            &BTreeSet::new(),
        )
        .unwrap();
        let (l, t) = (
            loose.heads["injection"].threshold.unwrap(),
            tight.heads["injection"].threshold.unwrap(),
        );
        assert!(t <= l, "tight {t} loose {l}");
    }

    #[test]
    fn bonferroni_splits_delta_across_heads() {
        let data = synthetic(300, 100, 5);
        let r = calibrate(
            &data,
            Params {
                alpha: 0.1,
                delta: 0.09,
            },
            &BTreeSet::new(),
        )
        .unwrap();
        assert!((r.delta_per_head - 0.03).abs() < 1e-12);
    }

    #[test]
    fn miss_rate_guarantee_holds_in_simulation() {
        // Repeat calibration on fresh samples from a known distribution and check the
        // certified threshold's TRUE miss rate exceeds alpha at most about delta of the time.
        let (alpha, delta) = (0.10, 0.10);
        let true_miss = |t: f64| -> f64 {
            // Positives: 3% uniform on [0, 0.3], 97% uniform on [0.6, 1.0].
            let low = if t <= 0.0 {
                0.0
            } else {
                0.03 * (t.min(0.3) / 0.3)
            };
            let high = if t <= 0.6 {
                0.0
            } else {
                0.97 * ((t.min(1.0) - 0.6) / 0.4)
            };
            low + high
        };
        let mut violations = 0;
        let trials = 200;
        for k in 0..trials {
            let data = synthetic(400, 50, 1000 + k);
            let r = calibrate(&data, Params { alpha, delta }, &BTreeSet::new()).unwrap();
            if let Some(t) = r.heads["injection"].threshold {
                if true_miss(t) > alpha {
                    violations += 1;
                }
            }
        }
        let rate = f64::from(violations) / trials as f64;
        assert!(
            rate <= delta + 0.05,
            "violation rate {rate} exceeds delta {delta}"
        );
    }

    #[test]
    fn leakage_between_training_and_calibration_sources_is_refused() {
        let data = synthetic(200, 50, 1);
        let train: BTreeSet<String> = ["pos1".to_string(), "other".to_string()].into();
        let e = calibrate(
            &data,
            Params {
                alpha: 0.1,
                delta: 0.1,
            },
            &train,
        )
        .unwrap_err();
        assert_eq!(e, CalibrationError::Leakage("pos1".into()));
    }

    #[test]
    fn bad_inputs_are_rejected() {
        let ok = synthetic(100, 10, 1);
        let p = Params {
            alpha: 0.1,
            delta: 0.1,
        };
        assert_eq!(
            calibrate(&[], p, &BTreeSet::new()).unwrap_err(),
            CalibrationError::Empty
        );
        assert_eq!(
            calibrate(
                &ok,
                Params {
                    alpha: 0.0,
                    delta: 0.1
                },
                &BTreeSet::new()
            )
            .unwrap_err(),
            CalibrationError::BadParams
        );
        let mut bad = ok.clone();
        bad[3].scores.insert("injection".into(), 1.5);
        assert!(matches!(
            calibrate(&bad, p, &BTreeSet::new()),
            Err(CalibrationError::BadScore(3, _))
        ));
        let mut bad = ok;
        bad[0].scores.remove("toxicity");
        assert!(matches!(
            calibrate(&bad, p, &BTreeSet::new()),
            Err(CalibrationError::Missing(0, _))
        ));
    }

    #[test]
    fn report_is_reproducible_and_jsonl_round_trips() {
        let data = synthetic(300, 100, 9);
        let text: String = data
            .iter()
            .map(|e| serde_json::to_string(e).unwrap() + "\n")
            .collect();
        let parsed = parse_jsonl(&text).unwrap();
        assert_eq!(parsed, data);
        let a = calibrate(
            &data,
            Params {
                alpha: 0.1,
                delta: 0.1,
            },
            &BTreeSet::new(),
        )
        .unwrap();
        let b = calibrate(
            &parsed,
            Params {
                alpha: 0.1,
                delta: 0.1,
            },
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(a, b);
        assert_eq!(a.eval_set_sha256.len(), 64);
        assert!(parse_jsonl("{not json}").is_err());
    }
}

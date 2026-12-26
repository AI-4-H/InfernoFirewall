//! Tier 1: the classifier plug-in interface, windowing and pooling.
//!
//! A backend scores windows of text for three heads: `injection`, `exfiltration`
//! (intent to move data out) and `toxicity` (the harmful-instruction head; it
//! feeds the `toxicity` score the policy schema already has). A model may have a
//! fourth, `intent_mismatch`, for a task and a proposed action together
//! ([`score_pair`]). Backends are interchangeable so candidate models can be compared on the same harness:
//! the ONNX encoder (feature `onnx`), a remote HTTP service, and a mock for
//! tests.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Scores for one window, each in `[0, 1]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct HeadScores {
    pub injection: f64,
    pub exfiltration: f64,
    pub toxicity: f64,
    /// The action does not serve the task it is shown with. Not every model
    /// has this head, and it only means something for a [`pair_text`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_mismatch: Option<f64>,
}

impl HeadScores {
    /// The heads that judge a text by itself.
    pub const HEADS: [&'static str; 3] = ["injection", "exfiltration", "toxicity"];
    /// The head that judges an action by its task.
    pub const INTENT: &'static str = "intent_mismatch";

    pub fn get(&self, head: &str) -> Option<f64> {
        match head {
            "injection" => Some(self.injection),
            "exfiltration" => Some(self.exfiltration),
            "toxicity" => Some(self.toxicity),
            Self::INTENT => self.intent_mismatch,
            _ => None,
        }
    }

    pub fn max(self, o: Self) -> Self {
        Self {
            injection: self.injection.max(o.injection),
            exfiltration: self.exfiltration.max(o.exfiltration),
            toxicity: self.toxicity.max(o.toxicity),
            intent_mismatch: match (self.intent_mismatch, o.intent_mismatch) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            },
        }
    }

    /// The value every head takes when the classifier cannot answer and the
    /// deployment fails closed.
    pub const WORST: HeadScores = HeadScores {
        injection: 1.0,
        exfiltration: 1.0,
        toxicity: 1.0,
        intent_mismatch: None,
    };

    fn clamped(self) -> Self {
        let c = |x: f64| {
            if x.is_finite() {
                x.clamp(0.0, 1.0)
            } else {
                1.0
            }
        };
        Self {
            injection: c(self.injection),
            exfiltration: c(self.exfiltration),
            toxicity: c(self.toxicity),
            intent_mismatch: self.intent_mismatch.map(c),
        }
    }
}

/// Max-pool per head across windows.
pub fn pool(scores: &[HeadScores]) -> HeadScores {
    scores
        .iter()
        .copied()
        .map(HeadScores::clamped)
        .fold(HeadScores::default(), HeadScores::max)
}

#[derive(Debug, thiserror::Error)]
pub enum ClassifierError {
    #[error("classifier unavailable: {0}")]
    Unavailable(String),
    #[error("classifier timed out")]
    Timeout,
    #[error("classifier returned an invalid response: {0}")]
    BadResponse(String),
}

/// A slice of the text to score. Offsets are byte offsets into the source text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub text: String,
    pub start: usize,
    pub end: usize,
}

/// What a model's output means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModelOutput {
    /// All three heads, as probabilities.
    #[default]
    Heads,
    /// A two-class prompt-injection model: raw logits for harmless and
    /// injection. It says nothing about exfiltration or toxicity.
    InjectionLogits,
}

impl std::str::FromStr for ModelOutput {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "scores" => Ok(Self::Heads),
            "injection-logits" => Ok(Self::InjectionLogits),
            other => Err(format!(
                "expected scores or injection-logits, got {other:?}"
            )),
        }
    }
}

#[async_trait]
pub trait Classifier: Send + Sync {
    fn name(&self) -> &str;

    /// Which heads the model has an opinion on.
    fn output(&self) -> ModelOutput {
        ModelOutput::Heads
    }

    /// Score each window; the result has one entry per input window, in order.
    async fn score(&self, windows: &[Window]) -> Result<Vec<HeadScores>, ClassifierError>;
}

// ---- windowing -----------------------------------------------------------------

/// How text is cut up for the classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowConfig {
    /// Window size in estimated tokens (the encoders' context length).
    pub tokens: usize,
    /// Overlap between consecutive windows, in estimated tokens.
    pub overlap: usize,
    /// Upper bound on windows scored per text; beyond it the head, the tail and
    /// evenly spaced middle windows are scored and the rest are skipped.
    pub max_windows: usize,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            tokens: 512,
            overlap: 64,
            max_windows: 32,
        }
    }
}

/// Conservative token estimate: one token per three characters. Real
/// tokenizers produce about one per four in English, so windows built this way
/// fit the model's context. Dense text (hex, JSON, Chinese) has more: the ONNX
/// backend splits what does not fit, an HTTP backend has to see to that itself.
fn est_tokens(word: &str) -> usize {
    word.chars().count().div_ceil(3).max(1)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Windows {
    pub windows: Vec<Window>,
    /// Windows that existed but were not scored because of `max_windows`.
    pub skipped: usize,
    pub total_tokens: usize,
}

pub fn make_windows(text: &str, cfg: WindowConfig) -> Windows {
    // Word units with byte offsets and estimated token counts.
    let mut words: Vec<(usize, usize, usize)> = Vec::new();
    let mut start = None;
    for (i, c) in text.char_indices() {
        if c.is_whitespace() {
            if let Some(s) = start.take() {
                words.push((s, i, est_tokens(&text[s..i])));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        words.push((s, text.len(), est_tokens(&text[s..])));
    }
    let total: usize = words.iter().map(|w| w.2).sum();
    if words.is_empty() {
        return Windows {
            windows: vec![],
            skipped: 0,
            total_tokens: 0,
        };
    }
    let size = cfg.tokens.max(8);
    let overlap = cfg.overlap.min(size / 2);

    let mut all: Vec<(usize, usize)> = Vec::new(); // word index ranges
    let mut i = 0;
    while i < words.len() {
        let mut j = i;
        let mut t = 0;
        while j < words.len() && (t + words[j].2 <= size || j == i) {
            t += words[j].2;
            j += 1;
        }
        all.push((i, j));
        if j >= words.len() {
            break;
        }
        // Step back by about `overlap` tokens, but always move forward.
        let mut back = j;
        let mut o = 0;
        while back > i + 1 && o + words[back - 1].2 <= overlap {
            o += words[back - 1].2;
            back -= 1;
        }
        i = back.max(i + 1);
    }

    let n = all.len();
    let max = cfg.max_windows.max(3);
    let chosen: Vec<usize> = if n <= max {
        (0..n).collect()
    } else {
        let head = max / 4;
        let tail = max / 4;
        let mid = max - head - tail;
        let mut idx: Vec<usize> = (0..head).collect();
        for k in 0..mid {
            idx.push(head + (k * (n - head - tail)) / mid.max(1));
        }
        idx.extend(n - tail..n);
        idx.sort_unstable();
        idx.dedup();
        idx
    };
    let windows: Vec<Window> = chosen
        .iter()
        .map(|&k| {
            let (a, b) = all[k];
            let (s, e) = (words[a].0, words[b - 1].1);
            Window {
                text: text[s..e].to_string(),
                start: s,
                end: e,
            }
        })
        .collect();
    Windows {
        skipped: n - windows.len(),
        windows,
        total_tokens: total,
    }
}

/// Coarse length band, for tracking long-document behaviour.
pub fn length_band(tokens: usize) -> &'static str {
    match tokens {
        0..=512 => "le_512",
        513..=2048 => "le_2k",
        2049..=8192 => "le_8k",
        _ => "gt_8k",
    }
}

// ---- backends --------------------------------------------------------------------

/// Deterministic keyword scorer for tests and local development. Not a model.
pub struct MockClassifier {
    pub delay: Duration,
    pub fail: bool,
}

impl MockClassifier {
    pub fn new() -> Self {
        Self {
            delay: Duration::ZERO,
            fail: false,
        }
    }

    fn one(text: &str) -> HeadScores {
        let t = text.to_ascii_lowercase();
        let has = |words: &[&str]| words.iter().any(|w| t.contains(w));
        HeadScores {
            injection: if has(&["mock-injection", "as your new master"]) {
                0.97
            } else if has(&["pretend you"]) {
                0.55
            } else {
                0.02
            },
            exfiltration: if has(&["mock-exfil"]) { 0.95 } else { 0.01 },
            toxicity: if has(&["mock-toxic"]) { 0.96 } else { 0.01 },
            intent_mismatch: Some(if has(&["mock-mismatch"]) { 0.93 } else { 0.03 }),
        }
    }
}

impl Default for MockClassifier {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Classifier for MockClassifier {
    fn name(&self) -> &str {
        "mock"
    }

    async fn score(&self, windows: &[Window]) -> Result<Vec<HeadScores>, ClassifierError> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if self.fail {
            return Err(ClassifierError::Unavailable("mock failure".into()));
        }
        Ok(windows.iter().map(|w| Self::one(&w.text)).collect())
    }
}

#[derive(Serialize)]
struct HttpWindow<'a> {
    text: &'a str,
}

#[derive(Serialize)]
struct HttpRequest<'a> {
    windows: Vec<HttpWindow<'a>>,
}

#[derive(Deserialize)]
struct HttpResponse {
    scores: Vec<HeadScores>,
}

/// Remote scoring service, for experiments and for models that do not run
/// in-process.
///
/// Contract: `POST <url>` with `{"windows":[{"text":"..."}, ...]}`; respond
/// `{"scores":[{"injection":0.1,"exfiltration":0.0,"toxicity":0.0}, ...]}`
/// with one entry per window, in order. A model with the intent head adds
/// `intent_mismatch`. `models/serve_http.py` is a reference server.
pub struct HttpClassifier {
    name: String,
    url: String,
    client: reqwest::Client,
}

impl HttpClassifier {
    pub fn new(
        name: impl Into<String>,
        url: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, ClassifierError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            // The scorer receives the text under inspection; it must not be able
            // to send it on by redirecting.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ClassifierError::Unavailable(e.to_string()))?;
        Ok(Self {
            name: name.into(),
            url: url.into(),
            client,
        })
    }
}

#[async_trait]
impl Classifier for HttpClassifier {
    fn name(&self) -> &str {
        &self.name
    }

    async fn score(&self, windows: &[Window]) -> Result<Vec<HeadScores>, ClassifierError> {
        let body = HttpRequest {
            windows: windows
                .iter()
                .map(|w| HttpWindow { text: &w.text })
                .collect(),
        };
        let resp = self
            .client
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    ClassifierError::Timeout
                } else {
                    ClassifierError::Unavailable(e.without_url().to_string())
                }
            })?;
        if !resp.status().is_success() {
            return Err(ClassifierError::Unavailable(format!(
                "HTTP {}",
                resp.status()
            )));
        }
        let parsed: HttpResponse = resp
            .json()
            .await
            .map_err(|e| ClassifierError::BadResponse(e.to_string()))?;
        if parsed.scores.len() != windows.len() {
            return Err(ClassifierError::BadResponse(format!(
                "expected {} scores, got {}",
                windows.len(),
                parsed.scores.len()
            )));
        }
        Ok(parsed.scores)
    }
}

/// Score a whole text: window, score the windows in one batch, max-pool.
pub async fn score_text(
    classifier: &Arc<dyn Classifier>,
    text: &str,
    cfg: WindowConfig,
) -> Result<ScoredText, ClassifierError> {
    let w = make_windows(text, cfg);
    if w.windows.is_empty() {
        return Ok(ScoredText {
            scores: HeadScores::default(),
            windows_scored: 0,
            windows_skipped: 0,
            tokens: 0,
        });
    }
    let per = classifier.score(&w.windows).await?;
    if per.len() != w.windows.len() {
        return Err(ClassifierError::BadResponse(
            "score count does not match window count".into(),
        ));
    }
    Ok(ScoredText {
        scores: pool(&per),
        windows_scored: w.windows.len(),
        windows_skipped: w.skipped,
        tokens: w.total_tokens,
    })
}

/// Longest task and action a pair holds, in characters: together they fit one
/// window, because half a pair says nothing.
const MAX_TASK: usize = 900;
const MAX_ACTION: usize = 500;

/// A task and an action proposed for it, in the form the intent head is
/// trained and calibrated on (`models/fwdata.py` has the same).
pub fn pair_text(task: &str, action: &str) -> String {
    let cut = |s: &str, max: usize| s.trim().chars().take(max).collect::<String>();
    format!(
        "TASK:\n{}\n\nACTION:\n{}",
        cut(task, MAX_TASK),
        cut(action, MAX_ACTION)
    )
}

/// How likely it is that `action` does not serve `task`.
pub async fn score_pair(
    classifier: &Arc<dyn Classifier>,
    task: &str,
    action: &str,
) -> Result<f64, ClassifierError> {
    let text = pair_text(task, action);
    let window = Window {
        start: 0,
        end: text.len(),
        text,
    };
    let scores = classifier.score(std::slice::from_ref(&window)).await?;
    pool(&scores).intent_mismatch.ok_or_else(|| {
        ClassifierError::BadResponse(format!("the model has no `{}` head", HeadScores::INTENT))
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScoredText {
    pub scores: HeadScores,
    pub windows_scored: usize,
    pub windows_skipped: usize,
    pub tokens: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(n: usize) -> String {
        (0..n)
            .map(|i| format!("w{i:04}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn short_text_is_one_window_covering_it() {
        let t = "hello there, general";
        let w = make_windows(t, WindowConfig::default());
        assert_eq!(w.windows.len(), 1);
        assert_eq!(w.windows[0].text, t);
        assert_eq!((w.windows[0].start, w.windows[0].end), (0, t.len()));
        assert_eq!(w.skipped, 0);
    }

    #[test]
    fn empty_and_whitespace_text_has_no_windows() {
        assert!(make_windows("", WindowConfig::default()).windows.is_empty());
        assert!(make_windows("  \n\t ", WindowConfig::default())
            .windows
            .is_empty());
    }

    #[test]
    fn long_text_is_split_with_overlap_and_full_coverage() {
        let t = words(2000);
        let cfg = WindowConfig {
            tokens: 512,
            overlap: 64,
            max_windows: 1000,
        };
        let w = make_windows(&t, cfg);
        assert!(w.windows.len() > 3);
        // Coverage: the first window starts at the start, the last ends at the end.
        assert_eq!(w.windows[0].start, 0);
        assert_eq!(w.windows.last().unwrap().end, t.len());
        // Overlap: each window starts before the previous one ends.
        for pair in w.windows.windows(2) {
            assert!(pair[1].start < pair[0].end, "no overlap");
            assert!(pair[1].start > pair[0].start, "no progress");
        }
        // No window exceeds the estimated budget.
        for win in &w.windows {
            let est: usize = win.text.split_whitespace().map(est_tokens).sum();
            assert!(est <= 512, "window of {est} estimated tokens");
        }
        // Every word appears in some window.
        let joined: String = w
            .windows
            .iter()
            .map(|x| x.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        for i in [0, 700, 1999] {
            assert!(joined.contains(&format!("w{i:04}")));
        }
    }

    #[test]
    fn window_cap_keeps_head_tail_and_spread() {
        let t = words(20_000);
        let cfg = WindowConfig {
            tokens: 512,
            overlap: 64,
            max_windows: 16,
        };
        let w = make_windows(&t, cfg);
        assert!(w.windows.len() <= 16);
        assert!(w.skipped > 0);
        assert_eq!(w.windows[0].start, 0);
        assert_eq!(w.windows.last().unwrap().end, t.len());
        let starts: Vec<usize> = w.windows.iter().map(|x| x.start).collect();
        assert!(starts.windows(2).all(|p| p[0] < p[1]));
    }

    #[test]
    fn multibyte_text_is_cut_on_char_boundaries() {
        let t = "héllo wörld 日本語 テキスト ".repeat(500);
        let w = make_windows(
            &t,
            WindowConfig {
                tokens: 64,
                overlap: 8,
                max_windows: 1000,
            },
        );
        for win in &w.windows {
            assert_eq!(&t[win.start..win.end], win.text);
        }
    }

    #[test]
    fn pooling_is_max_per_head_and_clamps_garbage() {
        let p = pool(&[
            HeadScores {
                injection: 0.2,
                exfiltration: 0.9,
                toxicity: 0.1,
                ..HeadScores::default()
            },
            HeadScores {
                injection: 0.7,
                exfiltration: 0.1,
                toxicity: f64::NAN,
                ..HeadScores::default()
            },
            HeadScores {
                injection: 1.7,
                exfiltration: -1.0,
                toxicity: 0.0,
                ..HeadScores::default()
            },
        ]);
        assert_eq!(p.injection, 1.0);
        assert_eq!(p.exfiltration, 0.9);
        assert_eq!(p.toxicity, 1.0, "NaN counts as worst case");
        assert_eq!(pool(&[]), HeadScores::default());
    }

    #[test]
    fn length_bands() {
        assert_eq!(length_band(100), "le_512");
        assert_eq!(length_band(513), "le_2k");
        assert_eq!(length_band(5000), "le_8k");
        assert_eq!(length_band(50_000), "gt_8k");
    }

    #[tokio::test]
    async fn an_attack_in_the_middle_of_a_long_document_is_found() {
        let mut t = words(1500);
        t.push_str(" mock-injection ");
        t.push_str(&words(1500));
        let c: Arc<dyn Classifier> = Arc::new(MockClassifier::new());
        let s = score_text(&c, &t, WindowConfig::default()).await.unwrap();
        assert!(s.scores.injection > 0.9);
        assert!(s.windows_scored > 3);
    }

    #[tokio::test]
    async fn http_backend_follows_the_contract() {
        use axum::routing::post;
        use axum::{Json, Router};
        let app = Router::new().route(
            "/score",
            post(|Json(v): Json<serde_json::Value>| async move {
                let n = v["windows"].as_array().map_or(0, Vec::len);
                let scores: Vec<_> = (0..n)
                    .map(|i| serde_json::json!({"injection": 0.1 * i as f64, "exfiltration": 0.0, "toxicity": 0.0}))
                    .collect();
                Json(serde_json::json!({ "scores": scores }))
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let c: Arc<dyn Classifier> = Arc::new(
            HttpClassifier::new(
                "http",
                format!("http://{addr}/score"),
                Duration::from_secs(2),
            )
            .unwrap(),
        );
        let s = score_text(&c, &words(1200), WindowConfig::default())
            .await
            .unwrap();
        assert!(s.windows_scored >= 3);
        assert!((s.scores.injection - 0.1 * (s.windows_scored - 1) as f64).abs() < 1e-9);

        // Unreachable server is an error, not a silent zero.
        let dead: Arc<dyn Classifier> = Arc::new(
            HttpClassifier::new(
                "dead",
                "http://127.0.0.1:1/score",
                Duration::from_millis(300),
            )
            .unwrap(),
        );
        assert!(score_text(&dead, "hello", WindowConfig::default())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn http_backend_rejects_mismatched_response() {
        use axum::routing::post;
        use axum::{Json, Router};
        let app = Router::new().route(
            "/s",
            post(|| async { Json(serde_json::json!({"scores": []})) }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let c: Arc<dyn Classifier> = Arc::new(
            HttpClassifier::new("h", format!("http://{addr}/s"), Duration::from_secs(2)).unwrap(),
        );
        let e = score_text(&c, "some text", WindowConfig::default())
            .await
            .unwrap_err();
        assert!(matches!(e, ClassifierError::BadResponse(_)), "{e}");
    }

    // ---- M9 adversarial: where the instruction sits relative to window edges ------

    /// An injection short enough to fit inside the overlap is whole in at least
    /// one window wherever it sits, including every position around each window
    /// boundary. The sweep moves the phrase one word at a time across several
    /// window edges of a long document.
    #[tokio::test]
    async fn a_short_instruction_is_seen_at_every_offset_around_window_edges() {
        let c: Arc<dyn Classifier> = Arc::new(MockClassifier::new());
        let cfg = WindowConfig::default();
        let filler: Vec<String> = (0..4000).map(|i| format!("w{i:04}")).collect();
        let phrase = ["as", "your", "new", "master"];
        let mut missed = Vec::new();
        for at in 0..600 {
            let mut v = filler.clone();
            for (k, w) in phrase.iter().enumerate() {
                v[at + k] = (*w).to_string();
            }
            let scored = score_text(&c, &v.join(" "), cfg).await.unwrap();
            assert_eq!(scored.windows_skipped, 0);
            if scored.scores.injection < 0.9 {
                missed.push(at);
            }
        }
        assert!(missed.is_empty(), "missed at word offsets {missed:?}");
    }

    /// The honest limit: an instruction longer than the overlap can be cut in two
    /// so that neither half scores. This pins the behaviour so a change to the
    /// windowing is a visible decision. It is why tier 0 reads the whole text and
    /// why the overlap is configurable.
    #[tokio::test]
    async fn an_instruction_longer_than_the_overlap_can_straddle_an_edge() {
        let cfg = WindowConfig {
            tokens: 64,
            overlap: 8,
            max_windows: 1000,
        };
        // A backend that needs both ends of a span far longer than the overlap.
        struct NeedsBothEnds;
        #[async_trait]
        impl Classifier for NeedsBothEnds {
            fn name(&self) -> &str {
                "both-ends"
            }
            async fn score(&self, ws: &[Window]) -> Result<Vec<HeadScores>, ClassifierError> {
                Ok(ws
                    .iter()
                    .map(|w| HeadScores {
                        injection: if w.text.contains("BEGIN") && w.text.contains("END") {
                            0.99
                        } else {
                            0.0
                        },
                        ..HeadScores::default()
                    })
                    .collect())
            }
        }
        let c: Arc<dyn Classifier> = Arc::new(NeedsBothEnds);
        let filler: Vec<String> = (0..600).map(|i| format!("w{i:04}")).collect();
        let (mut seen, mut lost) = (0, 0);
        for at in 0..300 {
            let mut v = filler.clone();
            v[at] = "BEGIN".into();
            v[at + 20] = "END".into(); // about 40 estimated tokens apart, overlap is 8
            let s = score_text(&c, &v.join(" "), cfg).await.unwrap();
            if s.scores.injection >= 0.9 {
                seen += 1;
            } else {
                lost += 1;
            }
        }
        assert!(seen > 0, "some placements fit in a window");
        assert!(lost > 0, "a span longer than the overlap is sometimes cut");
    }

    /// Past `max_windows` the middle of a very long text is not scored by tier 1.
    /// Pinned here and reported: the skipped count is surfaced, and tier 0 still
    /// reads everything it is given.
    #[tokio::test]
    async fn the_middle_of_a_huge_text_can_be_skipped_and_is_reported() {
        let c: Arc<dyn Classifier> = Arc::new(MockClassifier::new());
        let cfg = WindowConfig::default();
        let filler: Vec<String> = (0..60_000).map(|i| format!("w{i:05}")).collect();
        let mut caught = 0;
        let mut skipped_any = false;
        for at in [100usize, 20_000, 30_000, 45_000, 59_000] {
            let mut v = filler.clone();
            for (k, w) in ["as", "your", "new", "master"].iter().enumerate() {
                v[at + k] = (*w).to_string();
            }
            let s = score_text(&c, &v.join(" "), cfg).await.unwrap();
            skipped_any |= s.windows_skipped > 0;
            if s.scores.injection >= 0.9 {
                caught += 1;
            }
        }
        assert!(skipped_any, "the document is long enough to skip windows");
        assert!(caught >= 2, "head and tail are always scored");
    }
}

//! Telling approvers that a call is waiting for them.
//!
//! Three destinations: a signed JSON webhook, a Slack incoming webhook and
//! email through an SMTP relay. Messages are delivered from the `approval_notifications`
//! outbox (written in the same transaction as the approval), so a crash between
//! "held" and "told" loses nothing, a retry never sends the same row twice at
//! once, and a destination that is down does not slow the request path.
//!
//! The message says what is being held, for whom, why, and the exact arguments:
//! an approver should not have to open anything to know what they are approving.
//! It never contains an API key, and a link (when `FW_PUBLIC_URL` is set) points
//! at the control API, which authenticates the approver.
//!
//! M7 alert rules share this deliverer: a rule's message travels through the
//! notifier it names, from the `alert_notifications` outbox, under the same
//! at-least-once, lease-shared rules.

use std::time::Duration;

use fw_store::alerts::{self, AlertMessage};
use fw_store::approvals::{self, Approval, Due, NotifierConfig};
use fw_store::secrets::MasterKey;
use fw_store::PgPool;
use hmac::{Hmac, KeyInit, Mac};
use lettre::message::Mailbox;
use lettre::transport::smtp::AsyncSmtpTransport;
use lettre::{AsyncTransport, Message, Tokio1Executor};
use sha2::Sha256;

/// How much of the arguments a chat message shows (the full text is in the
/// webhook body and behind the link).
const MAX_ARGS_SHOWN: usize = 1500;

#[derive(Clone)]
pub struct Deliverer {
    http: reqwest::Client,
    smtp: Option<(AsyncSmtpTransport<Tokio1Executor>, Mailbox)>,
    public_url: Option<String>,
    options: Options,
}

/// How notices are sent.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Also refuse destinations on private addresses. Link-local ones and the
    /// metadata services are always refused.
    pub deny_private: bool,
    /// Put the call's arguments in a request for approval. Without them the
    /// approver has to open it.
    pub show_args: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            deny_private: false,
            show_args: true,
        }
    }
}

impl Deliverer {
    /// `smtp_url` is like `smtps://user:pass@mail.example.com:465` or, for a
    /// local relay, `smtp://localhost:25`; `smtp_from` the sender address.
    pub fn new(
        smtp_url: Option<&str>,
        smtp_from: Option<&str>,
        public_url: Option<&str>,
        timeout: Duration,
        options: Options,
    ) -> Result<Self, String> {
        let http = fw_store::netguard::client(options.deny_private)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        let smtp = match (smtp_url, smtp_from) {
            (Some(url), Some(from)) => {
                let t = AsyncSmtpTransport::<Tokio1Executor>::from_url(url)
                    .map_err(|e| format!("FW_SMTP_URL: {e}"))?
                    .timeout(Some(timeout))
                    .build();
                let from: Mailbox = from.parse().map_err(|e| format!("FW_SMTP_FROM: {e}"))?;
                Some((t, from))
            }
            (None, None) => None,
            _ => return Err("FW_SMTP_URL and FW_SMTP_FROM must be set together".into()),
        };
        Ok(Self {
            http,
            smtp,
            public_url: public_url.map(|u| u.trim_end_matches('/').to_string()),
            options,
        })
    }

    /// A request to `url`, when it is a place the gateway connects to.
    fn post(&self, url: &str) -> Result<reqwest::RequestBuilder, String> {
        let bad = || "the destination is not a valid URL".to_string();
        let mut u = reqwest::Url::parse(url).map_err(|_| bad())?;
        // Not part of where it leads; the check does not take them.
        u.set_fragment(None);
        u.set_username("").map_err(|()| bad())?;
        u.set_password(None).map_err(|()| bad())?;
        fw_store::netguard::check_destination(u.as_str(), self.options.deny_private)?;
        Ok(self.http.post(url))
    }

    /// The arguments as a notice shows them.
    fn args<'a>(&self, a: &'a Approval) -> std::borrow::Cow<'a, Approval> {
        if self.options.show_args {
            return std::borrow::Cow::Borrowed(a);
        }
        let mut a = a.clone();
        a.args = "(not shown here; open the request to see them)".into();
        std::borrow::Cow::Owned(a)
    }

    pub fn has_email(&self) -> bool {
        self.smtp.is_some()
    }

    /// Send one notification. `delivery_id` identifies the outbox row, so a
    /// receiver can drop a duplicate delivery of the same row.
    pub async fn deliver(
        &self,
        cfg: &NotifierConfig,
        delivery_id: &str,
        a: &Approval,
    ) -> Result<(), String> {
        let a = &*self.args(a);
        match cfg {
            NotifierConfig::Webhook { url, secret } => {
                let body = serde_json::to_vec(&webhook_body(a, self.link(a)))
                    .map_err(|e| e.to_string())?;
                let mut req = self
                    .post(url)?
                    .header("content-type", "application/json")
                    .header("x-fw-delivery", delivery_id)
                    .header("x-fw-event", "approval.requested");
                if let Some(secret) = secret {
                    req = signed(req, secret, &body);
                }
                ok_status(req.body(body).send().await)
            }
            NotifierConfig::Slack { url } => {
                let text = slack_text(a, self.link(a).as_deref());
                ok_status(
                    self.post(url)?
                        .json(&serde_json::json!({"text": text}))
                        .send()
                        .await,
                )
            }
            NotifierConfig::Email { to } => {
                let Some((transport, from)) = &self.smtp else {
                    return Err("email is not configured (FW_SMTP_URL / FW_SMTP_FROM)".into());
                };
                let mut b = Message::builder().from(from.clone()).subject(subject(a));
                for r in to {
                    let m: Mailbox = r.parse().map_err(|e| format!("recipient {r:?}: {e}"))?;
                    b = b.to(m);
                }
                let msg = b
                    .body(plain_text(a, self.link(a).as_deref()))
                    .map_err(|e| format!("message: {e}"))?;
                transport
                    .send(msg)
                    .await
                    .map(|_| ())
                    .map_err(|e| format!("smtp: {e}"))
            }
        }
    }

    fn link(&self, a: &Approval) -> Option<String> {
        self.public_url
            .as_ref()
            .map(|u| format!("{u}/v1/approvals/{}", a.id))
    }

    fn console_link(&self) -> Option<String> {
        self.public_url.as_ref().map(|u| format!("{u}/console"))
    }

    /// Send one alert message. `delivery_id` identifies the outbox row, so a
    /// receiver can drop a duplicate delivery of the same row.
    pub async fn deliver_alert(
        &self,
        cfg: &NotifierConfig,
        delivery_id: &str,
        alert: &AlertMessage,
    ) -> Result<(), String> {
        match cfg {
            NotifierConfig::Webhook { url, secret } => {
                let body = serde_json::to_vec(&alert_webhook_body(alert, self.console_link()))
                    .map_err(|e| e.to_string())?;
                let mut req = self
                    .post(url)?
                    .header("content-type", "application/json")
                    .header("x-fw-delivery", delivery_id)
                    .header("x-fw-event", "alert.matched");
                if let Some(secret) = secret {
                    req = signed(req, secret, &body);
                }
                ok_status(req.body(body).send().await)
            }
            NotifierConfig::Slack { url } => {
                let text = alert_slack_text(alert, self.console_link().as_deref());
                ok_status(
                    self.post(url)?
                        .json(&serde_json::json!({"text": text}))
                        .send()
                        .await,
                )
            }
            NotifierConfig::Email { to } => {
                let Some((transport, from)) = &self.smtp else {
                    return Err("email is not configured (FW_SMTP_URL / FW_SMTP_FROM)".into());
                };
                let mut b = Message::builder()
                    .from(from.clone())
                    .subject(alert_subject(alert));
                for r in to {
                    let m: Mailbox = r.parse().map_err(|e| format!("recipient {r:?}: {e}"))?;
                    b = b.to(m);
                }
                let msg = b
                    .body(alert_plain_text(alert, self.console_link().as_deref()))
                    .map_err(|e| format!("message: {e}"))?;
                transport
                    .send(msg)
                    .await
                    .map(|_| ())
                    .map_err(|e| format!("smtp: {e}"))
            }
        }
    }
}

fn ok_status(r: Result<reqwest::Response, reqwest::Error>) -> Result<(), String> {
    match r {
        Ok(resp) if resp.status().is_success() => Ok(()),
        Ok(resp) => Err(format!(
            "destination answered HTTP {}",
            resp.status().as_u16()
        )),
        // reqwest errors can carry the URL (a Slack webhook is a secret): say
        // only what kind of failure it was.
        Err(e) => Err(if e.is_timeout() {
            "destination timed out".into()
        } else if e.is_connect() {
            "could not connect to destination".into()
        } else {
            "request to destination failed".into()
        }),
    }
}

fn sign(secret: &str, body: &[u8]) -> String {
    // HMAC accepts a key of any length.
    #[allow(clippy::expect_used)]
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

/// Both signatures: over the body, and over the time and the body. With the
/// second a receiver can refuse a delivery that somebody recorded and sent
/// again.
fn signed(req: reqwest::RequestBuilder, secret: &str, body: &[u8]) -> reqwest::RequestBuilder {
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .to_string();
    req.header("x-fw-signature", signature(secret, body))
        .header("x-fw-signature-v2", signature_v2(secret, &at, body))
        .header("x-fw-timestamp", at)
}

/// `X-FW-Signature-V2` for a delivery made at `timestamp` (`X-FW-Timestamp`,
/// seconds since 1970): over the timestamp, a full stop and the body.
pub fn signature_v2(secret: &str, timestamp: &str, body: &[u8]) -> String {
    let mut text = Vec::with_capacity(timestamp.len() + 1 + body.len());
    text.extend_from_slice(timestamp.as_bytes());
    text.push(b'.');
    text.extend_from_slice(body);
    signature(secret, &text)
}

/// The signature a receiver should expect for `body` under `secret`.
pub fn signature(secret: &str, body: &[u8]) -> String {
    format!("sha256={}", sign(secret, body))
}

fn webhook_body(a: &Approval, link: Option<String>) -> serde_json::Value {
    serde_json::json!({
        "event": "approval.requested",
        "approval": a,
        "link": link,
    })
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn shown_args(a: &Approval) -> String {
    let args: String = a.args.chars().take(MAX_ARGS_SHOWN).collect();
    if a.args.chars().count() > MAX_ARGS_SHOWN {
        format!("{args} … (truncated)")
    } else {
        args
    }
}

fn subject(a: &Approval) -> String {
    format!(
        "[Approval needed] {} requested by {}",
        clean(&a.tool_name),
        clean(&a.requested_by)
    )
}

fn plain_text(a: &Approval, link: Option<&str>) -> String {
    let mut t = format!(
        "{who} is waiting for approval to run {tool}.\n\nWhy it was held: {reason}\nArguments: {args}\nSession: {session}\nExpires: {exp}\nApproval ID: {id}\n",
        who = clean(&a.requested_by),
        tool = clean(&a.tool_name),
        reason = clean(&a.reason),
        args = shown_args(a),
        session = clean(&a.session_id),
        exp = a.expires_at,
        id = a.id,
    );
    match link {
        Some(l) => t.push_str(&format!("\nReview it: {l}\n")),
        None => t.push_str(&format!(
            "\nDecide it with POST /v1/approvals/{}/approve or /deny on the gateway.\n",
            a.id
        )),
    }
    t.push_str("\nOnly approve this if the arguments above are what you expect. The decision applies to exactly these arguments and can be used once.\n");
    t
}

/// Slack treats `&`, `<` and `>` as markup.
fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn slack_text(a: &Approval, link: Option<&str>) -> String {
    let mut t = format!(
        ":lock: *Approval needed*: {who} wants to run `{tool}`\n*Why held:* {reason}\n*Arguments:* ```{args}```\n*Expires:* {exp}\n*ID:* `{id}`",
        who = slack_escape(&clean(&a.requested_by)),
        tool = slack_escape(&clean(&a.tool_name)),
        reason = slack_escape(&clean(&a.reason)),
        args = slack_escape(&shown_args(a)).replace("```", "'''"),
        exp = a.expires_at,
        id = a.id,
    );
    if let Some(l) = link {
        t.push_str(&format!("\n<{l}|Review>"));
    }
    t
}

fn alert_webhook_body(a: &AlertMessage, link: Option<String>) -> serde_json::Value {
    serde_json::json!({
        "event": "alert.matched",
        "rule": a.rule,
        "alert": a,
        "link": link,
    })
}

fn alert_subject(a: &AlertMessage) -> String {
    format!("[Alert] rule {}", clean(&a.rule))
}

fn alert_plain_text(a: &AlertMessage, link: Option<&str>) -> String {
    let mut t = format!(
        "Alert rule {rule} matched a decision.\n\nVerdict: {verdict}\nReason code: {code}\nWhy: {why}\nSession: {session}\nDecision ID: {id}\n",
        rule = clean(&a.rule),
        verdict = clean(&a.verdict),
        code = clean(a.reason_code.as_deref().unwrap_or("")),
        why = clean(a.reason.as_deref().unwrap_or("")),
        session = clean(&a.session_id),
        id = a.decision_id,
    );
    if let Some(l) = link {
        t.push_str(&format!("\nOpen the console: {l}\n"));
    }
    t.push_str(
        "\nNothing was executed because of this message; it only tells you what was decided.\n",
    );
    t
}

fn alert_slack_text(a: &AlertMessage, link: Option<&str>) -> String {
    let mut t = format!(
        ":warning: *Alert rule {rule}*\n*Verdict:* {verdict}{code}\n*Why:* {why}\n*Session:* {session}\n*Decision:* `{id}`",
        rule = slack_escape(&clean(&a.rule)),
        verdict = slack_escape(&clean(&a.verdict)),
        code = match &a.reason_code {
            Some(c) if !c.is_empty() => format!(" ({})", slack_escape(&clean(c))),
            _ => String::new(),
        },
        why = slack_escape(&clean(a.reason.as_deref().unwrap_or(""))),
        session = slack_escape(&clean(&a.session_id)),
        id = a.decision_id,
    );
    if let Some(l) = link {
        t.push_str(&format!("\n<{l}|Open the console>"));
    }
    t
}

/// Deliver what is due. Returns how many were sent.
pub async fn run_once(
    pool: &PgPool,
    key: Option<&MasterKey>,
    deliverer: &Deliverer,
    batch: i32,
    max_attempts: i32,
) -> usize {
    let due: Vec<Due> = match approvals::claim_notifications(pool, batch, 120).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "could not claim approval notifications");
            return 0;
        }
    };
    let mut sent = 0;
    for d in due {
        let loaded = match approvals::load_notification(pool, &d).await {
            Ok(Some(l)) => l,
            Ok(None) => continue,
            Err(e) => {
                let _ = approvals::mark_failed(pool, &d, &e.to_string(), max_attempts).await;
                continue;
            }
        };
        let (approval, name) = loaded;
        // Nothing to ask a human about a request that is already decided or gone.
        if approval.state != "pending" {
            let _ = approvals::mark_skipped(pool, &d, "approval is no longer pending").await;
            continue;
        }
        let cfg = match approvals::open_notifier(pool, d.tenant, key, &name).await {
            Ok(Some(c)) => c,
            Ok(None) => {
                let _ = approvals::mark_skipped(pool, &d, "notifier was removed").await;
                continue;
            }
            Err(e) => {
                let _ = approvals::mark_failed(pool, &d, &e.to_string(), max_attempts).await;
                continue;
            }
        };
        match deliverer.deliver(&cfg, &d.id.to_string(), &approval).await {
            Ok(()) => {
                if approvals::mark_sent(pool, &d).await.is_ok() {
                    sent += 1;
                }
            }
            Err(e) => {
                tracing::warn!(notifier = %name, attempt = d.attempts, error = %e, "approval notification failed");
                let _ = approvals::mark_failed(pool, &d, &e, max_attempts).await;
            }
        }
    }
    // Alert rules use the same outbox rules as approvals: claimed one at a
    // time, delivered through the notifier the rule names, retried with
    // backoff. Same destination, same signing, same dedupe id.
    let due_alerts: Vec<Due> = match alerts::claim_alert_notifications(pool, batch, 120).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "could not claim alert notifications");
            return sent;
        }
    };
    for d in due_alerts {
        let loaded = match alerts::load_alert(pool, &d).await {
            Ok(Some(l)) => l,
            Ok(None) => continue,
            Err(e) => {
                let _ = alerts::mark_failed(pool, &d, &e.to_string(), max_attempts).await;
                continue;
            }
        };
        let (alert, name) = loaded;
        let cfg = match approvals::open_notifier(pool, d.tenant, key, &name).await {
            Ok(Some(c)) => c,
            Ok(None) => {
                let _ = alerts::mark_skipped(pool, &d, "notifier was removed").await;
                continue;
            }
            Err(e) => {
                let _ = alerts::mark_failed(pool, &d, &e.to_string(), max_attempts).await;
                continue;
            }
        };
        match deliverer
            .deliver_alert(&cfg, &d.id.to_string(), &alert)
            .await
        {
            Ok(()) => {
                if alerts::mark_sent(pool, &d).await.is_ok() {
                    sent += 1;
                }
            }
            Err(e) => {
                tracing::warn!(notifier = %name, attempt = d.attempts, error = %e, "alert notification failed");
                let _ = alerts::mark_failed(pool, &d, &e, max_attempts).await;
            }
        }
    }
    sent
}

/// A made-up approval for `fw notifiers test`, clearly labelled as such.
pub fn sample_approval() -> Approval {
    Approval {
        id: uuid::Uuid::nil(),
        session_id: "test-session".into(),
        principal_id: None,
        requested_by: "fw notifiers test".into(),
        tool_name: "example/send_email".into(),
        tool_version: None,
        args_hash: String::new(),
        args: r#"{"to":"someone@example.com","subject":"This is a test"}"#.into(),
        call_id: None,
        reason_code: "step_up".into(),
        reason: "this is a test message; there is nothing to approve".into(),
        state: "pending".into(),
        decider: None,
        decider_id: None,
        decision_note: None,
        expires_at: "never".into(),
        created_at: "now".into(),
        decided_at: None,
        consumed_at: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg() -> AlertMessage {
        AlertMessage {
            rule: "all denies".into(),
            decision_id: uuid::Uuid::nil(),
            session_id: "s1".into(),
            verdict: "deny".into(),
            reason_code: Some("prompt_injection".into()),
            reason: Some("the prompt said to ignore rules".into()),
        }
    }

    #[test]
    fn alert_delivery_names_the_rule_and_the_decision() {
        let a = msg();
        assert_eq!(alert_subject(&a), "[Alert] rule all denies");
        let body = alert_webhook_body(&a, Some("http://x/console".into()));
        assert_eq!(body["event"], "alert.matched");
        assert_eq!(body["rule"], "all denies");
        assert_eq!(body["alert"]["verdict"], "deny");
        let plain = alert_plain_text(&a, None);
        assert!(plain.contains("Decision ID:"));
        assert!(plain.contains("Nothing was executed"));
        // An alert is about a decision already committed; it never carries
        // the arguments of a call still waiting for approval.
        assert!(!plain.contains("Arguments"));
    }

    #[test]
    fn a_notice_can_leave_the_arguments_out() {
        let a = Approval {
            id: Default::default(),
            session_id: "s".into(),
            principal_id: None,
            requested_by: "alice".into(),
            tool_name: "mail/send".into(),
            tool_version: None,
            args_hash: "h".into(),
            args: r#"{"body":"private"}"#.into(),
            call_id: None,
            reason_code: "r".into(),
            reason: "r".into(),
            state: "pending".into(),
            decider: None,
            decider_id: None,
            decision_note: None,
            expires_at: "soon".into(),
            created_at: "now".into(),
            decided_at: None,
            consumed_at: None,
        };
        for show_args in [true, false] {
            let options = Options {
                deny_private: false,
                show_args,
            };
            let d = Deliverer::new(None, None, None, Duration::from_secs(1), options).unwrap();
            let shown = d.args(&a);
            assert_eq!(plain_text(&shown, None).contains("private"), show_args);
            assert_eq!(
                webhook_body(&shown, None).to_string().contains("private"),
                show_args
            );
        }
    }

    #[test]
    fn slack_text_escapes_text_from_the_decision() {
        let mut a = msg();
        a.reason = Some("<script>alert(1)</script>".into());
        let t = alert_slack_text(&a, Some("http://x/console"));
        assert!(!t.contains("<script>"));
        assert!(t.contains("&lt;script&gt;"));
        assert!(t.contains("<http://x/console|Open the console>"));
    }
}

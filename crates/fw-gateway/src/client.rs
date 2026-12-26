//! The client's address (M16): the connection's peer, or, when the peer is a
//! proxy the operator trusts, the address that proxy says it forwarded for.
//!
//! `X-Forwarded-For` and `Forwarded` are read right to left and the first
//! address that is not a trusted proxy is the client; everything to its left
//! was written by the client itself and is ignored. With no trusted proxies
//! (the default) the headers are never read, so a client cannot claim another
//! address.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;

use crate::AppState;

/// An address range, `10.0.0.0/8` or a bare address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl std::str::FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, p) = s.split_once('/').unwrap_or((s, ""));
        let addr: IpAddr = a.parse().map_err(|_| format!("`{s}` is not an address"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = if p.is_empty() {
            max
        } else {
            p.parse::<u8>()
                .ok()
                .filter(|n| *n <= max)
                .ok_or_else(|| format!("`{s}` has a bad prefix length"))?
        };
        Ok(Self { addr, prefix })
    }
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    }
}

/// IPv4-mapped IPv6 addresses (from a dual-stack listener) as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// The client address of a request, as a request extension.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientAddr(pub Option<IpAddr>);

/// The addresses a `Forwarded` header lists in its `for=` parameters, or
/// `X-Forwarded-For` when there is no `Forwarded`, oldest first. An item that
/// is not an address (`unknown`, an obfuscated name) is `None`.
fn forwarded_chain(headers: &HeaderMap) -> Vec<Option<IpAddr>> {
    let joined = |name: &str| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(",")
    };
    let forwarded = joined("forwarded");
    if !forwarded.is_empty() {
        return forwarded
            .split(',')
            .filter_map(|elem| {
                elem.split(';').find_map(|pair| {
                    let (k, v) = pair.trim().split_once('=')?;
                    k.eq_ignore_ascii_case("for").then(|| {
                        let v = v.trim().trim_matches('"');
                        // `[2001:db8::1]:4711`, `192.0.2.1:4711` or bare.
                        let host = match v.strip_prefix('[') {
                            Some(rest) => rest.split(']').next().unwrap_or(""),
                            None => v
                                .rsplit_once(':')
                                .filter(|_| v.matches(':').count() == 1)
                                .map_or(v, |(h, _)| h),
                        };
                        host.parse().ok()
                    })
                })
            })
            .collect();
    }
    joined("x-forwarded-for")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().ok())
        .collect()
}

/// The client address of a request that arrived from `peer`.
pub fn resolve(peer: Option<IpAddr>, headers: &HeaderMap, trusted: &[Cidr]) -> Option<IpAddr> {
    let peer = canonical(peer?);
    let is_trusted = |ip: IpAddr| trusted.iter().any(|c| c.contains(ip));
    if !is_trusted(peer) {
        return Some(peer);
    }
    let mut client = peer;
    for hop in forwarded_chain(headers).into_iter().rev() {
        match hop.map(canonical) {
            // A hop the proxies could not name: stop at the last one known.
            None => break,
            Some(ip) => {
                client = ip;
                if !is_trusted(ip) {
                    break;
                }
            }
        }
    }
    Some(client)
}

/// Middleware: work out the client address once and attach it.
pub async fn layer(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let method = req.method().to_string();
    let path = req.uri().path().to_string();

    if st.config.debug_log_requests {
        tracing::debug!(method, path, ?peer, "debug request");
    }

    let addr = resolve(
        peer.map(|p| p.ip()),
        req.headers(),
        &st.config.trusted_proxies,
    );
    req.extensions_mut().insert(ClientAddr(addr));
    let resp = next.run(req).await;

    if st.config.debug_log_requests {
        tracing::debug!(
            method,
            path,
            ?peer,
            status = resp.status().as_u16(),
            "debug response"
        );
    }

    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn ranges_match_by_prefix() {
        let c: Cidr = "10.1.0.0/16".parse().unwrap();
        assert!(c.contains(ip("10.1.200.3")));
        assert!(!c.contains(ip("10.2.0.1")));
        assert!(c.contains(ip("::ffff:10.1.0.9")), "IPv4-mapped");
        let c: Cidr = "2001:db8::/32".parse().unwrap();
        assert!(c.contains(ip("2001:db8:ffff::1")));
        assert!("0.0.0.0/0".parse::<Cidr>().unwrap().contains(ip("8.8.8.8")));
        assert!("10.0.0.1/33".parse::<Cidr>().is_err());
    }

    #[test]
    fn forwarded_headers_count_only_from_trusted_proxies() {
        let lb: Vec<Cidr> = vec!["10.0.0.0/8".parse().unwrap()];
        let h = headers(&[("x-forwarded-for", "1.2.3.4, 198.51.100.7, 10.0.0.5")]);
        // From the load balancer: the right-most untrusted hop. `1.2.3.4` was
        // written by the client and is not believed.
        assert_eq!(
            resolve(Some(ip("10.0.0.9")), &h, &lb),
            Some(ip("198.51.100.7"))
        );
        // From anyone else: the peer, whatever the header says.
        assert_eq!(
            resolve(Some(ip("203.0.113.1")), &h, &lb),
            Some(ip("203.0.113.1"))
        );
        // No trusted proxies: headers are never read.
        assert_eq!(resolve(Some(ip("10.0.0.9")), &h, &[]), Some(ip("10.0.0.9")));
        // `Forwarded` wins over `X-Forwarded-For`, with ports and brackets.
        let h = headers(&[
            (
                "forwarded",
                r#"for="[2001:db8::7]:4711";proto=https, for=10.0.0.4:80"#,
            ),
            ("x-forwarded-for", "9.9.9.9"),
        ]);
        assert_eq!(
            resolve(Some(ip("10.0.0.9")), &h, &lb),
            Some(ip("2001:db8::7"))
        );
        // An unknown hop stops the walk at the last address known.
        let h = headers(&[("x-forwarded-for", "198.51.100.7, unknown, 10.0.0.5")]);
        assert_eq!(resolve(Some(ip("10.0.0.9")), &h, &lb), Some(ip("10.0.0.5")));
        assert_eq!(resolve(None, &h, &lb), None);
    }
}

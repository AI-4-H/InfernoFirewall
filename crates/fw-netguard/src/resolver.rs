//! The address checks at connect time.

use std::net::{IpAddr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::check_ip;

/// Resolves host names and drops the answers the firewall must not connect to,
/// so a name that resolves to the metadata service (or, when configured, to a
/// private address) fails at connect time rather than only at the moment the
/// row naming it was written. A literal address in a URL never reaches a
/// resolver: check it with [`crate::check_destination`].
pub struct GuardedResolver {
    pub deny_private: bool,
    /// The setting to name when only `deny_private` refused the address.
    pub setting: Option<&'static str>,
}

/// A client for a destination somebody configured: it checks the address when it
/// connects (a literal one never gets that far, see
/// [`crate::check_destination`]) and follows no redirect, because the place it
/// leads to is not the one that was configured.
pub fn client(deny_private: bool) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .dns_resolver(std::sync::Arc::new(GuardedResolver {
            deny_private,
            setting: None,
        }))
        .redirect(reqwest::redirect::Policy::none())
}

/// How to allow an address that only `deny_private` refuses.
pub fn private_hint(setting: Option<&'static str>, deny_private: bool, ip: IpAddr) -> String {
    match setting {
        Some(s) if deny_private && check_ip(ip, false).is_ok() => {
            format!(" (set {s}=false for a self-hosted provider)")
        }
        _ => String::new(),
    }
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let deny_private = self.deny_private;
        let setting = self.setting;
        Box::pin(async move {
            let host = name.as_str().to_string();
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let (ok, refused): (Vec<_>, Vec<_>) = found
                .into_iter()
                .partition(|a| check_ip(a.ip(), deny_private).is_ok());
            if ok.is_empty() {
                let first = refused.first().map(|a| a.ip());
                let why = first
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "no address".into());
                let suffix = first
                    .map(|ip| private_hint(setting, deny_private, ip))
                    .unwrap_or_default();
                let err: Box<dyn std::error::Error + Send + Sync> = format!(
                    "{host} resolves to {why}, which the gateway does not connect to{suffix}"
                )
                .into();
                return Err(err);
            }
            let addrs: Addrs = Box::new(ok.into_iter());
            Ok(addrs)
        })
    }
}

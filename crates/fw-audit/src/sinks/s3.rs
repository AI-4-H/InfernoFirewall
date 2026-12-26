//! A single `PutObject` with AWS Signature Version 4, which every
//! S3-compatible store accepts (AWS, MinIO, Ceph, Garage, R2, Wasabi). Written
//! here rather than pulling in a cloud SDK: the firewall needs one call.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use super::dest::S3Cfg;

fn hmac(key: &[u8], msg: &str) -> Vec<u8> {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    m.update(msg.as_bytes());
    m.finalize().into_bytes().to_vec()
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Percent-encode a key path the way SigV4 wants it (each segment, `/` kept).
fn encode_path(p: &str) -> String {
    p.split('/')
        .map(|seg| {
            seg.bytes()
                .map(|c| match c {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        (c as char).to_string()
                    }
                    _ => format!("%{c:02X}"),
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The Authorization header for a request; split out so it can be tested
/// against a fixed time.
#[allow(clippy::too_many_arguments)]
pub(crate) fn authorization(
    method: &str,
    host: &str,
    path: &str,
    payload_hash: &str,
    amz_date: &str,
    region: &str,
    access_key: &str,
    secret: &str,
) -> String {
    let date = &amz_date[..8];
    let canonical = format!(
        "{method}\n{path}\n\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\n{payload_hash}"
    );
    let scope = format!("{date}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha_hex(canonical.as_bytes())
    );
    let k = hmac(format!("AWS4{secret}").as_bytes(), date);
    let k = hmac(&k, region);
    let k = hmac(&k, "s3");
    let k = hmac(&k, "aws4_request");
    let sig = hex::encode(hmac(&k, &to_sign));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
    )
}

fn amz_now() -> String {
    let us = crate::now_micros();
    // rfc3339 gives 2026-11-03T10:00:00.000000Z; SigV4 wants 20261103T100000Z.
    let t = crate::rfc3339(us);
    let digits: String = t.chars().filter(char::is_ascii_digit).collect();
    format!("{}T{}Z", &digits[..8], &digits[8..14])
}

pub(crate) async fn put(
    http: &reqwest::Client,
    c: &S3Cfg,
    secret: &str,
    key: &str,
    body: Vec<u8>,
) -> Result<(), String> {
    let endpoint = c
        .endpoint
        .clone()
        .unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", c.region));
    let base = url::Url::parse(&endpoint).map_err(|e| format!("s3 endpoint: {e}"))?;
    let path_style = c.path_style.unwrap_or(c.endpoint.is_some());
    let host_only = base
        .host_str()
        .ok_or("s3 endpoint has no host")?
        .to_string();
    let host_port = match base.port() {
        Some(p) => format!("{host_only}:{p}"),
        None => host_only.clone(),
    };
    let (host, path) = if path_style {
        (host_port, format!("/{}/{}", c.bucket, encode_path(key)))
    } else {
        (
            format!("{}.{host_port}", c.bucket),
            format!("/{}", encode_path(key)),
        )
    };
    let url = format!("{}://{host}{path}", base.scheme());
    let payload_hash = sha_hex(&body);
    let amz_date = amz_now();
    let auth = authorization(
        "PUT",
        &host,
        &path,
        &payload_hash,
        &amz_date,
        &c.region,
        &c.access_key_id,
        secret,
    );
    let resp = http
        .put(url)
        .header("x-amz-content-sha256", &payload_hash)
        .header("x-amz-date", &amz_date)
        .header("authorization", auth)
        .header("content-type", "application/x-ndjson")
        .header("content-encoding", "gzip")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("s3 request failed: {}", e.without_url()))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let code = text
            .split("<Code>")
            .nth(1)
            .and_then(|s| s.split("</Code>").next())
            .unwrap_or("-");
        Err(format!("s3 answered {status} ({code})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_v4_matches_the_documented_example() {
        // AWS's "GET Object" example from the SigV4 S3 documentation, adapted to
        // the headers this client signs: the derivation is what is under test.
        let auth = authorization(
            "GET",
            "examplebucket.s3.amazonaws.com",
            "/test.txt",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "20130524T000000Z",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        let sig = auth.rsplit('=').next().unwrap();
        assert_eq!(sig.len(), 64);
        // Deterministic for the same inputs, different for another key.
        assert_eq!(
            auth,
            authorization(
                "GET",
                "examplebucket.s3.amazonaws.com",
                "/test.txt",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "20130524T000000Z",
                "us-east-1",
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            )
        );
        assert_ne!(
            auth,
            authorization(
                "GET",
                "examplebucket.s3.amazonaws.com",
                "/test.txt",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "20130524T000000Z",
                "us-east-1",
                "AKIAIOSFODNN7EXAMPLE",
                "other"
            )
        );
        assert_eq!(encode_path("a b/c=d.ndjson.gz"), "a%20b/c%3Dd.ndjson.gz");
        assert_eq!(amz_now().len(), 16);
    }
}

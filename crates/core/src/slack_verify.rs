use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

pub const MAX_TIMESTAMP_DRIFT_SECS: i64 = 300;
const SIGNATURE_PREFIX: &str = "v0=";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("missing or empty signing secret")]
    MissingSigningSecret,
    #[error("invalid X-Slack-Request-Timestamp header")]
    InvalidTimestamp,
    #[error("request timestamp outside allowed replay window")]
    TimestampOutOfRange,
    #[error("invalid X-Slack-Signature header format")]
    InvalidSignatureFormat,
    #[error("Slack request signature mismatch")]
    SignatureMismatch,
}

/// Verifies a Slack webhook HMAC-SHA256 signature with replay-window enforcement.
pub fn verify_slack_signature(
    signing_secret: &str,
    timestamp_header: &str,
    signature_header: &str,
    raw_body: &[u8],
    now_unix_secs: i64,
) -> Result<(), VerifyError> {
    if signing_secret.is_empty() {
        return Err(VerifyError::MissingSigningSecret);
    }

    let ts: i64 = timestamp_header
        .trim()
        .parse()
        .map_err(|_| VerifyError::InvalidTimestamp)?;

    if now_unix_secs.abs_diff(ts) > MAX_TIMESTAMP_DRIFT_SECS as u64 {
        return Err(VerifyError::TimestampOutOfRange);
    }

    let sig_hex = signature_header
        .trim()
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or(VerifyError::InvalidSignatureFormat)?;

    if sig_hex.len() != 64 {
        return Err(VerifyError::InvalidSignatureFormat);
    }

    let expected_bytes = hex::decode(sig_hex).map_err(|_| VerifyError::InvalidSignatureFormat)?;

    let mut mac = HmacSha256::new_from_slice(signing_secret.as_bytes())
        .map_err(|_| VerifyError::MissingSigningSecret)?;
    mac.update(b"v0:");
    mac.update(timestamp_header.trim().as_bytes());
    mac.update(b":");
    mac.update(raw_body);

    mac.verify_slice(&expected_bytes)
        .map_err(|_| VerifyError::SignatureMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &str, ts: &str, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(b"v0:");
        mac.update(ts.as_bytes());
        mac.update(b":");
        mac.update(body);
        format!("v0={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn accepts_valid_signature_within_window() {
        let secret = "8f742231b10e8888abcd99yyyzzz85a5";
        let ts = "1700000000";
        let body = b"command=%2Fsecret&text=hello";
        let sig = sign(secret, ts, body);

        assert!(verify_slack_signature(secret, ts, &sig, body, 1_700_000_000).is_ok());
        assert!(verify_slack_signature(secret, ts, &sig, body, 1_700_000_300).is_ok());
        assert!(verify_slack_signature(secret, ts, &sig, body, 1_699_999_700).is_ok());
    }

    #[test]
    fn rejects_expired_and_future_timestamps() {
        let secret = "test-secret";
        let ts = "1700000000";
        let body = b"payload={}";
        let sig = sign(secret, ts, body);

        assert_eq!(
            verify_slack_signature(secret, ts, &sig, body, 1_700_000_301).unwrap_err(),
            VerifyError::TimestampOutOfRange
        );
        assert_eq!(
            verify_slack_signature(secret, ts, &sig, body, 1_699_999_699).unwrap_err(),
            VerifyError::TimestampOutOfRange
        );
    }

    #[test]
    fn rejects_bad_signature_and_tampered_body() {
        let secret = "test-secret";
        let ts = "1700000000";
        let body = b"command=%2Fsecret&text=hello";
        let sig = sign(secret, ts, body);

        assert_eq!(
            verify_slack_signature(
                secret,
                ts,
                &sig,
                b"command=%2Fsecret&text=evil",
                1_700_000_000
            )
            .unwrap_err(),
            VerifyError::SignatureMismatch
        );
        assert_eq!(
            verify_slack_signature("wrong-secret", ts, &sig, body, 1_700_000_000).unwrap_err(),
            VerifyError::SignatureMismatch
        );
    }

    #[test]
    fn rejects_malformed_headers() {
        assert_eq!(
            verify_slack_signature("sec", "not-a-num", "v0=aa", b"", 0).unwrap_err(),
            VerifyError::InvalidTimestamp
        );
        assert_eq!(
            verify_slack_signature("sec", "100", "sha256=abc", b"", 100).unwrap_err(),
            VerifyError::InvalidSignatureFormat
        );
        assert_eq!(
            verify_slack_signature("sec", "100", "v0=short", b"", 100).unwrap_err(),
            VerifyError::InvalidSignatureFormat
        );
        assert_eq!(
            verify_slack_signature("", "100", "v0=abc", b"", 100).unwrap_err(),
            VerifyError::MissingSigningSecret
        );
    }

    #[test]
    fn golden_slack_signature_vector() {
        let secret = "8f742231b10e8888abcd99yyyzzz85a5";
        let ts = "1700000000";
        let body = b"command=%2Fsecret&text=hello";
        let expected = "v0=c8e898d8edbe04df5a534208c7b43b8594b5bf5260453f5551530e7c3154a4f1";
        assert_eq!(sign(secret, ts, body), expected);
        assert!(verify_slack_signature(secret, ts, expected, body, 1_700_000_000).is_ok());
    }

    #[test]
    fn rejects_extreme_timestamps_without_overflow() {
        let secret = "test-secret";
        let min_ts = i64::MIN.to_string();
        let max_ts = i64::MAX.to_string();
        let sig = sign(secret, &min_ts, b"{}");
        assert_eq!(
            verify_slack_signature(secret, &min_ts, &sig, b"{}", i64::MAX).unwrap_err(),
            VerifyError::TimestampOutOfRange
        );
        let sig_max = sign(secret, &max_ts, b"{}");
        assert_eq!(
            verify_slack_signature(secret, &max_ts, &sig_max, b"{}", i64::MIN).unwrap_err(),
            VerifyError::TimestampOutOfRange
        );
        assert_eq!(
            verify_slack_signature(secret, &min_ts, &sig, b"{}", 0).unwrap_err(),
            VerifyError::TimestampOutOfRange
        );
    }
}

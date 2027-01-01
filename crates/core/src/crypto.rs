use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const SECRET_ID_RANDOM_LEN: usize = 32;
pub const API_TOKEN_ID_RANDOM_LEN: usize = 8;
pub const API_TOKEN_RANDOM_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const MAX_SECRET_CHARS: usize = 10_000;
pub const MIN_PEPPER_LEN: usize = 16;
pub const RECOMMENDED_PEPPER_LEN: usize = 32;

const CIPHERTEXT_PREFIX_V1: &str = "v1:";
const TOKEN_CIPHERTEXT_PREFIX_V1: &str = "t1:";
const ID_HASH_DOMAIN: &[u8] = b"secretmessage:v1:id:";
const API_TOKEN_HASH_DOMAIN: &[u8] = b"secretmessage:v1:api_token:";
const ENC_HKDF_SALT: &[u8] = b"secretmessage:v1:enc";
const TOKEN_ENC_HKDF_SALT: &[u8] = b"secretmessage:v1:token_enc";
const PEPPER_INFO_PREFIX: &[u8] = b"pepper:";
const TOKEN_ENC_INFO_PREFIX: &[u8] = b"purpose:";
const KEY_LEN: usize = 32;
const AUTH_TAG_LEN: usize = 16;

pub const TOKEN_PURPOSE_SLACK_BOT: &str = "slack_bot_token";
pub const TOKEN_PURPOSE_SLACK_CONFIG_REFRESH: &str = "slack_config_refresh_token";

/// Errors returned by cryptographic operations.
///
/// Error messages never include plaintext, secret IDs, peppers, or ciphertext.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("secret text cannot be empty")]
    EmptyPlaintext,
    #[error("secret text exceeds maximum length of {max} characters")]
    PlaintextTooLong { max: usize },
    #[error("secret identifier cannot be empty")]
    EmptySecretId,
    #[error("token purpose cannot be empty")]
    EmptyPurpose,
    #[error("APP_ENCRYPTION_KEY must be at least {min} bytes")]
    WeakPepper { min: usize },
    #[error("unsupported or missing ciphertext version prefix")]
    UnsupportedVersion,
    #[error("malformed ciphertext encoding")]
    MalformedCiphertext,
    #[error("key derivation failed")]
    KeyDerivationFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("decrypted payload is not valid UTF-8")]
    InvalidUtf8,
}

/// Encodes 32 random bytes into a URL-safe, unpadded Base64 secret identifier.
pub fn encode_secret_id(random_bytes: [u8; SECRET_ID_RANDOM_LEN]) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes)
}

/// Encodes 8 random bytes into a REST API token ID matching `scripts/api-token.sh` (`tok_<16 hex>`).
pub fn encode_api_token_id(random_bytes: [u8; API_TOKEN_ID_RANDOM_LEN]) -> String {
    format!("tok_{}", hex::encode(random_bytes))
}

/// Encodes 32 random bytes into a REST API bearer token matching `scripts/api-token.sh` (`sm_<b64url>`).
pub fn encode_api_token(random_bytes: [u8; API_TOKEN_RANDOM_LEN]) -> String {
    format!("sm_{}", URL_SAFE_NO_PAD.encode(random_bytes))
}

/// Returns the non-secret display prefix of a REST API bearer token (first 11 characters).
pub fn api_token_prefix(raw_token: &str) -> String {
    raw_token.chars().take(11).collect()
}

/// Computes the domain-separated SHA-256 hex digest of a secret identifier for D1 storage and AAD.
pub fn hash_secret_id(secret_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ID_HASH_DOMAIN);
    hasher.update(secret_id.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes the domain-separated SHA-256 hex digest of a REST API bearer token for D1 storage.
pub fn hash_api_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(API_TOKEN_HASH_DOMAIN);
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

fn validate_pepper(pepper: &str) -> Result<(), CryptoError> {
    if pepper.len() < MIN_PEPPER_LEN {
        return Err(CryptoError::WeakPepper {
            min: MIN_PEPPER_LEN,
        });
    }
    Ok(())
}

fn derive_key_v1(secret_id: &str, pepper: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if secret_id.is_empty() {
        return Err(CryptoError::EmptySecretId);
    }
    validate_pepper(pepper)?;

    let mut pepper_digest = Sha256::digest(pepper.as_bytes());
    let mut info = Vec::with_capacity(PEPPER_INFO_PREFIX.len() + pepper_digest.len());
    info.extend_from_slice(PEPPER_INFO_PREFIX);
    info.extend_from_slice(&pepper_digest);
    pepper_digest.zeroize();

    let hk = Hkdf::<Sha256>::new(Some(ENC_HKDF_SALT), secret_id.as_bytes());
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    let res = hk.expand(&info, okm.as_mut());
    info.zeroize();
    res.map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(okm)
}

/// Encrypts a secret using split-key + server-pepper AES-256-GCM.
///
/// The returned string has the format `v1:<base64url(nonce || ciphertext || tag)>`.
/// The `secret_id` is never stored in D1; only `hash_secret_id(secret_id)` is stored and bound as AAD.
pub fn encrypt_v1(
    plaintext: &str,
    secret_id: &str,
    pepper: &str,
    nonce: [u8; NONCE_LEN],
) -> Result<String, CryptoError> {
    if plaintext.is_empty() {
        return Err(CryptoError::EmptyPlaintext);
    }
    let char_count = plaintext.chars().count();
    if char_count > MAX_SECRET_CHARS {
        return Err(CryptoError::PlaintextTooLong {
            max: MAX_SECRET_CHARS,
        });
    }

    let key = derive_key_v1(secret_id, pepper)?;
    let cipher =
        Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::EncryptionFailed)?;
    let aad = hash_secret_id(secret_id);
    let nonce = Nonce::from(nonce);

    let sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut combined = Vec::with_capacity(NONCE_LEN + sealed.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&sealed);

    let mut out = String::with_capacity(CIPHERTEXT_PREFIX_V1.len() + combined.len() * 4 / 3 + 4);
    out.push_str(CIPHERTEXT_PREFIX_V1);
    URL_SAFE_NO_PAD.encode_string(&combined, &mut out);
    Ok(out)
}

/// Decrypts a `v1:` ciphertext using the split `secret_id` and server `pepper`.
pub fn decrypt_v1(stored: &str, secret_id: &str, pepper: &str) -> Result<String, CryptoError> {
    let encoded = stored
        .strip_prefix(CIPHERTEXT_PREFIX_V1)
        .ok_or(CryptoError::UnsupportedVersion)?;

    let combined = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CryptoError::MalformedCiphertext)?;

    if combined.len() < NONCE_LEN + AUTH_TAG_LEN + 1 {
        return Err(CryptoError::MalformedCiphertext);
    }

    let key = derive_key_v1(secret_id, pepper)?;
    let cipher =
        Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::DecryptionFailed)?;
    let aad = hash_secret_id(secret_id);
    let (nonce_bytes, ct_bytes) = combined.split_at(NONCE_LEN);
    let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| CryptoError::MalformedCiphertext)?;
    let nonce = Nonce::from(nonce_arr);

    let plaintext_bytes = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct_bytes,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    String::from_utf8(plaintext_bytes).map_err(|err| {
        let mut bytes = err.into_bytes();
        bytes.zeroize();
        CryptoError::InvalidUtf8
    })
}

fn derive_token_key_v1(
    purpose: &str,
    pepper: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if purpose.is_empty() {
        return Err(CryptoError::EmptyPurpose);
    }
    validate_pepper(pepper)?;

    let mut info = Vec::with_capacity(TOKEN_ENC_INFO_PREFIX.len() + purpose.len());
    info.extend_from_slice(TOKEN_ENC_INFO_PREFIX);
    info.extend_from_slice(purpose.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(TOKEN_ENC_HKDF_SALT), pepper.as_bytes());
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    let res = hk.expand(&info, okm.as_mut());
    info.zeroize();
    res.map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(okm)
}

/// Encrypts an operational token (e.g. OAuth bot token or config refresh token) for D1 storage
/// using domain-separated AES-256-GCM bound to `purpose` as AAD (`t1:` prefix).
pub fn encrypt_token_v1(
    plaintext: &str,
    purpose: &str,
    pepper: &str,
    nonce: [u8; NONCE_LEN],
) -> Result<String, CryptoError> {
    if plaintext.is_empty() {
        return Err(CryptoError::EmptyPlaintext);
    }
    let key = derive_token_key_v1(purpose, pepper)?;
    let cipher =
        Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::EncryptionFailed)?;
    let nonce_ref = Nonce::from(nonce);

    let sealed = cipher
        .encrypt(
            &nonce_ref,
            Payload {
                msg: plaintext.as_bytes(),
                aad: purpose.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut combined = Vec::with_capacity(NONCE_LEN + sealed.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&sealed);

    let mut out =
        String::with_capacity(TOKEN_CIPHERTEXT_PREFIX_V1.len() + combined.len() * 4 / 3 + 4);
    out.push_str(TOKEN_CIPHERTEXT_PREFIX_V1);
    URL_SAFE_NO_PAD.encode_string(&combined, &mut out);
    Ok(out)
}

/// Decrypts a `t1:` operational token ciphertext bound to `purpose`.
pub fn decrypt_token_v1(stored: &str, purpose: &str, pepper: &str) -> Result<String, CryptoError> {
    let encoded = stored
        .strip_prefix(TOKEN_CIPHERTEXT_PREFIX_V1)
        .ok_or(CryptoError::UnsupportedVersion)?;

    let combined = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CryptoError::MalformedCiphertext)?;
    if combined.len() < NONCE_LEN + AUTH_TAG_LEN + 1 {
        return Err(CryptoError::MalformedCiphertext);
    }

    let key = derive_token_key_v1(purpose, pepper)?;
    let cipher =
        Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::DecryptionFailed)?;
    let (nonce_bytes, ct_bytes) = combined.split_at(NONCE_LEN);
    let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| CryptoError::MalformedCiphertext)?;
    let nonce = Nonce::from(nonce_arr);

    let plaintext_bytes = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct_bytes,
                aad: purpose.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    String::from_utf8(plaintext_bytes).map_err(|err| {
        let mut bytes = err.into_bytes();
        bytes.zeroize();
        CryptoError::InvalidUtf8
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PEPPER: &str = "super-secret-pepper-value-123456";
    const OTHER_PEPPER: &str = "different-pepper-value-987654321";

    fn sample_id() -> String {
        encode_secret_id([0x42; SECRET_ID_RANDOM_LEN])
    }

    #[test]
    fn round_trip_encrypt_decrypt() {
        let id = sample_id();
        let nonce = [0x11; NONCE_LEN];
        let plaintext = "hunter2 🔐 line1\nline2";

        let ct = encrypt_v1(plaintext, &id, TEST_PEPPER, nonce).unwrap();
        assert!(ct.starts_with("v1:"));
        assert!(!ct.contains("hunter2"));

        let decrypted = decrypt_v1(&ct, &id, TEST_PEPPER).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn encode_secret_id_is_43_url_safe_chars() {
        let id = encode_secret_id([0xff; SECRET_ID_RANDOM_LEN]);
        assert_eq!(id.len(), 43);
        assert!(id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn hash_secret_id_is_domain_separated_sha256_hex() {
        let id = sample_id();
        let h = hash_secret_id(&id);
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
        let plain_sha = hex::encode(Sha256::digest(id.as_bytes()));
        assert_ne!(h, plain_sha);
    }

    #[test]
    fn hash_api_token_is_domain_separated_and_distinct() {
        let raw = "sm_example_token_value";
        let h = hash_api_token(raw);
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
        let plain_sha = hex::encode(Sha256::digest(raw.as_bytes()));
        assert_ne!(h, plain_sha);
        assert_ne!(h, hash_secret_id(raw));
    }

    #[test]
    fn encodes_api_token_and_id_matching_cli_format() {
        let tid = encode_api_token_id([0xab; API_TOKEN_ID_RANDOM_LEN]);
        assert!(tid.starts_with("tok_"));
        assert_eq!(tid.len(), 20);
        assert!(tid[4..].bytes().all(|b| b.is_ascii_hexdigit()));

        let raw = encode_api_token([0xff; API_TOKEN_RANDOM_LEN]);
        assert!(raw.starts_with("sm_"));
        assert_eq!(raw.len(), 46);
        assert!(raw[3..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));

        let prefix = api_token_prefix(&raw);
        assert_eq!(prefix.len(), 11);
        assert!(raw.starts_with(&prefix));
        assert_eq!(hash_api_token(&raw).len(), 64);
    }

    #[test]
    fn wrong_secret_id_fails_decryption() {
        let id1 = encode_secret_id([1; SECRET_ID_RANDOM_LEN]);
        let id2 = encode_secret_id([2; SECRET_ID_RANDOM_LEN]);
        let ct = encrypt_v1("top-secret", &id1, TEST_PEPPER, [3; NONCE_LEN]).unwrap();
        let err = decrypt_v1(&ct, &id2, TEST_PEPPER).unwrap_err();
        assert_eq!(err, CryptoError::DecryptionFailed);
        assert!(!err.to_string().contains(&id1));
        assert!(!err.to_string().contains("top-secret"));
    }

    #[test]
    fn wrong_pepper_fails_decryption() {
        let id = sample_id();
        let ct = encrypt_v1("top-secret", &id, TEST_PEPPER, [3; NONCE_LEN]).unwrap();
        let err = decrypt_v1(&ct, &id, OTHER_PEPPER).unwrap_err();
        assert_eq!(err, CryptoError::DecryptionFailed);
        assert!(!err.to_string().contains(TEST_PEPPER));
        assert!(!err.to_string().contains(OTHER_PEPPER));
    }

    #[test]
    fn tampered_ciphertext_and_nonce_fail() {
        let id = sample_id();
        let ct = encrypt_v1("tamper me", &id, TEST_PEPPER, [7; NONCE_LEN]).unwrap();
        let mut raw = URL_SAFE_NO_PAD
            .decode(ct.strip_prefix("v1:").unwrap())
            .unwrap();

        // Flip a byte in the nonce
        raw[0] ^= 0x01;
        let bad_nonce = format!("v1:{}", URL_SAFE_NO_PAD.encode(&raw));
        assert_eq!(
            decrypt_v1(&bad_nonce, &id, TEST_PEPPER).unwrap_err(),
            CryptoError::DecryptionFailed
        );

        // Flip a byte in the ciphertext/tag
        raw[0] ^= 0x01;
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let bad_tag = format!("v1:{}", URL_SAFE_NO_PAD.encode(&raw));
        assert_eq!(
            decrypt_v1(&bad_tag, &id, TEST_PEPPER).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }

    #[test]
    fn validates_plaintext_and_pepper_bounds() {
        let id = sample_id();
        assert_eq!(
            encrypt_v1("", &id, TEST_PEPPER, [0; NONCE_LEN]).unwrap_err(),
            CryptoError::EmptyPlaintext
        );
        let too_long = "a".repeat(MAX_SECRET_CHARS + 1);
        assert_eq!(
            encrypt_v1(&too_long, &id, TEST_PEPPER, [0; NONCE_LEN]).unwrap_err(),
            CryptoError::PlaintextTooLong {
                max: MAX_SECRET_CHARS
            }
        );
        let exact = "🔑".repeat(MAX_SECRET_CHARS);
        let ct = encrypt_v1(&exact, &id, TEST_PEPPER, [0; NONCE_LEN]).unwrap();
        assert_eq!(decrypt_v1(&ct, &id, TEST_PEPPER).unwrap(), exact);

        assert_eq!(
            encrypt_v1("ok", &id, "short", [0; NONCE_LEN]).unwrap_err(),
            CryptoError::WeakPepper {
                min: MIN_PEPPER_LEN
            }
        );
        assert_eq!(
            encrypt_v1("ok", "", TEST_PEPPER, [0; NONCE_LEN]).unwrap_err(),
            CryptoError::EmptySecretId
        );
    }

    #[test]
    fn rejects_unsupported_version_and_short_ciphertext() {
        let id = sample_id();
        assert_eq!(
            decrypt_v1("v2:abc", &id, TEST_PEPPER).unwrap_err(),
            CryptoError::UnsupportedVersion
        );
        assert_eq!(
            decrypt_v1("v1:!!!notbase64!!!", &id, TEST_PEPPER).unwrap_err(),
            CryptoError::MalformedCiphertext
        );
        let too_short = format!("v1:{}", URL_SAFE_NO_PAD.encode([0u8; NONCE_LEN]));
        assert_eq!(
            decrypt_v1(&too_short, &id, TEST_PEPPER).unwrap_err(),
            CryptoError::MalformedCiphertext
        );
    }

    #[test]
    fn token_encryption_round_trip_and_domain_separation() {
        let token = "xoxb-example-bot-token-value";
        let ct =
            encrypt_token_v1(token, TOKEN_PURPOSE_SLACK_BOT, TEST_PEPPER, [9; NONCE_LEN]).unwrap();
        assert!(ct.starts_with("t1:"));
        assert!(!ct.contains(token));
        assert_eq!(
            decrypt_token_v1(&ct, TOKEN_PURPOSE_SLACK_BOT, TEST_PEPPER).unwrap(),
            token
        );

        assert_eq!(
            decrypt_token_v1(&ct, TOKEN_PURPOSE_SLACK_CONFIG_REFRESH, TEST_PEPPER).unwrap_err(),
            CryptoError::DecryptionFailed
        );
        assert_eq!(
            decrypt_token_v1(&ct, TOKEN_PURPOSE_SLACK_BOT, OTHER_PEPPER).unwrap_err(),
            CryptoError::DecryptionFailed
        );
        assert_eq!(
            decrypt_v1(&ct, TOKEN_PURPOSE_SLACK_BOT, TEST_PEPPER).unwrap_err(),
            CryptoError::UnsupportedVersion
        );

        let mut raw = URL_SAFE_NO_PAD
            .decode(ct.strip_prefix("t1:").unwrap())
            .unwrap();
        raw[0] ^= 0x01;
        let bad_nonce = format!("t1:{}", URL_SAFE_NO_PAD.encode(&raw));
        assert_eq!(
            decrypt_token_v1(&bad_nonce, TOKEN_PURPOSE_SLACK_BOT, TEST_PEPPER).unwrap_err(),
            CryptoError::DecryptionFailed
        );
        raw[0] ^= 0x01;
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let bad_tag = format!("t1:{}", URL_SAFE_NO_PAD.encode(&raw));
        assert_eq!(
            decrypt_token_v1(&bad_tag, TOKEN_PURPOSE_SLACK_BOT, TEST_PEPPER).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }

    #[test]
    fn golden_v1_wire_format_compatibility() {
        let id = sample_id();
        assert_eq!(id, "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI");
        assert_eq!(
            hash_secret_id(&id),
            "bb5458938d9beb77694dd8c7db0545198b78ce77856b012a047481ba609b2f1f"
        );
        assert_eq!(
            hash_api_token("sm_example_token_value"),
            "a8aa2c9a5e2ea2a669eef23d5a461267290b88691f45201991d73664c55304a2"
        );

        let expected_v1 = "v1:ERERERERERERERERqYTwc9mQo-pZYEgs7YhMUC9VuaSaTGGJstmUdMoT9rg";
        assert_eq!(
            encrypt_v1("golden-secret-v1", &id, TEST_PEPPER, [0x11; NONCE_LEN]).unwrap(),
            expected_v1
        );
        assert_eq!(
            decrypt_v1(expected_v1, &id, TEST_PEPPER).unwrap(),
            "golden-secret-v1"
        );

        let expected_t1 = "t1:CQkJCQkJCQkJCQkJYJDlc526QscyDXSZsqkCKvmK4Ftc74QwlWZTyYoS9Jk6";
        assert_eq!(
            encrypt_token_v1(
                "xoxb-golden-token",
                TOKEN_PURPOSE_SLACK_BOT,
                TEST_PEPPER,
                [0x09; NONCE_LEN],
            )
            .unwrap(),
            expected_t1
        );
        assert_eq!(
            decrypt_token_v1(expected_t1, TOKEN_PURPOSE_SLACK_BOT, TEST_PEPPER).unwrap(),
            "xoxb-golden-token"
        );
    }
}

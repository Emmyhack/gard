//! Canonical signing payloads
//!
//! Signature scheme `ed25519-canonical-v2` signs
//! `DOMAIN || canonical_json(document without its signature field)`.
//!
//! - Canonical JSON: object keys sorted lexicographically, no insignificant
//!   whitespace, standard JSON string escaping. For the documents Gard signs
//!   (ASCII keys, integer numbers) this is byte-identical to RFC 8785 and to
//!   `jq -cS`, so signatures can be checked without Gard.
//! - The domain prefix keeps a report signature from ever being valid as an
//!   attestation signature (and vice versa).
//! - Verification runs over the JSON as received, not over a re-serialized
//!   struct, so fields added by a newer Gard version remain covered by the
//!   signature and an older verifier cannot silently drop them.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Signature scheme identifier recorded in signed documents
pub const SCHEME_V2: &str = "ed25519-canonical-v2";

/// Domain prefix for scan report signatures
pub const REPORT_DOMAIN: &[u8] = b"gard-report-v2\n";

/// Domain prefix for ceremony attestation signatures
pub const ATTESTATION_DOMAIN: &[u8] = b"gard-attestation-v2\n";

/// Domain prefix for policy hashes
pub const POLICY_DOMAIN: &[u8] = b"gard-policy-v1\n";

/// Serialize a JSON value canonically (sorted keys, compact)
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*key).clone()).to_string());
                out.push(':');
                write_canonical(&map[*key], out);
            }
            out.push('}');
        },
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        },
        scalar => out.push_str(&scalar.to_string()),
    }
}

/// Bytes covered by a v2 signature
pub fn signing_payload(domain: &[u8], value: &Value) -> Vec<u8> {
    let mut payload = domain.to_vec();
    payload.extend_from_slice(canonical_json(value).as_bytes());
    payload
}

/// Hex SHA-256 of `domain || canonical_json(value)`
pub fn digest_hex(domain: &[u8], value: &Value) -> String {
    hex::encode(Sha256::digest(signing_payload(domain, value)))
}

/// Strip the optional `ed25519 ` label from a public key field
pub fn bare_public_key(field: &str) -> &str {
    field.strip_prefix("ed25519 ").unwrap_or(field)
}

/// Verify a hex Ed25519 signature over `message` with a hex public key.
/// Malformed keys or signatures verify as false rather than erroring.
pub fn verify_ed25519(public_key_hex: &str, signature_hex: &str, message: &[u8]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};

    let Ok(Ok(key_bytes)) = hex::decode(bare_public_key(public_key_hex)).map(<[u8; 32]>::try_from)
    else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Ok(Ok(sig_bytes)) = hex::decode(signature_hex).map(<[u8; 64]>::try_from) else {
        return false;
    };
    // verify_strict rejects small-order keys and non-canonical signatures
    verifying_key
        .verify_strict(message, &Signature::from_bytes(&sig_bytes))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_keys_sorted_recursively_and_compact() {
        let value = json!({"b": 1, "a": {"z": [3, {"y": true, "x": null}], "c": "s"}});
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"c":"s","z":[3,{"x":null,"y":true}]},"b":1}"#
        );
    }

    #[test]
    fn test_string_escaping_is_standard_json() {
        let value = json!({"k": "line\nquote\"tab\t"});
        assert_eq!(canonical_json(&value), r#"{"k":"line\nquote\"tab\t"}"#);
    }

    #[test]
    fn test_domain_prefix_changes_digest() {
        let value = json!({"a": 1});
        assert_ne!(
            digest_hex(REPORT_DOMAIN, &value),
            digest_hex(ATTESTATION_DOMAIN, &value)
        );
    }

    #[test]
    fn test_malformed_inputs_do_not_verify() {
        assert!(!verify_ed25519("zz", "00", b"msg"));
        assert!(!verify_ed25519(&"ab".repeat(32), "00", b"msg"));
    }
}

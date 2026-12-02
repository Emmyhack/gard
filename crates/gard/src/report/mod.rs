//! Report signing and verification using Ed25519

use crate::canonical;
use crate::error::{GardError, Result};
use crate::types::Report;
use ed25519_dalek::{Signer, SigningKey};
use rand::Rng;
use serde_json::Value;
use std::fs;
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub struct ReportSigner {
    signing_key: SigningKey,
}

impl ReportSigner {
    /// Create a new report signer with the local keypair
    pub fn new() -> Result<Self> {
        let signing_key = Self::load_or_create_signing_key()?;
        Ok(ReportSigner { signing_key })
    }

    /// Build a signer from an explicit key (used by tests and tooling)
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        ReportSigner { signing_key }
    }

    /// Sign arbitrary bytes; returns (signature_hex, public_key_hex)
    pub fn sign_bytes(&self, data: &[u8]) -> (String, String) {
        let signature = self.signing_key.sign(data);
        (
            hex::encode(signature.to_bytes()),
            hex::encode(self.signing_key.verifying_key().as_bytes()),
        )
    }

    /// Load existing keypair or create new one
    fn load_or_create_signing_key() -> Result<SigningKey> {
        let key_path = crate::paths::private_key_path()?;
        let key_dir = key_path.parent().ok_or_else(|| {
            crate::error::GardError::Internal("Key path has no parent directory".to_string())
        })?;

        if !key_dir.exists() {
            fs::create_dir_all(key_dir).map_err(crate::error::GardError::IoError)?;
            // Set directory permissions to 0700 (owner read/write/execute only)
            #[cfg(unix)]
            {
                let permissions = std::fs::Permissions::from_mode(0o700);
                fs::set_permissions(key_dir, permissions)
                    .map_err(crate::error::GardError::IoError)?;
            }
        }

        if key_path.exists() {
            let key_bytes = fs::read(&key_path).map_err(crate::error::GardError::IoError)?;
            if key_bytes.len() != 32 {
                return Err(crate::error::GardError::Internal(
                    "Invalid keypair file".to_string(),
                ));
            }
            let mut secret_bytes = [0u8; 32];
            secret_bytes.copy_from_slice(&key_bytes);
            let signing_key = SigningKey::from_bytes(&secret_bytes);
            // Zeroize the temporary bytes used for key loading
            secret_bytes.zeroize();
            Ok(signing_key)
        } else {
            // Generate new keypair
            let mut rng = rand::thread_rng();
            let seed: [u8; 32] = rng.gen();
            let signing_key = SigningKey::from_bytes(&seed);

            // Create the key file owner-only from the first byte, so there is
            // no window in which another user could read the seed
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&key_path)
                .map_err(crate::error::GardError::IoError)?;
            {
                use std::io::Write;
                file.write_all(&signing_key.to_bytes())
                    .map_err(crate::error::GardError::IoError)?;
                file.sync_all().map_err(crate::error::GardError::IoError)?;
            }

            // Save the public key as "ed25519 <hex>", matching report metadata
            // and the output of `gard report --export-key`
            let pub_key_path = crate::paths::public_key_path()?;
            let verifying_key = signing_key.verifying_key();
            let pub_key_str = format!("ed25519 {}\n", hex::encode(verifying_key.as_bytes()));
            fs::write(&pub_key_path, pub_key_str).map_err(crate::error::GardError::IoError)?;

            // Set public key file permissions to 0644 (readable by all, writable by owner)
            #[cfg(unix)]
            {
                let permissions = std::fs::Permissions::from_mode(0o644);
                fs::set_permissions(&pub_key_path, permissions)
                    .map_err(crate::error::GardError::IoError)?;
            }

            Ok(signing_key)
        }
    }

    /// Sign a report with scheme `ed25519-canonical-v2`.
    ///
    /// The public key, `signed = true`, and the scheme name are set first
    /// so they are covered by the signature; only `metadata.signature`
    /// itself is excluded.
    pub fn sign_report(&self, report: &mut Report) -> Result<()> {
        report.metadata.signature = None;
        report.metadata.public_key = Some(format!("ed25519 {}", self.public_key_hex()));
        report.metadata.signed = true;
        report.metadata.signature_scheme = Some(canonical::SCHEME_V2.to_string());

        let value = serde_json::to_value(&*report).map_err(GardError::JsonError)?;
        let payload = canonical::signing_payload(canonical::REPORT_DOMAIN, &value);
        let signature = self.signing_key.sign(&payload);
        report.metadata.signature = Some(hex::encode(signature.to_bytes()));
        Ok(())
    }

    /// Get the public key
    pub fn public_key_hex(&self) -> String {
        let verifying_key = self.signing_key.verifying_key();
        hex::encode(verifying_key.as_bytes())
    }
}

/// Verify a report held in memory. Prefer [`verify_report_json`] when the
/// original JSON is available: it also covers fields this version of Gard
/// does not know about.
pub fn verify_report(report: &Report) -> Result<bool> {
    let value = serde_json::to_value(report).map_err(GardError::JsonError)?;
    verify_report_value(&value)
}

/// Verify a report from its JSON text as received
pub fn verify_report_json(content: &str) -> Result<bool> {
    let value: Value = serde_json::from_str(content).map_err(GardError::JsonError)?;
    verify_report_value(&value)
}

/// Verify a report's Ed25519 signature over its JSON value.
///
/// - `ed25519-canonical-v2`: signature over `REPORT_DOMAIN || canonical
///   JSON of the report without metadata.signature`.
/// - No scheme (reports signed by Gard 0.2): signature over the report
///   struct serialized by serde with signed=false and no signature or key.
/// - Any other scheme is rejected.
pub fn verify_report_value(value: &Value) -> Result<bool> {
    let metadata = value.get("metadata");
    let field = |name: &str| metadata.and_then(|m| m.get(name)).and_then(Value::as_str);

    if metadata
        .and_then(|m| m.get("signed"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Ok(false);
    }
    let (Some(signature), Some(public_key)) = (field("signature"), field("public_key")) else {
        return Ok(false);
    };

    match field("signature_scheme") {
        Some(canonical::SCHEME_V2) => {
            let mut unsigned = value.clone();
            if let Some(m) = unsigned.get_mut("metadata").and_then(Value::as_object_mut) {
                m.remove("signature");
            }
            let payload = canonical::signing_payload(canonical::REPORT_DOMAIN, &unsigned);
            Ok(canonical::verify_ed25519(public_key, signature, &payload))
        },
        None => {
            // Legacy reports: reconstruct the struct serialization
            let Ok(mut unsigned) = serde_json::from_value::<Report>(value.clone()) else {
                return Ok(false);
            };
            unsigned.metadata.signature = None;
            unsigned.metadata.public_key = None;
            unsigned.metadata.signed = false;
            let legacy = serde_json::to_string(&unsigned).map_err(GardError::JsonError)?;
            if canonical::verify_ed25519(public_key, signature, legacy.as_bytes()) {
                return Ok(true);
            }
            // Gard 0.1 predates `active_suppressions`; its serialization
            // omits the field that 0.2 always emits (empty for 0.1 reports)
            let field_absent = metadata.is_some_and(|m| m.get("active_suppressions").is_none());
            if field_absent {
                let v01 = legacy.replacen(r#","active_suppressions":[],"#, ",", 1);
                return Ok(canonical::verify_ed25519(
                    public_key,
                    signature,
                    v01.as_bytes(),
                ));
            }
            Ok(false)
        },
        Some(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use super::*;

    fn test_report() -> Report {
        Report {
            metadata: crate::types::ReportMetadata {
                version: "1.0".to_string(),
                gard_version: "0.1.0".to_string(),
                timestamp: chrono::Utc::now(),
                hostname: "test-host".to_string(),
                username: "test-user".to_string(),
                platform: crate::types::current_platform(),
                platform_version: "test".to_string(),
                scan_duration_ms: 1,
                active_suppressions: Vec::new(),
                policy_hash: None,
                checks_executed: Vec::new(),
                checks_silenced: Vec::new(),
                signature_scheme: None,
                signed: false,
                signature: None,
                public_key: None,
            },
            summary: crate::types::ReportSummary::from_findings(&[]),
            findings: Vec::new(),
        }
    }

    #[test]
    fn test_sign_verify_round_trip() {
        let mut rng = rand::thread_rng();
        let seed: [u8; 32] = rand::Rng::gen(&mut rng);
        let signer = ReportSigner {
            signing_key: SigningKey::from_bytes(&seed),
        };

        let mut report = test_report();
        signer.sign_report(&mut report).expect("signing succeeds");
        assert!(report.metadata.signed);

        assert!(verify_report(&report).expect("verification runs"));
    }

    #[test]
    fn test_tampered_report_fails_verification() {
        let mut rng = rand::thread_rng();
        let seed: [u8; 32] = rand::Rng::gen(&mut rng);
        let signer = ReportSigner {
            signing_key: SigningKey::from_bytes(&seed),
        };

        let mut report = test_report();
        signer.sign_report(&mut report).expect("signing succeeds");

        report.metadata.hostname = "attacker-host".to_string();
        assert!(!verify_report(&report).expect("verification runs"));
    }

    #[test]
    fn test_unsigned_report_fails_verification() {
        let report = test_report();
        assert!(!verify_report(&report).expect("verification runs"));
    }

    fn test_signer() -> ReportSigner {
        let mut rng = rand::thread_rng();
        let seed: [u8; 32] = rand::Rng::gen(&mut rng);
        ReportSigner {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    #[test]
    fn test_legacy_v02_signature_still_verifies() {
        // Reproduce how Gard 0.2 signed: serde struct serialization of the
        // unsigned report, then attach signature fields
        let signer = test_signer();
        let mut report = test_report();
        let legacy = serde_json::to_string(&report).unwrap();
        let signature = signer.signing_key.sign(legacy.as_bytes());
        report.metadata.signature = Some(hex::encode(signature.to_bytes()));
        report.metadata.public_key = Some(format!("ed25519 {}", signer.public_key_hex()));
        report.metadata.signed = true;

        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(!json.contains("signature_scheme"));
        assert!(verify_report_json(&json).unwrap());
    }

    #[test]
    fn test_legacy_v01_signature_still_verifies() {
        // Gard 0.1 reports have no active_suppressions field at all
        let signer = test_signer();
        let report = test_report();
        let v01 = serde_json::to_string(&report).unwrap().replacen(
            r#","active_suppressions":[],"#,
            ",",
            1,
        );
        assert!(!v01.contains("active_suppressions"));
        let signature = signer.signing_key.sign(v01.as_bytes());

        let mut value: Value = serde_json::from_str(&v01).unwrap();
        value["metadata"]["signed"] = serde_json::json!(true);
        value["metadata"]["signature"] = serde_json::json!(hex::encode(signature.to_bytes()));
        value["metadata"]["public_key"] =
            serde_json::json!(format!("ed25519 {}", signer.public_key_hex()));
        assert!(verify_report_value(&value).unwrap());

        // The fallback does not accept a tampered 0.1 report
        value["metadata"]["hostname"] = serde_json::json!("attacker-host");
        assert!(!verify_report_value(&value).unwrap());
    }

    #[test]
    fn test_unknown_future_fields_are_covered_by_signature() {
        let signer = test_signer();
        let mut report = test_report();
        signer.sign_report(&mut report).unwrap();

        // Adding a field after signing must break verification, even though
        // this version of Gard does not know the field
        let mut value = serde_json::to_value(&report).unwrap();
        value["metadata"]["future_field"] = serde_json::json!("injected");
        assert!(!verify_report_value(&value).unwrap());

        // A field present at signing time (as a newer Gard would produce)
        // verifies from the raw JSON
        let mut value = serde_json::to_value(&report).unwrap();
        value["metadata"]["future_field"] = serde_json::json!("present");
        value["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("signature");
        let payload = canonical::signing_payload(canonical::REPORT_DOMAIN, &value);
        value["metadata"]["signature"] =
            serde_json::json!(hex::encode(signer.signing_key.sign(&payload).to_bytes()));
        assert!(verify_report_value(&value).unwrap());
    }

    #[test]
    fn test_scheme_downgrade_rejected() {
        let signer = test_signer();
        let mut report = test_report();
        signer.sign_report(&mut report).unwrap();
        let mut value = serde_json::to_value(&report).unwrap();
        value["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("signature_scheme");
        assert!(!verify_report_value(&value).unwrap());

        value["metadata"]["signature_scheme"] = serde_json::json!("none");
        assert!(!verify_report_value(&value).unwrap());
    }

    #[test]
    fn test_pretty_and_compact_json_both_verify() {
        let signer = test_signer();
        let mut report = test_report();
        signer.sign_report(&mut report).unwrap();
        assert!(verify_report_json(&serde_json::to_string_pretty(&report).unwrap()).unwrap());
        assert!(verify_report_json(&serde_json::to_string(&report).unwrap()).unwrap());
    }

    #[test]
    fn test_policy_metadata_is_signed() {
        let signer = test_signer();
        let mut report = test_report();
        report.metadata.checks_silenced = vec!["clipboard-monitor-detection".to_string()];
        signer.sign_report(&mut report).unwrap();
        report.metadata.checks_silenced.clear();
        assert!(!verify_report(&report).unwrap());
    }
}

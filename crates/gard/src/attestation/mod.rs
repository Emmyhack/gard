//! Ceremony attestations
//!
//! An attestation is a signed, time-boxed claim about a signer machine's
//! security posture, bound to a specific ceremony identifier and, when
//! given, to the exact transaction message being signed. Co-signers verify
//! each other's attestations before countersigning, so a single
//! compromised machine cannot silently poison a multisig quorum.
//!
//! Version 2 attestations also record the policy the checks ran under
//! (`policy_hash`), which checks ran, which were silenced, and which
//! suppressions were active. Without that, a signer could silence checks
//! in their own policy file and still present a "passing" attestation.
//!
//! Trust limitation: the attestation is signed with a key stored on the
//! attested machine. It proves which Gard identity produced the claim and
//! that the claim was not altered; it cannot prove the machine was clean
//! if malware already controls that machine and its key.

use crate::canonical;
use crate::error::{GardError, Result};
use crate::report::ReportSigner;
use crate::types::{current_platform, Platform, Report, ReportSummary, Suppression};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum tolerated clock skew when checking issuance time
const MAX_CLOCK_SKEW_MINUTES: i64 = 5;

/// Current attestation schema version
pub const ATTESTATION_VERSION: &str = "2.0";

/// A signed machine-posture claim bound to a ceremony
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attestation {
    /// Attestation schema version
    pub version: String,

    /// Ceremony this attestation is bound to (e.g. a proposal or tx id)
    pub ceremony_id: String,

    /// Human name of the signer presenting this attestation
    pub signer_name: String,

    /// Hostname of the attested machine
    pub hostname: String,

    /// OS user the checks ran as
    pub username: String,

    /// Platform of the attested machine
    pub platform: Platform,

    /// Gard version that produced this attestation
    pub gard_version: String,

    /// When the checks ran
    pub issued_at: DateTime<Utc>,

    /// When this attestation stops being acceptable
    pub expires_at: DateTime<Utc>,

    /// Whether the machine passed preflight at issuance
    pub preflight_passing: bool,

    /// Finding counts at issuance
    pub summary: ReportSummary,

    /// Check ids that produced blocking findings (empty when passing)
    pub blocking_check_ids: Vec<String>,

    // Fields below were added in version 2. They are omitted when empty so
    // version 1 attestations keep their exact serialization.
    /// Hash of the transaction message this signer is about to sign, as
    /// shown by their wallet. Co-signers require the same value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_message_hash: Option<String>,

    /// Hash of the enforcement-relevant policy the checks ran under
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,

    /// Check ids that actually ran
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks_executed: Vec<String>,

    /// Check ids that policy set to `silent`
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks_silenced: Vec<String>,

    /// Suppressions active at issuance
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressions: Vec<Suppression>,

    /// Signature scheme (`ed25519-canonical-v2`); absent on version 1
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_scheme: Option<String>,

    /// Signer public key (hex), attached at signing
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,

    /// Ed25519 signature (hex)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl Attestation {
    /// Build an unsigned attestation from a completed scan
    pub fn from_report(
        ceremony_id: String,
        signer_name: String,
        report: &Report,
        valid_for_minutes: i64,
        tx_message_hash: Option<String>,
    ) -> Self {
        let now = Utc::now();
        let mut blocking_check_ids: Vec<String> = report
            .findings
            .iter()
            .filter(|f| f.blocking)
            .map(|f| f.check_id.clone())
            .collect();
        blocking_check_ids.sort();
        blocking_check_ids.dedup();

        Attestation {
            version: ATTESTATION_VERSION.to_string(),
            ceremony_id,
            signer_name,
            hostname: sysinfo::System::host_name().unwrap_or_else(|| "unknown".to_string()),
            username: std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .unwrap_or_else(|_| "unknown".to_string()),
            platform: current_platform(),
            gard_version: crate::VERSION.to_string(),
            issued_at: now,
            expires_at: now + Duration::minutes(valid_for_minutes),
            preflight_passing: report.summary.preflight_passing,
            summary: report.summary.clone(),
            blocking_check_ids,
            tx_message_hash: tx_message_hash
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            policy_hash: report.metadata.policy_hash.clone(),
            checks_executed: report.metadata.checks_executed.clone(),
            checks_silenced: report.metadata.checks_silenced.clone(),
            suppressions: report.metadata.active_suppressions.clone(),
            signature_scheme: None,
            public_key: None,
            signature: None,
        }
    }

    /// Sign with scheme `ed25519-canonical-v2`; everything except the
    /// signature itself (including the public key) is covered
    pub fn sign(&mut self, signer: &ReportSigner) -> Result<()> {
        self.signature = None;
        self.public_key = Some(signer.public_key_hex());
        self.signature_scheme = Some(canonical::SCHEME_V2.to_string());
        let value = serde_json::to_value(&*self).map_err(GardError::JsonError)?;
        let payload = canonical::signing_payload(canonical::ATTESTATION_DOMAIN, &value);
        let (signature, _) = signer.sign_bytes(&payload);
        self.signature = Some(signature);
        Ok(())
    }
}

/// What the verifier requires of an attestation
#[derive(Debug, Clone, Default)]
pub struct Expectations<'a> {
    /// Ceremony id the attestation must be bound to
    pub ceremony: Option<&'a str>,

    /// Transaction message hash the attestation must be bound to
    pub tx_message_hash: Option<&'a str>,

    /// Policy hash the checks must have run under
    pub policy_hash: Option<&'a str>,

    /// Team roster: (name, public key hex)
    pub trusted: &'a [(String, String)],
}

/// Result of verifying an attestation, one field per acceptance criterion
#[derive(Debug, Clone, Serialize)]
pub struct VerificationOutcome {
    /// Ed25519 signature verifies against the embedded public key
    pub signature_valid: bool,

    /// Issued in the past (within skew) and not yet expired
    pub fresh: bool,

    /// Bound to the expected ceremony (true when no ceremony was given)
    pub ceremony_match: bool,

    /// Bound to the expected transaction (true when none was given)
    pub tx_match: bool,

    /// Checks ran under the expected policy (true when none was given)
    pub policy_match: bool,

    /// Machine passed preflight at issuance
    pub posture_passing: bool,

    /// Checks this verifier expects on the attested platform that neither
    /// ran nor were silenced by policy (a check that errored, for example).
    /// Only computed when both sides run the same Gard version.
    pub checks_missing: Vec<String>,

    /// Team member name whose registered key signed this, if any
    pub trusted_signer: Option<String>,
}

impl VerificationOutcome {
    /// Whether the attestation is acceptable. Trust matching is enforced
    /// by the caller depending on whether a team roster is configured.
    pub fn acceptable(&self, require_trusted: bool) -> bool {
        self.signature_valid
            && self.fresh
            && self.ceremony_match
            && self.tx_match
            && self.policy_match
            && self.posture_passing
            && self.checks_missing.is_empty()
            && (!require_trusted || self.trusted_signer.is_some())
    }
}

/// Parse and verify an attestation from its JSON text as received
pub fn verify_attestation_json(
    content: &str,
    expect: &Expectations,
) -> Result<(Attestation, VerificationOutcome)> {
    let value: Value =
        serde_json::from_str(content).map_err(|e| GardError::InvalidReportFormat {
            reason: format!("Could not parse attestation: {}", e),
        })?;
    let attestation: Attestation =
        serde_json::from_value(value.clone()).map_err(|e| GardError::InvalidReportFormat {
            reason: format!("Could not parse attestation: {}", e),
        })?;
    let signature_valid = check_signature(&value);
    let outcome = evaluate(&attestation, signature_valid, expect);
    Ok((attestation, outcome))
}

/// Verify an attestation held in memory. Prefer [`verify_attestation_json`]
/// when the original JSON is available.
pub fn verify_attestation(
    attestation: &Attestation,
    expect: &Expectations,
) -> Result<VerificationOutcome> {
    let value = serde_json::to_value(attestation).map_err(GardError::JsonError)?;
    Ok(evaluate(attestation, check_signature(&value), expect))
}

fn evaluate(
    attestation: &Attestation,
    signature_valid: bool,
    expect: &Expectations,
) -> VerificationOutcome {
    let now = Utc::now();
    let fresh = attestation.issued_at <= now + Duration::minutes(MAX_CLOCK_SKEW_MINUTES)
        && attestation.expires_at >= now;

    let ceremony_match = expect
        .ceremony
        .map(|c| c == attestation.ceremony_id)
        .unwrap_or(true);

    let tx_match = expect
        .tx_message_hash
        .map(|expected| {
            attestation
                .tx_message_hash
                .as_deref()
                .is_some_and(|actual| same_hash(expected, actual))
        })
        .unwrap_or(true);

    // Version 1 attestations carry no policy hash and cannot match
    let policy_match = expect
        .policy_hash
        .map(|expected| attestation.policy_hash.as_deref() == Some(expected))
        .unwrap_or(true);

    let checks_missing = if attestation.gard_version == crate::VERSION {
        let registry = crate::checks::CheckRegistry::new();
        let mut missing: Vec<String> = registry
            .for_platform(attestation.platform)
            .iter()
            .map(|c| c.id().to_string())
            .filter(|id| {
                !attestation.checks_executed.contains(id)
                    && !attestation.checks_silenced.contains(id)
            })
            .collect();
        missing.sort();
        missing
    } else {
        Vec::new()
    };

    let trusted_signer = attestation.public_key.as_ref().and_then(|pk| {
        let pk_hex = canonical::bare_public_key(pk);
        expect
            .trusted
            .iter()
            .find(|(_, key)| key.eq_ignore_ascii_case(pk_hex))
            .map(|(name, _)| name.clone())
    });

    VerificationOutcome {
        signature_valid,
        fresh,
        ceremony_match,
        tx_match,
        policy_match,
        posture_passing: attestation.preflight_passing,
        checks_missing,
        trusted_signer,
    }
}

/// Hex hashes compare case-insensitively; anything else (e.g. base58)
/// must match exactly
fn same_hash(expected: &str, actual: &str) -> bool {
    let (expected, actual) = (expected.trim(), actual.trim());
    let is_hex = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit());
    if is_hex(expected) && is_hex(actual) {
        expected.eq_ignore_ascii_case(actual)
    } else {
        expected == actual
    }
}

/// Verify the signature over the attestation's JSON value
fn check_signature(value: &Value) -> bool {
    let field = |name: &str| value.get(name).and_then(Value::as_str);
    let (Some(signature), Some(public_key)) = (field("signature"), field("public_key")) else {
        return false;
    };

    match field("signature_scheme") {
        Some(canonical::SCHEME_V2) => {
            let mut unsigned = value.clone();
            if let Some(map) = unsigned.as_object_mut() {
                map.remove("signature");
            }
            let payload = canonical::signing_payload(canonical::ATTESTATION_DOMAIN, &unsigned);
            canonical::verify_ed25519(public_key, signature, &payload)
        },
        None => {
            // Version 1: serde struct serialization without key and signature
            let Ok(mut unsigned) = serde_json::from_value::<Attestation>(value.clone()) else {
                return false;
            };
            unsigned.signature = None;
            unsigned.public_key = None;
            let Ok(legacy) = serde_json::to_string(&unsigned) else {
                return false;
            };
            canonical::verify_ed25519(public_key, signature, legacy.as_bytes())
        },
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Report, ReportMetadata};
    use ed25519_dalek::SigningKey;

    fn test_signer() -> ReportSigner {
        let mut rng = rand::thread_rng();
        let seed: [u8; 32] = rand::Rng::gen(&mut rng);
        ReportSigner::from_signing_key(SigningKey::from_bytes(&seed))
    }

    /// A passing report as produced by a full scan on this platform
    fn passing_report(policy_hash: &str) -> Report {
        let registry = crate::checks::CheckRegistry::new();
        let mut executed: Vec<String> = registry
            .for_platform(current_platform())
            .iter()
            .map(|c| c.id().to_string())
            .collect();
        executed.sort();
        Report {
            metadata: ReportMetadata {
                version: "1.0".to_string(),
                gard_version: crate::VERSION.to_string(),
                timestamp: Utc::now(),
                hostname: "h".to_string(),
                username: "u".to_string(),
                platform: current_platform(),
                platform_version: "v".to_string(),
                scan_duration_ms: 1,
                active_suppressions: Vec::new(),
                policy_hash: Some(policy_hash.to_string()),
                checks_executed: executed,
                checks_silenced: Vec::new(),
                signature_scheme: None,
                signed: false,
                signature: None,
                public_key: None,
            },
            summary: ReportSummary::from_findings(&[]),
            findings: Vec::new(),
        }
    }

    fn signed(ceremony: &str, tx: Option<&str>, signer: &ReportSigner) -> Attestation {
        let mut attestation = Attestation::from_report(
            ceremony.to_string(),
            "alice".to_string(),
            &passing_report("policy-a"),
            30,
            tx.map(String::from),
        );
        attestation.sign(signer).expect("signing succeeds");
        attestation
    }

    fn expect<'a>(ceremony: &'a str) -> Expectations<'a> {
        Expectations {
            ceremony: Some(ceremony),
            policy_hash: Some("policy-a"),
            ..Default::default()
        }
    }

    #[test]
    fn test_sign_verify_round_trip() {
        let attestation = signed("ceremony-1", None, &test_signer());
        let json = serde_json::to_string_pretty(&attestation).unwrap();
        let (_, outcome) = verify_attestation_json(&json, &expect("ceremony-1")).unwrap();
        assert!(outcome.signature_valid);
        assert!(outcome.fresh);
        assert!(outcome.ceremony_match);
        assert!(outcome.policy_match);
        assert!(outcome.checks_missing.is_empty());
        assert!(outcome.acceptable(false));
    }

    #[test]
    fn test_tampered_attestation_rejected() {
        let mut attestation = signed("ceremony-1", None, &test_signer());
        attestation.ceremony_id = "ceremony-other".to_string();
        let outcome = verify_attestation(&attestation, &Expectations::default()).unwrap();
        assert!(!outcome.signature_valid);
        assert!(!outcome.acceptable(false));
    }

    #[test]
    fn test_ceremony_mismatch_rejected() {
        let attestation = signed("ceremony-1", None, &test_signer());
        let outcome = verify_attestation(&attestation, &expect("ceremony-2")).unwrap();
        assert!(outcome.signature_valid);
        assert!(!outcome.ceremony_match);
        assert!(!outcome.acceptable(false));
    }

    #[test]
    fn test_expired_attestation_rejected() {
        let mut attestation = Attestation::from_report(
            "ceremony-1".to_string(),
            "alice".to_string(),
            &passing_report("policy-a"),
            30,
            None,
        );
        attestation.issued_at = Utc::now() - Duration::hours(2);
        attestation.expires_at = Utc::now() - Duration::hours(1);
        attestation.sign(&test_signer()).unwrap();

        let outcome = verify_attestation(&attestation, &expect("ceremony-1")).unwrap();
        assert!(outcome.signature_valid);
        assert!(!outcome.fresh);
        assert!(!outcome.acceptable(false));
    }

    #[test]
    fn test_policy_mismatch_rejected() {
        let attestation = signed("ceremony-1", None, &test_signer());
        let expectations = Expectations {
            policy_hash: Some("policy-b"),
            ..Default::default()
        };
        let outcome = verify_attestation(&attestation, &expectations).unwrap();
        assert!(outcome.signature_valid);
        assert!(!outcome.policy_match);
        assert!(!outcome.acceptable(false));
    }

    #[test]
    fn test_policy_hash_cannot_be_swapped() {
        // Silencing checks changes the hash; editing the hash afterwards
        // breaks the signature
        let mut attestation = signed("ceremony-1", None, &test_signer());
        attestation.policy_hash = Some("policy-b".to_string());
        let outcome = verify_attestation(&attestation, &Expectations::default()).unwrap();
        assert!(!outcome.signature_valid);
    }

    #[test]
    fn test_tx_binding() {
        let signer = test_signer();
        let attestation = signed("ceremony-1", Some("ABCDEF01"), &signer);

        let mut expectations = expect("ceremony-1");
        expectations.tx_message_hash = Some("abcdef01");
        let outcome = verify_attestation(&attestation, &expectations).unwrap();
        assert!(outcome.tx_match, "hex compares case-insensitively");
        assert!(outcome.acceptable(false));

        expectations.tx_message_hash = Some("abcdef02");
        let outcome = verify_attestation(&attestation, &expectations).unwrap();
        assert!(!outcome.tx_match);
        assert!(!outcome.acceptable(false));

        // An attestation without a tx hash cannot satisfy a tx requirement
        let unbound = signed("ceremony-1", None, &signer);
        let outcome = verify_attestation(&unbound, &expectations).unwrap();
        assert!(!outcome.tx_match);
    }

    #[test]
    fn test_base58_tx_hash_is_case_sensitive() {
        assert!(same_hash(
            "5Kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe",
            "5Kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe"
        ));
        assert!(!same_hash(
            "5Kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe",
            "5kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe"
        ));
    }

    #[test]
    fn test_missing_checks_rejected() {
        let mut report = passing_report("policy-a");
        let dropped = report.metadata.checks_executed.remove(0);
        let mut attestation =
            Attestation::from_report("c".to_string(), "alice".to_string(), &report, 30, None);
        attestation.sign(&test_signer()).unwrap();

        let outcome = verify_attestation(&attestation, &Expectations::default()).unwrap();
        assert_eq!(outcome.checks_missing, vec![dropped]);
        assert!(!outcome.acceptable(false));
    }

    #[test]
    fn test_version1_attestation_signature_verifies_but_fails_policy() {
        // Reproduce Gard 0.2 signing: struct JSON without key and signature
        let signer = test_signer();
        let mut attestation = Attestation::from_report(
            "c".to_string(),
            "alice".to_string(),
            &passing_report("ignored"),
            30,
            None,
        );
        attestation.version = "1.0".to_string();
        attestation.policy_hash = None;
        attestation.checks_executed.clear();
        let legacy = serde_json::to_string(&attestation).unwrap();
        let (signature, public_key) = signer.sign_bytes(legacy.as_bytes());
        attestation.signature = Some(signature);
        attestation.public_key = Some(public_key);

        let json = serde_json::to_string(&attestation).unwrap();
        let (_, outcome) = verify_attestation_json(
            &json,
            &Expectations {
                policy_hash: Some("policy-a"),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(outcome.signature_valid);
        assert!(!outcome.policy_match);
        assert!(!outcome.acceptable(false));
    }

    #[test]
    fn test_report_signature_not_valid_as_attestation() {
        // Domain separation: bytes signed as a report never verify as an
        // attestation
        let signer = test_signer();
        let attestation = Attestation::from_report(
            "c".to_string(),
            "alice".to_string(),
            &passing_report("policy-a"),
            30,
            None,
        );
        let mut value = serde_json::to_value(&attestation).unwrap();
        value["signature_scheme"] = serde_json::json!(canonical::SCHEME_V2);
        value["public_key"] = serde_json::json!(signer.public_key_hex());
        let payload = canonical::signing_payload(canonical::REPORT_DOMAIN, &value);
        let (signature, _) = signer.sign_bytes(&payload);
        value["signature"] = serde_json::json!(signature);
        assert!(!check_signature(&value));
    }

    #[test]
    fn test_trusted_signer_matching() {
        let signer = test_signer();
        let attestation = signed("ceremony-1", None, &signer);

        let roster = vec![("alice".to_string(), signer.public_key_hex())];
        let mut expectations = expect("ceremony-1");
        expectations.trusted = &roster;
        let outcome = verify_attestation(&attestation, &expectations).unwrap();
        assert_eq!(outcome.trusted_signer.as_deref(), Some("alice"));
        assert!(outcome.acceptable(true));

        let wrong_roster = vec![("bob".to_string(), "ab".repeat(32))];
        expectations.trusted = &wrong_roster;
        let outcome = verify_attestation(&attestation, &expectations).unwrap();
        assert!(outcome.trusted_signer.is_none());
        assert!(!outcome.acceptable(true));
    }
}

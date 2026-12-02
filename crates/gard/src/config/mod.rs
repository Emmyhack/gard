//! Policy configuration loading and validation
use crate::error::Result;
use crate::types::Policy;
use std::path::PathBuf;

pub fn load_policy(path: Option<&str>) -> Result<Policy> {
    let policy_path = if let Some(p) = path {
        PathBuf::from(p)
    } else {
        get_default_policy_path()?
    };

    if policy_path.exists() {
        let content = std::fs::read_to_string(&policy_path).map_err(|_| {
            crate::error::GardError::ConfigurationError {
                path: policy_path.to_string_lossy().to_string(),
                reason: "Could not read policy file".to_string(),
            }
        })?;

        toml::from_str(&content).map_err(crate::error::GardError::TomlError)
    } else {
        Ok(Policy::default())
    }
}

pub fn get_default_policy_path() -> Result<PathBuf> {
    crate::paths::policy_path()
}

/// Effective enforcement level of a check: anything other than `warn` or
/// `silent` (including an absent entry) is enforced
pub fn effective_level<'a>(policy: &'a Policy, check_id: &str) -> &'a str {
    match policy.checks.get(check_id).map(String::as_str) {
        Some("warn") => "warn",
        Some("silent") => "silent",
        _ => "enforce",
    }
}

/// Hash of the enforcement-relevant part of a policy.
///
/// Covers the effective level of every known check, suppressions, and the
/// hardware wallet, Solana, and nonce rules — everything that changes what a
/// scan reports. Excludes the team roster, fleet settings, and metadata,
/// which differ legitimately between members of the same team. Equivalent
/// policies (reordered lists, an omitted check vs. an explicit "enforce")
/// hash identically.
pub fn policy_hash(policy: &Policy) -> String {
    let registry = crate::checks::CheckRegistry::new();
    let mut ids: Vec<String> = registry.all().iter().map(|c| c.id().to_string()).collect();
    ids.sort();
    let checks: serde_json::Map<String, serde_json::Value> = ids
        .into_iter()
        .map(|id| {
            let level = effective_level(policy, &id).to_string();
            (id, serde_json::Value::String(level))
        })
        .collect();

    let mut suppressions = policy.suppressions.clone();
    suppressions.sort_by(|a, b| {
        (&a.check_id, &a.expires, &a.reason).cmp(&(&b.check_id, &b.expires, &b.reason))
    });

    let mut trusted_rpc: Vec<String> = policy
        .solana
        .trusted_rpc_endpoints
        .iter()
        .map(|u| u.trim_end_matches('/').to_string())
        .collect();
    trusted_rpc.sort();
    trusted_rpc.dedup();

    let mut nonce_accounts = policy.nonce.accounts.clone();
    nonce_accounts.sort();
    nonce_accounts.dedup();

    let material = serde_json::json!({
        "checks": checks,
        "suppressions": suppressions,
        "hardware_wallet": {
            "required": policy.hardware_wallet.required,
            "minimum_type": policy.hardware_wallet.minimum_type.as_deref().map(str::to_lowercase),
        },
        "solana": {
            "trusted_rpc_endpoints": trusted_rpc,
            "self_hosted_rpc_required": policy.solana.self_hosted_rpc_required,
        },
        "nonce": {
            "expected_authority": policy.nonce.expected_authority,
            "accounts": nonce_accounts,
        },
    });
    crate::canonical::digest_hex(crate::canonical::POLICY_DOMAIN, &material)
}

impl Default for Policy {
    fn default() -> Self {
        let mut checks = std::collections::HashMap::new();

        // Default: all checks enforced
        checks.insert("vscode-workspace-trust".to_string(), "enforce".to_string());
        checks.insert("vscode-extension-audit".to_string(), "enforce".to_string());
        checks.insert("macos-testflight-apps".to_string(), "enforce".to_string());
        checks.insert(
            "clipboard-monitor-detection".to_string(),
            "enforce".to_string(),
        );
        checks.insert("env-key-leakage".to_string(), "enforce".to_string());
        checks.insert("ssh-key-hygiene".to_string(), "enforce".to_string());
        checks.insert(
            "open-ports-remote-access".to_string(),
            "enforce".to_string(),
        );
        checks.insert(
            "unsigned-binaries-in-path".to_string(),
            "enforce".to_string(),
        );
        checks.insert("solana-cli-config".to_string(), "enforce".to_string());
        checks.insert(
            "solana-durable-nonce-verify".to_string(),
            "enforce".to_string(),
        );
        checks.insert("software-wallet-detection".to_string(), "warn".to_string());
        checks.insert("browser-crypto-extension".to_string(), "warn".to_string());
        checks.insert("hardware-wallet-verify".to_string(), "warn".to_string());

        Policy {
            checks,
            suppressions: Vec::new(),
            hardware_wallet: Default::default(),
            solana: Default::default(),
            nonce: Default::default(),
            team: Default::default(),
            fleet: Default::default(),
            metadata: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn test_default_policy() {
        let policy = Policy::default();
        assert!(!policy.checks.is_empty());
        assert!(policy.checks.contains_key("env-key-leakage"));
    }

    #[test]
    fn test_policy_hash_ignores_roster_fleet_and_ordering() {
        let base = Policy::default();
        let mut other = Policy::default();
        other.team.signers.push(crate::types::TeamSigner {
            name: "alice".to_string(),
            public_key: "ab".repeat(32),
        });
        other.fleet.dir = Some("/elsewhere".to_string());
        assert_eq!(policy_hash(&base), policy_hash(&other));

        // An omitted check is enforced, same as an explicit "enforce"
        other.checks.remove("env-key-leakage");
        assert_eq!(policy_hash(&base), policy_hash(&other));
    }

    #[test]
    fn test_policy_hash_detects_silenced_check() {
        let base = Policy::default();
        let mut weakened = Policy::default();
        weakened.checks.insert(
            "clipboard-monitor-detection".to_string(),
            "silent".to_string(),
        );
        assert_ne!(policy_hash(&base), policy_hash(&weakened));
    }

    #[test]
    fn test_policy_hash_detects_suppression() {
        let base = Policy::default();
        let mut weakened = Policy::default();
        weakened.suppressions.push(crate::types::Suppression {
            check_id: "ssh-key-hygiene".to_string(),
            reason: "temp".to_string(),
            expires: "2099-01-01".to_string(),
        });
        assert_ne!(policy_hash(&base), policy_hash(&weakened));
    }
}

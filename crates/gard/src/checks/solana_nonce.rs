//! Durable nonce authority verification
//!
//! Durable nonce accounts allow transactions to be signed long before
//! submission — the mechanism abused in the Drift Protocol attack. Whoever
//! holds a nonce account's authority can advance it (invalidating pending
//! transactions) or, combined with a withheld pre-signed transaction, choose
//! when it lands.
//!
//! This check:
//! - reads every nonce account listed in `[nonce] accounts` over RPC and
//!   verifies it is an initialized nonce account whose on-chain authority
//!   equals `[nonce] expected_authority`; it fails closed (blocks) when the
//!   account cannot be read;
//! - requires an expected authority whenever nonce accounts are in use;
//! - flags nonce keypair files stored in the default Solana keypair
//!   directory.
//!
//! The RPC endpoint is the first `[solana] trusted_rpc_endpoints` entry,
//! else the Solana CLI's configured URL, else mainnet-beta. A single RPC
//! endpoint is trusted to report account state honestly.

use crate::checks::{build_finding, CheckModule};
use crate::error::Result;
use crate::types::{Finding, Platform, Policy, Severity};
use serde_json::json;
use std::fs;
use std::time::Duration;

pub struct SolanaNonceCheck;

const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";
const DEFAULT_RPC: &str = "https://api.mainnet-beta.solana.com";
const RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Size of a serialized nonce account: version u32, state u32, authority
/// (32), durable nonce hash (32), lamports per signature u64
const NONCE_ACCOUNT_LEN: usize = 80;

/// On-chain state of a nonce account as read over RPC
#[derive(Debug, Clone, PartialEq)]
pub enum NonceAccountState {
    /// Account does not exist
    NotFound,
    /// Account exists but is not an initialized system nonce account
    NotANonceAccount { owner: String, reason: String },
    /// Initialized nonce account
    Initialized { authority: String },
}

impl CheckModule for SolanaNonceCheck {
    fn id(&self) -> &str {
        "solana-durable-nonce-verify"
    }

    fn name(&self) -> &str {
        "Solana Durable Nonce Authority Verification"
    }

    fn description(&self) -> &str {
        "Verifies on-chain that each durable nonce account listed in policy is an \
        initialized nonce account controlled by the expected authority, requires an \
        expected authority whenever nonce accounts are in use, and flags nonce keypairs \
        stored in the default Solana keypair directory."
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn blocking_in_preflight(&self) -> bool {
        true
    }

    fn platforms(&self) -> &[Platform] {
        &[Platform::MacOS, Platform::Linux, Platform::Windows]
    }

    fn remediation(&self) -> &str {
        "List your durable nonce accounts with 'gard config set nonce.accounts <A,B>' and \
        their expected authority (usually the multisig vault) with 'gard config set \
        nonce.expected_authority <ADDRESS>'. If the on-chain authority differs, stop: \
        do not sign anything that uses that nonce until the authority change is explained. \
        Move nonce account keypairs off signing machines."
    }

    fn run(&self, policy: &Policy) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let nonce_keypairs = find_local_nonce_keypairs();
        let accounts = &policy.nonce.accounts;
        let expected = policy
            .nonce
            .expected_authority
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // Nonce accounts in use without a declared authority expectation
        if (!nonce_keypairs.is_empty() || !accounts.is_empty()) && expected.is_none() {
            findings.push(build_finding(
                self,
                "Durable nonce accounts are in use but policy does not declare an expected \
                nonce authority. Authority changes cannot be detected without this baseline."
                    .to_string(),
                json!({
                    "nonce_accounts": accounts,
                    "nonce_keypairs": nonce_keypairs,
                    "issue": "no_expected_authority"
                }),
            ));
        }

        if let (Some(expected), false) = (expected, accounts.is_empty()) {
            let rpc_url = select_rpc_url(policy);
            for account in accounts {
                let state = fetch_nonce_account(&rpc_url, account);
                if let Some(finding) = self.evaluate_account(account, expected, &rpc_url, state) {
                    findings.push(finding);
                }
            }
        }

        for keypair in &nonce_keypairs {
            let mut finding = build_finding(
                self,
                format!(
                    "Durable nonce keypair stored locally: {}. A stolen nonce keypair \
                    lets an attacker redirect the nonce authority and replay withheld \
                    transactions.",
                    keypair
                ),
                json!({
                    "keypair_path": keypair,
                    "issue": "local_nonce_keypair"
                }),
            );
            finding.severity = Severity::Medium;
            finding.blocking = false;
            findings.push(finding);
        }

        Ok(findings)
    }
}

impl SolanaNonceCheck {
    /// Turn the on-chain state of one nonce account into a finding, if any
    fn evaluate_account(
        &self,
        account: &str,
        expected_authority: &str,
        rpc_url: &str,
        state: std::result::Result<NonceAccountState, String>,
    ) -> Option<Finding> {
        let (description, issue, severity, extra) = match state {
            Ok(NonceAccountState::Initialized { authority }) if authority == expected_authority => {
                return None;
            },
            Ok(NonceAccountState::Initialized { authority }) => (
                format!(
                    "Nonce account {} is controlled by {}, not the expected authority {}. \
                    Whoever holds that authority can advance the nonce or decide when \
                    withheld pre-signed transactions land.",
                    account, authority, expected_authority
                ),
                "authority_mismatch",
                Severity::Critical,
                json!({ "onchain_authority": authority }),
            ),
            Ok(NonceAccountState::NotFound) => (
                format!(
                    "Nonce account {} does not exist on the cluster at {}.",
                    account, rpc_url
                ),
                "account_not_found",
                Severity::High,
                json!({}),
            ),
            Ok(NonceAccountState::NotANonceAccount { owner, reason }) => (
                format!(
                    "Account {} listed as a durable nonce account is not an initialized \
                    nonce account ({}).",
                    account, reason
                ),
                "not_a_nonce_account",
                Severity::High,
                json!({ "owner": owner }),
            ),
            Err(error) => (
                format!(
                    "Could not verify the on-chain authority of nonce account {} via {}: {}. \
                    Signing is blocked until the authority can be confirmed.",
                    account, rpc_url, error
                ),
                "rpc_unavailable",
                Severity::High,
                json!({ "error": error }),
            ),
        };

        let mut finding = build_finding(
            self,
            description,
            json!({
                "nonce_account": account,
                "expected_authority": expected_authority,
                "rpc_url": rpc_url,
                "issue": issue,
                "detail": extra,
            }),
        );
        finding.severity = severity;
        finding.blocking = true;
        Some(finding)
    }
}

/// RPC endpoint used to read nonce accounts
fn select_rpc_url(policy: &Policy) -> String {
    if let Some(url) = policy.solana.trusted_rpc_endpoints.first() {
        return url.clone();
    }
    dirs::home_dir()
        .map(|h| h.join(".config/solana/cli/config.yml"))
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|content| {
            content.lines().find_map(|line| {
                line.trim()
                    .strip_prefix("json_rpc_url:")
                    .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
                    .filter(|v| !v.is_empty())
            })
        })
        .unwrap_or_else(|| DEFAULT_RPC.to_string())
}

/// Read a nonce account over JSON-RPC.
///
/// Checks run synchronously inside the async runtime, so the request runs
/// on a dedicated thread with its own single-threaded runtime; this works
/// whether or not the caller is inside a Tokio runtime.
fn fetch_nonce_account(
    rpc_url: &str,
    account: &str,
) -> std::result::Result<NonceAccountState, String> {
    let rpc_url = rpc_url.to_string();
    let account = account.to_string();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("runtime: {}", e))?;
        runtime.block_on(async move {
            let client = reqwest::Client::builder()
                .user_agent(format!("gard/{}", crate::VERSION))
                .timeout(RPC_TIMEOUT)
                .build()
                .map_err(|e| e.to_string())?;
            let response = client
                .post(&rpc_url)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getAccountInfo",
                    "params": [account, {"encoding": "base64", "commitment": "finalized"}]
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !response.status().is_success() {
                return Err(format!("HTTP {}", response.status()));
            }
            let body: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
            parse_get_account_info(&body)
        })
    })
    .join()
    .map_err(|_| "RPC worker thread panicked".to_string())?
}

/// Interpret a `getAccountInfo` JSON-RPC response (base64 encoding)
fn parse_get_account_info(
    body: &serde_json::Value,
) -> std::result::Result<NonceAccountState, String> {
    use base64::Engine;

    if let Some(error) = body.get("error") {
        return Err(format!(
            "RPC error: {}",
            error
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown")
        ));
    }
    let value = body
        .get("result")
        .and_then(|r| r.get("value"))
        .ok_or("malformed RPC response: missing result.value")?;
    if value.is_null() {
        return Ok(NonceAccountState::NotFound);
    }

    let owner = value
        .get("owner")
        .and_then(|o| o.as_str())
        .ok_or("malformed RPC response: missing owner")?
        .to_string();
    let encoded = value
        .get("data")
        .and_then(|d| d.get(0))
        .and_then(|d| d.as_str())
        .ok_or("malformed RPC response: missing data")?;
    let data = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| format!("malformed account data: {}", e))?;

    Ok(parse_nonce_account(&owner, &data))
}

/// Decode a system-program nonce account
fn parse_nonce_account(owner: &str, data: &[u8]) -> NonceAccountState {
    let not_nonce = |reason: &str| NonceAccountState::NotANonceAccount {
        owner: owner.to_string(),
        reason: reason.to_string(),
    };
    if owner != SYSTEM_PROGRAM_ID {
        return not_nonce("owned by a program other than the System Program");
    }
    if data.len() != NONCE_ACCOUNT_LEN {
        return not_nonce("account data is not nonce-sized");
    }
    let version = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let state = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    if version > 1 {
        return not_nonce("unknown nonce account version");
    }
    if state != 1 {
        return not_nonce("nonce account is uninitialized");
    }
    NonceAccountState::Initialized {
        authority: base58_encode(&data[8..40]),
    }
}

/// Bitcoin-alphabet base58 encoding, as used for Solana addresses
fn base58_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let leading_zeros = bytes.iter().take_while(|&&b| b == 0).count();

    // Repeated division of the big-endian number by 58
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 138 / 100 + 1);
    for &byte in bytes {
        let mut carry = byte as u32;
        for digit in digits.iter_mut() {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let mut out = String::with_capacity(leading_zeros + digits.len());
    out.extend(std::iter::repeat_n('1', leading_zeros));
    out.extend(digits.iter().rev().map(|&d| ALPHABET[d as usize] as char));
    out
}

/// Look for keypair files whose names suggest nonce accounts
fn find_local_nonce_keypairs() -> Vec<String> {
    let mut found = Vec::new();
    let Some(home) = dirs::home_dir() else {
        return found;
    };

    let solana_dir = home.join(".config/solana");
    let Ok(entries) = fs::read_dir(&solana_dir) else {
        return found;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if path.is_file()
            && name.contains("nonce")
            && path.extension().map(|e| e == "json").unwrap_or(false)
        {
            found.push(path.to_string_lossy().to_string());
        }
    }

    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    const AUTHORITY: [u8; 32] = [7u8; 32];

    fn nonce_data(version: u32, state: u32, authority: &[u8; 32]) -> Vec<u8> {
        let mut data = Vec::with_capacity(NONCE_ACCOUNT_LEN);
        data.extend_from_slice(&version.to_le_bytes());
        data.extend_from_slice(&state.to_le_bytes());
        data.extend_from_slice(authority);
        data.extend_from_slice(&[9u8; 32]);
        data.extend_from_slice(&5000u64.to_le_bytes());
        data
    }

    fn rpc_body(owner: &str, data: &[u8]) -> serde_json::Value {
        json!({"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": 1}, "value": {
            "owner": owner,
            "lamports": 1_447_680,
            "executable": false,
            "data": [base64::engine::general_purpose::STANDARD.encode(data), "base64"]
        }}})
    }

    #[test]
    fn test_check_metadata() {
        let check = SolanaNonceCheck;
        assert_eq!(check.id(), "solana-durable-nonce-verify");
        assert!(check.blocking_in_preflight());
        assert_eq!(check.severity(), Severity::High);
    }

    #[test]
    fn test_run_without_accounts_makes_no_network_calls() {
        // Default policy lists no nonce accounts, so this stays offline
        let check = SolanaNonceCheck;
        assert!(check.run(&Policy::default()).is_ok());
    }

    #[test]
    fn test_base58_known_vectors() {
        assert_eq!(base58_encode(&[0u8; 32]), SYSTEM_PROGRAM_ID);
        assert_eq!(base58_encode(b"Hello World!"), "2NEpo7TZRRrLZSi2U");
        assert_eq!(base58_encode(&[0, 0, 1]), "112");
        assert_eq!(base58_encode(&[]), "");
    }

    #[test]
    fn test_parse_initialized_nonce_account() {
        let body = rpc_body(SYSTEM_PROGRAM_ID, &nonce_data(1, 1, &AUTHORITY));
        assert_eq!(
            parse_get_account_info(&body).unwrap(),
            NonceAccountState::Initialized {
                authority: base58_encode(&AUTHORITY)
            }
        );
    }

    #[test]
    fn test_parse_rejects_non_nonce_accounts() {
        let wrong_owner = rpc_body(
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            &nonce_data(1, 1, &AUTHORITY),
        );
        assert!(matches!(
            parse_get_account_info(&wrong_owner).unwrap(),
            NonceAccountState::NotANonceAccount { .. }
        ));

        let uninitialized = rpc_body(SYSTEM_PROGRAM_ID, &nonce_data(1, 0, &AUTHORITY));
        assert!(matches!(
            parse_get_account_info(&uninitialized).unwrap(),
            NonceAccountState::NotANonceAccount { .. }
        ));

        let wrong_size = rpc_body(SYSTEM_PROGRAM_ID, &[0u8; 40]);
        assert!(matches!(
            parse_get_account_info(&wrong_size).unwrap(),
            NonceAccountState::NotANonceAccount { .. }
        ));
    }

    #[test]
    fn test_parse_missing_account_and_rpc_errors() {
        let missing =
            json!({"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": 1}, "value": null}});
        assert_eq!(
            parse_get_account_info(&missing).unwrap(),
            NonceAccountState::NotFound
        );

        let error = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "Invalid param"}});
        assert!(parse_get_account_info(&error)
            .unwrap_err()
            .contains("Invalid param"));
    }

    #[test]
    fn test_evaluate_matching_authority_passes() {
        let expected = base58_encode(&AUTHORITY);
        let state = Ok(NonceAccountState::Initialized {
            authority: expected.clone(),
        });
        assert!(SolanaNonceCheck
            .evaluate_account("NonceAcct", &expected, "rpc", state)
            .is_none());
    }

    #[test]
    fn test_evaluate_authority_mismatch_is_critical_and_blocking() {
        let state = Ok(NonceAccountState::Initialized {
            authority: "Attacker111".to_string(),
        });
        let finding = SolanaNonceCheck
            .evaluate_account("NonceAcct", "Multisig111", "rpc", state)
            .expect("mismatch produces a finding");
        assert_eq!(finding.severity, Severity::Critical);
        assert!(finding.blocking);
        assert_eq!(finding.details["issue"], "authority_mismatch");
    }

    #[test]
    fn test_evaluate_fails_closed_when_rpc_unavailable() {
        let finding = SolanaNonceCheck
            .evaluate_account(
                "NonceAcct",
                "Multisig111",
                "rpc",
                Err("timeout".to_string()),
            )
            .expect("unverifiable account produces a finding");
        assert!(finding.blocking);
        assert_eq!(finding.details["issue"], "rpc_unavailable");
    }

    #[test]
    fn test_accounts_without_expected_authority_flagged() {
        let mut policy = Policy::default();
        policy.nonce.accounts = vec!["NonceAcct".to_string()];
        let findings = SolanaNonceCheck.run(&policy).unwrap();
        assert!(findings
            .iter()
            .any(|f| f.details["issue"] == "no_expected_authority" && f.blocking));
    }

    #[test]
    fn test_fetch_works_inside_async_runtime() {
        // Checks are called from async commands; the fetch must not panic
        // there. An unroutable URL returns an error instead.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let result =
            runtime.block_on(async { fetch_nonce_account("http://127.0.0.1:1", "NonceAcct") });
        assert!(result.is_err());
    }
}

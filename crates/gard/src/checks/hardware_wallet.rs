//! Hardware wallet presence verification
//!
//! When policy requires a hardware wallet, verifies that a Ledger or Trezor
//! device is connected over USB before signing ceremonies proceed, and that
//! it is of the type policy requires (`[hardware_wallet] minimum_type`).
//!
//! Devices are identified by USB vendor/product id, not by product name
//! strings, so an unrelated device or descriptor containing the word
//! "ledger" does not satisfy the check. This proves a device of the right
//! kind is attached — not that it is genuine or that it will be the one
//! used to sign.

use crate::checks::{build_finding, CheckModule};
use crate::error::Result;
use crate::types::{Finding, Platform, Policy, Severity};
use serde_json::json;

pub struct HardwareWalletCheck;

/// Wallet types accepted for `[hardware_wallet] minimum_type`
pub const KNOWN_TYPES: &[&str] = &["ledger", "trezor"];

/// Map a USB vendor/product id pair to a wallet type
fn classify(vendor_id: u16, product_id: u16) -> Option<&'static str> {
    match (vendor_id, product_id) {
        // Ledger SAS: every Ledger device uses this vendor id
        (0x2c97, _) => Some("ledger"),
        // SatoshiLabs (Trezor One, legacy firmware)
        (0x534c, 0x0001) => Some("trezor"),
        // pid.codes shared vendor id: only Trezor's assigned product ids
        (0x1209, 0x53c0) | (0x1209, 0x53c1) => Some("trezor"),
        _ => None,
    }
}

impl CheckModule for HardwareWalletCheck {
    fn id(&self) -> &str {
        "hardware-wallet-verify"
    }

    fn name(&self) -> &str {
        "Hardware Wallet Presence Verification"
    }

    fn description(&self) -> &str {
        "Verifies that a hardware wallet (Ledger, Trezor) of the type policy requires \
        is connected when policy requires one for signing operations."
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn blocking_in_preflight(&self) -> bool {
        false
    }

    fn platforms(&self) -> &[Platform] {
        &[Platform::MacOS, Platform::Linux]
    }

    fn remediation(&self) -> &str {
        "Connect and unlock the hardware wallet before running preflight. If your \
        team does not require hardware wallets, set [hardware_wallet] required = \
        false in policy (not recommended for mainnet authorities)."
    }

    fn run(&self, policy: &Policy) -> Result<Vec<Finding>> {
        if !policy.hardware_wallet.required {
            return Ok(Vec::new());
        }
        Ok(self.evaluate(policy, &detect_usb_wallets()))
    }
}

impl HardwareWalletCheck {
    fn evaluate(&self, policy: &Policy, detected: &[&'static str]) -> Vec<Finding> {
        let required_type = policy
            .hardware_wallet
            .minimum_type
            .as_deref()
            .map(str::to_lowercase)
            .filter(|t| !t.is_empty() && t != "any");

        let satisfied = match &required_type {
            Some(kind) => detected.iter().any(|d| d == kind),
            None => !detected.is_empty(),
        };
        if satisfied {
            return Vec::new();
        }

        let description = match (&required_type, detected.is_empty()) {
            (Some(kind), false) => format!(
                "Policy requires a {} hardware wallet but only {} is connected.",
                kind,
                detected.join(", ")
            ),
            (Some(kind), true) => format!(
                "Policy requires a {} hardware wallet but no hardware wallet is connected.",
                kind
            ),
            (None, _) => "Policy requires a hardware wallet but no Ledger or Trezor device \
                is connected."
                .to_string(),
        };

        let mut finding = build_finding(
            self,
            description,
            json!({
                "required": true,
                "detected_devices": detected,
                "minimum_type": required_type,
            }),
        );
        // Policy-required hardware wallet absence blocks signing
        finding.blocking = true;
        finding.severity = Severity::High;
        vec![finding]
    }
}

/// Parse a USB id field such as `0x2c97`, `0x2c97  (Ledger)`, or `2c97`
fn parse_usb_id(raw: &str) -> Option<u16> {
    let token = raw.split_whitespace().next()?;
    let hex = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    u16::from_str_radix(hex, 16).ok()
}

/// Walk `system_profiler SPUSBDataType -json` output for vendor/product ids
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn wallets_from_system_profiler(value: &serde_json::Value, out: &mut Vec<&'static str>) {
    match value {
        serde_json::Value::Object(map) => {
            let vendor = map
                .get("vendor_id")
                .and_then(|v| v.as_str())
                .and_then(parse_usb_id);
            let product = map
                .get("product_id")
                .and_then(|v| v.as_str())
                .and_then(parse_usb_id);
            if let (Some(v), Some(p)) = (vendor, product) {
                if let Some(kind) = classify(v, p) {
                    if !out.contains(&kind) {
                        out.push(kind);
                    }
                }
            }
            for child in map.values() {
                wallets_from_system_profiler(child, out);
            }
        },
        serde_json::Value::Array(items) => {
            for item in items {
                wallets_from_system_profiler(item, out);
            }
        },
        _ => {},
    }
}

/// Parse `lsusb` lines: `Bus 001 Device 004: ID 2c97:4011 Ledger ...`
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn wallets_from_lsusb(text: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.split(" ID ").nth(1) else {
            continue;
        };
        let Some(pair) = rest.split_whitespace().next() else {
            continue;
        };
        let Some((v, p)) = pair.split_once(':') else {
            continue;
        };
        if let (Some(v), Some(p)) = (parse_usb_id(v), parse_usb_id(p)) {
            if let Some(kind) = classify(v, p) {
                if !out.contains(&kind) {
                    out.push(kind);
                }
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn detect_usb_wallets() -> Vec<&'static str> {
    let Ok(output) = std::process::Command::new("/usr/sbin/system_profiler")
        .args(["SPUSBDataType", "-json"])
        .output()
    else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        return Vec::new();
    };
    let mut detected = Vec::new();
    wallets_from_system_profiler(&value, &mut detected);
    detected
}

#[cfg(target_os = "linux")]
fn detect_usb_wallets() -> Vec<&'static str> {
    let Ok(output) = std::process::Command::new("lsusb").output() else {
        return Vec::new();
    };
    wallets_from_lsusb(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn detect_usb_wallets() -> Vec<&'static str> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(required: bool, minimum_type: Option<&str>) -> Policy {
        let mut policy = Policy::default();
        policy.hardware_wallet.required = required;
        policy.hardware_wallet.minimum_type = minimum_type.map(String::from);
        policy
    }

    #[test]
    fn test_check_metadata() {
        let check = HardwareWalletCheck;
        assert_eq!(check.id(), "hardware-wallet-verify");
        assert!(!check.blocking_in_preflight());
    }

    #[test]
    fn test_run_does_not_error() {
        let check = HardwareWalletCheck;
        assert!(check.run(&Policy::default()).is_ok());
    }

    #[test]
    fn test_classify_by_usb_ids() {
        assert_eq!(classify(0x2c97, 0x4011), Some("ledger"));
        assert_eq!(classify(0x534c, 0x0001), Some("trezor"));
        assert_eq!(classify(0x1209, 0x53c1), Some("trezor"));
        // Other devices on the shared pid.codes vendor id are not wallets
        assert_eq!(classify(0x1209, 0x0001), None);
        assert_eq!(classify(0x05ac, 0x8104), None);
    }

    #[test]
    fn test_system_profiler_parsing_uses_ids_not_names() {
        let value = serde_json::json!({"SPUSBDataType": [{
            "_items": [
                {"_name": "Nano X", "vendor_id": "0x2c97  (Ledger)", "product_id": "0x4011"},
                {"_name": "Ledger-branded USB hub", "vendor_id": "0x05e3", "product_id": "0x0610"}
            ]
        }]});
        let mut found = Vec::new();
        wallets_from_system_profiler(&value, &mut found);
        assert_eq!(found, vec!["ledger"]);

        let decoy =
            serde_json::json!([{"_name": "ledger", "vendor_id": "0x05e3", "product_id": "0x0610"}]);
        let mut found = Vec::new();
        wallets_from_system_profiler(&decoy, &mut found);
        assert!(found.is_empty());
    }

    #[test]
    fn test_lsusb_parsing() {
        let text = "Bus 001 Device 004: ID 2c97:4011 Ledger Nano X\n\
                    Bus 002 Device 012: ID 1209:53c1 Generic Trezor\n\
                    Bus 003 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub\n\
                    Bus 004 Device 1209: ID 046d:c52b Logitech, Inc. Unifying Receiver";
        assert_eq!(wallets_from_lsusb(text), vec!["ledger", "trezor"]);
    }

    #[test]
    fn test_no_device_blocks_when_required() {
        let findings = HardwareWalletCheck.evaluate(&policy(true, None), &[]);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].blocking);
    }

    #[test]
    fn test_any_device_satisfies_without_minimum_type() {
        assert!(HardwareWalletCheck
            .evaluate(&policy(true, None), &["trezor"])
            .is_empty());
    }

    #[test]
    fn test_minimum_type_enforced() {
        let findings = HardwareWalletCheck.evaluate(&policy(true, Some("ledger")), &["trezor"]);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].description.contains("requires a ledger"));
        assert!(HardwareWalletCheck
            .evaluate(&policy(true, Some("Ledger")), &["ledger"])
            .is_empty());
    }
}

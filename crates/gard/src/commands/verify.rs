//! Verify command - check a co-signer's ceremony attestation
//!
//! Verifies signature, freshness, ceremony binding, and posture, and
//! matches the signing key against the trusted team roster when one is
//! configured. Exit 0 only when the attestation is acceptable.

use crate::attestation::{verify_attestation_json, Expectations};
use crate::cli::VerifyCommand;
use crate::config;
use crate::error::Result;
use colored::Colorize;
use std::fs;

pub async fn execute(cmd: VerifyCommand) -> Result<i32> {
    let content = fs::read_to_string(&cmd.file)?;

    let policy = config::load_policy(None)?;
    let roster: Vec<(String, String)> = policy
        .team
        .signers
        .iter()
        .map(|s| (s.name.clone(), s.public_key.clone()))
        .collect();

    // The co-signer's checks must have run under the same enforcement
    // policy as ours, unless an explicit hash is given
    let own_policy_hash = config::policy_hash(&policy);
    let expected_policy_hash = cmd.policy_hash.clone().unwrap_or(own_policy_hash);

    let expectations = Expectations {
        ceremony: cmd.ceremony.as_deref(),
        tx_message_hash: cmd.tx.as_deref(),
        policy_hash: Some(&expected_policy_hash),
        trusted: &roster,
    };
    let (attestation, outcome) = verify_attestation_json(&content, &expectations)?;

    // Trust is enforced when explicitly requested, or automatically once
    // a team roster exists: an unknown key on a rostered team is a red flag.
    let require_trusted = cmd.require_trusted || !roster.is_empty();
    let acceptable = outcome.acceptable(require_trusted);

    if cmd.json {
        let payload = serde_json::json!({
            "acceptable": acceptable,
            "ceremony_id": attestation.ceremony_id,
            "signer_name": attestation.signer_name,
            "hostname": attestation.hostname,
            "issued_at": attestation.issued_at,
            "expires_at": attestation.expires_at,
            "tx_message_hash": attestation.tx_message_hash,
            "policy_hash": attestation.policy_hash,
            "expected_policy_hash": expected_policy_hash,
            "checks_silenced": attestation.checks_silenced,
            "suppressions": attestation.suppressions,
            "checks": outcome,
            "trust_enforced": require_trusted,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(if acceptable { 0 } else { 1 });
    }

    println!(
        "Attestation for ceremony '{}' by {} ({}@{})",
        attestation.ceremony_id,
        attestation.signer_name,
        attestation.username,
        attestation.hostname
    );
    println!(
        "Issued {} — expires {}\n",
        attestation.issued_at.format("%Y-%m-%d %H:%M:%S UTC"),
        attestation.expires_at.format("%Y-%m-%d %H:%M:%S UTC")
    );

    print_check("Signature valid", outcome.signature_valid);
    print_check("Fresh (not expired)", outcome.fresh);
    print_check("Ceremony binding", outcome.ceremony_match);
    match (cmd.tx.as_deref(), attestation.tx_message_hash.as_deref()) {
        (Some(_), _) => print_check("Transaction binding", outcome.tx_match),
        (None, Some(tx)) => println!(
            "  {} Transaction binding: attestation is bound to {} — pass --tx to require it",
            "-".yellow(),
            tx
        ),
        (None, None) => println!(
            "  {} Transaction binding: not bound to a transaction (attest with --tx)",
            "-".yellow()
        ),
    }
    if outcome.policy_match {
        print_check("Same enforcement policy", true);
    } else {
        print_labeled(
            "Same enforcement policy",
            false,
            &format!(
                "checks ran under policy {} but {} is required{}",
                attestation
                    .policy_hash
                    .as_deref()
                    .unwrap_or("<none: attestation predates policy binding>"),
                expected_policy_hash,
                if cmd.policy_hash.is_none() {
                    " (your own policy)"
                } else {
                    ""
                }
            ),
        );
    }
    print_check("Machine posture passing", outcome.posture_passing);
    if outcome.checks_missing.is_empty() {
        print_check("All checks ran", true);
    } else {
        print_labeled(
            "All checks ran",
            false,
            &format!("did not run: {}", outcome.checks_missing.join(", ")),
        );
    }
    if !attestation.checks_silenced.is_empty() {
        println!(
            "  {} Silenced by policy: {}",
            "!".yellow(),
            attestation.checks_silenced.join(", ")
        );
    }
    for s in &attestation.suppressions {
        println!(
            "  {} Suppressed: {} until {} ({})",
            "!".yellow(),
            s.check_id,
            s.expires,
            s.reason
        );
    }

    match (&outcome.trusted_signer, require_trusted) {
        (Some(name), _) => {
            print_labeled("Trusted signer", true, &format!("registered as '{}'", name))
        },
        (None, true) => print_labeled(
            "Trusted signer",
            false,
            "signing key is not on the team roster",
        ),
        (None, false) => println!(
            "  {} Trusted signer: no team roster configured (add with 'gard team add')",
            "-".yellow()
        ),
    }

    if acceptable {
        println!(
            "\n{}",
            "ATTESTATION ACCEPTED — clear to countersign."
                .green()
                .bold()
        );
        Ok(0)
    } else {
        println!(
            "\n{}",
            "ATTESTATION REJECTED — do not countersign.".red().bold()
        );
        Ok(1)
    }
}

fn print_check(label: &str, passed: bool) {
    if passed {
        println!("  {} {}", "✓".green(), label);
    } else {
        println!("  {} {}", "✗".red(), label);
    }
}

fn print_labeled(label: &str, passed: bool, detail: &str) {
    if passed {
        println!("  {} {}: {}", "✓".green(), label, detail);
    } else {
        println!("  {} {}: {}", "✗".red(), label, detail);
    }
}

# Gard: OPSEC Guardian for Solana Protocol Teams

Gard is a standalone CLI tool that enforces signing hygiene and detects dangerous configurations on developer and signer machines. It operates at the operational security layer — detecting compromised development environments, misconfigured Solana operations, and blocking insecure signing ceremonies before they occur.

Gard was conceived from the Drift Protocol attack of April 1, 2026, a $285M exploit combining social engineering, VSCode extension compromise, TestFlight delivery, durable nonce abuse, and oracle manipulation. Gard detects every one of these attack vectors at the machine and configuration level before they become exploits.

## What Gard Detects

- VSCode workspace trust bypass and auto-run task injection
- Malicious VSCode extensions against known-malicious and high-risk extension lists
- TestFlight beta builds of wallet and signing applications on macOS
- Software wallets that can be exfiltration targets
- Clipboard monitoring and address hijacking processes
- Keypair material leaked in environment variables or shell profiles
- SSH agent misconfiguration and forwarding to untrusted hosts
- Open remote access ports (VNC, RDP, SSH) and services
- Cryptocurrency browser extensions on signing machines
- Unsigned or recently-installed binaries in PATH
- Solana CLI misconfiguration and unsafe keypair storage
- Durable nonce accounts whose on-chain authority differs from policy (read over RPC for each account listed in `[nonce] accounts`)
- Missing hardware wallets, or a connected wallet of the wrong type (identified by USB vendor/product id)

## Installation

### From Binary (Recommended)

Download the latest binary for your platform from [GitHub Releases](https://github.com/Emmyhack/gard/releases):

```bash
# macOS x86_64
curl -L https://github.com/Emmyhack/gard/releases/download/v0.2.0/gard-x86_64-apple-darwin -o gard
chmod +x gard
sudo mv gard /usr/local/bin/

# macOS ARM64
curl -L https://github.com/Emmyhack/gard/releases/download/v0.2.0/gard-aarch64-apple-darwin -o gard
chmod +x gard
sudo mv gard /usr/local/bin/

# Linux x86_64
curl -L https://github.com/Emmyhack/gard/releases/download/v0.2.0/gard-x86_64-unknown-linux-gnu -o gard
chmod +x gard
sudo mv gard /usr/local/bin/

# Linux ARM64
curl -L https://github.com/Emmyhack/gard/releases/download/v0.2.0/gard-aarch64-unknown-linux-gnu -o gard
chmod +x gard
sudo mv gard /usr/local/bin/
```

Verify checksum (critical for security tools):

```bash
curl -L https://github.com/Emmyhack/gard/releases/download/v0.2.0/gard-x86_64-apple-darwin.sha256 -o gard.sha256
sha256sum -c gard.sha256
```

### From Source

Requires Rust 1.70+:

```bash
git clone https://github.com/Emmyhack/gard.git
cd gard
cargo build --release
./target/release/gard --version
```

## Quick Start

### Run a Full Machine Audit

```bash
gard scan
```

Output shows findings with severity levels and remediation steps.

### Run Pre-Signing Checklist

Before any transaction signing ceremony:

```bash
gard preflight
```

Blocks if dangerous configurations detected. Use `--override` only with explicit justification:

```bash
gard preflight --override "TestFlight wallet isolated on non-signing machine" --confirm
```

### View Last Scan Report

```bash
gard report
gard report --format json
gard report --format markdown -o report.md
```

### Attest a Signing Ceremony

Before countersigning a multisig proposal, each signer produces a signed
machine-posture attestation bound to the ceremony:

```bash
gard attest --ceremony prop-42 --signer alice
```

Attestation is refused while blocking findings exist — there is no override.
Bind the attestation to the exact transaction by passing the message hash
your wallet displays:

```bash
gard attest --ceremony prop-42 --signer alice --tx <MESSAGE_HASH>
```

Co-signers verify each other's attestations before countersigning, passing
the hash *their own* wallet shows, so everyone proves they are signing the
same transaction:

```bash
gard verify gard-attestation-prop-42.json --ceremony prop-42 --tx <MESSAGE_HASH>
```

Each attestation records the hash of the policy its checks ran under, the
checks that ran, any checks silenced by policy, and active suppressions.
`gard verify` rejects an attestation produced under a different policy than
the verifier's own (shown by `gard config show`), so a signer cannot pass by
silencing checks locally. Distribute one policy file to the whole team.

What an attestation does and does not prove: it is signed with a key stored
on the attested machine (`~/.gard/keys/ed25519`). It proves which Gard
identity made the claim and that the claim was not altered afterwards. It
cannot prove the machine is clean if malware already controls that machine,
because such malware can read the key. Treat it as one control alongside
hardware wallets and independent transaction review, not as a replacement.

Register teammates' keys so verification also proves who signed:

```bash
gard report --export-key            # each member shares this output
gard team add alice --key <hex>     # everyone registers everyone
```

### Track Fleet Compliance

Point the team at a shared directory (a synced folder or git repository):

```bash
gard fleet submit --dir ~/team/gard-fleet     # each member, e.g. daily
gard fleet status --dir ~/team/gard-fleet     # anyone
```

`fleet status` verifies every report's signature, flags stale or failing
members and members who scanned under a different policy than the fleet's,
warns on suppressions expiring within 7 days, shows findings that
are new or resolved since each member's previous submission, and exits
non-zero unless the whole fleet is green. Set `[fleet] dir` in policy to
drop the `--dir` flag.

### Initialize Policy

Create local policy file at `~/.gard/policy.toml`:

```bash
gard config init
gard config show
```

### Verify Report Signature

Reports are signed with Ed25519 and can be verified without Gard installed:

```bash
gard report --verify
gard report --export-key > public_key.pem
```

## Command Reference

### gard scan

Run complete local machine audit and produce signed report.

```bash
gard scan [OPTIONS]
```

Options:
- `--format <FORMAT>`: Output format: `json`, `plaintext`, `json-pretty`. Default: `plaintext`
- `-o, --output <PATH>`: Write report to file
- `--config <PATH>`: Use custom configuration file
- `-v, --verbose`: Include detailed check metadata
- `--skip <CHECK>`: Skip specific check (comma-separated)
- `--only <CHECK>`: Run only specific check (comma-separated)
- `--no-sign`: Do not sign report

Exit codes:
- `0`: No findings
- `1`: Findings discovered
- `2`: Execution error

### gard preflight

Mandatory pre-signing checklist. Blocks signing if preconditions not met.

```bash
gard preflight [OPTIONS]
```

Options:
- `--confirm`: Explicit confirmation that findings addressed
- `--override <REASON>`: Override blocking findings with justification
- `--config <PATH>`: Use custom configuration file
- `-v, --verbose`: Include detailed metadata
- `--json`: Output in JSON format

Exit codes:
- `0`: Preflight passed
- `1`: Preflight failed
- `2`: Execution error

### gard config

Manage local Gard policy configuration.

```bash
gard config <SUBCOMMAND>
```

Subcommands:
- `init`: Initialize default policy file
- `show`: Display current policy
- `validate`: Validate policy file
- `list-checks`: List every check with its severity and blocking status
- `check <NAME> [--level enforce|warn|silent]`: Show or set a check's enforcement level
- `show`: also prints the policy hash that co-signers' attestations must match
- `set <KEY> <VALUE>`: Set a policy value. Keys: `hardware_wallet.required`, `hardware_wallet.minimum_type` (`ledger` or `trezor`), `fleet.dir`, `fleet.max_age_hours`, `nonce.expected_authority`, `nonce.accounts` (comma-separated), `solana.trusted_rpc_endpoints` (comma-separated), `solana.self_hosted_rpc_required`
- `suppress <CHECK> --reason <TEXT> --until <DATE>`: Suppress a check until a date
- `unsuppress <CHECK>`: Remove a suppression

### gard report

Format and export scan results.

```bash
gard report [OPTIONS]
```

Options:
- `--format <FORMAT>`: Output format: `json`, `plaintext`, `markdown`. Default: `plaintext`
- `-o, --output <PATH>`: Write to file
- `--input <PATH>`: Load specific report file
- `--verify`: Verify signature
- `--summary`: Show summary only
- `--filter <SEVERITY>`: Show only findings at severity level or above

### gard update

Update Gard binary and check definitions.

```bash
gard update [OPTIONS]
```

Options:
- `--check`: Check for update without installing
- `--version <VERSION>`: Update to specific version
- `--channel <CHANNEL>`: Update channel: `stable`, `beta`. Default: `stable`
- `--force`: Force update
- `--rules-only`: Update rules without updating binary
- `--dry-run`: Simulate update

Exit codes:
- `0`: Update successful
- `1`: Update failed
- `2`: Already latest version

### gard attest

Produce a signed machine-posture attestation bound to a ceremony. Refused
while blocking findings exist.

```bash
gard attest --ceremony <ID> [--tx <MESSAGE_HASH>] [--signer <NAME>] [--valid-for <MINUTES>] [-o <PATH>] [--json]
```

Exit codes: `0` attestation written, `1` blocking findings present.

### gard verify

Verify a co-signer's attestation: signature, freshness, ceremony binding,
transaction binding (with `--tx`), that the checks ran under the same
policy (your own by default, or `--policy-hash`), that every check ran,
posture, and (when a team roster exists) that the key belongs to a
registered signer. Hex transaction hashes compare case-insensitively;
other encodings (base58) must match exactly.

```bash
gard verify <FILE> [--ceremony <ID>] [--tx <MESSAGE_HASH>] [--policy-hash <HEX>] [--require-trusted] [--json]
```

Attestations from Gard 0.2 carry no policy hash and are rejected.

Exit codes: `0` acceptable, `1` rejected.

### gard fleet

Team compliance over a shared directory or a fleet server.

```bash
gard fleet submit [--dir <PATH>] | [--url <SERVER> --token <TOKEN>]
gard fleet status [--dir <PATH>] [--max-age-hours <N>] [--json]
gard fleet dashboard [--dir <PATH>] [--max-age-hours <N>] [-o <PATH>]
gard fleet serve [--dir <PATH>] [--port 8787] [--bind 127.0.0.1] [--token <TOKEN>]
```

`submit` runs a fresh scan and stores the signed report (locally as
`<user>@<host>.json`, or on a server under the member's roster name).
`status` verifies signatures, flags stale (default 24h) and failing members,
and exits `0` only when the fleet is green. `dashboard` writes a
self-contained `index.html`.

`serve` runs the live web dashboard plus a JSON API: `GET /api/status`,
`POST /api/submit` (signed reports, verified against the team roster), and
`GET /healthz` for uptime checks. Binding beyond localhost requires
`--token`; terminate TLS in a reverse proxy. The server caps concurrent
connections at 256, times out slow clients after 15 seconds, logs each
request at `-L` (info) verbosity, and stops cleanly on Ctrl-C. A
`Dockerfile` is included for hosted deployments.

Minimal TLS front-end with Caddy (automatic certificates):

```
fleet.yourteam.dev {
    reverse_proxy 127.0.0.1:8787
}
```

Or nginx:

```nginx
server {
    listen 443 ssl;
    server_name fleet.yourteam.dev;
    ssl_certificate     /etc/letsencrypt/live/fleet.yourteam.dev/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/fleet.yourteam.dev/privkey.pem;
    location / { proxy_pass http://127.0.0.1:8787; }
}
```

With a proxy in front, run the server bound to localhost (`--bind 127.0.0.1`,
the default) and still pass `--token`; the proxy terminates TLS and the
token gates the API.

### gard team

Manage the trusted signer roster stored in `policy.toml` under `[team]`.

```bash
gard team add <NAME> --key <HEX>
gard team list
gard team remove <NAME>
```

## Configuration Reference

### Policy File Format

Policy file stored at `~/.gard/policy.toml`:

```toml
[checks]
vscode-workspace-trust = "enforce"
vscode-extension-audit = "enforce"
macos-testflight-apps = "enforce"
software-wallet-detection = "warn"
clipboard-monitor-detection = "enforce"
env-key-leakage = "enforce"
ssh-key-hygiene = "enforce"
open-ports-remote-access = "enforce"
browser-crypto-extension = "warn"
unsigned-binaries-in-path = "enforce"
solana-cli-config = "enforce"
solana-durable-nonce-verify = "enforce"
hardware-wallet-verify = "warn"

[[suppressions]]
check_id = "software-wallet-detection"
reason = "Phantom wallet required for development, isolated on non-signing machine"
expires = "2026-06-01"

[hardware_wallet]
required = true
minimum_type = "ledger"

[solana]
trusted_rpc_endpoints = [
    "https://api.mainnet-beta.solana.com",
    "https://api.devnet.solana.com"
]

[nonce]
expected_authority = "MultisigAddress..."
# Verified on-chain before every scan; unreadable accounts block preflight
accounts = ["NonceAccountAddress..."]

[[team.signers]]
name = "alice"
public_key = "<64-hex-chars-from-gard-report---export-key>"

[fleet]
dir = "/Users/alice/team/gard-fleet"
max_age_hours = 24
```

### Check Enforcement Levels

- `enforce`: Check blocks preflight if findings detected
- `warn`: Check alerts but does not block
- `silent`: Check suppressed

### Suppression Format

Each suppression entry requires:
- `check_id`: Check identifier to suppress
- `reason`: Justification for suppression
- `expires`: Expiration date (YYYY-MM-DD format)

## Data Directory

Gard stores data at `~/.gard/` by default. Override with `--data-dir <PATH>` or `GARD_DATA_DIR`; use a different policy file with `--config <PATH>` or `GARD_CONFIG`. `--no-color` (or the standard `NO_COLOR` variable) disables colored output.

```
~/.gard/
  policy.toml           - Local policy configuration
  keys/
    ed25519            - Private key for report signing
    ed25519.pub        - Public key (ed25519 <hex>)
  cache/
    last_scan.json     - Last scan result
  override.log         - Preflight override audit log
```

## Report Verification

Reports and attestations are signed with Ed25519 (scheme
`ed25519-canonical-v2`). The signature covers a domain prefix followed by
the document's canonical JSON — keys sorted, no whitespace — with only the
`signature` field removed:

| Document    | Prefix (including newline) | Signature field        | Public key field        |
| ----------- | -------------------------- | ---------------------- | ----------------------- |
| Report      | `gard-report-v2\n`         | `.metadata.signature`  | `.metadata.public_key`  |
| Attestation | `gard-attestation-v2\n`    | `.signature`           | `.public_key`           |

### Verify Without Gard Installed

Requires OpenSSL 3+ and jq. For a report:

```bash
# Message: domain prefix + canonical JSON without the signature
printf 'gard-report-v2\n' > msg.bin
jq -jcS 'del(.metadata.signature)' report.json >> msg.bin

# Public key: wrap the raw 32-byte key in its standard DER header
jq -r '.metadata.public_key' report.json | cut -d' ' -f2 \
  | sed 's/^/302a300506032b6570032100/' | xxd -r -p > pub.der
openssl pkey -pubin -inform DER -in pub.der -out pub.pem

jq -r '.metadata.signature' report.json | xxd -r -p > sig.bin
openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in msg.bin -sigfile sig.bin
```

For an attestation, use the `gard-attestation-v2\n` prefix and the
top-level `.signature` and `.public_key` fields. Remember that this only
proves the document is unaltered: check the public key against your team
roster.

Reports signed by Gard 0.1 and 0.2 (no `signature_scheme` field) are still
accepted by `gard report --verify` and `gard fleet status`.

## Platform Support

- macOS 12.0+ (x86_64, ARM64)
- Linux 4.15+ (x86_64, ARM64)
- Windows 10+ (x86_64) - builds and runs the test suite in CI; checks have limited coverage and have not been exercised on real Windows signer machines

Some checks are platform-specific:
- TestFlight detection: macOS only
- VSCode workspace trust: macOS, Linux
- Open port scanning: All platforms
- Durable nonce verification: All platforms (requires RPC access)

## Roadmap and Scaling Strategy

See [docs/scaling.md](docs/scaling.md) for where Gard is headed: signed rulesets (v0.2), team fleet compliance (v0.3), and attestation-gated signing ceremonies (v0.4).

## Security Policy

See [SECURITY.md](SECURITY.md) for responsible disclosure procedure.

## Contributing

Contributions welcome. All code must pass:

```bash
cargo test --all
cargo clippy -- -D warnings
cargo audit
cargo deny check all
```

## License

MIT License. See LICENSE file.

## References

- Solana Documentation: https://docs.solana.com
- Squads Protocol: https://squads.so
- RustSec Advisory Database: https://rustsec.org

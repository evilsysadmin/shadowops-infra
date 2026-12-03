# P0 cryptographic readiness — operator runbook

Tracking: #850. Initiated 2026-12-03. No runtime change or live acceptance implied.

## Guardrails

Treat confidentiality (key establishment), authentication/signatures and at-rest encryption separately. Hybrid KEX is not PQ authentication. Unknown is not pass. Use distro-supported packages and vendor-supported hybrid standards; no experimental crypto or blanket disabling of legacy algorithms. Do not copy raw SSH debug logs, secrets, hostnames, tokens, private keys or production configuration into issues or CI artifacts.

## Phase 0 — read-only inventory

Run on each operator workstation and owned OCI host; commands below do not change configuration:

```sh
date -u +%FT%TZ
ssh -V
openssl version
ssh -Q kex | grep -E '^(mlkem768x25519-sha256|sntrup761x25519-sha512(@openssh.com)?)$' || true
ssh -G localhost 2>/dev/null | awk '$1 == "kexalgorithms" {print}'
openssl list -kem-algorithms 2>/dev/null || true
```

On an SSH server, inspect effective global policy as root:

```sh
sudo sshd -t
sudo sshd -T | awk '$1 == "kexalgorithms" || $1 == "hostkeyalgorithms" || $1 == "pubkeyacceptedalgorithms"'
```

Match blocks may require a separate sshd -T -C evaluation for the actual client context. Supported algorithms and effective policy are not proof of negotiation.

## Phase 1 — actual SSH negotiation

Use an existing, trusted SSH alias for an owned server. This opens a fresh authenticated SSH connection and runs only true remotely; it does not edit host configuration. Preserve existing ProxyJump/ProxyCommand routing if required. Do not disable host key verification. A successful session is required for a positive receipt.

```sh
(
  set -eu
  umask 077
  log=$(mktemp)
  trap 'rm -f "$log"' EXIT
  read -r -p 'Existing SSH alias: ' target
  ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UpdateHostKeys=no -o ControlMaster=no -o ControlPath=none \
    -o ClearAllForwardings=yes -o PermitLocalCommand=no \
    -o ConnectTimeout=10 -- "$target" true 2>"$log"
  grep -E '^debug1: kex: (algorithm|host key algorithm): ' "$log"
)
```

Run in Bash. If the command fails, record unknown and troubleshoot privately (e.g. passphrase/agent/known_hosts or network path); do not weaken verification to make a probe pass. Repeat for each actual hop; a multiplexed connection or jump host is not evidence for the final hop. On modern OpenSSH prefer mlkem768x25519-sha256; sntrup761 hybrids are a useful supported interim option. Report host signature separately; classical host/user keys remain an authentication dependency.

## Phase 2 — TLS edge and origins

Use a maintained OpenSSL 3.5+ client with hybrid group support. Replace example.invalid with an owned, normally accessed DNS endpoint. Check the actual default connection first, then test explicit hybrid support. Both must validate hostname and CA chain.

```sh
host=example.invalid
timeout 15 openssl s_client -connect "$host:443" -servername "$host" \
  -verify_hostname "$host" -verify_return_error -tls1_3 -brief </dev/null
timeout 15 openssl s_client -connect "$host:443" -servername "$host" \
  -verify_hostname "$host" -verify_return_error -tls1_3 -brief \
  -groups X25519MLKEM768 </dev/null
```

Only count a verified handshake with a reported hybrid negotiated group. A forced-group successful probe demonstrates support, not universal client adoption. An older client or missing output means unknown, not server failure. Do not publish raw output; retain only verified status, protocol, group and signature type.

Cloudflare edge and origin are distinct. Inspect TLS 1.3, edge PQ settings/support, Full (strict) for HTTPS origins, origin firewall/direct access, cloudflared version and the actual tunnel transport/edge policy. Verify each origin path separately via authorized local/provider evidence. Public edge TLS does not prove origin/tunnel PQ. Do not expose private origins to test them.

## Phase 3 — rollout gates

- Upgrade supported native packages first; keep existing key material, console recovery and an independent working session.
- Stage any SSH/TLS policy change, validate configuration, establish a separate fresh authenticated session, verify deploy/backup access, then promote using existing exact-SHA gates. No mandatory hybrid-only cutover before all clients and recovery paths pass.
- Identity: inventory JWT/JWKS algorithms, signing and verification libraries, per-environment issuers/keys, rotation and revocation. Test standards-based signature agility in staging; no custom JWT algorithm, no blind token migration.
- Backups: inventory actual encryption algorithms and key wrapping, retention, recovery tests, KMS/Vault and secret transport. AES and SHA are not presumed broken. Never rotate or destroy a recovery key without verified restore.
- Inventory MongoDB/vendor TLS, CI signing and artifact trust, VPN, firmware and hardware roots of trust; document vendor limitations and compensating controls.

## Receipt (private first; sanitized for Git)

Record UTC time, logical asset label, client/server versions, path, negotiated KEX/group, verification outcome, host/certificate signature, status (hybrid/classical/unknown), exception and next action. No aggregate green status unless individual paths have evidence. No private asset addresses or credentials.

## Sources

- https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- https://www.openssh.org/pq.html
- https://developers.cloudflare.com/ssl/post-quantum-cryptography/
- https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/
- https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/

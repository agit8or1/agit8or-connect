# Agit8or Connect — PHP SDK

PHP 8.1+ implementation of `agit8or-connect/1` (revision 1.1) for PHP host applications. **Draft protocol, not
independently security-reviewed** — see the repository README.

## Requirements

- PHP ≥ 8.1 with `sodium` (Ed25519), `openssl` (AES-256-GCM key envelope), `hash`, `json`, `mbstring`.
- No Composer dependencies. Install with Composer (`"agit8or/connect"` as a path or VCS repository) or require
  `tests/autoload.php`-style PSR-4 loading of `src/` (namespace `Agit8or\Connect`).

## Status: what is implemented

Every byte this SDK produces and every verification code it returns is checked against the shared vectors:

| Area | Classes | Vectors |
|---|---|---|
| Canonical JSON, base64url, digests | `Json`, `Bytes` | `canonical-json.json` |
| Ed25519 keys, JWK, RFC 7638 thumbprints, PEM, endorsed JWKS | `Keys`, `PrivateKey`, `PublicKey` | `keys.json`, `jwks.json` |
| Compact JWS (EdDSA only, `crit` refused, typ/iss/aud/times) | `Jws` | all JWS vectors |
| Client assertions, DPoP-bound access tokens, DPoP proofs, resource-request authentication | `Tokens`, `Scopes` | `tokens.json`, `qc-diagnostics.json` |
| Pairing codes, request / ack / poll / result, transcript, SAS, QR payload | `Pairing` | `pairing.json` |
| Signed events, envelope validation, loop guard, backoff | `Webhooks` | `webhooks.json` |
| Quick Connect 1.1: invitation, PKCE S256, accept, exchange, transcript, negotiation, downgrade, probe | `QuickConnect` | `qc-*.json` |
| Address classification, approved destinations | `Addresses`, `Destinations`, `Ip` | `addresses.json` |
| Private keys at rest (`a8ck1` AES-256-GCM envelope, row-bound AAD) | `KeyEnvelope` | `key-envelope.json` |
| `dpop-nonce/1`, `actor/1` | `Extensions`, `NonceIssuer` | `extensions.json` |
| Audit hash chain, signed checkpoints, exports | `Audit` | `audit-chain.json`, `audit-checkpoint.json` |
| Tenant authorization, rotation state machine | `Tenants`, `Rotation` | (unit tests) |
| Application catalog: load, validate, verify releases, capability review, profile event data | `Catalog` | catalog fixtures |

`tests/sdk_test.php` also runs a pairing → token → DPoP → event flow with fresh keys and, when `python3` with the
repository's Python package is available, checks **interoperability with the Python SDK in both directions**.

## Not implemented (host responsibilities, or later)

- An HTTP client. The Python and TypeScript SDKs ship a `GuardedTransport` (approved host and addresses, TLS with a
  private CA and SPKI pins, deadlines, size caps). A PHP host must apply the same rules itself: HTTPS only, TLS
  verified, **no redirects, no proxies**, a response size cap, the discovery same-origin rule, and the destination IP
  checked with `Addresses::classify()` **after DNS resolution** (pin the resolved address with `CURLOPT_RESOLVE`).
- Durable stores. `ReplayStore` is an interface; production hosts implement it on a table with
  `UNIQUE(namespace, key)` and record only after verification. `MemoryReplayStore` is for tests.
- Second-administrator approval workflow, source-address policy store, lifecycle / reconnect scheduling, rate
  limiting and the reference peer (see the Python SDK for the models).

## Tests

```bash
php php/tests/vectors_test.php      # v1 vectors
php php/tests/vectors_qc_test.php   # 1.1 + hardening vectors
php php/tests/catalog_test.php      # catalog + opnmgr-clientst0r/1 and msp-* fixtures
php php/tests/sdk_test.php          # end-to-end + interoperability with the Python SDK
php php/tests/msp_test.php          # msp-* helpers on the shared msp-contracts.json vectors
```

CI runs all five (`.github/workflows/ci.yml`, job `php`).

## Rules for hosts (from the integration guide)

Do not log, store or display tokens, assertions, DPoP proofs, codes, PKCE verifiers, signatures or private keys.
Encrypt private keys with `KeyEnvelope` (keys from a file outside the database, 0600, or the environment). Record
single-use values after verification, in the same transaction as the state change. Keep the feature off by
default. Read [docs/CLAUDE_INTEGRATION_GUIDE.md](../docs/CLAUDE_INTEGRATION_GUIDE.md).

# Agit8or Connect — protocol `agit8or-connect/1`

Status: **draft 1.** Not yet independently security-reviewed. One host application implements it (off by
default); no independent second implementation exists yet. Machine-readable surface:
[`openapi.yaml`](../openapi/openapi.yaml). Byte-exact examples: [`test-vectors/`](../test-vectors/). Reference
SDKs: [`python/agit8or_connect/`](../python/agit8or_connect/) (Python) and [`typescript/`](../typescript/)
(TypeScript, `node:crypto` only).

Agit8or Connect is a self-hosted way for two applications to trust each other: no central service, no shared
secret typed into two screens. Each pair of installations creates a **connection** with its own keys. The
administrators on both sides approve what each side may do and which customers it may reach.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

Protocol revision **1.1** (optional Quick Connect extensions `qc-bootstrap/1`, `qc-source-binding/1`,
`qc-diagnostics/1`) is specified separately in [QUICK_CONNECT_SPECIFICATION.md](QUICK_CONNECT_SPECIFICATION.md). It is additive and negotiated:
nothing in this document changes, and a peer that implements only this document keeps working.

## 1. Terms

| Term | Meaning |
|---|---|
| Installation | One running deployment of an application. It has a stable `installation_id` (UUID). |
| Connection | A trust relationship between two installations. Each side stores its own row and its own UUID for it. Each side's id is the *other* side's `client_id`. |
| Initiator / responder | During pairing: the side that enters the code / the side that issued it. After pairing the connection is symmetric. |
| Tenant | A customer scope in one application (for example a customer organization, id `org-<n>`). |
| Tenant grant | A mapping, on one side, from a local tenant to the other side's tenant id, with the scopes allowed for it. |
| Scope | A named permission with a risk tier (§7). |

**Single-owner installations.** When one installation serves exactly one organisation (for example one managed
service provider), its `installation_id` *is* that organisation's identity and its tenants are that organisation's
customers. A receiving application that connects to several such installations is connected to several
organisations and MUST keep their connections, grants and data fully apart (§8.3).

## 2. Cryptography

Only established primitives, from standard libraries (Python `cryptography` + PyJWT; Node `node:crypto`):

- Signatures: **Ed25519** (JWS `alg` `EdDSA`, RFC 8037). No other algorithm is accepted; `none` and HMAC are refused.
- Hashes: SHA-256.
- Key ids: the RFC 7638 JWK thumbprint (base64url SHA-256 of `{"crv","kty","x"}`).
- Canonical JSON (for anything hashed or signed as JSON): keys sorted by UTF-16 code units, no whitespace,
  JavaScript number and string serialisation (identical to `JSON.stringify` of a key-sorted value). Integers
  beyond ±2^53−1 and non-finite numbers are refused. Vectors: `test-vectors/canonical-json.json`.
- JWS: compact serialisation. Every JWS has `typ`. Header and payload are canonical JSON, so both SDKs produce
  the same bytes for the same input (`test-vectors/tokens.json`).
- Private keys at rest MUST be encrypted with an AEAD (for example AES-256-GCM) whose associated data is bound to
  the table, column **and row** (for example `<table>.private_key#<row uuid>`), so a ciphertext copied to another
  row does not decrypt. The master key MUST NOT be stored in the same database as the ciphertexts. Development and
  test setups MAY keep keys in memory only. Both SDKs implement one envelope for this
  (`keystore.PrivateKeyCipher`, `a8ck1.<master key id>.<nonce>.<ciphertext>`, vectors in
  `test-vectors/key-envelope.json`); other envelopes are allowed. (Local rule; not on the wire. Revision 1.1 of this
  document said SHOULD; the stricter wording aligns it with the threat model and the integration guide and changes
  no message.)

## 3. Versioning and forward compatibility

- The discovery document lists `versions` (today `["1"]`). The initiator picks the highest common version.
  Without a common version, pairing fails with `unsupported_version`.
- **Unknown fields MUST be ignored**, in JSON bodies, JWS payloads and headers (except `crit`, which is refused),
  discovery documents and events. This rule exists because a strict schema once broke pairing between two applications: a peer on a newer minor
  revision never breaks an older one. Removing or changing the meaning of a field needs a new major version.
- Unknown scopes in a request are reported to the administrator and never granted. Unknown event types are
  answered `403 event_type_not_allowed`.

## 4. Discovery

`GET {base}/.well-known/agit8or-connect` → `200 application/json`:

```json
{
  "protocol": "agit8or-connect",
  "versions": ["1"],
  "app": {"type": "example-app", "version": "1.0.0", "display_name": "Example MSP",
          "installation_id": "6b1f…"},
  "endpoints": {
    "pairing": "https://connect.example.com/connect/v1/pairing/requests",
    "pairing_status": "https://connect.example.com/connect/v1/pairing/requests/{request_id}/status",
    "token": "https://connect.example.com/connect/v1/token",
    "jwks": "https://connect.example.com/connect/v1/connections/{connection_id}/jwks",
    "health": "…/connect/v1/health", "capabilities": "…/connect/v1/capabilities",
    "events": "…/connect/v1/events", "test": "…/connect/v1/test", "api_base": "…/connect/v1"
  },
  "capabilities": [{"scope": "customers:read", "risk": "read", "description": "…", "available": true}, …],
  "events": ["connect.test", "connect.connection.revoked"],
  "tenant_model": {"name": "organization", "description": "…"},
  "security": {"token_auth": ["private_key_jwt"], "token_type": "DPoP", "alg": ["EdDSA"],
               "access_token_max_lifetime": 300, "webhook_signature": "ed25519"},
  "msp": {"single_msp_installation": true}
}
```

Rules for the fetching side:

- HTTPS only. TLS 1.2 or newer, certificates always verified. A private CA bundle MAY be configured per
  connection. It then **replaces** the system CAs for that connection.
- No redirects, no proxies. Response size capped (2 MiB).
- Every endpoint MUST have the same origin (scheme, host, port) as the discovery URL. A document pointing
  anywhere else is refused as a whole. This stops a discovery document from steering requests to internal addresses.
- The destination IP is checked **at connect time**, after DNS resolution, which defeats DNS rebinding.
  Loopback, link-local, cloud-metadata (169.254.169.254, fd00:ec2::254, …), multicast and unspecified addresses
  are always refused. Private ranges (RFC 1918, ULA, CGNAT) are refused unless an administrator enabled
  "private network" for this connection.

## 5. Pairing

Pairing creates the connection. It proves possession of each side's connection key and gives both
administrators a short code to compare against a man in the middle. Nothing is usable until **both**
administrators have approved.

### 5.1 Invitation code

The responder's administrator creates an invitation:

- Code: 10 Crockford base32 characters shown as `XXXXX-XXXXX` (50 bits). Input is normalised: case-folded,
  `O→0`, `I/L→1`, separators removed.
- Single use. Valid **10 minutes**.
- Stored only as `HMAC-SHA256(pepper, "agit8or-connect/1 pairing-code\n" + normalised)`. The pepper is
  derived from the server secret, so a database dump alone does not allow offline guessing.
- Every wrong code counts against **every open invitation**. After **5** failures they all burn and the
  responder answers `pairing_locked` (HTTP 403) until an administrator creates a new code. With the code space
  at 2^50, an attacker gets at most 5 guesses per code, a success chance of about 5·2^-50.
- Pairing endpoints are also rate-limited per IP and globally.

QR form (optional, for the initiator's own UI): `agit8or-connect:pair?v=1&url=<discovery url>&code=<code>&id=<installation id>`.
The identity is still verified by discovery; the QR only saves typing.

### 5.2 Messages

```
Initiator                                                Responder
  │ GET /.well-known/agit8or-connect ──────────────────────▶ │   (verify identity, show installation id)
  │ POST pairing  {"request": <request JWS>} ─────────────▶ │   code checked, request stored
  │ ◀──────────── 202 {"request_id", "ack": <ack JWS>}       │
  │   both compute transcript hash → SAS NNNN-NNNN          │   admin compares SAS, approves scopes + customers
  │ POST pairing_status {"proof": <poll JWS>} ────────────▶ │
  │ ◀──────────── 200 {"status":"pending"} | {"status", "result": <result JWS>}
  │   admin compares SAS, approves scopes + customers (initiator side)
  │ (connection active on both sides; either side can now obtain tokens)
```

**Request** (`typ agit8or-pairing-request+jwt`). The header carries `jwk` (the initiator's new connection
public key) and is signed with that key:

| claim | |
|---|---|
| `protocol` | `"agit8or-connect/1"` |
| `iss` / `aud` | initiator / responder `installation_id` |
| `iat`, `exp` | lifetime ≤ 600 s |
| `jti` | unique. The responder keeps it to refuse replays. |
| `pairing_code` | the code as typed |
| `app` | `{type, version, display_name, installation_id}`. `installation_id` MUST equal `iss`. |
| `connection_id` | the initiator's UUID for this connection (becomes the responder's `client_id` when it calls the initiator) |
| `discovery_url` | where the responder can look the initiator up |
| `connection_key` | the same JWK as the header. Its thumbprint MUST match the signing key. |
| `requested_scopes` | what the initiator asks to do at the responder |
| `proposed_tenants` | `[{id, label}]`: the initiator's tenants it offers, so the responder's admin can map them |

The responder MUST NOT fetch anything from `discovery_url` when the request arrives, because the request comes
from an unauthenticated code holder. It fetches only when its administrator opens or approves the request.

**Ack** (`typ agit8or-pairing-ack+jwt`, header `jwk` = the responder's new connection key, signed by it):
`iss`, `aud`, `request_id`, `request_jti`, `connection_id` (the responder's UUID), `app`, `connection_key`,
`status: "pending_approval"`.

**Transcript hash and SAS.** Both sides compute these independently:

```
transcript = sha256_hex(canonical({
  "v": "agit8or-connect/1 pairing-transcript",
  "request_sha256": sha256_hex(<request JWS as sent>),
  "request_jti": …,
  "initiator": {"installation_id": …, "jkt": <thumbprint>},
  "responder": {"installation_id": …, "jkt": <thumbprint>}}))
SAS = first 8 bytes of sha256("agit8or-connect/1 sas\n" + transcript) as big-endian integer mod 10^8, shown NNNN-NNNN
```

Both UIs show the SAS. Administrators approve only if the two codes match. A substituted key on either side
changes the SAS.

**Poll proof** (`typ agit8or-pairing-poll+jwt`): signed with the initiator's connection key; `iss`, `aud`,
`iat`, `exp` (≤120 s), `jti` (single use), `request_id`. Only the holder of the initiator key learns the outcome.

**Result** (`typ agit8or-pairing-result+jwt`), signed with the responder's connection key: `status`
(`approved`/`rejected`), `request_id`, `request_jti`, `connection_id`, `granted_scopes` (what the initiator may
do at the responder), `tenant_grants` (`[{remote_tenant, local_tenant, scopes}]` from the responder's point of
view), `requested_scopes` (what the responder asks to do at the initiator), `endpoints`.

### 5.3 Approval on each side

Each administrator approves only scopes that are **in their own catalog, available, and requested by the
peer**. Each administrator also maps every customer explicitly. A customer is reachable only through an active
tenant grant on the side that owns it. `high_risk` and `admin` scopes need a second administrator (§7.3).

### 5.4 Statuses

`pending` → `approved` / `rejected` / `expired`. A connection that never completes stays `pending_pairing` or
`awaiting_*` and is shown as such. A rejected or expired pairing wipes its keys.

## 6. Tokens

### 6.1 Token request (OAuth 2.1 client credentials, `private_key_jwt`, DPoP)

```
POST {token}
Content-Type: application/x-www-form-urlencoded
DPoP: <DPoP proof for POST {token}>

grant_type=client_credentials
&client_id=<the issuer's connection UUID>
&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion=<JWS>
&scope=<space-separated, optional — defaults to everything granted>
```

Client assertion (`typ client-authentication+jwt`, RFC 7523): `iss` = `sub` = `client_id`, `aud` = the exact
token endpoint URL, `iat`, `exp` (lifetime ≤ 60 s), `jti` (single use; replays are refused with `replayed`). It is
signed with the caller's active or retiring connection key, and the header `kid` names that key.

The DPoP proof (RFC 9449) MUST be signed with the same key as the assertion. The token is bound to that key.

Response `200`:

```json
{"access_token": "<JWS>", "token_type": "DPoP", "expires_in": 300, "scope": "connection:read customers:read"}
```

Requesting a scope that is not granted gives `400 invalid_scope`. It is never silently narrowed.

### 6.2 Access token (`typ at+jwt`)

`iss` = `aud` = the issuer's `installation_id`; `sub` = `client_id` = the caller's connection id at the issuer;
`scope`; `iat`, `exp` (≤ 300 s); `jti`; `cnf.jkt` = thumbprint of the caller's key. Tokens are self-contained
but are checked against the live connection on every use. A token issued before a suspension, revocation or
rotation-reset (`tokens_not_before`) is refused.

### 6.3 Calling a resource

```
Authorization: DPoP <access token>
DPoP: <proof: htm, htu (scheme+host+path, no query/fragment), iat ±120 s, jti single-use, ath = b64url(sha256(token))>
Agit8or-Tenant: <tenant id in the CALLER's namespace>     (tenant-scoped routes)
```

`Bearer` tokens are refused. A token presented with a proof from another key is refused, so a stolen token is
useless without the private key.

### 6.4 Key discovery

`GET {jwks}` with `{connection_id}` = the **publisher's** connection UUID returns:

```json
{"keys": [<public JWKs: active, retiring, staged>],
 "endorsement": "<JWS typ agit8or-jwks+jwt: {iss, sub=connection id, keys_sha256, iat, exp}>"}
```

The endorsement is signed by a key the fetcher already trusts for this connection. A JWKS with a missing,
stale or unknown-key endorsement is refused as a whole. A fetcher re-reads it at most once a minute, only when
it sees an unknown `kid`. A JWKS fetched without an endorsement chain never adds trust.

## 7. Scopes, risk tiers and approval

### 7.1 Tiers

| Tier | Meaning | Approval |
|---|---|---|
| `read` | reads data of granted customers | one administrator |
| `write` | creates or changes data | one administrator |
| `high_risk` | affects endpoints or security (e.g. remote actions) | **second administrator** (protected change); never in the default set |
| `admin` | changes the connection or the other installation's settings | **second administrator**; never in the default set |

### 7.2 Example catalog (informative)

| Scope | Tier | Available |
|---|---|---|
| `connection:read` | read | yes |
| `customers:read` | read | yes |
| `events:publish` | write | yes (event types `connect.test`, `alert.raised`, `alert.updated`, `alert.resolved`) |
| `assets:read`, `tickets:read` | read | planned |
| `tickets:write` | write | planned |
| `ticket_analysis:submit` | write | planned |
| `remote_actions:execute` | high_risk | planned in hosts; the reference peer implements it with per-action approval (§7.4) |
| `connection:admin` | admin | planned |

A scope advertised `available: false` is refused at approval time.

### 7.3 Second-administrator approval

When an approval includes a `high_risk` or `admin` scope, the connection waits in `awaiting_second_approval`.
The host application opens a protected change. The proposer re-authenticates and confirms. A **different** administrator approves. The approval is refused if the scopes or
grants changed since the proposal (fingerprint check). The peer sees `pending` until then.

Rules that make the second approval meaningful (reference: `approvals.ElevatedGrantPolicy`):

- The fingerprint is SHA-256 over canonical JSON of the connection id, the remote installation id, the remote key
  thumbprints, the inbound scopes and the tenant grants with their scopes. Any change invalidates the proposal.
- Proposer and approver MUST be different administrator accounts, and each MUST have re-authenticated within the
  last 5 minutes. There is no single-administrator override, including for the installation owner.
- Unknown scopes and scopes advertised `available: false` are refused (`invalid_scope`), never granted silently.
- The approval is re-checked when a token is issued and on every API call that uses an elevated scope; a token
  never carries an elevated scope whose approval was revoked. Revoking an elevated approval sets
  `tokens_not_before`, so tokens already issued stop working.
- A host that does not implement second approval MUST treat elevated scopes as unavailable.

### 7.4 Per-action approval (`action-approval/1`, optional)

For calls that act on customer systems (for example under `remote_actions:execute`) the receiving installation
MAY require an approval per action, by one of **its** administrators, before it acts:

1. The call arrives authenticated and authorised as usual. The receiver records a pending action (connection,
   tenant, target, action type, SHA-256 of the canonical JSON of the parameters, expiry ≤ 15 min) and answers
   `403 action_approval_required` with `"approval_id": "<uuid>"` in the error object.
2. An administrator of the receiver approves or denies it after re-authenticating. The requesting connection or
   operator cannot approve its own action.
3. The caller repeats the identical call with the header `Agit8or-Action-Approval: <approval_id>`. The receiver
   consumes the approval once (an atomic conditional update) and only if connection, tenant, target, action type
   and parameter digest all match; otherwise it answers `action_approval_required` again.

This adds an error code and a request header and changes no existing message; peers that do not use it never
see the code. The kill switch blocks approvals and consumption.

## 8. Tenants

### 8.1 Grants

A tenant grant on side A says: "A's tenant T is reachable through this connection, under the peer's tenant id
R, with these scopes." Requests name the tenant with `Agit8or-Tenant: R`, which is the **caller's** id. The
receiver resolves R only through its own active grants **for this connection**. Unknown, revoked or ungranted
ids get `403 tenant_not_granted`. An id that happens to be the receiver's own tenant id is never accepted as-is.

### 8.2 Scope per grant

The effective permission for a tenant-scoped call is `token scope ∩ grant scopes`.

### 8.3 Multiple installations

A receiver connected to several installations MUST key every lookup by (connection, tenant). Two
installations (for example two service providers) may use the very same tenant ids (`org-1`, …), and a receiver
connected to both MUST still resolve each to its own business. Tokens, keys, grants, event ids and replay records
are all per connection. Covered by `python/agit8or_connect/tests/test_reference_peer.py` and the conformance
suite.

## 9. Events (webhooks)

`POST {events}`, body = canonical JSON envelope (≤ 1 MiB):

```json
{"id": "<uuid>", "type": "alert.raised", "version": 1, "tenant": "<receiver's grant id for the customer>",
 "data": {…}, "sender": "<sender installation>", "origin": "<first sender>", "correlation_id": "…",
 "causation_id": "", "hops": 0, "idempotency_key": "<uuid>", "occurred_at": 1767225600}
```

Headers:

```
Agit8or-Connection: <receiver's connection UUID (the sender's client_id there)>
Agit8or-Event-Id:   <envelope id>
Agit8or-Timestamp:  <unix seconds>                ±120 s
Agit8or-Key-Id:     <sender key thumbprint>
Agit8or-Signature:  b64url(Ed25519(signing string))

signing string = "agit8or-connect-event-v1\n" + connection + "\n" + event id + "\n" + timestamp + "\n"
                 + sender installation + "\n" + receiver installation + "\n" + sha256_hex(body)
```

Receiver rules:

- Verify the signature with the connection's keys. Check the time window, and that `id` and `sender` match
  the headers.
- The sender needs `events:publish`, the event type must be allowed, and the tenant must be granted.
  **Connection-level events** (`connect.test`, `connect.connection.revoked`) have an empty `tenant` and are
  accepted from any active connection without `events:publish`. Receiving `connect.connection.revoked` revokes
  the connection on the receiving side too (records kept).
- A repeated `id` returns `200 {"status": "duplicate"}` and changes nothing (idempotent).
- Loop guard: `origin == receiver` or `hops ≥ 4` returns `200 {"status": "ignored_loop"}`. A forwarder increments `hops`.
- `2xx` means accepted. Statuses the sender treats as permanent (e.g. 400, 403, 404, 410, 413) go to the dead-letter list at once; everything else is retried.

Sender rules: a durable queue; exponential backoff with jitter (30 s base, 1 h cap); dead letter after 12
attempts; nothing is sent while suspended or while the kill switch is on.

These are local sender rules and never appear on the wire. Recommended refinement (editorial, no version change):
only attempts that reached the receiver count towards the 12; while the receiver is unreachable (connection
Offline, circuit open) events wait without spending attempts; events also become dead letters by age (default 7
days); the queue drains in creation order once the receiver is back; an administrator can requeue a dead letter
with its original `id`, which the receiver still deduplicates.

## 10. Health and test

- `GET {health}`: unauthenticated `{status, protocol, installation_id, time}`. With a DPoP token it also returns the connection state.
- `POST {test}` (any valid token): `{ok, connection_id, scopes, protocol, time}`. With `Agit8or-Tenant` it
  also reports whether that tenant is granted (`granted` / an error code).
- `GET {capabilities}` (`connection:read`): the scopes granted, the event types and the tenant grants for **this
  connection only**.

A host's **Test connection** action SHOULD check, and report pass or fail for each:

1. Discovery: identity unchanged and protocol compatible.
2. Authentication: a token obtained.
3. Permissions: everything requested was granted.
4. Customer mapping: capabilities read.
5. Event delivery: a signed `connect.test` accepted.

## 11. Rotation

1. Stage a new key and publish it in the endorsed JWKS (endorsed by the current active key).
2. Validate: obtain a token signed with the new key. The peer must fetch the JWKS and accept the endorsement.
3. On success: new → `active`, old → `retiring` (still accepted for the overlap, default 24 h), then `retired`.
   A retired key's private half is wiped.
4. On failure: new → `failed` (private half wiped), the old key stays active, the error is shown, and a retry is
   scheduled in 6 h.

Scheduled rotation runs every hour (default interval 90 days per connection, configurable 7–365).

## 12. Suspension, revocation, kill switch

| Action | Effect |
|---|---|
| Suspend | No tokens issued, existing tokens refused (`tokens_not_before`), nothing delivered. Resume restores it. |
| Revoke grant | That customer is unreachable at once, in both API calls and events. |
| Disconnect | A best-effort signed `connect.connection.revoked` event to the peer, then revoke. |
| Revoke | Immediately: state `revoked`, keys wiped, grants inactive, queued events cancelled. **Customer records, events and audit history are kept.** |
| Kill switch | Every API call is answered `503 kill_switch` (discovery and health still answer). All active connections are suspended. Releasing it does not resume them. Hosts SHOULD offer it in the UI and from the server's command line. |

## 13. Errors

```json
{"error": {"code": "<code>", "message": "<human text, no secrets>", "correlation_id": "<uuid>"}}
```

The token endpoint answers in OAuth form instead: `{"error": "<code>", "error_description": "…"}` with codes
`invalid_client`, `invalid_grant`, `invalid_scope`, `invalid_request`, `replayed`, `rate_limited`. 401 responses on resources carry `WWW-Authenticate: DPoP error="…", algs="EdDSA"`.

| Code | HTTP | Meaning |
|---|---|---|
| `invalid_request` | 400 | malformed |
| `invalid_client` | 401 | assertion bad, connection unknown/inactive |
| `invalid_token` / `invalid_dpop_proof` / `expired` / `replayed` | 401 | |
| `invalid_signature` | 401 | JWS or webhook signature |
| `insufficient_scope` | 403 | |
| `tenant_not_granted` | 403 | |
| `event_type_not_allowed` | 403 | |
| `invalid_pairing_code` | 400 | wrong/expired/used code |
| `pairing_locked` | 403 | too many wrong codes |
| `not_found` | 404 | |
| `too_large` | 413 | |
| `action_approval_required` | 403 | per-action approval needed or not usable (§7.4); carries `approval_id` |
| `rate_limited` | 429 | with `Retry-After` |
| `kill_switch` | 503 | |
| `replay_store_unavailable` / `rate_limit_unavailable` | 503 | the receiver cannot check replay or limits, so it refuses (fail closed) |
| `unsupported_version` | 400 | |
| `blocked_destination` | — | client-side SSRF refusal (never on the wire) |
| `destination_changed` / `security_blocked` / `destination_policy_unavailable` | — | client-side approved-destination refusals (never on the wire) |
| `certificate_invalid` / `certificate_name_mismatch` / `spki_mismatch` / `deadline_exceeded` | — | client-side transport refusals (never on the wire) |

## 14. Audit

Every security-relevant operation is recorded: pairing, approval, token issue/deny, resource calls, events,
rotation, revocation, kill switch. Each record holds time, connection, initiating app, tenant, actor, operation,
scopes, result and correlation id. It never holds a token, assertion, code, signature or key. Records form a
hash chain:

```
hash_n = sha256_hex(canonical({"prev": hash_{n-1}, "record": record_n}))     hash_0.prev = "0"*64
```

Hosts SHOULD keep the table append-only and offer a verify command that recomputes the chain and reports the
first changed, missing or reordered entry. Vectors: `test-vectors/audit-chain.json`.

### 14.1 Checkpoints, exports and redaction (local; recommended)

The chain alone detects a change only by someone holding a later hash. To anchor it:

- **Checkpoint:** a JWS (`typ: audit-checkpoint+jwt`, EdDSA) by an installation audit key over
  `{iss, seq, hash, iat}` — the head of the chain at `seq`. Hosts SHOULD create one periodically (for example
  hourly and at every kill-switch or approval event) and publish it somewhere the database writer cannot change
  (another system, the peer installation, a ticket, a printed report). The audit key SHOULD NOT be readable by the
  web process that writes the table.
- **Export:** `{format: "agit8or-connect-audit-export/1", issuer, start_seq, start_prev, entries, checkpoint}`.
  A verifier checks contiguous `seq`, every hash, that the last entry equals the signed checkpoint, and that every
  checkpoint it already knows inside the range matches. A rewritten history fails the last check even if the
  attacker also holds the audit key. Error: `audit_invalid`.
- **Redaction:** records pass through a redactor before they are hashed: values under secret-looking keys and
  strings that look like a JWS, PEM block, long base64/hex blob or pairing code become `redacted:<sha256 prefix>`;
  strings are capped at 256 characters.

Reference: `audit.sign_checkpoint`, `audit.verify_export`, `audit.redact`, `storage.SqlAuditLog` (Python);
`verifyCheckpoint`, `verifyAuditExport` (TypeScript). Vectors: `test-vectors/audit-checkpoint.json`.

## 15. Transitional profiles

An application that already has its own pairing or request-signing contract with a peer MAY keep it running
alongside Connect. The two are independent: revoking one does not affect the other. A later migration maps:

| Existing contract | agit8or-connect/1 |
|---|---|
| statically configured peer keys | connection keys from pairing, rotated with §11 |
| per-request signatures | DPoP-bound access token + proof |
| delegated-user assertions | planned actor claim (`act`) inside the access token; per-action approval for `high_risk` |
| customer / organisation identifiers in requests | `Agit8or-Tenant` + tenant grant |
| application-specific signed events | §9 events (`alert.raised` …) |
| published signing keys | endorsed JWKS |

## 16. Threat model

| Threat | Mitigation |
|---|---|
| Guessing a pairing code | 50-bit code, 10 min, single use, 5 failures burn all open codes, IP + global rate limits, HMAC-peppered storage |
| Man in the middle at pairing | TLS + discovery identity + the request signed by the announced key + SAS compared by both admins |
| Rogue code holder pairs | Needs both admins' approval; nothing is reachable without explicit grants |
| SSRF via discovery / endpoints | Same-origin endpoints, connect-time IP checks, metadata always blocked, no redirects or proxies, discovery only on admin action |
| Stolen access token | 300 s lifetime, DPoP binding, `tokens_not_before` |
| Replay (assertion, DPoP, poll, pairing request, event) | `jti`/event-id stores with expiry. Events are idempotent. |
| Cross-tenant access within a connection | Grants per connection, resolution in the caller's namespace, scope ∩ grant scope |
| Cross-installation (two MSPs) | Everything keyed by connection; tokens are bound to `client_id` and `cnf.jkt` |
| Key compromise | Rotation, revoke, kill switch; private keys encrypted with row-bound AAD |
| Privilege escalation | High-risk/admin need two admins. Unavailable scopes are refused. Tokens are never broader than grants. |
| Event loops | `origin` and `hops` guard |
| Audit tampering | Hash chain, append-only model, verify command |
| Secret leakage | Audit detail scrubbing; tests scan logs, API responses and admin pages for codes, tokens and keys |
| Disabled TLS | No code path sets `verify=False`, `CERT_NONE` or `check_hostname=False`; a test enforces it |
| Downgrade | Only EdDSA accepted; `typ` checked for every JWS; only version 1 offered |

Out of scope: a compromised administrator account (mitigated by two-person approval for high-risk
grants), and compromise of the host's master key.

## 17. Later phases (design notes, not implemented)

- **Delegated-user profile.** Actor claims are now `actor/1` (§18.2) and per-action approval §7.4. More scopes (`assets:read`, `tickets:*`, …)
  become available, with events for action-proposal status, remote-session confirmation and ticket state.
- **More applications:** catalogs and event types per application, plus event forwarding with `origin`/`hops`.
- **Operations:** inbound mTLS, connection health
  dashboards and alerting on repeated authentication failures (see [CONNECTION_HEALTH.md](CONNECTION_HEALTH.md)
  for what revision 1.1 hosts do today).

## 18. Negotiated extensions after revision 1.1

Each extension below is advertised in the discovery document's `extensions` object (`{"name": version}`, the
1.1 form) and used on a connection only when **both** installations advertised it when they paired; each side
stores the negotiated set with the connection. A 1.0 or 1.1 peer advertises none of them, so it never sees a new
requirement. Reference: `python/agit8or_connect/extensions.py`, `typescript/src/extensions.ts`; vectors:
`test-vectors/extensions.json`.

### 18.1 `dpop-nonce/1` — server-provided DPoP nonces (RFC 9449 §8)

- On a negotiated connection the token endpoint and the resource endpoints require a `nonce` claim in the DPoP
  proof. A missing or stale nonce is answered `401` with error `use_dpop_nonce` (OAuth form at the token endpoint,
  `WWW-Authenticate: DPoP error="use_dpop_nonce"` on resources) and a `DPoP-Nonce` response header; the client
  retries **once** with that nonce and keeps the latest nonce it was sent.
- Reference nonces are stateless: `base64url(uint64 window || HMAC-SHA256(secret, "dpop-nonce/1\n" || context ||
  "\n" || uint64 window)[:16])`, 300 s windows, current and previous window valid; `context` is `token:<connection>`
  or `api:<connection>`. All workers share the secret. Single use still comes from the proof `jti`.
- The nonce is checked before the proof's `jti` is recorded, so a challenged proof does not consume an id.

### 18.2 `actor/1` — delegated-user calls

- The token request MAY carry `actor=<opaque id>` (1–128 characters `[A-Za-z0-9._:-]`; pseudonymous: no e-mail
  addresses or names). The issued token then carries `act: {"sub": "<id>"}`. Nested delegation is not supported.
- An `actor` on a connection that did not negotiate `actor/1` is refused (`invalid_request` at the token
  endpoint, `invalid_token` for a token that carries `act`); it is never dropped silently.
- The receiver records the actor in its audit entries and uses `actor:<connection>:<id>` as the operator of
  per-action approvals (§7.4). Scopes are unchanged: an actor token is never broader than the connection's.

### 18.3 `action-approval/1`

Advertises that this installation may answer `action_approval_required` (§7.4). Peers that did not negotiate it
can still receive the error; the extension lets a caller's UI explain it in advance.


### Optional customer onboarding

[customer-directory/1](CUSTOMER_DIRECTORY.md) provides a negotiated, read-only list of explicitly
offered customer names and IDs. It is independent of mapped tenant resource access.

[msp-company/1, msp-site/1 and msp-contact/1](profiles/MSP_SHARED_CONTRACTS.md) add approved details,
sites and individually selected business contacts for companies in that selection. Each is a separate
negotiated extension with its own read scope (`companies:read`, `sites:read`, `contacts:read`) and
grants nothing else.

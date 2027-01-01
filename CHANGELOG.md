# Changelog

All notable changes to the Agit8or Connect specification, vectors, schemas, SDKs and conformance suite.
Protocol versions and SDK versions are explained in the README's versioning policy.

## [Unreleased]

## [1.3.0] - 2027-01-01

Implements protocol revision 1.1 with the negotiated extensions `dpop-nonce/1`, `actor/1` and
`action-approval/1` (unchanged since 1.2.0), and adds the optional `customer-directory/1`, profile sync, the PHP
SDK and the application catalog (0.5.0). Integration profiles and the msp-* contracts are marked planned in the
catalog. No incompatible message changes; existing vectors and schemas are unchanged.

### Added

- openapi/openapi.yaml describes the planned resource extensions: `GET /connect/v1/customer-directory`
  (customer-directory/1) and `GET /connect/v1/companies`, `/sites` and `/contacts` (msp-company/1, msp-site/1,
  msp-contact/1), each with its DPoP scopes, `Cache-Control: no-store`, `x-extension` and `x-status: planned`.
  The new list schemas (CustomerDirectory, MspCompanyList, MspSiteList, MspContactList, MspFields) name the
  catalog record schemas in `x-catalog-schema` instead of copying them; a `$ref` would not resolve in generic
  OpenAPI tooling, because the catalog schemas use the catalog's own name references. The conformance validator
  resolves `$ref` relative to the referencing file and checks `uniqueItems`; the export vectors are validated
  against the list schemas and each record against its catalog schema, and the extension operations are checked
  against the catalog's scope status. msp-asset/1, msp-ticket-sync/1 and
  msp-endpoint-inventory/1 are events and add no path. No wire change, and no existing schema changes.

- Add optional, bounded OPNManager firewall summary members to catalog 0.5.0
  (#37). Existing event shape, scopes and grants are unchanged; senders require a compatible reviewed catalog
  and explicit field selection. Unknown telemetry is never treated as healthy.

- Catalog 0.5.0 adds the shared, planned msp-* contracts: msp-company/1, msp-site/1 and msp-contact/1
  resources for companies in a customer-directory/1 selection, and msp-asset/1, msp-ticket-sync/1 and
  msp-endpoint-inventory/1 profiles (docs/profiles/MSP_SHARED_CONTRACTS.md). Every member beyond identity
  is approved per connection on both sides, and none carries credentials, notes or financial data. Python,
  TypeScript and PHP `msp` helpers export, preview and apply records against the new
  test-vectors/msp-contracts.json. Existing vectors are unchanged. Profile sync uses `source_id` as the
  subject when present; no earlier schema has that member.

- Install checks for Python, JavaScript and PHP, disabled host kits in CI, an interactive staging probe,
  four-role HTTPS tests, mixed-SDK MariaDB coverage and a sustained four-process PostgreSQL sync test.
- Reference peers cache verified pairing keys consistently and suspend verification when a required
  refresh fails. The HTTPS test harness publishes staged keys before rotation validation.

- ClientSt0r hub kits, catalog 0.4.0 with endpoint and backup health for the hub, and optional
  customer-directory/1 for explicitly selected company imports in either direction.

- Offline app kits, negotiated route selection and transactional revision tracking in Python,
  TypeScript and PHP. Reference Quick Connect now retains profile negotiation on both sides.

- Catalog 0.3.0 adds five planned pair profiles alongside opnmgr-clientst0r/1, signed fixture
  exchange across three SDKs and four-peer conformance checks for all twelve directions.
- TypeScript adapter for the native rem0te backup v1 dry run and optional push from St0r snapshots.
  The optional offline host check reads the four local Git checkouts.

- TypeScript `AsyncRateLimiter` and `AsyncActionApprovals`, PostgreSQL policy integration tests and an eight-client
  PostgreSQL baseline with cycle latency percentiles and verified audit records.

- TypeScript audit redaction, signed checkpoints, verified exports and persistent SQLite and PostgreSQL audit logs.
- Asynchronous PostgreSQL stores for replay, rate limits, destination and source policies, action approvals and
  leased events. CI tests concurrent workers in a disposable schema with the host-provided driver.

- TypeScript discovery and tenant resolution, inbound source rules with change preview and rollback checks,
  lifecycle and health tracking, reconnect policy, SQLite source policy store and leased event outbox.
  A conformance test exercises the same SQLite database from Python and Node. No wire or vector changes.

- TypeScript catalog support (`typescript/src/catalog.ts`): `loadCatalog`, `verifyCatalogRelease` (pinned digest or
  host-configured Ed25519 keys, exact file match, rollback guard), `capabilityExpansions`, and profile event data
  checks as sender (`validateEventData`) or receiver (`receiveEventData`, unknown members dropped). All three SDKs now
  verify catalog releases.

### Changed

- Guarded transport includes the destination lookup in its total deadline and closes timed-out TCP attempts.
- Approval policies require finite reauthentication times and rate limits reject invalid counter data.

- Python and TypeScript PostgreSQL audit writers now serialize before reading the chain head.

- Catalog 0.2.0: `opnmgr` Connect support moves from `planned` to `preview`, because OPNManager 3.86.0 shipped the
  connector (simulated-peer tests only). Quick Connect is listed as preview, initiator only from 3.87.0, and the sync
  events from 3.87.0. The `opnmgr-clientst0r/1` profile stays `planned` until Clientst0r implements it.

### Fixed

- Security: Python and TypeScript elevated-grant authorization fallback excludes unavailable ordinary scopes, including permissions withdrawn after approval. Regression tests cover disabled, unknown, mixed and withdrawn scopes.

- `opnmgr-clientst0r/1` fixtures and profile text: the event `tenant` is the **sender's own id** for the customer
  (the receiver's grant was created under it), as PROTOCOL.md §8 defines. The 0.1.0 fixtures had the two directions
  swapped. Catalog 0.1.1; schemas unchanged. A contract test now pins the direction.

### Added

- **PHP SDK** (`php/`, PHP 8.1+, `sodium` + `openssl`, no dependencies): canonical JSON, Ed25519 keys/JWK/JWKS,
  EdDSA JWS, client assertions, DPoP-bound access tokens and proofs, pairing (codes, messages, transcript, SAS),
  signed events, Quick Connect 1.1 (invitation, PKCE, accept, exchange, transcript, negotiation, downgrade,
  probe), address classification and approved destinations, the `a8ck1` key envelope, `dpop-nonce/1`, `actor/1`,
  audit chain and checkpoints, tenant authorization, rotation states and the application catalog. Reproduces every
  shared vector (464 checks) and interoperates with the Python SDK in both directions (`php/tests/sdk_test.php`).
  No HTTP client, durable stores or approval workflow: host responsibilities, listed in `php/README.md`. CI job
  `php`.

- **Application catalog** (`catalog/`, catalog version 0.1.0, preview): public, descriptive entries for
  `clientst0r`, `opnmgr`, `rem0te`, `office-unbound`, `m0nitor`, `depl0y` and `st0r`, with separate statuses for the
  application, its Connect support and each scope, event, profile and Quick Connect. Identifiers already used by
  Clientst0r are kept; others it uses are reserved. Monogram icons only (no images, SVG or HTML).
  Docs: `docs/catalog/CATALOG.md`, `docs/catalog/REGISTRATION.md`.
- `agit8or_connect.catalog` (Python): dependency-free schema validation, consistency rules (nothing usable may be
  advertised for an application whose Connect support is planned), release manifests, Ed25519 manifest
  signatures, `verify_release()` (trusted keys from the host or a pinned digest; exact file match; rollback guard),
  `capability_expansions()` for reviewing upgrades, and a public-data guard (`sensitive_findings()`).
- `tools/build_catalog.py` (`--check` in CI, `--write-manifest`, `--sign`, `--verify`, `--generate-key`); the
  release workflow packages the catalog and signs it when the `CATALOG_SIGNING_KEY` secret is configured.
- **Integration profile `opnmgr-clientst0r/1`** (planned, contract only): negotiated as the discovery extension
  `opnmgr-clientst0r` version 1; event data schemas for `alert.*` (`opnmgr.alert/1`), firewall inventory, health,
  VPN status, security posture, configuration drift and Clientst0r ticket lifecycle; valid and invalid fixtures
  with receiver outcomes; contract tests. No protocol, message, vector or SDK behaviour changes.
  Docs: `docs/profiles/OPNMGR_CLIENTST0R_1.md`.

## [1.2.0] - 2026-12-08

Implements protocol revision 1.1 with the negotiated extensions `dpop-nonce/1`, `actor/1` and
`action-approval/1` (PROTOCOL §18). No incompatible message changes; peers that do not advertise an extension
are unaffected.

### Added

- `docs/SECURITY_AND_READINESS_AUDIT.md`: repository audit of 1.1.0 (findings F-01 … F-25 with severities,
  documented-versus-implemented differences, test gaps). Self-review, not an independent audit.
- Approved-destination `GuardedTransport` in both SDKs (`transport.py`, `transport.ts`) with `DestinationPolicy`
  stores (memory, SQLite; PostgreSQL in Python), integrity digests, Security Blocked state, reviewed address
  changes with distinct approvers and bounded migration overlap, SPKI pins, private-CA-only trust, one deadline,
  request and response caps, certificate-expiry warnings and `preview_destination` (Python).
- `addresses` module in both SDKs: explicit, runtime-independent address classification
  (new vector file `test-vectors/addresses.json`, which also pins the destination digest across SDKs).
- Persistent stores (`agit8or_connect.storage`): replay, rate limits, destinations, elevated-grant and per-action
  approvals on SQLite (WAL, `BEGIN IMMEDIATE`) and PostgreSQL (psycopg 3); TypeScript SQLite stores on `node:sqlite`.
  Every storage failure refuses the request (`*_unavailable`, 503).
- Shared, sliding-window `RateLimiter` (both SDKs) with default rules for pairing, Quick Connect, token,
  authentication, signature failures and approvals; `Retry-After` on 429.
- Elevated-grant policy (`approvals`): two distinct administrators re-authenticated within 5 minutes, bound to a
  request fingerprint, re-checked at token issue and every use, revocable at once. Per-action approval
  `action-approval/1` (PROTOCOL §7.4): single use, bound to target, action and parameter digest.
- Private-key envelope (`keystore`, both SDKs): AES-256-GCM, row-bound associated data, master-key rotation and
  rewrap, file/environment key providers with permission checks, secret temp files (new vector file
  `test-vectors/key-envelope.json`).
- TypeScript: `authenticateResourceRequest` and a scope `Catalog`.
- Tests: security regressions for the audit findings, real TLS on 127.0.0.1 with test-only CAs
  (`typescript/test/fixtures/tls`, regenerated by `tools/make_tls_fixtures.py`), multi-process store races, and
  hypothesis property tests. CI installs hypothesis and runs the store tests against a PostgreSQL service.

- P1 host modules (Python): `proxy` (trusted-proxy client address), `sources` (two-layer source policy, binding
  check, change preview, rollback check, fail-closed cache), `lifecycle` (state machine, failure classes,
  reconnect ladder and circuit breaker, health hysteresis), `storage.SqlEventQueue` (durable outbox),
  `storage.SqlAuditLog` and `storage.SqlSourcePolicyStore`, audit `redact` / `sign_checkpoint` / `verify_export`.
- Negotiated extensions `dpop-nonce/1`, `actor/1`, `action-approval/1` (PROTOCOL §18) in both SDKs and the
  reference peer (opt-in via `ReferencePeer(extensions=...)`); new vector files `extensions.json` and
  `audit-checkpoint.json`; schema `AuditCheckpointClaims`; optional `act` / `nonce` claims in the token and
  proof schemas; `approval_id` in the error schema.
- TypeScript: `TrustedProxyResolver`, `NonceIssuer`, `validateActor` / `actorOf`, `verifyCheckpoint`,
  `verifyAuditExport`; `buildDpopProof({nonce})` and `verifyDpopProof({nonceCheck})`.
- Real-network harness (`agit8or_connect.harness`, `tests/test_harness.py`): two installations with two worker
  processes each over HTTPS on 127.0.0.1, persistent state with encrypted keys, a restart, a DNS change that
  security-blocks, the kill switch, and the TypeScript SDK as a second caller (`typescript/test/harness_client.ts`).
- `docs/PRODUCTION_DEPLOYMENT.md`.
- P2: security CI (`.github/workflows/security.yml`: CodeQL, secret scanning, pip-audit, dependency review,
  OpenAPI validation, schema / vector compatibility, SBOM), hash-locked `requirements/*.txt` used by all CI jobs,
  Dependabot, a release workflow that only drafts a release from an owner-pushed tag, `tools/check_schema_compat.py`,
  property-based fuzz tests for token verifiers and proxy / source inputs.
- P2 docs: `QUICK_CONNECT_UI.md` (screens and workflow contract), `SECURITY_ARCHITECTURE.md`,
  `INTEGRATION_CHECKLIST.md`, `COMPATIBILITY_MATRIX.md`, `PRODUCTION_READINESS.md` (feature status, evidence,
  roadmap); CLAUDE_INTEGRATION_GUIDE shared-state rules.
- Reference peer serves `GET /connect/v1/customers` (audit D-9).

### Changed

- PROTOCOL §2: private keys at rest **MUST** be encrypted (was SHOULD). No message changes.
- PROTOCOL §14.1 (audit checkpoints, exports, redaction) and §18 (negotiated extensions) added.
- Reference peer client accepts both error forms from the token endpoint (a kill switch answered in the protocol
  form produced a malformed error code).
- PROTOCOL §7.3: second-approval rules spelled out (distinct accounts, re-authentication, re-check on use).
- PROTOCOL §13: error codes `action_approval_required`, `replay_store_unavailable`, `rate_limit_unavailable` and
  the client-side transport codes listed.
- Reference peer: discovery is read when an administrator approves, not at pairing submit; pairing requests are
  recorded for replay only after the code matches; events are checked for type and authorisation before their id
  is recorded; unknown and inactive clients get the same token error; retiring keys are refused after the overlap
  and wiped; remote key rings refresh when their endorsement expires; health includes `installation_id`; 401
  responses carry `WWW-Authenticate`; kill switch and `suspended` state.
- `source_in_egress` / `sourceInEgress` compare IPv4-mapped sources as IPv4.
- In-memory replay stores are pruned over time and bounded (single process only).
- The 12 existing vector files are unchanged.

## [1.1.0] - 2026-11-21

First public release of the standard repository. Draft; not independently security-reviewed.

### Added

- `docs/PROTOCOL.md` — `agit8or-connect/1` (draft 1).
- `docs/QUICK_CONNECT_SPECIFICATION.md` — revision 1.1: `qc-bootstrap/1`, `qc-source-binding/1`, `qc-diagnostics/1`.
- Implementation guides: `QUICK_CONNECT_IMPLEMENTATION.md`, `IP_ALLOWLIST_AND_BOOTSTRAP.md`, `CONNECTION_HEALTH.md`,
  `AUTO_RECONNECT.md`, `THREAT_MODEL.md`, `CLAUDE_INTEGRATION_GUIDE.md`.
- `openapi/openapi.yaml` (OpenAPI 3.1) and `schemas/` (23 JSON Schemas, generated by `tools/build_schemas.py`),
  including schemas for the v1 JWS claim sets.
- `test-vectors/` — 12 vector files (7 for v1, 5 for revision 1.1), pinned in `conformance/VECTORS.sha256`.
- Python SDK `agit8or_connect` 1.1.0 with the in-memory reference peer and the vector generator.
- TypeScript SDK `@agit8or/connect` 1.1.0 (`node:crypto` only).
- Conformance suite: vector digests and regeneration, schema checks, both SDKs on the vectors, reference-peer
  interop across the 1.0/1.1 matrix, probe shape / authentication / 404 fallback, optional live checks.
- Examples: minimal Python and TypeScript peers.
- CI workflow running all of the above.

### Changed

- Errata: a discovery capability entry is keyed `scope` (as the Python SDK and the reference implementation
  emit and parse it). Earlier draft text and the OpenAPI `Scope` schema said `name`.
- The Python SDK's `default_transport()` always returns `MinimalGuardedTransport`; host-specific transport adapters
  are not part of the public SDK.

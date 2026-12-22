# @agit8or/connect (TypeScript reference SDK)

> Draft. Not yet independently security-reviewed. Do not describe or deploy it as production secure.

Sign / verify / token / webhook functions of the Agit8or Connect protocol
`agit8or-connect/1` (see [`../docs/PROTOCOL.md`](../docs/PROTOCOL.md)), written with
`node:crypto` only — no npm dependencies. The source uses erasable TypeScript
syntax only, so Node 22.18+ runs it directly (type stripping); a project can also
compile it with its normal `tsc` build.

    npm test            # = node --test test/*.test.ts

The tests verify the shared vectors in [`../test-vectors/`](../test-vectors/),
the same files the Python SDK verifies. Passing them is the interop proof. Set
`AGIT8OR_CONNECT_VECTORS=/path/to/test-vectors` to run against another copy.

Protocol revision 1.1 ([`../docs/QUICK_CONNECT_SPECIFICATION.md`](../docs/QUICK_CONNECT_SPECIFICATION.md),
optional Quick Connect extensions) is in the same file, after the v1 functions:
`buildInvitation` / `verifyInvitation`, `buildAccept` / `verifyAccept`,
`buildExchange` / `verifyExchange`, `qcTranscriptHash` / `qcSas`,
`negotiateExtensions` / `checkNoDowngrade`, `normalizeNet` / `checkNet`,
`checkBase` / `checkRedirectUri`, `buildProbeResponse` /
`validateProbeResponse`. `test/qc.test.ts` verifies `test-vectors/qc-*.json`.

## Host integration

Use `discover(transport, base)` with a configured `GuardedTransport` and an approved destination.
Set `maxResponseBytes` to 262144 for discovery. The parser validates known endpoints against the
discovery origin. Use `parseDiscoveryDocument` for an already fetched document and
`advertisedExtensions` for Quick Connect negotiation.

For a named resource request, resolve the peer address with trusted proxy settings. Evaluate
`SourcePolicy` for the route and claimed connection first. Return the same 403 on every refusal
and keep the reason internal. After authentication, call `checkSourceBinding` with the proven connection
ID. Check active state, revocation time and current connection scopes, then call
`authorizeTenant(resolver, connectionId, remoteTenantId, scope, tokenScopes)` and use only its
`localTenant`. The host supplies a synchronous resolver and refreshes grants for each request.

Run `db.migrate()` on a `SqliteDatabase` before using `SqliteSourcePolicyStore` or `SqliteEventQueue`.
Use `previewSourceChange` before edits, enforce second approval when requested and call
`checkSourceRollback` before restoring rules with an increased version. Pass the previous version
to `put` (null for creation). The TypeScript check conservatively flags dropped denies and extended
allow lifetimes. Apply these checks consistently at the host when sharing a database across SDKs.

Persist `Circuit` and `Health` per connection. Use Unix seconds. Serialize probe decisions, schedule
retries at `nextAttemptAt` and report every probe result to `ReconnectPolicy`. A blocked circuit needs
administrator intervention and retesting through `transition`. The host owns timers and recovery of
interrupted probes.

The outbox provides at-least-once delivery. Use a unique worker ID per claim, finish within the lease,
and deduplicate event IDs on receipt. Recheck active grants before sending. Call `markDelivered` on success
or `recordFailure` with `reached: false` for an unreachable peer. Audit manual requeues, which retain
the original ID. Cancel pending rows on revocation and gate new enqueues in the host.
See [host tests](test/host.test.ts) and the [shared database test](../conformance/test_60_shared_sqlite.py).

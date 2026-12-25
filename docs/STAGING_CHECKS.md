# Release candidate checks

The CI workflow builds the Python distribution, JavaScript npm tarball, PHP archive and four disabled
source kits. Download the connect-candidate artifact for the reviewed workflow run. Check SOURCE_COMMIT
against the workflow checkout and run `sha256sum -c SHA256SUMS` in the extracted directory. These hashes
check file integrity. Authenticate the workflow and commit separately. PR builds use the GitHub test merge
commit. Use a successful main build for staging. CI retains the artifacts for 30 days.

## Pair a disposable installation

Use only with a staging administrator and a dedicated HTTPS identity origin. This interactive test creates
a temporary connection on the target. Use the Python SDK from the candidate or run from the python directory.
The identity needs a static public discovery file on its own HTTPS origin. No inbound control API is needed.
Do not expose the local test harness. Verify the target installation ID and IP addresses independently.

```sh
python -m agit8or_connect.tools.staging \
  --target https://staging.example.test \
  --installation "$EXPECTED_INSTALLATION_ID" \
  --ip "$APPROVED_TARGET_IP" \
  --identity https://probe.example.test \
  --document ./discovery.json
```

1. Supply one --ip per exact approved address. Use --allow-private only for approved private addresses.
   For a private CA supply --ca with its PEM bundle. TLS verification remains mandatory.
2. Serve the generated JSON at the printed well-known URL with application/json and caching disabled.
   The file contains the temporary public identity. Keep the terminal open.
3. Create a single-use invitation on the target. Enter it at the hidden prompt. Compare the displayed
   verification codes independently. On a mismatch, cancel and revoke the attempt.
4. Approve only connection:read on the target. Leave reciprocal scopes and customers empty. The probe
   validates the signed result, gets a DPoP-bound token and calls the authenticated test endpoint.
5. Remove the document from the server and revoke the disposable peer at the target after every run,
   including errors. The probe retires local keys in memory. It cannot revoke server-side access.
6. Record the tested builds, peer roles, timestamp, outcome and confirmation of cleanup. Keep invitation
   codes, tokens, keys and customer data out of the evidence.

## Live product acceptance

Run all three ClientSt0r pairs with synthetic organizations and a second operator. Exercise pairing from
each side, both onboarding directions, explicit grants, one signed status change and a ticket response,
repeat delivery, a stale revision, loss of connectivity, process restart, rotation and revocation.
Assert no duplicate business writes or cross-operator data. Capture queue age and recovery time.
A successful staging probe alone covers only the pairing and authenticated test path.

## Database checks

- The MariaDB CI job runs conformance/mariadb.py against a disposable MariaDB 10.11 service on
  127.0.0.1:3307 with CI-only credentials. It requires a fresh database. It checks rollback,
  64 deliveries across eight threads, then PHP and Node processing the same receipts.
- The PostgreSQL job runs typescript/test/postgres.sync-load.ts with a disposable DSN in
  AGIT8OR_CONNECT_TEST_POSTGRES_DSN and a host-provided pg driver. Four processes submit overlapping
  revisions for 60 seconds. AGIT8OR_CONNECT_LOAD_SECONDS accepts 1 through 600. It checks effect counts,
  receipts and cursor position before dropping its temporary schema. The reported p95 and p99 are the
  worst worker percentiles. The timer measures database processing without HTTP or signing.
- These are single-runner checks. Repeat sustained load from separately hosted application instances
  using representative queues, TLS, latency and database failover before setting a production capacity target.

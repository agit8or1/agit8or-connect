# Integration profile `opnmgr-clientst0r/1`

Status: **planned** (contract published, neither application has shipped it). Agit8or Connect itself is a draft
that has not been independently security-reviewed.

Machine-readable definition: [`catalog/integration-profiles/opnmgr-clientst0r-1.json`](../../catalog/integration-profiles/opnmgr-clientst0r-1.json).
Schemas: [`catalog/schemas/profiles/opnmgr-clientst0r-1/`](../../catalog/schemas/profiles/opnmgr-clientst0r-1/).
Fixtures (valid and invalid): [`catalog/examples/opnmgr-clientst0r-1/`](../../catalog/examples/opnmgr-clientst0r-1/).
Contract tests: `python/agit8or_connect/tests/test_catalog.py` (`ProfileContract`) and `conformance/test_50_catalog.py`.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Scope

OPNManager (`opnmgr`) sends Clientst0r (`clientst0r`) its incidents as alerts, plus optional firewall
inventory, health, VPN status, security posture and configuration drift. Clientst0r sends back optional ticket
lifecycle events for those incidents.

This profile **adds no protocol**. It uses `agit8or-connect/1` unchanged: discovery, pairing, tokens, the §9
event envelope, its signature, the `events:publish` scope, tenant grants, suspension, revocation and the kill
switch. What it defines is the content of `data` for a set of event types, and the processing rules on top of
the protocol's own.

## 2. Negotiation

- Each application that implements the profile advertises it as a discovery extension
  (PROTOCOL.md §18): `"extensions": {"opnmgr-clientst0r": 1}`. The profile is in effect on a connection only when
  **both** installations advertised it when they paired, and each side stores that with the connection. A peer
  that does not know the name ignores it, so nothing changes for it.
- Event types are offered per direction exactly as today: a receiver lists the types it accepts in its discovery
  `events` member and in its `events:publish` scope's event list. A sender sends a profile type only when (a) the
  profile was negotiated, (b) the receiver accepts the type, and (c) the sender holds `events:publish` with that
  type. Every optional type (§4) is therefore separately opt-in on each side.
- Without the profile, OPNManager MAY still send the core `alert.*` events; the receiver then treats `data` as
  opaque, exactly as before.

## 3. Identity and authorization

- **The authoritative customer is the envelope `tenant`, resolved through the receiver's tenant grant.** As in
  PROTOCOL.md §8 (`Agit8or-Tenant: R`, "the caller's id"), the sender puts **its own id** for the customer in
  `tenant`: OPNManager sends `cust-5`, Clientst0r sends `org-7`. That is the id the receiver's grant for this
  connection was created under (the grant's `remote_tenant`). The receiver resolves it ONLY through its active grants
  for this connection, keyed by (connection, tenant), and refuses an ungranted one (`403 tenant_not_granted`). It never
  looks the id up in its own namespace. `customer_ref` inside `data` is informational and MUST NOT be used to choose,
  create or authorize a customer.
- A sender MUST NOT send an event for a customer the receiver has not granted. OPNManager sends nothing about an
  unmapped customer.
- Connection-level events (`connect.test`) carry an empty tenant, as in the protocol.
- Identifiers in `data` (`fw-48`, `site-3`, `cust-5`, `inc-1042`, `vpn-7`, `find-301`) are the sender's stable ids,
  meaningful only together with the connection. A receiver connected to two OPNManager installations keys every
  mapping by (connection, tenant, id).
- `path` members are paths on the sender's origin. A receiver builds a link as `<origin verified at pairing> + path`
  and MUST NOT follow an absolute URL taken from an event. Opening a link carries no token; the other application
  authenticates its user itself.

## 4. Event types

| Type | Direction | Data schema | Optional |
|---|---|---|---|
| `alert.raised` | opnmgr → clientst0r | `opnmgr.alert/1` | no |
| `alert.updated` | opnmgr → clientst0r | `opnmgr.alert/1` | no |
| `alert.resolved` | opnmgr → clientst0r | `opnmgr.alert/1` | no |
| `opnmgr.firewall.inventory` | opnmgr → clientst0r | `opnmgr.firewall.inventory/1` | yes |
| `opnmgr.firewall.health` | opnmgr → clientst0r | `opnmgr.firewall.health/1` | yes |
| `opnmgr.vpn.status` | opnmgr → clientst0r | `opnmgr.vpn.status/1` | yes |
| `opnmgr.security.posture` | opnmgr → clientst0r | `opnmgr.security.posture/1` | yes |
| `opnmgr.config.drift` | opnmgr → clientst0r | `opnmgr.config.drift/1` | yes |
| `clientst0r.ticket.created` | clientst0r → opnmgr | `clientst0r.ticket/1` | yes |
| `clientst0r.ticket.acknowledged` | clientst0r → opnmgr | `clientst0r.ticket/1` | yes |
| `clientst0r.ticket.assigned` | clientst0r → opnmgr | `clientst0r.ticket/1` | yes |
| `clientst0r.ticket.status_changed` | clientst0r → opnmgr | `clientst0r.ticket/1` | yes |
| `clientst0r.ticket.resolved` | clientst0r → opnmgr | `clientst0r.ticket/1` | yes |
| `clientst0r.ticket.reopened` | clientst0r → opnmgr | `clientst0r.ticket/1` | yes |

`connect.test` is used unchanged.

Every `data` object carries `schema` (for example `"opnmgr.alert/1"`).

- A **sender** MUST NOT send any member the schema does not declare. That is where secrets and configuration would
  leak, so the contract tests reject it (`validate_event_data`).
- A **receiver** follows PROTOCOL.md §3: unknown members are ignored. It drops them, never storing or displaying them,
  validates what is left, and refuses the event with **400** (permanent: dead letter, PROTOCOL.md §9) when a
  declared member is missing or malformed (`receive_event_data`). Each invalid fixture states its expected
  `receiver_outcome`.

## 5. `opnmgr.alert/1`

### 5.1 Incident lifecycle to events

| OPNManager | Event | `status` | Notes |
|---|---|---|---|
| incident opened | `alert.raised` | `open` | `revision` 1 for a new incident |
| severity changed | `alert.updated` | unchanged | new `severity` |
| new occurrence of an open incident | `alert.updated` | unchanged | `occurrence_count`, `last_observed_at` |
| acknowledged in OPNManager | `alert.updated` | `acknowledged` | `acknowledged.at`, optional opaque `acknowledged.by` |
| escalated | `alert.updated` | unchanged | `details.escalation_level` |
| resolved (condition cleared) | `alert.resolved` | `resolved` | `resolved_at` |
| reopened | `alert.updated` | `open` | `reopened: true`, same `incident_id`, higher `revision` |

`incident_id` is stable for the life of the incident, across updates, recovery and reopening. `correlation_id`
in the envelope SHOULD be `opnmgr:<incident_id>` for every event of the incident.

### 5.2 Severity

OPNManager has three severities. It sends them as: `critical` → `critical`, `warning` → `medium`, `info` → `info`.
A receiver's own priority rules decide anything finer (for example, firewall offline after a sustained outage).

### 5.3 Types

`category` and `type` for the incident types OPNManager raises today (`inc/alerting.php`, `ALERT_TYPES`):

| OPNManager type | `category` | `type` |
|---|---|---|
| `firewall.offline` | `connectivity` | `firewall_offline` |
| `gateway.down` | `connectivity` | `gateway_down` |
| `gateway.degraded` | `connectivity` | `gateway_degraded` |
| `gateway.flapping` | `connectivity` | `gateway_flapping` |
| `vpn.down` | `vpn` | `vpn_tunnel_down` |
| `carp.fault` | `firewall_health` | `ha_fault` |
| `service.stopped` | `firewall_health` | `service_stopped` |
| `cert.expiring` | `certificate` | `certificate_expiring` |
| `cert.expired` | `certificate` | `certificate_expired` |
| `cpu.high` | `firewall_health` | `cpu_high` |
| `memory.high` | `firewall_health` | `memory_high` |
| `disk.high` | `firewall_health` | `disk_low` |
| `config.drift` | `configuration` | `config_drift` |
| `backup.failed` | `backup` | `backup_failed` |
| `update.failed` | `firmware` | `firmware_update_failed` |
| `agent.outdated` | `agent` | `agent_outdated` |
| `agent.auth_failures` | `agent` | `agent_auth_failures` |
| `job.stale` | `agent` | `manager_job_stale` |

Reserved for OPNManager features that do not exist yet, so receivers can prepare rules without anything being
sent: `deployment_failed`, `rollback_failed`, `security_profile_failed` (`deployment`); `firmware_critical`,
`firmware_unsupported`, `management_exposed`, `new_exposed_service`, `feed_failed`,
`malicious_outbound`, `malicious_traffic_significant` (`security`); `vpn_degraded`, `vpn_auth_failures`
(`vpn`). A receiver MUST treat an unknown `type` generically (by `category` and `severity`) rather than refusing it.

### 5.4 Grouping

`parent_incident_id` names the incident OPNManager attributes this one to, for example a VPN tunnel down because
its branch firewall is offline. A receiver MAY group the child under the parent's ticket. It MUST keep the child
as its own record, and MUST NOT resolve or hide it just because the parent resolved.

## 6. Ordering, duplicates and reliability

- **Duplicates**: the envelope `id` deduplicates, as in the protocol (`200 {"status": "duplicate"}`).
- **Ordering**: events can arrive out of order (retries, backoff). Each subject has a monotonic `revision`:
  per `incident_id` for alerts and tickets, per firewall (and type) for inventory, health, VPN, posture and drift. A
  receiver applies an event only when its `revision` is greater than the last applied for that subject; it still
  records older ones as received. An `alert.raised` arriving after a later `alert.updated` for the same incident
  therefore changes nothing.
- **Durability**: a receiver MUST NOT acknowledge (2xx) an event it may lose. Record the verified event, then process
  it in the same transaction or from a durable job with explicit state (`received → processed / failed`), retries
  and an administrator-visible failure list. Concurrent workers MUST NOT create two tickets for one
  (connection, tenant, `incident_id`): use a unique key on that triple.
- **Rate**: health events SHOULD be sent at most once per firewall per 5 minutes unless connectivity changes;
  inventory and posture on change plus a daily reconciliation snapshot.

## 7. Ticket lifecycle (`clientst0r.ticket/1`)

- Clientst0r sends these only for incidents it received over the same connection. `causation_id` is the id of the
  alert event that caused the ticket or change; `correlation_id` repeats the incident's.
- **Loop prevention**: OPNManager MUST NOT send any `alert.*` event as a result of a ticket event. Ticket state is
  stored beside the incident, never mapped back into incident state. The protocol's own guard (`origin`, `hops`)
  still applies.
- **Ticket state is not health.** `clientst0r.ticket.resolved` never resolves the OPNManager incident and never marks a
  firewall online; only OPNManager's telemetry does. Conversely, `alert.resolved` MAY resolve a ticket according to
  the receiver's own rules (recovery verification, reopening window, unrelated open work); it never forces it.
- `assignee` is sent only when the receiver's grant allows it. `summary_update` is optional, short and public-safe:
  never private technician notes, customer correspondence or attachments.
- Nothing received in a ticket event triggers a firewall change, reboot, rule change or remote action.

## 8. Data minimization

Never sent: configuration files or sections' contents, passwords, keys (including VPN keys and pre-shared keys),
tokens, certificates' private halves, raw log lines, e-mail addresses of people. Hardware serial numbers and models
are sent only when the sender's field permissions allow. Unknown values are `null` and MUST be displayed as unknown,
never as healthy or compliant. `stale: true` marks last-known values.

### Optional firewall summary (catalog 0.5.0 candidate)

Inventory adds optional `platform.manufacturer`, `updates.available_count`,
`updates.checked_at` and `backup.age_seconds`. Health adds optional
`uptime_seconds`, `interfaces` (at most 32 names, roles, statuses and error-count deltas),
`last_communication_at` and `active_incidents`. Null is unknown, not zero or healthy;
`stale` continues to mark last-known telemetry. No IP addresses, configuration, raw
logs, credentials or incident details are added. Senders must explicitly select the
fields and send them only with the existing negotiated profile and approved tenant
grant, to a peer whose reviewed catalog declares the fields. No new authority or
operational capability is conveyed; do not advertise implementation until both
hosts have been updated and independently tested.

## 9. Compatibility and versioning

- Optional members MAY be added to a `/1` schema: an older receiver drops what it does not know (§4). A sender
  sends a new member only to peers whose catalog release declares it, so a strict older contract test does not see
  it either.
- A new event type is optional by definition (it must be accepted by the receiver to be sent).
- Removing a type or a required member, or changing a meaning, needs a new profile version. Both versions MAY be
  advertised (`"opnmgr-clientst0r": [1, 2]`) during a transition; the highest common version wins.

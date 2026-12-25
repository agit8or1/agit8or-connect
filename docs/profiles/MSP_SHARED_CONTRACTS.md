# Shared MSP contracts (msp-*)

Six optional, negotiated extensions let ClientSt0r (the hub) and a connected rem0te, OPNMGR or St0r installation
share approved company, site, contact, asset, ticket and endpoint data. They are additive: nothing in protocol 1,
customer-directory/1 or an existing profile changes bytes or meaning, and a peer that does not advertise an extension
sees no difference on the wire. All six are **planned** in catalog 0.5.0 until host implementations exist.

| Contract | Kind | Scope | Data schema | Direction |
|---|---|---|---|---|
| msp-company/1 | resource `GET {api_base}/companies` | `companies:read` | msp.company-1, msp.address-1 | either way |
| msp-site/1 | resource `GET {api_base}/sites` | `sites:read` | msp.site-1, msp.address-1 | either way |
| msp-contact/1 | resource `GET {api_base}/contacts` | `contacts:read` | msp.contact-1 | either way |
| msp-asset/1 | profile, event `msp.asset.mapped` | `events:publish` | msp.asset-1 | hub to spoke |
| msp-ticket-sync/1 | profile, events `msp.ticket.sync`, `msp.ticket.correlate` | `events:publish` | msp.ticket.sync-1, msp.ticket.correlation-1 | hub to spoke, spoke to hub |
| msp-endpoint-inventory/1 | profile, event `msp.endpoint.inventory` | `events:publish` | msp.endpoint.inventory-1 | rem0te to hub |

The three resources and customer-directory/1 are described in [openapi/openapi.yaml](../../openapi/openapi.yaml)
(tag `extensions`, `x-status: planned`; records name their catalog schema in `x-catalog-schema`). The schemas are in [catalog/schemas/profiles/msp](../../catalog/schemas/profiles/msp/), the signed examples (valid and
invalid) in [catalog/examples](../../catalog/examples/), and the helper vectors in
[test-vectors/msp-contracts.json](../../test-vectors/msp-contracts.json).

## Reused, not duplicated

- **customer-directory/1** remains the only list of companies and their display names. msp-company/1 carries no
  name: it adds details to a directory ID, and sites and contacts hang off directory IDs. All three resources require
  customer-directory/1 and `customers:discover` on the same connection.
- **rem0te.device.health/1** remains the online state of a device. Inventory does not repeat it.
- **rem0te.alert/1** (`alert.*`) keeps the incident identity. Ticket sync and correlation refer to its `incident_id`.
- **msp.ticket/1** (`clientst0r.ticket.status`) stays for peers without msp-ticket-sync/1. When both installations
  negotiate msp-ticket-sync/1 the hub sends `msp.ticket.sync` for that connection instead.
- **opnmgr.firewall.inventory/1** and **st0r.backup.health/1** stay the inventory of firewalls and backup clients.
  msp-asset/1 only returns the hub's asset for them (`source_type` firewall or backup_client).

## Rules for every msp-* contract

1. **Negotiation and approval.** Both installations advertise the extension with version 1 in verified discovery and
   retain the negotiated version on the connection. The exporting administrator approves the scope (resources) or the
   event type (profiles) for that connection only. Nothing is enabled by default and nothing is inferred from the
   catalog.
2. **Field approval.** Only the identity members (`id`, `customer`, `revision`, and the event `schema`,
   `observed_at` and subject) and the members a record cannot exist without (`name`, `display_name`, `removed`,
   `state`) are required. Every other member is optional and is approved separately per connection on **both**
   sides, starting empty. `last_user`, `network`, `business_email` and `business_phone` are never preselected and
   need their own approval with step-up re-authentication (`SENSITIVE_FIELDS` in the SDKs).
3. **Strict senders, tolerant receivers.** A sender keeps the required and approved members of its local record,
   refuses any undeclared member and validates the result. A receiver drops unknown members (PROTOCOL.md §3), then
   drops members it did not approve, then validates. A resource response lists the sender's approved `fields`; a
   member missing from a record means not shared or unknown, never cleared.
4. **Never shared.** No contract has a member for passwords, agent secrets, local administrator passwords, private
   keys, API tokens, remote-session credentials, financial or billing data, or private and technician notes. Every
   object in these schemas has `additionalProperties: false`, and a catalog test checks the member names.
5. **Stable IDs and revisions.** Source IDs are stable and never recycled. Each object has one revision sequence per
   schema on its sender. Events use the existing sync cursor ([HOST_SYNC.md](../HOST_SYNC.md)): owner, connection,
   peer, tenant pair, profile, schema and object. The object is `source_id`, `incident_id` or `device_id`. A resource
   record's link key is the hash of owner, connection, peer installation, kind and ID. Its parent is the
   customer-directory link (owner, connection, peer installation and directory ID).
6. **Authority.**
   - rem0te is authoritative for measured endpoint telemetry. A hub never overwrites a measured value with a PSA or
     typed value and never sends one back.
   - The hub may supply organisational and asset metadata (company details, sites, contacts, asset tag, site,
     lifecycle, owner). During onboarding either side may offer company, site and contact records, as with
     customer-directory/1. Each link has one authority, chosen by an administrator.
   - Ownership changes need approval: a different `owner_customer`, or moving a device to another business, is shown
     to an administrator of the receiving installation and is never applied automatically.
   - Deletions, merges and permission changes are never propagated. A missing record, `removed: true` or
     `state: unlinked` only unlinks. Nothing is erased.
   - No member and no event authorises a remote action. This covers remote control, shell, scripts, patch
     installation, software deployment, reboot, and security, USB or firewall policy changes. It also never closes a
     ticket, resolves an alert or marks a device healthy.
7. **Matching.** Devices and assets are never matched by hostname, IP address, MAC address, serial number or name
   alone. A hub match is sent as `suggested` and reviewed by an administrator of the spoke before it is used. A new
   resource record is linked only by an administrator's explicit choice.
8. **Links and loops.** Paths are joined to the origin verified at pairing. An absolute URL is refused, and
   redirects are not followed. Records travel only over a direct connection and are never relayed between spokes. A
   record received from a peer is not offered back to it unless the local side was explicitly made authoritative. No
   `alert.*` is sent as a result of a ticket event.

## msp-company/1

`GET {api_base}/companies` uses the same verified HTTPS destination, DPoP-bound access token, source policy, rate
limit, replay checks, live authorization, `Cache-Control: no-store` and no redirects as customer-directory/1. It
answers 403 without the negotiated extensions and both scopes. It returns the approved details of companies in the
connection's directory selection, at most 500 per response and never truncated silently.

```json
{"schema":"msp.company/1","fields":["address","code","timezone"],
 "companies":[{"id":"account-7","revision":3,"code":"EXAMPLE","timezone":"Europe/London",
   "address":{"lines":["1 Example Street"],"city":"Example City","region":null,"postal_code":"EX1 1AA","country":"GB"}}]}
```

Optional members: `code`, `status` (active, inactive, prospect; informational, never grants, pauses or revokes
access), `timezone` (IANA), `address` (country is ISO 3166-1 alpha-2 and required within an address),
`business_phone` (E.164), `business_email`, `website` (https, shown as text and never fetched). Company details
apply only to the business already linked through customer-directory/1. A company is never created from this
resource.

## msp-site/1

`GET {api_base}/sites`, optionally `?customer=<directory id>`, returns only the sites the exporting administrator
selected, under companies in the directory selection. Required: `id`, `customer`, `revision`, `name`. Optional:
`code`, `status`, `timezone`, `address`. A site is created or linked only under a company whose directory link
exists. Placeholder sites are never created.

## msp-contact/1

`GET {api_base}/contacts`, optionally `?customer=<directory id>`. `contacts:read` approval requires step-up on the
exporting side, and each contact is selected individually, never "all contacts of a company". Required: `id`,
`customer`, `revision`, `display_name`. Optional: `site`, `role` (primary, technical, site_contact, escalation),
`job_title`, `business_email`, `business_phone`. These are business channels only: no personal address, notes,
credentials, marketing preferences or billing roles. A withdrawn contact disappears from the response. The receiver
marks it stale and never deletes it.

## msp-asset/1

After the hub receives an endpoint (msp-endpoint-inventory/1), firewall or backup client over a connection, it may
send `msp.asset.mapped` back over the same connection and tenant.

```json
{"schema":"msp.asset/1","revision":1,"observed_at":1767225600,"source_id":"device-17","source_type":"endpoint",
 "asset_id":"asset-301","state":"linked","asset_path":"/assets/301/","customer_path":"/organizations/42/"}
```

`state` is `linked` (a hub administrator linked it), `suggested` (a proposal for review on the spoke) or `unlinked`.
Optional metadata: `asset_path`, `customer_path`, `asset_tag`, `site` (an msp-site/1 ID), `owner_customer`,
`lifecycle` (ordered, in_service, spare, in_repair, retired) and `warranty_expires_at`. The spoke stores
`(connection, tenant, source_id) -> asset_id` for display and navigation. It creates nothing and runs nothing.

## msp-ticket-sync/1

- `msp.ticket.sync` (hub to spoke): `incident_id`, `ticket_id` and `state` (open, acknowledged, resolved, closed).
  Optional: `ticket_number`, `ticket_path`, `customer_path`, `asset_path`, `assigned`, `acknowledged` and
  `public_comment` (at most 500 characters, public-safe, never a technician note). Assignee names are not sent.
- `msp.ticket.correlate` (spoke to hub): names a hub ticket the spoke already holds for an incident, for example one
  opened by a legacy integration, with `origin` legacy_integration or manual_link. The hub links it only when the
  ticket belongs to the same mapped customer, otherwise it records a conflict. It never creates or closes a ticket
  from this event, and it does not open a second ticket for a correlated incident.

Which hub ticket changes a spoke acts on (for example acknowledging an alert when the hub acknowledges) is a
per-connection rule chosen at approval. It is not on the wire and never goes beyond acknowledgement. A resolved or
closed ticket never resolves an active alert and never marks an endpoint healthy. To migrate from a legacy ticket
integration, send `msp.ticket.correlate` for open incidents first and send each incident over one path only.

## msp-endpoint-inventory/1

`msp.endpoint.inventory` (rem0te to hub) is a full snapshot of the approved members for one device, never a delta.
Required: `device_id`, `revision`, `observed_at`, `removed`. Optional members, each approved separately:

| Member | Content |
|---|---|
| `hostname` | As measured. Never used to match. |
| `os` | family (windows, macos, linux, other), name, version, build |
| `hardware` | manufacturer, model, serial_number, cpu_model, cpu_cores, memory_bytes |
| `storage` | up to 32 volumes: name, capacity_bytes, used_bytes, encrypted |
| `network` | up to 32 interfaces: name, mac, addresses. Sensitive. |
| `last_user` | The last signed-in account. Sensitive and separately approved. |
| `last_seen_at`, `agent_version` | Last check-in and agent version |
| `patches` | compliance, missing_count, missing_critical_count, pending_reboot, last_scan_at, up to 200 missing updates |
| `security` | antivirus, antivirus_product, edr, disk_encryption, firewall, posture_score |
| `software` | up to 500 titles the sending administrator approved: name, version, publisher |
| `warranty` | status and expires_at |

A null means unknown, never healthy. `removed: true` means the device left rem0te or the business. The hub unlinks
it and keeps the asset and its history. Lifecycle comes from the hub (msp-asset/1). The hub never derives
device-to-business assignment from inventory: it is the tenant mapping of the connection.

## SDK helpers

| | Python `agit8or_connect.msp` | TypeScript | PHP `Agit8or\Connect\Msp` |
|---|---|---|---|
| Keep required and approved members, validate | `select_fields` | `selectFields` | `selectFields` |
| Serve companies, sites or contacts | `export_records` | `exportMspRecords` | `export` |
| Review an import | `preview_records` | `previewMspRecords` | `preview` |
| Commit one decision | `apply_record` | `applyMspRecord` | `apply` |

A preview row has `action` new, unchanged, update, conflict (a local edit since the last import, or an equal
revision with different data), stale (an older revision) or needs_parent (the company is not linked through
customer-directory/1). It also lists `changes` per field. The lookup callback returns the directory link for
`parent_key` and, for `key`, the record link `{local_id, revision, local, last}`, or null. Decisions are `create`
(sites and contacts only), `link` (to an explicit `local_id`; for a company only the directory-linked business),
`update` (with the `fields` the administrator accepts) or `skip`. Apply them under the same lock, re-fetch and
single-transaction rules as [customer-directory/1](../CUSTOMER_DIRECTORY.md). The review digest detects stale state
and is not authorization. For events, run `select_fields` on outbound data, and on `prepare()` output to drop
members the receiver did not approve. Python, TypeScript and PHP produce identical results on the shared vectors.

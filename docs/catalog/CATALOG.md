# Agit8or application catalog

A versioned, public list of Agit8or (and third-party) applications: what each one is, what it implements of
Agit8or Connect, and which integration profiles it takes part in. Hosts use it to label their Connected
Applications screens and pre-fill connection wizards, so the same facts are not re-typed in every repository.

Status: **preview**, published alongside Agit8or Connect, which has not been independently security-reviewed.

## 1. Layout

```
catalog/
  manifest.json                     release manifest: catalog_version + sha256 of every file (generated)
  manifest.sig.json                 Ed25519 signature over the manifest (release workflow, when keyed)
  applications/<id>.json            one file per application (schema: Application)
  integration-profiles/<id>-<v>.json one file per profile (schema: IntegrationProfile)
  schemas/                          Application, IntegrationProfile, Manifest, Status
  schemas/profiles/<profile>/       event data schemas of a profile
  examples/<profile>/valid|invalid  contract fixtures (non-sensitive; documentation values only)
  reserved-identifiers.json         ids already used by a released host for apps without a public repository
```

Code: `python/agit8or_connect/catalog.py`. Tool: `tools/build_catalog.py`. Tests:
`python/agit8or_connect/tests/test_catalog.py`, `conformance/test_50_catalog.py`. CI runs `build_catalog.py --check`.

## 2. What an entry says

`id` is the application's stable identifier and equals its discovery document's `app.type`. Existing identifiers
are never renamed; `aliases` lists other spellings (`OPNManager`, `OPNMGR` for `opnmgr`). Every entry has an
application `status` and a separate `connect.status`, plus per-item statuses for scopes, events, profiles and Quick
Connect:

| Status | Meaning |
|---|---|
| `available` | released and supported |
| `preview` | released, not yet independently reviewed or validated |
| `planned` | not implemented |
| `deprecated` | works, being removed |
| `unsupported` | not implemented and not planned |

The tooling enforces honesty where it can: an application whose `connect.status` is `planned`, `unsupported` or
`deprecated` cannot list any scope, event, profile or Quick Connect as `available` or `preview`. Because Agit8or
Connect is itself a preview, no entry claims `available` Connect support today.

Icons are **monograms** (1–3 capitals on a colour), with an optional Font Awesome name for hosts that bundle it.
The catalog never references an image, SVG or HTML, so nothing it contains can execute in a browser.

## 3. What is never in the catalog

Customer names or ids, installation URLs or addresses, passwords, API keys, tokens, private keys, pairing codes or
invitations, customer mappings, live settings, firewall configurations, security policies, connection details or
telemetry. `sensitive_findings()` (run by CI) refuses private keys, JWS/JWT strings, bearer tokens, pairing-code
shapes, secret-named members, IPv4 addresses outside the documentation ranges, URLs other than public project pages
(github.com) and example names, and e-mail addresses outside example domains. The schemas allow only github.com
project pages for `repository` and `documentation`.

## 4. Trust model

A catalog entry is **untrusted descriptive data**. Reading it MUST NOT:

- grant a scope, establish trust, approve a connection or add an approved network address;
- change an existing connection, its grants, or any security setting;
- enable remote execution, install a plugin, or load any code.

Every one of those still happens only through the protocol: discovery and identity verification, pairing with
the SAS, and each administrator's explicit approval. The schemas make this structural: entries have no member
that could express a grant (`additionalProperties: false`). A test checks that adding one is refused.

If the catalog and a peer's live discovery document disagree, **discovery wins**: the catalog only describes. A
host shows the difference ("catalog says preview, this installation advertises nothing").

## 5. Distribution

Hosts never contact GitHub (or anything else) for the catalog at run time, login, authentication or pairing.

1. **Bundled.** A host ships a catalog release inside its own release and pins either the release's
   `manifest_digest()` in its code, or one or more trusted release **public** keys. Keys are configured or pinned
   by the host, never read from the catalog.
2. **Verified before use.** `verify_release(root, trusted_keys=..., pinned_manifest_sha256=..., min_version=...)`
   checks the signature or digest, that every file matches the manifest exactly (nothing missing, added or
   changed), that the catalog validates, and that its version is not older than `min_version`.
3. **Last known good.** A host keeps the release it last verified. A failed verification leaves it in use and
   reports the error to administrators.
4. **Explicit upgrade and rollback.** Importing a newer release is an administrator action. The host shows
   `capability_expansions(old, new)` (new applications, stronger statuses, new scopes, events, profiles or Quick
   Connect, changed scope risk) and the administrator accepts or declines. Rolling back is the same action with the
   older version passed as `min_version`.

## 6. Releases

Catalog releases are versioned `MAJOR.MINOR.PATCH` (`catalog_version`), independently of the SDK version:

```bash
python tools/build_catalog.py --write-manifest 0.2.0   # in the pull request that changes the catalog
python tools/build_catalog.py --check                  # CI
```

The release workflow (`v*` tags) runs `--check`, signs `manifest.json` with the `CATALOG_SIGNING_KEY` repository
secret when it is configured, and attaches `agit8or-catalog-<version>.tar.gz`. Without the secret it publishes
unsigned and warns; hosts then pin the manifest digest. The owner creates the key once with
`python tools/build_catalog.py --generate-key catalog-release.pem`, stores the PEM only as the secret, and publishes
the printed public key in release notes for hosts to pin.

## 7. Registering an application

See [REGISTRATION.md](REGISTRATION.md).

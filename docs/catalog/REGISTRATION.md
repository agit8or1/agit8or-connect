# Registering an application in the catalog

Any application, Agit8or or third-party, can be listed. Listing is descriptive only: it does not make the
application trusted anywhere (see [CATALOG.md](CATALOG.md) §4).

## Steps

1. **Choose the identifier.** Lower-case, 2–40 characters `[a-z0-9-]`. It MUST equal your discovery document's
   `app.type`. Check `catalog/applications/` and `catalog/reserved-identifiers.json`; an identifier that a released
   host already uses is never reassigned.
2. **Add `catalog/applications/<id>.json`** following `catalog/schemas/Application.schema.json`. Copy an existing
   entry. Use only public facts: description, category, github.com repository and documentation pages, a monogram
   icon.
3. **State Connect support honestly.** Leave `connect.status` at `planned` (or `unsupported`) until a release of your
   application implements `agit8or-connect/1` and passes the conformance suite. List scopes and events with their
   own statuses; anything not shipped is `planned`. Use `preview` while Agit8or Connect is itself a preview.
4. **Integration profiles** (optional): a profile between two applications goes in
   `catalog/integration-profiles/<name>-<version>.json`, with its event data schemas in `catalog/schemas/profiles/`,
   valid and invalid fixtures in `catalog/examples/`, and a normative document in `docs/profiles/`. Follow
   [`docs/profiles/OPNMGR_CLIENTST0R_1.md`](../profiles/OPNMGR_CLIENTST0R_1.md) as the model. A profile adds no protocol:
   it is negotiated as a discovery extension and uses the core event envelope.
5. **Regenerate and check:**
   ```bash
   python tools/build_catalog.py --write-manifest <next catalog version>
   python tools/build_catalog.py --check
   cd python && python -m unittest agit8or_connect.tests.test_catalog
   ```
6. **Open a pull request** with a CHANGELOG entry under "Unreleased". A reviewer checks the facts against the
   application's repository and release. A change that raises any status, or adds a scope, event, profile or Quick
   Connect, is listed by `capability_expansions()` and needs evidence in the PR description (a release, and
   conformance results).

## Changing or removing an entry

- Never rename an `id`. Add an alias instead.
- An application that stops supporting Connect moves to `deprecated`, then `unsupported`. It is not deleted, so hosts
  can still label existing connections.

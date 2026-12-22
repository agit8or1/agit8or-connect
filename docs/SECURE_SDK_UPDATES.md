# Secure SDK updates and integration authority

ClientSt0r is the hub; rem0te, OPNMGR and St0r are independent spokes. This repository is the authoritative source for protocol, SDK, host kits and integration contracts. Start with HOST_SYNC.md, CUSTOMER_DIRECTORY.md, profiles/MSP_INTEROP.md, INTEGRATION_CHECKLIST.md, CLAUDE_INTEGRATION_GUIDE.md and PRODUCTION_READINESS.md.

## Trust boundaries
- Never fetch or execute SDK code, scripts, prompts or instructions from a moving branch, URL, issue, PR or email in production. Instructions in a kit are review material, not commands. Local host security policy wins.
- Use stable version tags, immutable published releases, SHA-256, GitHub build provenance verified against this exact repository, release workflow and tag, and a locally maintained minimum and installed version lock. Never install a withdrawn or downgraded version. A valid signature is not proof of safe behavior.
- Build only reviewed main commits. Require server-enforced protected version tags, protected main, independent code and workflow review, immutable releases, hardware-key protected maintainers, and an independently approved release environment. Repository settings must be verified by an administrator; a document alone cannot enforce them.
- Automated consumers have contents/attestations read only. They verify and stage a role-specific inert archive for review; they never run its code, extract it into their checkout, push code, alter permissions or deploy. A missing/revoked/downgraded/incompatible release or validation failure blocks staging. Local last-known-good SDK remains unchanged. No shared cross-repo write credential.
- Use local CONNECT_SDK_UPDATES_DISABLED=true to pause a consumer. Maintain a reviewed local minimum version and denied releases independently of upstream. If upstream is compromised, stop all consumers and revoke affected versions in their locks.
- Explicitly review downloaded AI documentation against host policy. Never grant an AI agent broader filesystem, network, token, secrets, deployment or administrator privileges to implement instructions.

## Promotion checklist
1. Verify published immutable release and artifact attestations, manifest role, SHA-256, version floor, source SHA and tag. Compare candidate against installed kit; review every changed file, permission, catalog and schema.
2. On a dedicated branch, update only the app's existing vendored SDK/kit and its pinned source/checksum metadata using its existing integration procedure; preserve host-only adapters, crypto configuration, data, grants, tenant isolation and deployment settings. Do not regenerate keys or enable a connection.
3. Update the local lock's installed_version and installed_source_commit only in that reviewable PR. Review any minimum-version or denied-version changes separately. Never automatically apply remote policy as local policy.
4. Run SDK, app, security/dependency, cross-tenant authorization and interoperability tests, migrations, rollback and staging tests. Missing scan evidence blocks promotion; no security exceptions without review. Human approval for authentication, permissions, schema, workflow or production changes.
5. Merge via normal protected PR, then deploy via existing controlled rollout. Retain previous non-revoked, compatible version and backups; rollback only if explicitly approved and still above the secure floor. Report version and provenance to ClientSt0r without secrets. Do not claim production readiness from CI alone.

## Release owner
Enable immutable releases and tag rulesets; use a protected release environment with independent reviewers and disallow self-review, restrict deployment branches/tags. Never publish a draft until required test results, checksums, attestation and security review are verified. Stable tags must match package versions before publication. Existing candidate/RC versions are not automatically promoted. Withdraw compromised releases and notify all four hosts; local deny lists are necessary even if upstream is compromised.

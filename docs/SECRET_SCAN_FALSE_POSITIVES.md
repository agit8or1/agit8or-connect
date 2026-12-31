# Historical secret-scanner false-positive evidence

Reviewed 2026-12-30. Repository owner: agit8or1. Review by 2027-01-31; no real secret or vulnerability is accepted.

Main's [security run](https://github.com/agit8or1/agit8or-connect/actions/runs/52303286185) reported two `generic-api-key` findings in the protocol 1.1 vector fixture at immutable historical commit `26a7b56f2ecc769c51829f71a0ba1b3095dbde2b`, lines 18 and 20. These lines store the SHA-256 checksums of the public committed `test-vectors/keys.json` and `test-vectors/tokens.json` files, not API credentials or signing keys. Their exact bytes were independently hashed and matched both fixture digests. This is a scanner classification error, not risk acceptance.

Only the two full historical fingerprints are eligible for exclusion. The default rules, repository history depth, existing path configuration, scanner failure status and workflow permissions remain unchanged. An occurrence in a different commit/file/line is not excluded by these fingerprints. The secrets job independently recomputes both digests at the immutable commit and rejects any extra or altered ignore entry before running the existing scanner. The existing protocol-vector tests separately protect the published vector contents.

Remove the two exact exclusions if a future scanner no longer flags these public digests. At the review date, verify the exact finding scope, digest proof and scanner behavior. Do not broaden the ignore file or add an exclusion for actual key material.

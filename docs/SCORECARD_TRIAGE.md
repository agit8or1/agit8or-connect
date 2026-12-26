# OpenSSF Scorecard triage — 2026-12-26

Review the latest default-branch Scorecard results and CI before release. A successful scanner workflow does not imply zero findings.

| Check | Evidence and disposition |
| --- | --- |
| Pinned-Dependencies (two local installs) | The packaging smoke test installs a wheel and npm tarball built from the checked-out commit only. The wheel now requires a SHA-256 hash, and npm installs offline from a generated lock with verified SHA-512 integrity. Both reject ambiguous artifacts. No registry dependency is added, and pip dependencies and npm scripts stay disabled. A persistent heuristic finding should be reviewed against this evidence, not hidden. |
| Fuzzing | `python/agit8or_connect/tests/test_properties.py` exercises arbitrary token and proxy inputs, address classification (including mapped/NAT64 forms), authenticated encryption tampering and rate limits with Hypothesis. CI installs the exact hash-locked versions from `requirements/ci.txt` and discovers the suite on Python 3.10/3.12. CI now fails if Hypothesis is missing. Scorecard may not recognize this framework; the result is not evidence of absent fuzz tests. |
| Security-Policy | SECURITY.md includes the direct GitHub private vulnerability-reporting URL. Verify the next scan. |
| Branch-Protection and Code-Review | The repository has a sole maintainer. Protected main, PR-only changes, strict required status checks, no bypass and no destructive ref changes are compensating controls. Independent approval and last-push review are not equivalent to automated checks or self-review; adding a trusted independent maintainer is the remediation. Do not fabricate approvals. |
| Maintained | Scorecard reports the project as less than 90 days old. Recheck when the project reaches the age threshold; do not falsify development history. |
| CII-Best-Practices | No OpenSSF Best Practices badge has been earned. Complete an honest external self-assessment before displaying a badge. |

This is triage, not acceptance of residual risk or certification. Do not dismiss genuine governance findings without owner-approved, scoped and expiring exceptions. Review unresolved items by 2027-01-26 and before any stable release.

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

## Owner-approved temporary exceptions

Approved on 2026-12-26 by repository owner `agit8or1`. All four exceptions below expire on **2027-01-26** (or earlier if the underlying situation changes). They apply only to these Scorecard governance/age/badge findings in this repository. No code vulnerability, secret, security test or required CI control is exempted. Do not misrepresent the exceptions as successful Scorecard checks or independent certification.

| Alert | Accepted limitation and compensating controls | Remediation / expiry action |
| --- | --- | --- |
| #9 Branch-Protection | Sole maintainer cannot satisfy independent approval, last-push or CODEOWNER review without locking out legitimate changes. Maintain protected main, PR requirement, strict required checks, no bypass, no force-push or deletion and separately protected release tags. | Enroll a trusted independent maintainer and enable genuine review requirements. Reopen at expiry if unmet. |
| #16 Code-Review | Automated checks and maintainer review are not independent review. Require documented diff review, regression/security gates and manual release approval; never fabricate reviews. | Add independent reviewer and require actual approval. Reopen at expiry if unmet. |
| #15 Maintained | Repository creation date is 2026-11-21; Scorecard flags repositories younger than 90 days. Actual activity and CI history remain visible. No historical manipulation is allowed. | Re-evaluate age and activity at expiry; reopen if the check remains unsatisfied. |
| #17 CII-Best-Practices | No external OpenSSF Best Practices badge earned. Existing MSZ-SDS baseline and verifiable CI evidence are compensating process controls, not certification. | Complete honest external self-assessment and only claim the badge if earned; reopen at expiry if unmet. |

The risk owner must re-review these findings before a stable release and no later than 2027-01-26. If an exception is not explicitly renewed with evidence, reopen the corresponding alert. Do not change repository protections, scan gates, or the release policy to accommodate this exception.

## Verified detector false positives

- #13 Fuzzing: all eight Hypothesis security property tests passed on Python 3.10 and 3.12 in CI run 51955028084 and again on PR #56. The test suite now fails in CI if Hypothesis is absent.
- #18 Pinned-Dependencies: `npm install --package-lock-only --offline --ignore-scripts` only creates a lock from a locally built tarball; actual install uses offline `npm ci` with verified SHA-512 integrity, and SHA-256 checks before/after. CI 51955758205 passed. Original #11/#12 closed after PR #56. Recheck the false-positive dispositions by 2027-01-26.

The direct security policy link is independently verified by Scorecard at 10/10. All other real findings remain subject to normal remediation and review.

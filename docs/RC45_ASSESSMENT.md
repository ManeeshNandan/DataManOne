# RC45 — Consolidated release assessment

RC43 passed all three workflows and was promoted to main. RC44 application and release checks passed at staging; its native qualification was pending.

The offline CI evidence checker requires the exact successful push commit, expected workflow paths, all 16 jobs (12 test/integration, three release, one native), and all 14 original evidence archives. It rejects missing, duplicate, failed, expired, wrong-run and foreign-repository metadata, verifies archive lengths and SHA-256 digests, and revalidates the native report against the checked-out source manifest, version and dependency lock. It deliberately accepts first-attempt runs only: rerun artifacts cannot be unambiguously associated with attempts using this contract. Use fresh full push runs rather than mixing attempts. It does not extract archives.

## Operator workflow

From the exact trusted source checkout, independently retrieve the three successful push run IDs from GitHub. For each, make a directory outside the checkout named tests, release or native. Fetch raw GitHub REST metadata for /repos/OWNER/REPO/actions/runs/RUN_ID, /repos/OWNER/REPO/actions/runs/RUN_ID/attempts/1/jobs?per_page=100, and /repos/OWNER/REPO/actions/runs/RUN_ID/artifacts?per_page=100 into run.json, jobs.json and artifacts.json respectively. Download every original artifact ZIP from the GitHub artifact download endpoint into the corresponding directory as ARTIFACT_ID.zip (not a re-zipped extraction). Preserve the original JSON and ZIP files. If metadata or archive digests are unavailable, the checker fails closed.

Run from the verified release root:

    python -m operations.ci_evidence --evidence /private/ci-evidence --commit EXACT_40_HEX_COMMIT --out /private/rc45-ci-assessment.json

A successful report verifies metadata/archive consistency and the native report's internal contract. It is not a GitHub attestation, trusted publisher signature, audit of every connector artifact's semantics, or independent production approval; fabricated input can pass if obtained from an untrusted source. Keep original independently retrieved evidence and verify the GitHub run identity.

## Remaining release conditions

Independent publisher signing, independent VAPT with remediation, external identity and connector scope, multi-broker TLS/ACL and cross-host failure behavior, site-specific archive/recovery rehearsal, representative production load and operator acceptance remain open. Restricted PostgreSQL query catalogue enforcement is not general transparent database firewall functionality. See FEATURE_STATUS.md for per-engine limitations. No new mandatory dependency, migration or automatic production promotion.

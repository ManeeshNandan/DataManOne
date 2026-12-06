# v1.0.0 validation and release gates

## Qualified 1.0.0 source baseline

Commit [641a9c8afc6861ae55e894bc8f7641b9e9fb5a2f](https://github.com/ManeeshNandan/DataManOne/commit/641a9c8afc6861ae55e894bc8f7641b9e9fb5a2f) passed all 17 jobs across three exact-commit push workflows:

| Workflow | Jobs | Result |
| --- | ---: | --- |
| [Tests](https://github.com/ManeeshNandan/DataManOne/actions/runs/47611066434) | 13 | Passed |
| [Release validation](https://github.com/ManeeshNandan/DataManOne/actions/runs/47611066440) | 3 | Passed |
| [Native production lab](https://github.com/ManeeshNandan/DataManOne/actions/runs/47611066525) | 1 | Passed |

All 15 original ZIP archives were downloaded and their byte lengths and SHA-256 digests compared with the published GitHub artifact metadata; the reports were inspected. The native and signature reports bind to manifest SHA-256 `f677f3475c59f91bd19b91f787ee9fbb91a75f7748c24b324f389a15ab647201`. The native report identifies the exact commit and reports no failed fields.

Evidence includes successful native Ubuntu installation, HTTPS, pgAudit, restricted gateway, database role boundaries, MFA/tenant isolation, RC61-to-1.0.0 rollback/re-upgrade, local physical promotion and named-target PITR. The bounded native workload included 12,000 unique paced events and a separate 4,000-event burst across four assets. Restore reported 16,695 events and matching event digest; full restored application validation was not performed. The signature lab used an ephemeral key, not an authenticated publisher. Dependency and source security workflows passed; independent VAPT was not performed.

This record qualifies only the cited source commit. Documentation or other changes produce a different manifest and require their own exact-commit workflow and artifact assessment before stable publication. Follow [V1_RELEASE.md](V1_RELEASE.md). No production-site approval or independent security certification is implied.

## Historical RC61 rollback baseline

The feature-frozen baseline RC61 (d40a5607e94b6e3797aa96e3a78be2aff071083e) passed all three workflows: Tests 47610332016 (13 jobs), Release validation 47610332000 (3 jobs), Native production lab 47610331991 (1 job). All 15 original evidence ZIP archive sizes and SHA-256 digests matched the published GitHub metadata; report contents were inspected. Native qualification reported no failed fields and was bound to RC61 manifest SHA-256 1ca738c363e47c47485c773e676bc1b76537d4e701d8d9a339cfe0c17dcfe73e. Signature evidence confirms the modified manifest was rejected. Independent VAPT and publisher authentication were not performed.

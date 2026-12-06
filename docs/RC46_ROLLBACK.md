# RC46 — Native rollback qualification correction

RC44 native run 47603724330 failed at the code-switch phase after successful native preparation, HTTPS, gateway and paced ingestion checks. The planner treated config/settings.py as a changed native contract, correctly declining the previous RC33 code-switch. RC45 tests and release validation passed before staging; native qualification remained pending.

RC46 retains the conservative default and introduces one explicit, version-specific transition from qualified RC43 to RC46. The two source manifests must verify, the only changed native contract file must be config/settings.py, and both old/new settings and preflight file SHA-256 pairs must match the reviewed values. This is not a generic ignore flag. The lab uses the actual previous RC43 commit, emits the planner report on failure, and requires both service restarts, readiness probes, event digest and unchanged environment checks. Native evidence requires the actual changed file and reviewed-transition flag; no changed contract is hidden.

The RC43 native evidence artifact 15967902879 was independently downloaded and its 2426-byte archive SHA-256 eca522dd8d44d0fd37a350cf4b46c10765511b8f694f2987eb2a87564c55b86e matched GitHub metadata. Its native qualification JSON matched the RC43 commit and manifest and reported no failed fields. This is historical evidence only. Full RC46 artifact consolidation cannot be completed until its own workflows succeed.

The opt-in is specific to this synthetic same-schema rehearsal; it is not an approval of arbitrary configuration or schema changes, general rollback safety, or a production deployment. External publisher trust, independent VAPT, live infrastructure and site acceptance remain open.

# RC34 — Central collector fleet lifecycle

RC33 passed its application, release-security and native production laboratory workflows at commit 6e5f7bc196627f89980318415b92d57627bb8cd9. RC34 changes the existing tenant-scoped collector list, rather than introducing a remote execution channel.

Collectors now have five derived health states: recent (heartbeat within five minutes), stale, never seen, suspended, and asset disabled. The list supports status filters and preserves them during pagination. Dashboard and governance health totals exclude collectors attached to disabled assets. A recent heartbeat is not evidence that every source record has been delivered.

Existing collector name edits write only the name, so stale forms cannot overwrite token hashes, asset bindings or heartbeat timestamps. Administrators use separate CSRF-protected POST actions addressed by collector UUID to suspend a collector and revoke its current credential, or resume it with a freshly generated credential. Suspension and resumption are tenant-scoped, transactional, audited and idempotent when already in the requested state. Resumption requires an active asset and clears the previous heartbeat. The new token is shown once on a no-store response and must be installed by the operator on the collector host; the old token is not restored. Credential rotation is also restricted to active assets.

The change prevents subsequent HTTP requests from authenticating using a suspended or replaced token. It does not drain already authenticated in-flight requests, revoke independent Kafka producer credentials, remotely restart services, or establish distributed fencing. Operators must coordinate those channels separately. A disabled asset alone is not permanent credential revocation; explicitly suspend its collectors when retirement or compromise requires it.

Five standalone fleet-contract tests cover state precedence, time boundaries and filter validation. Five Django tests cover scoped lifecycle actions, heartbeat authentication, stale form field protection and fleet filtering; full candidate CI must pass before promotion. No new database migration, runtime dependency or mandatory external service. The release remains GPL-3.0-only. Independent VAPT, trusted publisher signing and site acceptance remain outstanding.

## Qualification correction

The initial RC34 candidate passed 369 standalone tests but failed a Django cache-header equality assertion in both database test profiles and the release validation workflow. The actual credential response included private, no-store, max-age=0 and must-revalidate. The regression now requires these four protections and rejects public caching without changing production middleware. An additional integration test checks that missing CSRF and invalid lifecycle actions cannot suspend a collector or write a suspension audit record. The corrected candidate must pass all workflows before promotion.

# DataManOne RC6 – distributed retention reconciliation

**Development release only.** Upgrade from RC5 after backing up the configuration, DB, archive keys and agent spools. In an isolated development environment, verify the release, install dependencies, run `python -m operations.validate_release --out ../rc6-validation.json`, and apply migration `0009_retention_decision` with `python manage.py migrate` only after checking the migration plan and verifying restoration. The full Django runtime remains untested in the build environment. Do not apply to confidential production workloads.

## What changed

- A signed, expiring plan binds a unique deployment ID, organisation, retention policy, exact event IDs, immutable archive versions, and completed delivery timestamps. No plan for pending deliveries or alert-linked events. The ordinary maintenance path now also excludes alert-linked records and checks remote legal holds before deletion.
- A separate Ed25519 key per sink custodian attests to disposition of **all** historical copies associated with that sink and event set. This includes changed endpoints, replicas, downstream subscribers, replay buffers and external backups where relevant. A separate coordinator signs the exact plan and exact set of attestations after review. No key is bundled.
- Dry-run checks the exact current event set, archive version and membership, legal holds, signatures and expiry. Optional local commit is transactional; a durable `RetentionDecision` stores the full signed evidence and `ArchiveMembership` retains the source identity for deduplication. The decision is not a separately immutable record; protect and back up the database.
- Existing remote archive versions can be put under legal hold. The local hold commits first and remains active on remote errors. There is no automatic OFF operation. External sink holds must be managed by their custodians.

## Read-only inventory and plans

`python manage.py dmo_retention_plan --org 1` displays counts of expired, protected, pending-delivery, alert-linked and reconciliation candidate records. It does not verify remote archives or delete anything.

Assign a stable deployment-specific `DMO_RETENTION_DEPLOYMENT` on every node. Plan files contain sensitive audit identifiers, not SQL values; treat them as confidential and store outside the source tree. Plans contain at most 500 events and expire within 24 hours. No plan is emitted for an empty or ineligible batch.

```sh
python manage.py dmo_retention_reconcile plan --org 1 --limit 100 --out /secure/plan.json
```

## External evidence (operator controlled)

DataManOne **does not delete from ClickHouse, Kafka or syslog/SIEM**. It cannot prove what copies exist in third-party systems, or that a remote operator has actually removed them. This workflow trusts signed attestations from designated independent custodians. Do not sign unless the legal owner has authorised retention disposition, the event copies have actually expired and been removed, and all replay paths are fenced. In particular, Kafka retention is topic/partition policy dependent; consumer copies are not removed when Kafka data expires. SIEM TLS delivery confirms transmission rather than durable indexing. Existing delivery rows record sink type, not historic physical destination. A custodian must reconcile every historical destination or decline to attest. Keep the corresponding external evidence in the referenced controlled case system. Do not use this workflow if disposition or historical coverage is uncertain.

On each custodian's trusted signing machine, produce one signed attestation for each sink named by the plan (example Kafka):

```sh
python -m operations.retention_evidence attest --plan /secure/plan.json --sink kafka --reference approved-case-123 --key /secure/kafka-custodian.key --out /secure/kafka.json --confirm-all-copies-removed-and-replay-fenced
```

Bundle all signed attestations (repeat `--attestation` for other sinks):

```sh
python -m operations.retention_evidence bundle --attestation /secure/kafka.json --out /secure/attestations.json
```

A distinct policy reviewer must verify the underlying evidence and authorise the exact batch, then sign it:

```sh
python -m operations.retention_evidence approve --plan /secure/plan.json --attestations /secure/attestations.json --reference review-123 --key /secure/coordinator.key --out /secure/approval.json --confirm-policy-and-evidence-reviewed
```

Use `--encrypted` for encrypted PEM keys. Only trusted public keys are configured on the application server; keep private keys out of the application and source. `DMO_RETENTION_APPROVAL_KEY` points to the coordinator public key. `DMO_RETENTION_SINK_KEYS` points to a protected JSON file mapping sink names to public key paths (e.g. `{"kafka":"/etc/datamanone/kafka-custodian.pub"}`). Configure the existing WORM settings and archive verification key. All required public keys must differ.

## Local reconciliation

This is an explicit maintenance-window operation, PostgreSQL only. Stop all delivery workers and prevent external ingestion/replay of these copies across the entire deployment, including independent producers and consumers. Set `DMO_SINKS` empty on every writer, disable ClickHouse mirror search and set `DMO_RETENTION_RECONCILE=1` only on the maintenance host. Environment flags cannot enforce global quiescence; the operator must independently verify it. Coordinate remote legal-hold changes with maintenance because the object store and database do not share a transaction. Reconciliation cannot run against SQLite in normal use.

First perform the non-destructive check:

```sh
python manage.py dmo_retention_reconcile check --plan /secure/plan.json --approval /secure/approval.json --attestations /secure/attestations.json
```

Only after verifying the result, policy and complete backup restoration, the explicitly authorised maintenance administrator can commit **local-only** cleanup with the same arguments and `commit` action plus `--confirm-quiesced`. No automatic scheduled commit is provided. The command rechecks all evidence; changed policy, new hold, expired plan, pending/changed delivery, missing archive, signature mismatch, or linked security evidence blocks deletion. A database rollback leaves local events and decisions unchanged. Do not re-enable external replay of disposed events. The ordinary purge continues to exclude all external delivery history.

## Legal hold

```sh
python manage.py dmo_legal_hold --org 1 --limit 100
```

Repeat with `--after <next_after>` until `more=false`. A local hold is committed before storage calls; on error the command reports the last completed receipt, and rerunning is idempotent. It sets remote legal hold ON against exact recorded object versions only. New archives already inherit the local hold. Use S3 permissions scoped to the intended archive prefix and explicit version operations. Failed or missing remote versions require operator investigation. Never infer that all remote copies are held from the local flag. Releasing holds requires separate reviewed procedures outside RC6; no remote OFF command is implemented. The local UI setting must not be treated as a remote release mechanism. Existing external copies and report copies are governed separately.

## Remaining work

Live PostgreSQL transaction tests, Django migrations, live S3 Object Lock, external data inventory/automatic sink retention, coordinated hold release, global replay fencing, automatic failover, and independent VAPT remain unverified or incomplete. This is not a distributed atomic transaction. RC6 does not add transparent firewall or central agent fleet distribution.

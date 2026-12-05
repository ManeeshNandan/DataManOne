# v0.8 — local intelligence and controlled enrollment

Upgrade from v0.7 using a tested backup. Preserve the database, environment, encryption keys, spool and existing certificates. No new model/migration in this release; apply all existing migrations through 0008. Run `python manage.py check`, `python manage.py makemigrations --check --dry-run`, `python manage.py migrate --plan`, `python manage.py migrate`, `python manage.py test dam`, `python -m unittest discover -s tests -v` and `python manage.py collectstatic --noinput`. Do not deploy until verified.

## Local LLM assistant (optional)

Run a trusted Ollama-compatible inference service and locally provision a model compatible with the `/api/generate` JSON interface. Bind it to loopback on the **same host/network namespace** as Django. Do not publish it publicly. Install the model independently and check its license; DataManOne does not bundle models. Example environment (choose your installed model tag):

```ini
DMO_LOCAL_AI=1
DMO_AI_URL=http://127.0.0.1:11434
DMO_AI_MODEL=your-installed-model
```

Only literal loopback URLs with an explicit port are accepted. The client disables proxy discovery and redirects, requests JSON output, sets a socket timeout, caps output size and validates exact field names, values and time range. It sends the operator's question and instructions, not database rows, audit history, credentials or SQL. Do not enter confidential values; configure local inference without cloud forwarding or prompt logging. Model output is untrusted and can be wrong. The model cannot execute commands, SQL, tools or database queries. A separate POST action executes the reviewed filters using tenant-scoped ORM with a 100-row cap and a maximum 90-day period; a search audit entry contains no question/filter data. The deterministic assistant remains available. Disable the feature by unsetting DMO_LOCAL_AI. The adapter was tested using mocked HTTP responses, not an actual model.

## Controlled certificate enrollment

The existing CSR and CA tooling is retained. The new CLI splits authorization from signing. Create an independent Ed25519 authorization key on an approval workstation using a trusted key-generation tool (e.g. `openssl genpkey -algorithm ED25519 -aes-256-cbc -out approval.key` and `openssl pkey -in approval.key -pubout -out approval.pub`). Keep the key private and deliver only the public key to the CA host. Use private directories (0700) and private files (0600). On Windows enforce equivalent ACLs; POSIX permission checks are not an ACL validator.

On the agent, create the private key and CSR, using the registered agent UUID as the agent identifier:

```bash
python -m agent.certificates csr --agent AGENT_UUID --key-out agent.key --csr-out agent.csr
```

After independent verification of the agent's identity and CSR fingerprint, on the approval workstation:

```bash
python -m agent.enrollment authorize --signing-key approval.key --agent AGENT_UUID --csr agent.csr --ttl 900 --days 30 --out ticket.json
```

On the private CA host (existing CA certificate/key required; ledger directory must be private):

```bash
mkdir -m 700 ca-state
python -m agent.enrollment enroll --authorization-key approval.pub --ticket ticket.json --ledger ca-state/enroll.sqlite3 --ca-cert ca.pem --ca-key ca.key --agent AGENT_UUID --csr agent.csr --out agent.pem
```

The CLI prompts for private key passphrases. The ticket binds the CSR DER hash, identity, expiry and lifetime. SQLite serializes issuance; within ticket validity retries return the same certificate. Preserve the ledger and authorization keys; do not run independent ledgers for the same CA and approval key. Restoring a stale ledger can allow reissuance. Expired approvals cannot be replayed. Verify the issued certificate, install it on the agent, update the portal certificate-fingerprint mapping using existing mTLS instructions, and distribute revocation lists to the verifying proxy. Do not send CA keys to Django. No automatic remote enrollment or certificate renewal is claimed.

## Model lifecycle

Organisation administrators can view stream counts and last updates for each asset and explicitly type RESET to remove its learned aggregate models. Resets are audited and use the same asset lock as training. They do not delete audit events or alerts. The detector must relearn its baseline, so obtain internal approval before resetting production models. The feature introduces no migration.

## Collector transport

The collector now ignores environment HTTP proxies and rejects acknowledgement bodies above 64 KiB. If a deployment depends on an outbound proxy, arrange an explicitly approved network path or retain the previous tested deployment until proxy support is validated. Existing TLS requirements remain unchanged.

## Validation limits

87 standalone tests passed. Django/psycopg installation failed because no matching distribution was available from the configured package source. New Django tests cover tenant isolation, confirmation and role checks but are unexecuted here. No live Ollama, database, CA service, production load test or independent VAPT was performed. Do not claim production readiness.

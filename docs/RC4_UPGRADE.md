# RC4 — restricted gateway protocol and data protection

This is a development release candidate, not a production approval. All RC3 features are retained; no database migration is introduced. Preserve the deployed database, configuration, credentials, certificates, archive keys and agent spools. Back up and test on a disposable installation before replacing code. Run `python -m operations.release verify` before deployment, and run `python -m operations.validate_release --out ../rc4-validation.json` in a dedicated virtual environment after dependency installation.

## Breaking security change: explicit masking

Both the HTTP query gateway and the PostgreSQL wire gateway now redact every unspecified output column. A DBA must explicitly configure `"pass"` to disclose a column. Existing clients that previously received implicit unmasked fields may receive `[REDACTED]` after upgrade. Null values remain null. Role-specific rules without an applicable role or default also redact. Invalid rules are rejected even if their role is not currently selected. Update all deployed catalogs before rollout; review column sensitivity and role entitlements. Example:

```json
{"masking":{"record_id":"pass","email":{"admin":"pass","default":"redact"},"token":"null"}}
```

These are response transformations, not a substitute for backend privileges, row-level access restrictions or encryption. Query result row counts, timing, and authorised query predicates can still reveal information. Only deploy vetted queries using dedicated least-privilege, read-only backend accounts. The catalog is trusted operator configuration, not a SQL security analyser. Restrict direct database access separately if the gateway is intended as an enforcement boundary.

## PostgreSQL extended-query binary support

Per approved query, opt in with `"binary_parameters":true` and/or `"binary_text_results":true`. Defaults are false. Supported scalar parameter types are `text`, `int4`, `int8`, `bool`, `uuid`, including SQL NULL. Mixed text and binary Bind formats are supported. Numeric types use PostgreSQL network byte order. Values are decoded and bound separately using Psycopg RawCursor. Invalid encodings, byte widths, format codes and unapproved statements are rejected before execution.

Every exposed result column remains PostgreSQL text (OID 25), even when the source type is integer or UUID. The binary text representation is UTF-8, and the portal RowDescription reports the negotiated format. This does not implement arbitrary binary result types. Prepared statements are catalog-restricted; partial portal execution, general transactions, arbitrary SQL, COPY, arrays, arbitrary native database protocols, and MySQL/MariaDB wire support remain unsupported. Real client driver interoperability and live PostgreSQL execution are unverified. Output framing is capped at 1 MiB, but backend drivers may buffer a result before that cap applies: DBA-approved SQL must enforce source-level row/field limits. No guarantee of bounded database memory usage.

## Catalog preflight and certificate revocation

`python -m wire.catalog /etc/datamanone/wire-catalog.json`

The standalone validator checks bounded strict JSON, duplicate keys, certificate SHA-256 fingerprints, organisation IDs, principal/role scope, duplicate query definitions within a scope, DSN environment variable names, column uniqueness, result caps, parameter types and masking rules. Replace the placeholder fingerprint in the example with the lowercase hex SHA-256 digest of the actual client certificate. Each approved query must have a configured principal in the organisation and role. SQL semantics and actual database grants are not verified. The HTTP catalog loader also rejects duplicate JSON keys and malformed parameter or mask contracts.

The wire server validates the catalog before listening. To optionally enforce a certificate revocation list, add `--crl /etc/datamanone/client-ca.crl.pem` to the wire service command. The PEM CRL must be issued by the client CA and kept current; OpenSSL checks the leaf certificate during TLS handshake. Restart the gateway when the CRL or catalog changes. There is no automatic file watcher, CRL fetcher or remote certificate renewal. Existing sessions must be disconnected on revocation; the in-memory principal is rechecked on each message, but files are not live-reloaded. The CRL configuration path has not been tested against live revoked-client handshakes in this release.

## Validation

148 standalone tests passed in the build environment (16 new tests; the existing TLS test was expanded). A real local TLS socket was used with a mocked backend executor. Django and Psycopg are unavailable; migrations, portal tests, live SQL and actual driver compatibility remain unverified. Independent VAPT and workload tests remain mandatory before production use. No trusted publisher signature is supplied.

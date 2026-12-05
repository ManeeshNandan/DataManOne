# RC32 development: PostgreSQL native protection

Candidate based on RC31. No release approval or new runtime dependency.

The DBA-reviewed PostgreSQL protection plan now sets a transaction-local
search path and checks the reader's effective source table/column privileges
before COMMIT. It aborts on role membership, elevated role attributes, source
or database ownership, or CREATE access to the protected schema. This is a
deliberately restrictive dedicated-role contract; it can reject existing
readers that previously worked. Resolve grants and membership independently;
the generator does not revoke PUBLIC or inherited privileges automatically.

The existing PostgreSQL 16 CI job runs the disposable Django lab test.
It exercises a real reader login, redaction/null projection, direct read
and view write denial, and transaction rollback when PUBLIC column access
or non-inheriting role membership survives, or the reader has CREATE on the protected schema. The schema privilege lookup uses its catalog OID to preserve exact case and avoid quoted-name interpretation. CI evidence is pending until
the candidate's jobs have finished. Local unit tests inspect the SQL contract.

Scope: native PostgreSQL view privileges, not a transparent wire firewall,
not arbitrary SQL rewriting, not row-level filtering, and not a proof
against alternate views, functions, other identities or future grant changes.
The DBA must still review all access paths and test the actual deployed
login. Role-dependent HTTP and wire gateway masking require separate
live qualification. PostgreSQL versions beyond the tested version, independent
VAPT, and deployment approval are not established by this test.

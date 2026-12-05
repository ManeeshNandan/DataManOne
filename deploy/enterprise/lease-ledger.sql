-- Install as the dedicated provisioning role, after reviewing its privileges.
CREATE SCHEMA dmo_lease;
REVOKE ALL ON SCHEMA dmo_lease FROM PUBLIC;
CREATE TABLE dmo_lease.leases (
 lease_id text PRIMARY KEY, account_name text NOT NULL, role_name text NOT NULL,
 expires_at timestamptz NOT NULL, UNIQUE(account_name,role_name)
);
REVOKE ALL ON TABLE dmo_lease.leases FROM PUBLIC;

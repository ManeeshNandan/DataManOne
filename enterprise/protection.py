"""Native PostgreSQL enforcement plans; no arbitrary SQL, no automatic production changes."""
import re

def ident(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,62}',value): raise ValueError('Use simple PostgreSQL identifiers')
    return '"'+value+'"'

def protection_sql(source_schema,source_table,protected_schema,view_name,reader_role,columns):
    ss,st,ps,v,r=map(ident,(source_schema,source_table,protected_schema,view_name,reader_role))
    if source_schema==protected_schema or protected_schema.lower().startswith('pg_') or protected_schema.lower() in ('public','information_schema'): raise ValueError('Use dedicated schema')
    if not isinstance(columns,dict) or not 1<=len(columns)<=1000: raise ValueError('Select columns')
    expressions=[]
    for name,mode in columns.items():
        q=ident(name)
        if mode=='pass': expressions.append(q)
        elif mode=='redact': expressions.append("CASE WHEN "+q+" IS NULL THEN NULL::text ELSE '[REDACTED]'::text END AS "+q)
        elif mode=='null': expressions.append('NULL::text AS '+q)
        else: raise ValueError('Unsupported mask')
    # Static template; all identifiers are allowlisted and quoted, all expressions fixed.
    # OFFSET 0 prevents automatic view updatability even if grants are later broadened.
    template = '''-- Review effective privileges, PUBLIC grants and role memberships before use.
-- Run as a trusted non-superuser view owner with SELECT on the source.
-- Dedicated reader role and protected schema must be provisioned by DBA.
BEGIN;
SET LOCAL search_path = pg_catalog;
REVOKE ALL ON TABLE {ss}.{st} FROM {r};
CREATE VIEW {ps}.{v} WITH (security_barrier=true) AS SELECT {projection} FROM {ss}.{st} OFFSET 0;
REVOKE ALL ON TABLE {ps}.{v} FROM PUBLIC, {r};
GRANT USAGE ON SCHEMA {ps} TO {r};
GRANT SELECT ON TABLE {ps}.{v} TO {r};
-- The role must be dedicated: no memberships (including SET ROLE paths).
-- Abort the entire transaction if effective privileges still expose the source.
DO $dmo_protection$
DECLARE
    reader record;
BEGIN
    SELECT * INTO reader FROM pg_catalog.pg_roles WHERE rolname = '{reader_name}';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Dedicated reader role not found';
    END IF;
    IF reader.rolsuper OR reader.rolcreaterole OR reader.rolcreatedb
        OR reader.rolreplication OR reader.rolbypassrls
        OR reader.rolname = CURRENT_USER
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member = reader.oid)
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE datname = current_database() AND datdba = reader.oid)
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid = '{ss}.{st}'::pg_catalog.regclass AND relowner = reader.oid)
    THEN
        RAISE EXCEPTION 'Reader role is not dedicated and unprivileged';
    END IF;
    IF pg_catalog.has_table_privilege(reader.oid, '{ss}.{st}', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
        OR pg_catalog.has_any_column_privilege(reader.oid, '{ss}.{st}', 'SELECT, INSERT, UPDATE, REFERENCES')
        OR pg_catalog.has_schema_privilege(reader.oid,
            (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = '{protected_name}'), 'CREATE')
    THEN
        RAISE EXCEPTION 'Reader retains source privileges or protected schema CREATE';
    END IF;
END;
$dmo_protection$;
COMMIT;
-- Verify as reader: direct SELECT on source and writes to view must fail.
-- Do not grant source access via PUBLIC, inherited roles or ownership.
'''
    return template.format(ss=ss, st=st, ps=ps, v=v, r=r, reader_name=reader_role, protected_name=protected_schema, projection=', '.join(expressions))

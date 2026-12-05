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
REVOKE ALL ON TABLE {ss}.{st} FROM {r};
CREATE VIEW {ps}.{v} WITH (security_barrier=true) AS SELECT {projection} FROM {ss}.{st} OFFSET 0;
REVOKE ALL ON TABLE {ps}.{v} FROM PUBLIC, {r};
GRANT USAGE ON SCHEMA {ps} TO {r};
GRANT SELECT ON TABLE {ps}.{v} TO {r};
COMMIT;
-- Verify as reader: direct SELECT on source and writes to view must fail.
-- Do not grant source access via PUBLIC, inherited roles or ownership.
'''
    return template.format(ss=ss, st=st, ps=ps, v=v, r=r, projection=', '.join(expressions))

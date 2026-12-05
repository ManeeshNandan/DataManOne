"""Lease reconciliation on a dedicated PostgreSQL target. Never accepts SQL from portal.
Only catalogued NOLOGIN roles and individually allowed accounts. DBA owns catalog and ledger.
All target mutations and the lease ledger commit in one transaction.
"""
import json,os,re
from pathlib import Path
from datetime import datetime,timezone

IDENT=re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,62}\Z')

def resolve(catalog,asset_id,account,access):
    if not isinstance(account,str) or not IDENT.fullmatch(account):raise ValueError('Invalid account')
    entry=catalog[str(asset_id)][access]
    role=entry['role'];dsn=entry['dsn_env']
    if not IDENT.fullmatch(role) or role==account or role.startswith('pg_') or account not in entry['accounts'] or not dsn.startswith('DMO_LEASE_DSN_'):raise ValueError('Unapproved mapping')
    return role,dsn

def reconcile(conn,lease_id,account,role,expires,active,now=None):
    from psycopg import sql
    now=now or datetime.now(timezone.utc)
    with conn.transaction(),conn.cursor() as cur:
        cur.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(account+':'+role,))
        cur.execute('SELECT account_name,role_name,expires_at FROM dmo_lease.leases WHERE lease_id=%s FOR UPDATE',(lease_id,));existing=cur.fetchone()
        if existing and (existing[0]!=account or existing[1]!=role):raise ValueError('Lease mapping changed')
        if active and expires>now:
            if existing:
                if existing[2]!=expires:raise ValueError('Lease expiry changed')
                return 'already_active'
            cur.execute('SELECT rolcanlogin,rolsuper,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=%s',(role,));r=cur.fetchone()
            if not r or any(r):raise ValueError('Target role must be restricted NOLOGIN')
            cur.execute('SELECT rolcanlogin,rolsuper,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=%s',(account,));r=cur.fetchone()
            if not r or not r[0] or any(r[1:]):raise ValueError('Target account must be restricted LOGIN')
            cur.execute('SELECT 1 FROM dmo_lease.leases WHERE account_name=%s AND role_name=%s',(account,role));other=cur.fetchone()
            if other:raise ValueError('Overlapping leases prohibited')
            cur.execute("SELECT pg_has_role(%s,%s,'MEMBER')",(account,role))
            if cur.fetchone()[0]:raise ValueError('Preexisting effective membership; refusing to own it')
            cur.execute(sql.SQL('GRANT {} TO {}').format(sql.Identifier(role),sql.Identifier(account)))
            cur.execute('INSERT INTO dmo_lease.leases (lease_id,account_name,role_name,expires_at) VALUES (%s,%s,%s,%s)',(lease_id,account,role,expires))
            return 'granted'
        if not existing:return 'not_active'
        cur.execute(sql.SQL('REVOKE {} FROM {}').format(sql.Identifier(role),sql.Identifier(account)))
        cur.execute('DELETE FROM dmo_lease.leases WHERE lease_id=%s',(lease_id,));return 'revoked'

def run():
    import psycopg
    from django.db import transaction
    from django.utils import timezone as tz
    from dam.models import AccessReview
    from dam.services import audit
    import uuid
    instance=str(uuid.UUID(os.environ['DMO_LEASE_INSTANCE']))
    catalog=json.loads(Path(os.environ['DMO_LEASE_CATALOG']).read_text());now=tz.now();failures=0
    # Revisit expired and rejected records, so a prior transient failure never loses a revocation.
    for pk in AccessReview.objects.filter(state__in=['approved','expired','rejected']).values_list('pk',flat=True).iterator():
        try:
            with transaction.atomic():
                row=AccessReview.objects.select_for_update().select_related('asset').get(pk=pk)
                if str(row.asset_id) not in catalog:continue
                role,dsn=resolve(catalog,row.asset_id,row.account,row.requested_access)
                active=row.state=='approved' and row.reviewed_by_id is not None and row.reviewed_by_id!=row.requested_by_id and row.expires_at>tz.now() and row.asset.active
                with psycopg.connect(os.environ[dsn],sslmode='verify-full',connect_timeout=5,autocommit=True) as conn:
                    result=reconcile(conn,instance+':'+str(row.pk),row.account,role,row.expires_at,active,tz.now())
                if result in ('granted','revoked'):audit(row.asset.organisation,'lease-worker','access_'+result,row.pk)
        except Exception as exc:
            print(f'Lease {pk}: {type(exc).__name__}',flush=True);failures+=1
    return failures

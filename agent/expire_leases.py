"""Run independently on each target; expire managed leases even if portal is down."""
import os
from datetime import datetime,timezone
from governance.provision import reconcile,IDENT

def main():
    import psycopg
    with psycopg.connect(os.environ['DMO_LOCAL_LEASE_DSN'],sslmode='verify-full',connect_timeout=5,autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute('SELECT lease_id,account_name,role_name,expires_at FROM dmo_lease.leases WHERE expires_at<=CURRENT_TIMESTAMP ORDER BY expires_at LIMIT 1000');rows=cur.fetchall()
        for key,account,role,expires in rows:
            if not IDENT.fullmatch(account) or not IDENT.fullmatch(role):raise ValueError('Invalid ledger')
            if expires<=datetime.now(timezone.utc):reconcile(conn,key,account,role,expires,False)
        print(f'Checked {len(rows)} expired leases')
if __name__=='__main__':main()

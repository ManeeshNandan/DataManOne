"""Local, read-only PostgreSQL metadata snapshots. No SQL query text or data values."""
import os,argparse,time
from datetime import datetime,timezone
from agent.collector import Client

QUERIES={
 'dependencies':"""SELECT DISTINCT source,target,kind FROM (
 SELECT view_schema||'.'||view_name AS source, table_schema||'.'||table_name AS target, 'view' AS kind FROM information_schema.view_table_usage
 UNION ALL SELECT n.nspname||'.'||c.relname, rn.nspname||'.'||rc.relname,'foreign_key' FROM pg_constraint co JOIN pg_class c ON co.conrelid=c.oid JOIN pg_namespace n ON c.relnamespace=n.oid JOIN pg_class rc ON co.confrelid=rc.oid JOIN pg_namespace rn ON rc.relnamespace=rn.oid WHERE co.contype='f'
 ) d ORDER BY 1,2,3 LIMIT 5001""",
 'column_dependencies':"""SELECT DISTINCT source,target,kind FROM (
 SELECT quote_ident(v.view_schema)||'.'||quote_ident(v.view_name), quote_ident(v.table_schema)||'.'||quote_ident(v.table_name)||'.'||quote_ident(v.column_name), 'view_column_reference' FROM information_schema.view_column_usage v
 UNION ALL
 SELECT quote_ident(n.nspname)||'.'||quote_ident(c.relname)||'.'||quote_ident(a.attname),quote_ident(rn.nspname)||'.'||quote_ident(rc.relname)||'.'||quote_ident(ra.attname),'foreign_key_column'
 FROM pg_constraint co JOIN pg_class c ON c.oid=co.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_class rc ON rc.oid=co.confrelid JOIN pg_namespace rn ON rn.oid=rc.relnamespace
 CROSS JOIN LATERAL unnest(co.conkey,co.confkey) AS k(local_num,remote_num)
 JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=k.local_num JOIN pg_attribute ra ON ra.attrelid=rc.oid AND ra.attnum=k.remote_num WHERE co.contype='f'
 ) d(source,target,kind) ORDER BY 1,2,3 LIMIT 5001""",
 'schema':"SELECT table_schema||'.'||table_name,column_name,data_type,is_nullable FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY 1,2 LIMIT 5001",
 'accounts':"SELECT rolname,rolcanlogin,rolsuper,rolcreaterole,rolreplication FROM pg_roles ORDER BY 1 LIMIT 5001",
 'sessions':"SELECT pid::text,coalesce(usename,''),coalesce(application_name,''),coalesce(client_addr::text,''),coalesce(state,''),coalesce(backend_start::text,'') FROM pg_stat_activity ORDER BY pid LIMIT 5001",
 'settings':"SELECT name,setting FROM pg_settings WHERE name IN ('ssl','password_encryption','log_connections','log_disconnections','shared_preload_libraries') ORDER BY 1 LIMIT 5001",
 'grants':"SELECT grantee,table_schema||'.'||table_name,privilege_type FROM information_schema.table_privileges WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY 1,2,3 LIMIT 5001",
}

def collect(client,dsn,allow_local=False):
    import psycopg
    with psycopg.connect(dsn,connect_timeout=5,sslmode='prefer' if allow_local else 'verify-full',options='-c default_transaction_read_only=on -c statement_timeout=10000 -c timezone=UTC') as conn:
        with conn.cursor() as cur:
            cur.execute('SELECT current_database()');db=cur.fetchone()[0]
            for kind,query in QUERIES.items():
                cur.execute(query);rows=cur.fetchall();stamp=datetime.now(timezone.utc).isoformat()
                client.send('snapshot',{'database':db,'kind':kind,'captured_at':stamp,'complete':len(rows)<=5000,'records':[list(r) for r in rows[:5000]]})
            client.send('heartbeat',{})

def main():
    p=argparse.ArgumentParser();p.add_argument('--server',default=os.getenv('DMO_SERVER','http://127.0.0.1:8000'));p.add_argument('--ca');p.add_argument('--allow-local-http',action='store_true');p.add_argument('--lab-db-tls',action='store_true',help='Lab only: relax DB TLS verification');p.add_argument('--interval',type=int,default=0);a=p.parse_args()
    if a.interval<0 or 0<a.interval<60:p.error('Use 0 or at least 60 seconds')
    client=Client(a.server,os.environ['DMO_AGENT_TOKEN'],a.allow_local_http,a.ca)
    while True:
        try:collect(client,os.environ['DMO_INVENTORY_DSN'],a.lab_db_tls);print('Metadata snapshot delivered.',flush=True)
        except Exception as e:
            print('Snapshot failed: '+type(e).__name__,flush=True)
            if not a.interval:return 1
        if not a.interval:return 0
        time.sleep(a.interval)
if __name__=='__main__':raise SystemExit(main())

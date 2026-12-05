"""Optional read-only PostgreSQL metadata and configuration collector. No row sampling."""
import argparse, os
from agent.collector import Client

def main():
    import psycopg
    p=argparse.ArgumentParser(); p.add_argument('--server',default=os.getenv('DMO_SERVER','http://127.0.0.1:8000')); p.add_argument('--allow-local-http',action='store_true'); p.add_argument('--ca'); args=p.parse_args()
    client=Client(args.server,os.environ['DMO_AGENT_TOKEN'],args.allow_local_http,args.ca)
    dsn=os.environ['DMO_INVENTORY_DSN']
    with psycopg.connect(dsn,connect_timeout=5,options='-c default_transaction_read_only=on -c statement_timeout=5000') as conn:
        with conn.cursor() as cur:
            cur.execute('SELECT current_database()'); database=cur.fetchone()[0]
            cur.execute("SELECT name, setting FROM pg_settings WHERE name IN ('ssl','log_connections','log_disconnections','shared_preload_libraries')")
            settings=dict(cur.fetchall())
            cur.execute("SELECT table_schema || '.' || table_name, column_name FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY table_schema,table_name,ordinal_position")
            first=True
            while True:
                rows=cur.fetchmany(1000)
                if not rows and not first: break
                client.send('inventory',{'database':database,'columns':[{'table':t,'column':c} for t,c in rows],'settings':settings if first else {}})
                first=False
                if not rows: break
    print('Metadata inventory submitted.')
if __name__=='__main__': main()

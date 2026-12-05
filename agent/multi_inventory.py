"""Read-only schema metadata for additional engines. Not audit or query monitoring.
Only fixed metadata projections; never inspect row contents. Use dedicated reader credentials.
"""
import os,argparse,sqlite3
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
from agent.collector import Client

LIMIT=5000

def sqlite_rows(path):
    uri=Path(path).resolve(strict=True).as_uri()+'?mode=ro'
    with closing(sqlite3.connect(uri,uri=True)) as con:
        con.execute('PRAGMA query_only=ON');con.execute('PRAGMA trusted_schema=OFF')
        return con.execute("SELECT 'main.'||m.name,p.name,coalesce(p.type,''),CASE WHEN p.[notnull]=1 THEN 'NO' ELSE 'YES' END FROM sqlite_schema m JOIN pragma_table_xinfo(m.name) p WHERE m.type IN ('table','view') AND m.name NOT LIKE 'sqlite_%' ORDER BY 1,2 LIMIT 5001").fetchall()

MYSQL_SQL="SELECT CONCAT(TABLE_SCHEMA,'.',TABLE_NAME),COLUMN_NAME,DATA_TYPE,IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=%s ORDER BY 1,2 LIMIT 5001"
DB2_SQL="SELECT RTRIM(TABSCHEMA)||'.'||RTRIM(TABNAME),COLNAME,TYPENAME,CASE NULLS WHEN 'Y' THEN 'YES' ELSE 'NO' END FROM SYSCAT.COLUMNS WHERE TABSCHEMA=? ORDER BY 1,2 FETCH FIRST 5001 ROWS ONLY"
COCKROACH_SQL="SELECT table_schema||'.'||table_name,column_name,data_type,is_nullable FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog','information_schema','crdb_internal') ORDER BY 1,2 LIMIT 5001"

def rows_for(engine,database):
    if engine=='sqlite':return sqlite_rows(os.environ['DMO_SQLITE_PATH'])
    if engine in ('mysql','mariadb'):
        import pymysql
        with pymysql.connect(host=os.environ['DMO_SOURCE_HOST'],port=int(os.getenv('DMO_SOURCE_PORT','3306')),user=os.environ['DMO_SOURCE_USER'],password=os.environ['DMO_SOURCE_PASSWORD'],database=database,ssl_ca=os.environ['DMO_SOURCE_CA'],ssl_verify_cert=True,ssl_verify_identity=True,connect_timeout=5,read_timeout=15,write_timeout=15) as conn:
            with conn.cursor() as cur:cur.execute(MYSQL_SQL,(database,));return cur.fetchall()
    if engine=='db2':
        import pyodbc
        conn=pyodbc.connect(os.environ['DMO_DB2_DSN'],timeout=5,autocommit=True)
        try:
            conn.timeout=15;cur=conn.cursor();cur.execute(DB2_SQL,os.environ['DMO_DB2_SCHEMA']);return cur.fetchall()
        finally:conn.close()
    if engine=='cockroachdb':
        import psycopg
        with psycopg.connect(os.environ['DMO_CRDB_DSN'],sslmode='verify-full',connect_timeout=5) as conn:
            conn.read_only=True
            with conn.cursor() as cur:cur.execute(COCKROACH_SQL);return cur.fetchall()
    if engine=='cassandra':
        import ssl
        from cassandra.cluster import Cluster
        from cassandra.auth import PlainTextAuthProvider
        context=ssl.create_default_context(cafile=os.environ['DMO_SOURCE_CA']);context.check_hostname=True
        cluster=Cluster([os.environ['DMO_SOURCE_HOST']],port=int(os.getenv('DMO_SOURCE_PORT','9042')),ssl_context=context,auth_provider=PlainTextAuthProvider(username=os.environ['DMO_SOURCE_USER'],password=os.environ['DMO_SOURCE_PASSWORD']),connect_timeout=5)
        try:
            session=cluster.connect();result=session.execute('SELECT keyspace_name,table_name,column_name,type FROM system_schema.columns WHERE keyspace_name=%s LIMIT 5001',(database,),timeout=15)
            return [(r.keyspace_name+'.'+r.table_name,r.column_name,r.type,'UNKNOWN') for r in result]
        finally:cluster.shutdown()
    raise ValueError('Unsupported engine')

def payload(database,rows):
    rows=list(rows);records=[[str(x) for x in r] for r in rows[:LIMIT]]
    from governance.logic import check_snapshot
    data={'database':database,'kind':'schema','captured_at':datetime.now(timezone.utc).isoformat(),'complete':len(rows)<=LIMIT,'records':records}
    check_snapshot(data);return data

def main():
    p=argparse.ArgumentParser();p.add_argument('--engine',choices=['sqlite','mysql','mariadb','db2','cockroachdb','cassandra'],required=True);p.add_argument('--database',required=True);p.add_argument('--server',default=os.getenv('DMO_SERVER','https://localhost'));p.add_argument('--ca');p.add_argument('--allow-local-http',action='store_true');a=p.parse_args()
    client=Client(a.server,os.environ['DMO_AGENT_TOKEN'],a.allow_local_http,a.ca)
    client.send('snapshot',payload(a.database,rows_for(a.engine,a.database)));print('Metadata delivered')
if __name__=='__main__':main()

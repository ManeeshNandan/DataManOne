"""Explicit local PostgreSQL query cancellation. Not a remote destructive action API."""
import argparse,os
from datetime import datetime

def main():
    import psycopg
    p=argparse.ArgumentParser();p.add_argument('--pid',type=int,required=True);p.add_argument('--backend-start',required=True,help='Exact backend_start timestamp from pg_stat_activity');p.add_argument('--confirm-cancel',action='store_true',required=True);args=p.parse_args();stamp=datetime.fromisoformat(args.backend_start.replace('Z','+00:00'))
    if stamp.tzinfo is None or args.pid<=0:p.error('Positive PID and exact offset-aware backend_start required')
    with psycopg.connect(os.environ['DMO_CANCEL_DSN'],sslmode='verify-full',connect_timeout=5,autocommit=True,options='-c statement_timeout=5000') as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE pid=%s AND backend_start=%s AND pid<>pg_backend_pid() AND backend_type='client backend' AND state='active'",(args.pid,stamp));row=cur.fetchone()
    print('Cancellation requested.' if row and row[0] else 'No matching active session or cancellation denied.');return 0 if row and row[0] else 1
if __name__=='__main__':raise SystemExit(main())

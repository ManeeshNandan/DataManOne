"""Explicit allowlist inventory reachability; no CIDR scanning or service exploitation."""
import argparse,ipaddress,json,socket,sys
from pathlib import Path
from datetime import datetime,timezone

def probe(targets,connect=socket.create_connection):
    if not isinstance(targets,list) or not 1<=len(targets)<=500:raise ValueError('Configure 1–500 explicitly authorised addresses')
    results=[]
    for target in targets:
        if not isinstance(target,dict) or set(target)!={'name','address','port','engine'}:raise ValueError('Invalid target')
        address=str(ipaddress.ip_address(target['address']));port=target['port']
        if type(port) is not int or not 1<=port<=65535:raise ValueError('Invalid port')
        if not all(isinstance(target[k],str) and 0<len(target[k])<=160 for k in ('name','engine')):raise ValueError('Invalid target label')
        try:
            with connect((address,port),timeout=2):pass
            state='reachable'
        except OSError:state='unreachable'
        results.append({**target,'address':address,'state':state,'checked_at':datetime.now(timezone.utc).isoformat()})
    return results

def main():
    p=argparse.ArgumentParser();p.add_argument('allowlist');p.add_argument('--confirm-authorized',action='store_true',required=True);args=p.parse_args();print(json.dumps(probe(json.loads(Path(args.allowlist).read_text())),indent=2))
if __name__=='__main__':main()

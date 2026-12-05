"""Check collector HTTPS authentication using an empty heartbeat. No log capture."""
import argparse, os
from agent.collector import Client


def check(server, token, ca=None):
    result=Client(server,token,ca=ca).send('heartbeat',{})
    if not isinstance(result,dict) or result != {'ok':True} or result.get('ok') is not True:
        raise RuntimeError('Collector heartbeat not acknowledged')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--server',default=os.getenv('DMO_SERVER'));p.add_argument('--ca',default=os.getenv('DMO_SERVER_CA'));args=p.parse_args()
    if not args.server:p.error('Configure DMO_SERVER')
    check(args.server,os.environ['DMO_AGENT_TOKEN'],args.ca);print('Collector heartbeat accepted')
if __name__=='__main__':main()

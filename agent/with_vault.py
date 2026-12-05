"""Launch one approved agent module with selected encrypted configuration; no shell."""
import argparse,os,sys
from governance.vault import read_bundle

def main():
    p=argparse.ArgumentParser();p.add_argument('bundle');p.add_argument('module',choices=['agent.collector','agent.native_inventory','agent.poll_audit','agent.inventory','agent.redis_acl']);p.add_argument('args',nargs=argparse.REMAINDER);a=p.parse_args();values=read_bundle(a.bundle,os.environ['DMO_VAULT_KEY'].encode())
    allowed={'DMO_AGENT_TOKEN','DMO_INVENTORY_DSN','DMO_SQLSERVER_DSN','DMO_ORACLE_USER','DMO_ORACLE_PASSWORD','DMO_ORACLE_DSN','DMO_SOURCE_CH_USER','DMO_SOURCE_CH_PASSWORD','DMO_REDIS_SOURCE_URL'}
    if set(values)-allowed:raise ValueError('Unexpected agent secret names')
    env=os.environ.copy();env.pop('DMO_VAULT_KEY',None);env.update(values);os.execve(sys.executable,[sys.executable,'-m',a.module,*a.args],env)  # nosec B606 - fixed interpreter and allowlisted module
if __name__=='__main__':main()

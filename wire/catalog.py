"""Validate trusted DBA-owned wire configuration before opening a listener.
This validates configuration, not the semantic safety of DBA-approved SQL.
"""
import re
from pathlib import Path
from engine.strict_json import decode
from wire.parameters import parameter_types
from enterprise.masking import effective_rules, validate_rules


def name(value, limit=128):
    if not isinstance(value, str) or not value or len(value)>limit or any(ord(c)<32 or ord(c)==127 or 0xD800<=ord(c)<=0xDFFF for c in value):
        raise ValueError('Invalid catalog name')
    return value


def org(value):
    if type(value) is not int or not 1<=value<=2**63-1:
        raise ValueError('Invalid organisation')
    return value


def validate_entry(entry):
    if not isinstance(entry, dict): raise ValueError('Invalid query entry')
    org(entry.get('organisation_id'))
    sql=entry.get('sql')
    if not isinstance(sql,str) or not sql.strip() or len(sql)>8192 or any((ord(c)<32 and c not in '\n\r\t') or 0xD800<=ord(c)<=0xDFFF for c in sql): raise ValueError('Invalid SQL template')
    dsn=entry.get('dsn_env')
    if not isinstance(dsn,str) or not re.fullmatch(r'DMO_WIRE_DSN_[A-Z0-9_]{1,100}',dsn): raise ValueError('Invalid DSN reference')
    roles=entry.get('roles'); columns=entry.get('columns')
    for vals,cap in ((roles,64),(columns,256)):
        if not isinstance(vals,list) or not 1<=len(vals)<=cap: raise ValueError('Invalid roles or columns')
        for value in vals: name(value)
        if len(set(vals))!=len(vals): raise ValueError('Duplicate role or column')
    cap=entry.get('max_rows',100)
    if type(cap) is not int or not 1<=cap<=1000: raise ValueError('Invalid row cap')
    parameter_types(entry)
    if type(entry.get('binary_parameters',False)) is not bool: raise ValueError('Invalid binary parameter setting')
    if type(entry.get('binary_text_results',False)) is not bool: raise ValueError('Invalid binary result setting')
    validate_rules(columns,effective_rules(columns,entry.get('masking',{})))
    return entry


def validate_catalog(value):
    if not isinstance(value,dict) or set(value)!={'principals','queries'}: raise ValueError('Invalid catalog structure')
    principals,queries=value['principals'],value['queries']
    for section in (principals,queries):
        if not isinstance(section,dict) or not 1<=len(section)<=1000: raise ValueError('Invalid catalog size')
    scopes=set()
    for fingerprint,p in principals.items():
        if not re.fullmatch(r'[0-9a-f]{64}',fingerprint) or not isinstance(p,dict): raise ValueError('Invalid principal fingerprint')
        for key in ('user','database','role'): name(p.get(key))
        scopes.add((org(p.get('organisation_id')),p['role']))
    seen=set()
    for key,e in queries.items():
        name(key);validate_entry(e)
        for role in e['roles']:
            item=(e['organisation_id'],role,e['sql'].strip())
            if item in seen: raise ValueError('Ambiguous approved query')
            if item[:2] not in scopes: raise ValueError('Query has no configured principal')
            seen.add(item)
    return value


def load(path):
    with Path(path).open('rb') as stream: raw=stream.read(2*1024*1024+1)
    return validate_catalog(decode(raw,max_depth=12,max_nodes=100000))

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('catalog')
    args=parser.parse_args()
    try: load(args.catalog)
    except (OSError,ValueError,TypeError): parser.error('Catalog invalid or unreadable; review the deployment-owned configuration.')
    print('Catalog structure valid. SQL semantics and backend privileges require independent review.')

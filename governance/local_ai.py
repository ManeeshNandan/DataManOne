"""Opt-in loopback Ollama translator. No database data, credentials or SQL sent.
Treat model output as untrusted; only exact filters can reach ORM.
"""
import json,re,os
from urllib.request import build_opener, Request, ProxyHandler, HTTPRedirectHandler
from urllib.parse import urlsplit

FIELDS={'hours','db_user','database','operation','object_name','status'}
OPS={'SELECT','INSERT','UPDATE','DELETE','DROP','ALTER','CREATE','TRUNCATE','GRANT','REVOKE','LOGIN','LOGOUT','COPY','EXECUTE','CONNECT','DISCONNECT','UNKNOWN','SET','CALL'}
MAX_RESPONSE=32768
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('Duplicate JSON field')
        out[k]=v
    return out

def decode(raw):
    return json.loads(raw,object_pairs_hook=unique_pairs)

def validate(filters):
    if not isinstance(filters,dict) or not filters or set(filters)-FIELDS: raise ValueError('Invalid filter keys')
    result={'hours':24}
    for k,v in filters.items():
        if k=='hours':
            if type(v) is not int or not 1<=v<=24*90: raise ValueError('Invalid time range')
        elif k=='operation':
            if not isinstance(v,str) or v not in OPS: raise ValueError('Unsupported operation')
        elif k=='status':
            if not isinstance(v,str) or v not in ('failed','success','unknown'): raise ValueError('Invalid status')
        elif not isinstance(v,str) or not re.fullmatch(r'[A-Za-z0-9_.@ -]{1,128}',v) or v!=v.strip(): raise ValueError('Invalid identifier')
        result[k]=v
    return result

def endpoint(base):
    u=urlsplit(base)
    if u.scheme!='http' or u.hostname not in ('127.0.0.1','::1') or u.username or u.password or u.path not in ('','/') or u.query or u.fragment: raise ValueError('AI endpoint must be a literal loopback HTTP address')
    if u.port is None or not 1<=u.port<=65535: raise ValueError('Explicit local port required')
    return base.rstrip('/')+'/api/generate'

def translate(question,base,model,opener=None):
    if not isinstance(question,str) or not 1<=len(question.strip())<=240 or any(ord(c)<32 for c in question): raise ValueError('Invalid question')
    if not isinstance(model,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}',model): raise ValueError('Invalid local model')
    url=endpoint(base)
    prompt=('Translate the user question to one JSON object with only exact filters. Allowed keys: hours (integer 1-2160), db_user, database, object_name (exact identifiers), operation (uppercase SQL action or LOGIN), status (failed, success, unknown). Omit absent filters. Do not invent identifiers or write SQL. If the request cannot be expressed, output {}. Question: '+json.dumps(question))
    payload={'model':model,'prompt':prompt,'stream':False,'format':'json','options':{'temperature':0,'num_predict':256,'num_ctx':2048},'keep_alive':'0s'}
    # No environment proxy, redirects, credentials, external URL or audit rows.
    opener=opener or build_opener(ProxyHandler({}),NoRedirect())
    req=Request(url,data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'},method='POST')
    with opener.open(req,timeout=20) as r:
        raw=r.read(MAX_RESPONSE+1)
    if len(raw)>MAX_RESPONSE: raise ValueError('Model response too large')
    body=decode(raw)
    if not isinstance(body,dict) or body.get('done') is not True or not isinstance(body.get('response'),str): raise ValueError('Incomplete local model response')
    return validate(decode(body['response']))

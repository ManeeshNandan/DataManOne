"""Constrained natural-language activity filters, not generated SQL or external AI."""
import re
from datetime import timedelta

def parse(text):
    if not isinstance(text,str) or len(text)>240:raise ValueError('Search too long')
    q=' '.join(text.strip().split());out={}
    if not q:raise ValueError('Enter a search')
    parts=re.split(r'\s+and\s+',q,flags=re.I)
    for part in parts:
        m=re.fullmatch(r'(?:last|past) (\d{1,3}) (hours?|days?)',part,re.I)
        if m:
            n=int(m[1]);hours=n*(24 if m[2].lower().startswith('day') else 1)
            if not 1<=hours<=24*90 or 'hours' in out:raise ValueError('Choose a period up to 90 days')
            out['hours']=hours;continue
        m=re.fullmatch(r'(user|database|operation|object|status) ([A-Za-z0-9_.@ -]{1,128})',part,re.I)
        if m:
            key={'user':'db_user','database':'database','operation':'operation','object':'object_name','status':'status'}[m[1].lower()]
            if key in out:raise ValueError('Duplicate filter')
            out[key]=m[2].upper() if key=='operation' else m[2];continue
        if part.lower() in ('failed logins','successful logins'):
            if 'operation' in out or 'status' in out:raise ValueError('Duplicate filter')
            out.update(operation='LOGIN',status='failed' if part.lower().startswith('failed') else 'success');continue
        raise ValueError('Unrecognised phrase; use the examples')
    return out

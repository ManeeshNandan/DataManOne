"""Explicit, fail-closed gateway output masks. Source privileges remain authoritative."""
import hashlib,hmac

MODES = {'pass','redact','null','hmac'}


def validate_rules(columns,rules):
    if not isinstance(rules,dict) or set(rules)-set(columns):raise ValueError('Unknown masking column')
    if len(set(columns))!=len(columns):raise ValueError('Ambiguous output columns')
    for rule in rules.values():
        values=rule.values() if isinstance(rule,dict) else [rule]
        if any(not isinstance(mode,str) or mode not in MODES for mode in values):raise ValueError('Invalid mask mode')
        if isinstance(rule,dict) and any(not isinstance(r,str) or not r for r in rule):raise ValueError('Invalid mask role')


def effective_rules(columns,rules):
    """Gateway default: redact unless a column is explicitly released."""
    validate_rules(columns,rules)
    return {**dict.fromkeys(columns,'redact'),**rules}


def mask_rows(columns,rows,rules,role,key=None):
    validate_rules(columns,rules)
    modes=[]
    for c in columns:
        rule=rules.get(c,'pass')
        if isinstance(rule,dict):rule=rule.get(role,rule.get('default','redact'))
        if rule not in ('pass','redact','null','hmac'):raise ValueError('Invalid mask mode')
        if rule=='hmac' and (not isinstance(key,bytes) or len(key)<32):raise ValueError('Masking key required')
        modes.append(rule)
    output=[]
    for row in rows:
        if len(row)!=len(columns):raise ValueError('Unexpected row shape')
        vals=[]
        for v,mode in zip(row,modes):
            if v is None or mode=='null':vals.append(None)
            elif mode=='pass':vals.append(v)
            elif mode=='redact':vals.append('[REDACTED]')
            else:vals.append(hmac.new(key,str(v).encode(),hashlib.sha256).hexdigest())
        output.append(vals)
    return output

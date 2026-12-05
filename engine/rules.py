"""Pure policy evaluation. Unknown values are never treated as confirmed violations."""
import fnmatch, ipaddress, math
from datetime import timezone
SEVERITY = {'low':20,'medium':45,'high':75,'critical':100}

def matches(event, rule):
    def value(k, default=None): return event.get(k,default)
    op = rule.get('operation','').strip().upper()
    if op and value('operation','').upper() != op: return False
    for field, key in [('object_name','object_pattern'),('db_user','user_pattern')]:
        pattern = rule.get(key,'').strip().casefold()
        if pattern and (not value(field) or not fnmatch.fnmatchcase(value(field).casefold(),pattern)): return False
    if rule.get('status') and value('status') != rule['status']: return False
    if rule.get('min_rows') is not None and (value('rows') is None or value('rows') < rule['min_rows']): return False
    if rule.get('outside_hours'):
        stamp = value('occurred_at')
        if not stamp or 8 <= stamp.astimezone(timezone.utc).hour < 18: return False
    if rule.get('allowed_cidr'):
        if not value('client_ip'): return False
        try:
            if ipaddress.ip_address(value('client_ip')) in ipaddress.ip_network(rule['allowed_cidr'],strict=False): return False
        except ValueError: return False
    return True

DEFAULT_POLICIES = [
    {'name':'Destructive DDL','operation':'DROP TABLE','severity':'critical'},
    {'name':'Truncate table','operation':'TRUNCATE','severity':'critical'},
    {'name':'Privilege grant','operation':'GRANT','severity':'high'},
    {'name':'Large retrieval','operation':'SELECT','min_rows':10000,'severity':'high'},
    {'name':'Bulk delete','operation':'DELETE','min_rows':1000,'severity':'critical'},
    {'name':'Failed login','operation':'LOGIN','status':'failed','severity':'medium'},
    {'name':'After-hours login (UTC)','operation':'LOGIN','outside_hours':True,'severity':'medium'},
    {'name':'COPY activity','operation':'COPY','severity':'medium'},
]

def anomaly(current, history):
    """Robust row-volume baseline; requires at least 20 comparable observations."""
    from statistics import median
    values = [x for x in history if x is not None and x >= 0]
    if current is None or len(values) < 20: return False
    center = median(values)
    mad = median(abs(x-center) for x in values)
    return current >= max(1000, 5*max(center,1), center+8*max(mad,1))

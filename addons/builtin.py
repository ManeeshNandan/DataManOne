"""Built-in, reviewed add-ons. No dynamic plugin downloads or arbitrary code from UI."""
import re
REGISTRY = {'volume_anomaly':'Robust row-volume anomaly detection','login_burst':'Failed authentication burst detection','sensitive_access':'Sensitive object access detection','posture':'Read-only configuration posture assessment','seasonal_volume':'Seasonal database row-volume baseline (opt-in)', 'adaptive_volume':'Adaptive robust row-volume baseline (opt-in)', 'online_volume':'Persistent online row-volume baseline (opt-in)' }
PATTERNS = {'credential':r'password|passwd|secret|api_?key|token','health':r'patient|diagnosis|medical|mrno|clinical','payment':r'card_?number|cvv|iban|bank_?account','government_id':r'aadhaar|aadhar|passport|pan_?number','personal':r'(^|_)(name|email|phone|mobile|address|dob|birthdate)(_|$)','financial':r'salary|income|payment|balance'}
def classify(table,column):
    # Heuristic only; no sampling of row values.
    value = (table+'_'+column).lower()
    return next((k for k,v in PATTERNS.items() if re.search(v,value)),None)

def posture(settings):
    findings = []
    for key, expected, title, severity in [('ssl','on','Database TLS is not enabled','high'),('log_connections','on','Connection logging is not enabled','medium'),('log_disconnections','on','Disconnection logging is not enabled','medium')]:
        if key in settings and str(settings[key]).lower() != expected: findings.append({'check_key':key,'title':title,'severity':severity,'evidence':f'{key}={settings[key]}'})
    if 'shared_preload_libraries' in settings and 'pgaudit' not in [s.strip() for s in str(settings['shared_preload_libraries']).split(',')]: findings.append({'check_key':'pgaudit','title':'pgAudit not preloaded','severity':'high','evidence':'pgaudit absent from shared_preload_libraries'})
    return findings

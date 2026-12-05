"""Trusted, deployment-installed add-on SDK. No UI upload or untrusted execution."""
from importlib.metadata import entry_points
from functools import lru_cache
import os,re

@lru_cache(maxsize=1)
def plugins():
    enabled={x.strip() for x in os.getenv('DMO_PLUGINS','').split(',') if x.strip()};result={}
    for ep in entry_points(group='datamanone.detectors'):
        if ep.name not in enabled:continue
        if ep.name in result or not re.fullmatch(r'[a-z][a-z0-9_]{0,39}',ep.name):raise ValueError('Invalid or duplicate plugin name')
        detector=ep.load()
        if not callable(detector):raise ValueError('Plugin must be callable')
        result[ep.name]=detector
    if result.keys()!=enabled:raise ValueError('Configured plugin not installed')
    return result

def evaluate(detector,event):
    # Pass only metadata, not ORM objects or credentials. Trusted plugins still execute in process.
    from types import MappingProxyType
    result=detector(MappingProxyType(dict(event)))
    if result is None:return []
    if not isinstance(result,(tuple,list)) or len(result)>20:raise ValueError('Invalid add-on output')
    for alert in result:
        if not isinstance(alert,dict) or set(alert)!={'key','title','severity'} or not isinstance(alert['key'],str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,60}',alert['key']) or not isinstance(alert['title'],str) or not 1<=len(alert['title'])<=200 or alert['severity'] not in ('low','medium','high','critical'):raise ValueError('Invalid add-on alert')
    return result

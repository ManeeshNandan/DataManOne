"""Explainable seasonal volume baseline and optional local anomaly model.
Fit only on explicitly selected historical observations. No external AI service.
"""
from statistics import median
from math import log1p

def seasonal_volume(current, history):
    # history is same weekday/hour cohort, not pooled unrelated users or queries.
    data=[v for v in history if type(v) is int and v>=0]
    if current is None or len(data)<20:return {'evaluated':False,'anomalous':False,'samples':len(data)}
    center=median(data);spread=median(abs(v-center) for v in data);threshold=max(1000,5*max(center,1),center+8*max(spread,1))
    return {'evaluated':True,'anomalous':current>=threshold,'samples':len(data),'median':center,'threshold':threshold}

def isolation_score(current,history):
    from sklearn.ensemble import IsolationForest
    data=[v for v in history if type(v) is int and v>=0]
    if current is None or len(data)<50:return None
    # Fixed seed, limited history and log transformation; output is not a probability.
    model=IsolationForest(n_estimators=64,random_state=42,contamination=.02,n_jobs=1).fit([[log1p(v)] for v in data[-1000:]])
    return float(model.decision_function([[log1p(current)]])[0])

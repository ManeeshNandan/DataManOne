"""Versioned persistent, causal log-volume baseline. No query text or row values.
Only on-time successful observations train; anomalous observations are excluded.
"""
import math
from statistics import median

MIN_SAMPLES=30

def update(state, current, alpha=.08):
    if type(current) is not int or not 0<=current<2**63 or not 0<alpha<=.25:raise ValueError('Invalid observation')
    if not state:state={'version':1,'samples':0,'seed':[],'mean':0.,'variance':.04}
    if state.get('version')!=1:raise ValueError('Unsupported baseline version')
    count=state['samples'];seed=state['seed'];mean=state['mean'];var=state['variance']
    if type(count) is not int or not 0<=count<=2**63-1 or not isinstance(seed,list) or len(seed)!=min(count,MIN_SAMPLES) or any(not isinstance(v,(int,float)) or not math.isfinite(v) or not 0<=v<=44 for v in seed) or not math.isfinite(mean) or not 0<=mean<=44 or not math.isfinite(var) or not .04<=var<=2000:raise ValueError('Invalid baseline state')
    x=math.log1p(current);next_state={**state,'seed':list(seed)}
    if count<MIN_SAMPLES:
        next_state['seed'].append(x);next_state['samples']=count+1
        if count+1==MIN_SAMPLES:
            m=median(next_state['seed']);next_state['mean']=m;next_state['variance']=max(.04,2.198*median([(v-m)**2 for v in next_state['seed']]))
        return next_state,{'evaluated':False,'anomalous':False,'samples':count}
    threshold=max(1000, math.expm1(mean+max(math.log(3),5*math.sqrt(var))))
    anomalous=current>=threshold
    if not anomalous:
        d=max(-3*math.sqrt(var),min(3*math.sqrt(var),x-mean))
        next_state.update(samples=min(count+1,2**63-1),mean=mean+alpha*d,variance=max(.04,(1-alpha)*(var+alpha*d*d)))
    return next_state,{'evaluated':True,'anomalous':anomalous,'samples':count,'baseline':math.expm1(mean),'threshold':threshold}

"""Bounded, causal, robust online-style baseline. No model files or raw SQL.
Replay recent observations in chronological order; clipped updates resist spikes.
"""
import math

def score(current,history,alpha=.08,min_samples=30):
    if type(current) is not int or current<0 or not 0<alpha<=.25 or not 10<=min_samples<=200:raise ValueError('Invalid adaptive baseline inputs')
    values=[math.log1p(x) for x in history if type(x) is int and 0<=x<2**63][-500:]
    if len(values)<min_samples:return {'evaluated':False,'anomalous':False,'samples':len(values)}
    from statistics import median
    seed=values[:min_samples];mean=median(seed);variance=max(.04,median([(v-mean)**2 for v in seed])*2.198)
    for v in values[min_samples:]:
        delta=max(-3*math.sqrt(variance),min(3*math.sqrt(variance),v-mean))
        mean+=alpha*delta;variance=max(.04,(1-alpha)*(variance+alpha*delta*delta))
    threshold=max(1000,math.expm1(mean+max(math.log(3),5*math.sqrt(variance))))
    return {'evaluated':True,'anomalous':current>=threshold,'samples':len(values),'threshold':threshold,'baseline':math.expm1(mean)}

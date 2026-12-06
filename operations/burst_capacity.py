"""Strict arithmetic for bounded synthetic multi-asset workload evidence."""
import math
import uuid

COLLECTORS = 4
ORGANISATIONS = 2
EVENTS_PER_COLLECTOR = 1000
BATCH_SIZE = 100
EVENTS = COLLECTORS * EVENTS_PER_COLLECTOR
REPLAY = COLLECTORS * BATCH_SIZE
NEW_BATCHES = EVENTS // BATCH_SIZE
REPLAY_BATCHES = COLLECTORS


def source_id(index):
    return uuid.uuid5(uuid.NAMESPACE_OID, 'dmo-ci-multi-asset:'+str(index))


def number(value):
    return (type(value) in (int,float) and 0 < value <= 3600000
            and math.isfinite(value))


def percentiles(values, count):
    if not isinstance(values,list) or len(values)!=count or not all(number(v) for v in values):
        raise ValueError('Invalid burst latency samples')
    ordered=sorted(values)
    return {f'p{p}_ms':round(ordered[math.ceil(count*p/100)-1],3)
            for p in (50,95,99)}


def metrics(new_ms,replay_ms,new_seconds,replay_seconds):
    if not all(number(v) for v in (new_seconds,replay_seconds)):
        raise ValueError('Invalid burst elapsed time')
    new_latency=percentiles(new_ms,NEW_BATCHES)
    replay_latency=percentiles(replay_ms,REPLAY_BATCHES)
    if max(new_ms)>new_seconds*1000+1 or max(replay_ms)>replay_seconds*1000+1:
        raise ValueError('Request duration exceeds workload duration')
    return {'organisations':ORGANISATIONS,'collectors':COLLECTORS,'assets':COLLECTORS,
            'unique_events':EVENTS,'replayed_events':REPLAY,
            'new_batches':NEW_BATCHES,'replay_batches':REPLAY_BATCHES,
            'new_batch_ms':new_ms,'replay_batch_ms':replay_ms,
            'new_seconds':new_seconds,'replay_seconds':replay_seconds,
            'new_events_per_second':round(EVENTS/new_seconds,2),
            'replay_events_per_second':round(REPLAY/replay_seconds,2),
            'new_latency':new_latency,'replay_latency':replay_latency,
            'production_capacity_verified':False}


def validate(report):
    if not isinstance(report,dict):
        raise ValueError('Invalid burst evidence')
    expected=metrics(report['new_batch_ms'],report['replay_batch_ms'],
                     report['new_seconds'],report['replay_seconds'])
    if set(report)!=set(expected) or any(type(report[k]) is not type(v) or report[k]!=v
                                         for k,v in expected.items()):
        raise ValueError('Burst evidence mismatch')

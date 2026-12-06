"""Single-host, replicated plaintext Kafka CI rehearsal; never use a production broker."""
import json
import os
from pathlib import Path
import sys
import time
from datetime import datetime, timezone
import uuid

from agent.kafka_client import KafkaClient

BOOTSTRAP = '127.0.0.1:19101,127.0.0.1:19102,127.0.0.1:19103'
TOPIC = 'dmo.ci.replicated'


def wait_partition(admin, predicate):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            p = admin.list_topics(TOPIC, timeout=3).topics[TOPIC].partitions[0]
            if p.error is None and predicate(p):
                return p
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError('Expected replica/leader state not reached')


def send(Producer, index):
    client = KafkaClient.__new__(KafkaClient)
    client.topic = TOPIC
    client.producer = Producer({'bootstrap.servers':BOOTSTRAP,'enable.idempotence':True,
                                'acks':'all','message.timeout.ms':15000})
    event = {'source_id':str(uuid.uuid5(uuid.NAMESPACE_OID, 'dmo-replica-'+str(index))),
             'occurred_at':datetime.now(timezone.utc).isoformat(),'operation':'SELECT'}
    if client.send('events',[event]) != {'accepted':1,'duplicates':0}:
        raise RuntimeError('Replicated producer acknowledgement failed')


def verify_records(Consumer, TopicPartition, count):
    c = Consumer({'bootstrap.servers':BOOTSTRAP,'group.id':'dmo-ci-replication-read',
                  'enable.auto.commit':False,'enable.auto.offset.store':False,
                  'auto.offset.reset':'earliest'})
    try:
        c.assign([TopicPartition(TOPIC,0,0)])
        deadline = time.monotonic()+45
        records = []
        while len(records) < count and time.monotonic() < deadline:
            msg = c.poll(1)
            if msg is not None:
                if msg.error():
                    raise RuntimeError('Replicated consumer failed')
                records.append((msg.offset(),json.loads(msg.value())['source_id']))
        expected = [(i,str(uuid.uuid5(uuid.NAMESPACE_OID,'dmo-replica-'+str(i)))) for i in range(count)]
        if records != expected:
            raise RuntimeError('Replicated record integrity mismatch')
        if c.get_watermark_offsets(TopicPartition(TOPIC,0),timeout=10,cached=False) != (0,count):
            raise RuntimeError('Unexpected replicated log bounds')
    finally:
        c.close()


def main():
    if os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise RuntimeError('Disposable hosted CI required')
    from confluent_kafka import Producer, Consumer, TopicPartition
    from confluent_kafka.admin import AdminClient, NewTopic
    phase, root = sys.argv[1:3]
    root = Path(root)
    admin = AdminClient({'bootstrap.servers':BOOTSTRAP})
    if phase == 'prepare':
        deadline = time.monotonic()+120
        while time.monotonic()<deadline:
            try:
                if set(admin.list_topics(timeout=3).brokers)=={1,2,3}:
                    break
            except Exception:
                pass
            time.sleep(1)
        else:
            raise RuntimeError('Three brokers not registered')
        admin.create_topics([NewTopic(TOPIC,num_partitions=1,replication_factor=3,
                                     config={'min.insync.replicas':'2','unclean.leader.election.enable':'false'})],
                            operation_timeout=30)[TOPIC].result(45)
        p = wait_partition(admin,lambda p: set(p.isrs)=={1,2,3} and p.leader in (1,2,3))
        send(Producer,0)
        verify_records(Consumer,TopicPartition,1)
        (root/'leader').write_text(str(p.leader),encoding='ascii')
        print(p.leader)
        return
    leader = int(sys.argv[3])
    if leader not in (1,2,3) or (root/'leader').read_text(encoding='ascii') != str(leader):
        raise RuntimeError('Unexpected original leader')
    if phase == 'failover':
        wait_partition(admin,lambda p: p.leader in ({1,2,3}-{leader}) and set(p.isrs)==({1,2,3}-{leader}))
        verify_records(Consumer,TopicPartition,1)
        send(Producer,1)
        verify_records(Consumer,TopicPartition,2)
        (root/'failover-passed').touch(exist_ok=False)
    elif phase == 'recovered':
        if not (root/'failover-passed').is_file():
            raise RuntimeError('Missing failover evidence')
        wait_partition(admin,lambda p: set(p.isrs)=={1,2,3} and p.leader in (1,2,3))
        send(Producer,2)
        verify_records(Consumer,TopicPartition,3)
        with Path('/tmp/dmo-kafka-replication-evidence.json').open('x',encoding='utf-8') as stream:
            json.dump({'status':'passed','brokers':3,'replication_factor':3,'min_in_sync_replicas':2,
                       'leader_loss_recovered':True,'acknowledged_during_outage':True,
                       'replica_rejoined':True,'ordered_records_verified':3,
                       'tls_qualified':False,'acl_qualified':False,'cross_host_qualified':False,
                       'production_approved':False},stream,indent=2)
        print('Replicated Kafka leader failover and replica rejoin verified')
    else:
        raise ValueError('Invalid rehearsal phase')


if __name__=='__main__':
    main()

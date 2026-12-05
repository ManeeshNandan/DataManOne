"""Real single-broker loopback lab; no production credentials, TLS or ACL claims."""
import json
import os
import sys
import time
import uuid
from pathlib import Path
from datetime import datetime, timezone
from agent.collector import Spool
from agent.kafka_client import KafkaClient
from agent.kafka_contract import event_batch, process_message


def run():
    if (os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted' or
            os.getenv('DJANGO_SETTINGS_MODULE') != 'config.release_test_settings' or os.getenv('DMO_DB_HOST')):
        raise RuntimeError('Disposable hosted SQLite lab required')
    root = Path(os.environ['DMO_VALIDATION_DIR']).resolve()
    import django
    django.setup()
    from django.conf import settings
    from django.db import connection
    from dam.models import Organisation, Asset, Agent, Event, Alert, Policy
    from dam.services import issue_token, ingest
    from confluent_kafka import Producer, Consumer, TopicPartition
    from confluent_kafka.admin import AdminClient, NewTopic
    if connection.vendor != 'sqlite' or not settings.DEBUG or Path(settings.DATABASES['default']['NAME']).resolve() != root/'validation.sqlite3' or Organisation.objects.exists():
        raise RuntimeError('Fresh isolated database required')
    config = {'bootstrap.servers': '127.0.0.1:19092'}
    admin = AdminClient(config)
    for _ in range(30):
        try:
            admin.list_topics(timeout=2)
            break
        except Exception:
            time.sleep(1)
    topic = 'dmo.ci.ingress'
    admin.create_topics([NewTopic(topic, num_partitions=1, replication_factor=1)], operation_timeout=20)[topic].result(30)
    org = Organisation.objects.create(name='Kafka connector lab')
    asset = Asset.objects.create(organisation=org, name='Kafka source', engine='postgresql')
    _, digest = issue_token()
    agent = Agent.objects.create(asset=asset, name='Lab producer', token_hash=digest)
    Policy.objects.create(organisation=org, name='Read detected', operation='SELECT')
    mapping = {topic: str(agent.public_id)}
    def resolve(agent_id):
        return Agent.objects.get(public_id=agent_id, active=True, asset__active=True)
    def consumer():
        c = Consumer({**config, 'group.id':'dmo-ci-ingress', 'enable.auto.commit':False, 'enable.auto.offset.store':False, 'auto.offset.reset':'earliest'})
        c.subscribe([topic])
        return c
    def next_message(c):
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            m = c.poll(1)
            if m is not None:
                if m.error(): raise RuntimeError('Broker poll failed')
                return m
        raise RuntimeError('Broker message timeout')
    client = KafkaClient.__new__(KafkaClient)
    client.topic = topic
    client.producer = Producer({**config,'enable.idempotence':True,'acks':'all','message.timeout.ms':15000})
    stamp = datetime.now(timezone.utc).isoformat()
    source = root/'source.jsonl'
    source.write_text(''.join(json.dumps({'occurred_at':stamp,'operation':'SELECT','object_name':'public.sample'})+'\n' for _ in range(2)))
    spool = Spool(root/'spool.sqlite3')
    try:
        if spool.capture(source,'normalized') != (2,0) or spool.flush(client) != 2 or spool.flush(client) != 0 or Event.objects.exists():
            raise RuntimeError('Unexpected broker acknowledgement or spool state')
    finally:
        spool.db.close()
    c = consumer()
    try:
        first = next_message(c)
        if first.offset() != 0 or ingest(resolve(mapping[topic]),event_batch(first.value())) != {'accepted':1,'duplicates':0}:
            raise RuntimeError('Initial database write failed')
        # Close without committing: simulate interruption after database commit.
    finally:
        c.close()
    c = consumer()
    try:
        replay = next_message(c)
        if replay.offset() != 0 or process_message(c,replay,mapping,resolve,ingest) != {'accepted':0,'duplicates':1}:
            raise RuntimeError('Interrupted delivery was not deduplicated')
        second = next_message(c)
        if second.offset() != 1 or process_message(c,second,mapping,resolve,ingest) != {'accepted':1,'duplicates':0}:
            raise RuntimeError('Next broker delivery failed')
        if c.committed([TopicPartition(topic,0)],timeout=10)[0].offset != 2:
            raise RuntimeError('Unexpected committed offset')
        client.producer.produce(topic,value=b'{"source_id":1,"source_id":2}')
        if client.producer.flush(20): raise RuntimeError('Poison record not delivered')
        poison = next_message(c)
        if poison.offset() != 2: raise RuntimeError('Unexpected poison offset')
        try:
            process_message(c,poison,mapping,resolve,ingest)
        except ValueError:
            pass
        else:
            raise RuntimeError('Malformed record accepted')
        if c.committed([TopicPartition(topic,0)],timeout=10)[0].offset != 2:
            raise RuntimeError('Malformed message advanced offset')
    finally:
        c.close()
    c = consumer()
    try:
        if next_message(c).offset() != 2: raise RuntimeError('Poison record not retained after restart')
    finally:
        c.close()
    if Event.objects.filter(agent=agent).count() != 2 or Alert.objects.filter(event__agent=agent).count() != 2:
        raise RuntimeError('Event or alert integrity mismatch')
    return {'status':'passed','broker_accepted':2,'stored_events':2,'replayed_after_db_commit':1,'malformed_offset_retained':True,'production_approved':False,'scope':'Single Kafka 3.9.1 loopback broker, isolated SQLite; no broker TLS, ACL, replication or failover qualification'}


if __name__ == '__main__':
    result = run()
    with Path(sys.argv[1]).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print('Kafka broker delivery, database replay and poison offset verified')

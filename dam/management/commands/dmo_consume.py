import json,os
from pathlib import Path
from django.core.management.base import BaseCommand,CommandError
from dam.models import Agent
from dam.services import ingest
class Command(BaseCommand):
    help='Consume trusted per-agent Kafka topics. Commit after transactional ingestion; stop on malformed messages.'
    def handle(self,*args,**opts):
        from confluent_kafka import Consumer
        mapping=json.loads(Path(os.environ['DMO_KAFKA_INGRESS_MAP']).read_text())
        if not isinstance(mapping,dict) or not mapping or os.getenv('DMO_KAFKA_TOPIC','datamanone.audit') in mapping:raise CommandError('Use separate ingress topics with restricted producer ACLs')
        consumer=Consumer({'bootstrap.servers':os.environ['DMO_KAFKA_BROKERS'],'group.id':os.getenv('DMO_KAFKA_INGRESS_GROUP','datamanone-ingress'),'security.protocol':'SSL','ssl.ca.location':os.environ['DMO_KAFKA_CA'],'ssl.certificate.location':os.environ['DMO_KAFKA_CERT'],'ssl.key.location':os.environ['DMO_KAFKA_KEY'],'enable.auto.commit':False,'auto.offset.reset':'earliest','max.poll.interval.ms':300000})
        consumer.subscribe(list(mapping))
        try:
            while True:
                msg=consumer.poll(1.0)
                if msg is None:continue
                if msg.error():raise CommandError('Kafka consumer error; offset not committed')
                try:
                    if len(msg.value())>2*1024*1024:raise ValueError('Oversized message')
                    agent=Agent.objects.select_related('asset__organisation').get(public_id=mapping[msg.topic()],active=True,asset__active=True)
                    data=json.loads(msg.value());data=[data] if isinstance(data,dict) else data
                    if not isinstance(data,list) or not 1<=len(data)<=500:raise ValueError('Invalid batch')
                    ingest(agent,data);consumer.commit(message=msg,asynchronous=False)
                except Exception as e:raise CommandError('Message processing failed; offset retained: '+type(e).__name__) from e
        except KeyboardInterrupt:pass
        finally:consumer.close()

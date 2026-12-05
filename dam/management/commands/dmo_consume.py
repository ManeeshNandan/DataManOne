import os
from pathlib import Path
from django.core.management.base import BaseCommand, CommandError
from dam.models import Agent
from dam.services import ingest
from agent.kafka_contract import ingress_mapping, process_message


class Command(BaseCommand):
    help = 'Consume trusted per-agent Kafka topics. Commit after transactional ingestion; stop on malformed messages.'

    def handle(self, *args, **opts):
        from confluent_kafka import Consumer
        with Path(os.environ['DMO_KAFKA_INGRESS_MAP']).open('rb') as stream:
            mapping = ingress_mapping(stream.read(65537), os.getenv('DMO_KAFKA_TOPIC', 'datamanone.audit'))
        consumer = Consumer({'bootstrap.servers': os.environ['DMO_KAFKA_BROKERS'], 'group.id': os.getenv('DMO_KAFKA_INGRESS_GROUP', 'datamanone-ingress'), 'security.protocol': 'SSL', 'ssl.ca.location': os.environ['DMO_KAFKA_CA'], 'ssl.certificate.location': os.environ['DMO_KAFKA_CERT'], 'ssl.key.location': os.environ['DMO_KAFKA_KEY'], 'enable.ssl.certificate.verification': True, 'ssl.endpoint.identification.algorithm': 'https', 'enable.auto.commit': False, 'enable.auto.offset.store': False, 'auto.offset.reset': 'earliest', 'max.poll.interval.ms': 300000})

        def resolve(agent_id):
            return Agent.objects.select_related('asset__organisation').get(public_id=agent_id, active=True, asset__active=True)

        try:
            consumer.subscribe(list(mapping))
            while True:
                msg = consumer.poll(1.0)
                if msg is None:
                    continue
                try:
                    process_message(consumer, msg, mapping, resolve, ingest)
                except Exception as exc:
                    raise CommandError('Message processing failed; stop and inspect broker offset: ' + type(exc).__name__) from exc
        except KeyboardInterrupt:
            pass
        finally:
            consumer.close()

"""Optional direct Kafka transport. Broker ack is not central ingestion."""
import os
from agent.kafka_contract import topic_name, event_batch
from engine.batching import encode


class KafkaClient:
    def __init__(self, http):
        from confluent_kafka import Producer
        self.http = http
        self.topic = topic_name(os.environ['DMO_AGENT_INGRESS_TOPIC'])
        if self.topic == os.getenv('DMO_KAFKA_TOPIC', 'datamanone.audit'):
            raise ValueError('Separate per-agent ingress topic required')
        self.producer = Producer({'bootstrap.servers': os.environ['DMO_KAFKA_BROKERS'], 'security.protocol': 'SSL', 'ssl.ca.location': os.environ['DMO_KAFKA_CA'], 'ssl.certificate.location': os.environ['DMO_KAFKA_CERT'], 'ssl.key.location': os.environ['DMO_KAFKA_KEY'], 'enable.idempotence': True, 'acks': 'all', 'message.timeout.ms': 15000, 'enable.ssl.certificate.verification': True, 'ssl.endpoint.identification.algorithm': 'https'})

    def send(self, kind, body):
        if kind != 'events':
            return self.http.send(kind, body)
        # Validate the complete batch before any broker side effects.
        items = event_batch(encode(body))
        records = [(item['source_id'], encode(item)) for item in items]
        errors, seen = [], []

        def ack(err, msg):
            seen.append(True)
            if err is not None:
                errors.append(True)

        try:
            for key, value in records:
                self.producer.produce(self.topic, key=str(key), value=value, callback=ack)
        except Exception:
            # Some messages may already be queued; the durable spool retains all.
            self.producer.flush(20)
            raise
        if self.producer.flush(20) or errors or len(seen) != len(records):
            raise RuntimeError('Broker delivery not confirmed')
        return {'accepted': len(records), 'duplicates': 0}

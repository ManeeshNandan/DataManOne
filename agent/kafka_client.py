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
        # Bind each callback to its own produce call. A repeated callback
        # cannot stand in for a missing acknowledgement of another record.
        receipts = [False] * len(records)
        invalid = []

        def callback(index):
            def ack(err, msg):
                if receipts[index] or err is not None or msg is None:
                    invalid.append(True)
                elif msg.topic() != self.topic or msg.partition() < 0 or msg.offset() < 0:
                    invalid.append(True)
                else:
                    receipts[index] = True
            return ack

        try:
            for index, (key, value) in enumerate(records):
                self.producer.produce(self.topic, key=str(key), value=value, callback=callback(index))
        except Exception:
            # Some messages may already be queued; the durable spool retains all.
            self.producer.flush(20)
            raise
        if self.producer.flush(20) or invalid or not all(receipts):
            raise RuntimeError('Broker delivery not confirmed')
        return {'accepted': len(records), 'duplicates': 0}

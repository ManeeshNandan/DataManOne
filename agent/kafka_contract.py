"""Bounded Kafka ingress contract; broker acceptance is not database acceptance."""
import re
import uuid
from engine.strict_json import decode
from engine.events import normalize
from agent.ack import validate_ack


def topic_name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,249}', value) or value in ('.', '..'):
        raise ValueError('Invalid ingress topic')
    return value


def ingress_mapping(raw, outbound):
    mapping = decode(raw, max_bytes=65536)
    if not isinstance(mapping, dict) or not 1 <= len(mapping) <= 1000:
        raise ValueError('Invalid ingress mapping')
    result = {}
    for topic, agent in mapping.items():
        if topic_name(topic) == outbound or not isinstance(agent, str):
            raise ValueError('Invalid ingress mapping')
        result[topic] = str(uuid.UUID(agent))
    return result


def event_batch(raw):
    data = decode(raw)
    items = [data] if isinstance(data, dict) else data
    if not isinstance(items, list) or not 1 <= len(items) <= 500:
        raise ValueError('Invalid Kafka event batch')
    for item in items:
        normalize(item)
    return items


def process_message(consumer, message, mapping, resolve, ingest):
    """Caller must not wrap ingestion in an outer uncommitted DB transaction."""
    if message.error():
        raise RuntimeError('Kafka consumer error')
    topic = message.topic()
    if topic not in mapping:
        raise ValueError('Unmapped ingress topic')
    items = event_batch(message.value())
    result = ingest(resolve(mapping[topic]), items)
    validate_ack(result, len(items))
    offsets = consumer.commit(message=message, asynchronous=False)
    if not isinstance(offsets, list) or len(offsets) != 1:
        raise RuntimeError('Unconfirmed Kafka offset commit')
    offset = offsets[0]
    if (offset.error is not None or offset.topic != topic or offset.partition != message.partition()
            or offset.offset != message.offset() + 1):
        raise RuntimeError('Unconfirmed Kafka offset commit')
    return result

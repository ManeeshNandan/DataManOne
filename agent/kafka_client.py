"""Optional direct Kafka ingestion transport. Broker acknowledgements mean durable
broker acceptance, not central ingestion. Restricted per-agent topics mandatory.
"""
import json,os
class KafkaClient:
    def __init__(self,http):
        from confluent_kafka import Producer
        self.http=http;self.topic=os.environ['DMO_AGENT_INGRESS_TOPIC']
        if not self.topic or self.topic==os.getenv('DMO_KAFKA_TOPIC','datamanone.audit'):raise ValueError('Separate per-agent ingress topic required')
        self.producer=Producer({'bootstrap.servers':os.environ['DMO_KAFKA_BROKERS'],'security.protocol':'SSL','ssl.ca.location':os.environ['DMO_KAFKA_CA'],'ssl.certificate.location':os.environ['DMO_KAFKA_CERT'],'ssl.key.location':os.environ['DMO_KAFKA_KEY'],'enable.idempotence':True,'acks':'all','message.timeout.ms':15000,'enable.ssl.certificate.verification':True,'ssl.endpoint.identification.algorithm':'https'})
    def send(self,kind,body):
        if kind!='events':return self.http.send(kind,body)
        errors=[];seen=[]
        def ack(err,msg):
            seen.append(True)
            if err:errors.append(True)
        # Per-event messages avoid broker max message size. Dedup by source_id at receiver.
        for item in body:self.producer.produce(self.topic,key=item['source_id'],value=json.dumps(item,separators=(',',':')),callback=ack)
        if self.producer.flush(20) or errors or len(seen)!=len(body):raise RuntimeError('Broker delivery not confirmed')
        return {'accepted':len(body),'duplicates':0}

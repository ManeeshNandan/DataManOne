# RC50 — Secure Kafka regression closure

RC48 passed all three workflows and is the qualified main baseline. RC49 secure Kafka integration job 145942684066 failed during ACL construction with AttributeError: ResourceType.CLUSTER. Release validation passed; native qualification was still pending at staging. The secure lab did not qualify.

The corrected ACL builder uses only topic WRITE for the writer, topic READ and the named group READ for the reader. Kafka KIP-679 permits non-transactional idempotent writes with topic WRITE (Kafka 2.8+); no cluster-wide ACL is needed in this Kafka 3.9.1 lab. The production KafkaClient remains idempotent with all-replica acknowledgement and verified TLS. Explicit negative topic-authorization controls use non-idempotent producers to isolate the authorization error, while the actual ingress client must also reject the unauthorized topic.

Each of the three broker client endpoints must pass a valid TLS 1.2 handshake before and after each negative handshake. Missing client certificates, an untrusted CA and incorrect hostname must produce matching TLS error categories; generic connection refusals, timeout or unrelated errors cannot establish a pass. The TLS 1.2 maximum is confined to the diagnostic handshake to observe missing-certificate errors during handshake; production TLS negotiation is unchanged. Failure diagnostics retain bounded broker logs and exit status before cleanup.

Evidence requires all three endpoints and three negative checks per endpoint in addition to existing ACL and failover outcomes. Regression tests exercise the exact topic/group ACL API, reject outage-as-denial and require both positive controls. No new mandatory dependency or schema migration.

RC50 still requires its own successful workflows and complete independently obtained artifact assessment. The lab retains plaintext internal loopback listeners and does not qualify inter-broker TLS or cross-host deployment. Independent VAPT, publisher trust and site acceptance remain outstanding.

References: https://cwiki.apache.org/confluence/spaces/KAFKA/pages/165221843/KIP-679 and https://docs.confluent.io/platform/current/clients/confluent-kafka-python/html/_modules/confluent_kafka/admin/_resource.html

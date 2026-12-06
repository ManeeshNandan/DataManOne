# RC43 — Replicated Kafka broker rehearsal

RC41 passed all three workflows and was promoted to main. RC42 release validation passed before staging; its runtime workflows were pending.

Ingress producer callbacks are bound to each individual record. A missing, duplicate, failed, wrong-topic or invalid-position acknowledgement causes the batch to remain unconfirmed. The spool retains records on uncertainty, with existing database deduplication on replay. Regression tests cover callback ambiguity.

A separate GitHub-hosted job provisions three disposable Kafka 3.9.1 combined KRaft broker/controller containers with replication factor three, minimum in-sync replicas two, and unclean leader election disabled. It publishes and verifies a record, stops the partition leader, waits for the two remaining replicas to elect a leader, verifies the original record and publishes another, restarts the stopped broker, waits for all three replicas to rejoin, and verifies ordered identities and log bounds after a third write. It uses the real ingress producer send contract with an injected plaintext lab producer. The existing single-broker spool/database/offset replay job remains separate.

The test is single-host and loopback-only; it does not qualify TLS, ACLs, multiple simultaneous broker losses, replicated consumer group offsets, cross-host network partitions or production capacity. No production configuration changes, new dependencies or migrations. Independent VAPT, publisher signing and site acceptance remain outstanding.

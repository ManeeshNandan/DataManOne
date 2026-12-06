# RC54 — Kafka internal TLS qualification

RC53 tests and release validation passed before staging, including the corrected evidence collector tests and security scan. Native qualification remained pending.

The existing secure Kafka job now maps BROKER, CONTROLLER and SSL listeners to TLS, requires client authentication, enables endpoint verification and uses three distinct internal node certificates and three distinct external server certificates. Internal broker/controller connections use a dedicated CA and node certificates with server/client EKU. External client connections use separate listener-specific PKCS12 key/trust stores under the external CA. Only named node principals and the administrator are superusers; anonymous superuser access is removed. Existing writer/reader topic ACLs and idempotent publishing are preserved.

The live rehearsal requires successful, verified handshakes at all six internal broker/controller endpoints using a different node's certificate and checks the peer CN. It rejects missing client certificates, untrusted server CAs, wrong hostnames and the external writer certificate at internal endpoints. The probes repeat during leader loss on both remaining nodes and after rejoin. The external server identities, existing client TLS/ACL controls, ordered records and replica failover remain required. Evidence explicitly requires internal and controller TLS results and rejects cross-host or production claims.

This is a disposable loopback-only topology. The CA keys and node keys are synthetic and temporary; each container receives only its own key stores. It is not a production key management recipe, certificate rotation test, multi-host network qualification or independent VAPT. No new mandatory dependency or schema migration. RC54 runtime qualification and complete original artifact assessment are still required. Publisher signing and owner acceptance remain outstanding.

Reference: https://kafka.apache.org/39/security/listener-configuration/ and https://kafka.apache.org/39/configuration/broker-configs/

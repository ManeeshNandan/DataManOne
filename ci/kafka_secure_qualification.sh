#!/usr/bin/env bash
# Disposable hosted CI only. Internal listeners are isolated loopback plaintext;
# external client listener requires verified mTLS and explicit ACLs.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
work=$(mktemp -d /tmp/dmo-kafka-secure.XXXXXXXX)
containers=()
cleanup() {
    status=$?
    if [[ $status != 0 ]]; then
        for container in "${containers[@]}"; do
            docker inspect --format 'broker state={{.State.Status}} exit={{.State.ExitCode}}' "$container" || true
            docker logs --tail 60 "$container" 2>&1 || true
        done
    fi
    for container in "${containers[@]}"; do docker rm -f "$container" >/dev/null 2>&1 || true; done
    rm -rf -- "$work"
    return "$status"
}
trap cleanup EXIT
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=dmo-ci-ca -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=dmo-ci-other-ca -keyout "$work/other-ca.key" -out "$work/other-ca.pem" 2>/dev/null
for identity in broker admin writer reader; do
    openssl req -newkey rsa:2048 -nodes -subj "/CN=dmo-$identity" -keyout "$work/$identity.key" -out "$work/$identity.csr" 2>/dev/null
    if [[ $identity == broker ]]; then
        printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$work/extensions"
    else
        printf 'extendedKeyUsage=clientAuth\n' > "$work/extensions"
    fi
    openssl x509 -req -in "$work/$identity.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 -extfile "$work/extensions" -out "$work/$identity.pem" 2>/dev/null
done
mkdir "$work/broker"
secret=$(openssl rand -hex 24)
printf '::add-mask::%s\n' "$secret"
openssl pkcs12 -export -inkey "$work/broker.key" -in "$work/broker.pem" -certfile "$work/ca.pem" -name broker -out "$work/broker/keystore.p12" -passout "pass:$secret"
keytool -importcert -noprompt -alias ca -file "$work/ca.pem" -keystore "$work/broker/truststore.p12" -storetype PKCS12 -storepass "$secret" >/dev/null
printf '%s' "$secret" > "$work/broker/credentials"
# Files are readable inside the container; host parent stays mode 0700.
chmod 755 "$work/broker"
chmod 644 "$work/broker/"*
cluster=$(python -c 'import base64,uuid; print(base64.urlsafe_b64encode(uuid.uuid4().bytes).decode().rstrip("="))')
for id in 1 2 3; do
    broker=$((19300+id)); controller=$((19400+id)); client=$((19500+id))
    containers+=("$(docker run --detach --network host \
      -v "$work/broker:/etc/kafka/secrets:ro" \
      -e CLUSTER_ID="$cluster" -e KAFKA_NODE_ID="$id" -e KAFKA_PROCESS_ROLES=broker,controller \
      -e KAFKA_LISTENERS="BROKER://127.0.0.1:$broker,CONTROLLER://127.0.0.1:$controller,SSL://127.0.0.1:$client" \
      -e KAFKA_ADVERTISED_LISTENERS="BROKER://127.0.0.1:$broker,SSL://127.0.0.1:$client" \
      -e KAFKA_INTER_BROKER_LISTENER_NAME=BROKER -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER \
      -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=BROKER:PLAINTEXT,CONTROLLER:PLAINTEXT,SSL:SSL \
      -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@127.0.0.1:19401,2@127.0.0.1:19402,3@127.0.0.1:19403 \
      -e KAFKA_SSL_KEYSTORE_FILENAME=keystore.p12 -e KAFKA_SSL_KEYSTORE_CREDENTIALS=credentials \
      -e KAFKA_SSL_KEY_CREDENTIALS=credentials -e KAFKA_SSL_TRUSTSTORE_FILENAME=truststore.p12 \
      -e KAFKA_SSL_TRUSTSTORE_CREDENTIALS=credentials -e KAFKA_SSL_KEYSTORE_TYPE=PKCS12 \
      -e KAFKA_SSL_TRUSTSTORE_TYPE=PKCS12 -e KAFKA_SSL_CLIENT_AUTH=required \
      -e KAFKA_AUTHORIZER_CLASS_NAME=org.apache.kafka.metadata.authorizer.StandardAuthorizer \
      -e 'KAFKA_SUPER_USERS=User:ANONYMOUS;User:CN=dmo-admin' -e KAFKA_ALLOW_EVERYONE_IF_NO_ACL_FOUND=false \
      -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=3 -e KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=3 \
      -e KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=2 -e KAFKA_MIN_INSYNC_REPLICAS=2 \
      -e KAFKA_AUTO_CREATE_TOPICS_ENABLE=false -e KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS=0 \
      -e KAFKA_HEAP_OPTS='-Xms256m -Xmx512m' apache/kafka:3.9.1)")
done
leader=$(python -m ci.kafka_secure_probe prepare "$work")
[[ $leader =~ ^[123]$ ]]
docker stop -t 15 "${containers[$((leader-1))]}" >/dev/null
python -m ci.kafka_secure_probe failover "$work" "$leader"
docker start "${containers[$((leader-1))]}" >/dev/null
python -m ci.kafka_secure_probe recovered "$work" "$leader"

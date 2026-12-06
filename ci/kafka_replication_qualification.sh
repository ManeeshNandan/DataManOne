#!/usr/bin/env bash
# Disposable single-host three-broker KRaft lab, no production credentials.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
work=$(mktemp -d /tmp/dmo-kafka-replication.XXXXXXXX)
containers=()
cleanup() {
    for container in "${containers[@]}"; do docker rm -f "$container" >/dev/null 2>&1 || true; done
    rm -rf -- "$work"
}
trap cleanup EXIT
umask 077
cluster=$(python -c 'import base64,uuid; print(base64.urlsafe_b64encode(uuid.uuid4().bytes).decode().rstrip("="))')
for id in 1 2 3; do
    broker=$((19100+id)); controller=$((19200+id))
    containers+=("$(docker run --detach --network host \
      -e CLUSTER_ID="$cluster" -e KAFKA_NODE_ID="$id" -e KAFKA_PROCESS_ROLES=broker,controller \
      -e KAFKA_LISTENERS="PLAINTEXT://127.0.0.1:$broker,CONTROLLER://127.0.0.1:$controller" \
      -e KAFKA_ADVERTISED_LISTENERS="PLAINTEXT://127.0.0.1:$broker" \
      -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER \
      -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT \
      -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@127.0.0.1:19201,2@127.0.0.1:19202,3@127.0.0.1:19203 \
      -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=3 -e KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=3 \
      -e KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=2 -e KAFKA_MIN_INSYNC_REPLICAS=2 \
      -e KAFKA_AUTO_CREATE_TOPICS_ENABLE=false -e KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS=0 \
      -e KAFKA_HEAP_OPTS='-Xms256m -Xmx512m' apache/kafka:3.9.1)")
done
leader=$(python -m ci.kafka_replication_probe prepare "$work")
[[ $leader =~ ^[123]$ ]]
docker stop -t 15 "${containers[$((leader-1))]}" >/dev/null
python -m ci.kafka_replication_probe failover "$work" "$leader"
docker start "${containers[$((leader-1))]}" >/dev/null
python -m ci.kafka_replication_probe recovered "$work" "$leader"

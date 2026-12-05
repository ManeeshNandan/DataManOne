#!/usr/bin/env bash
# Disposable loopback broker only. Production transport remains verified TLS.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
work=$(mktemp -d /tmp/dmo-kafka.XXXXXXXX)
container=''
trap 'if [[ -n $container ]]; then docker rm -f "$container" >/dev/null; fi; rm -rf -- "$work"' EXIT
umask 077
container=$(docker run --detach --rm --publish 127.0.0.1:19092:9092 \
  -e KAFKA_NODE_ID=1 -e KAFKA_PROCESS_ROLES=broker,controller \
  -e KAFKA_LISTENERS=PLAINTEXT://:9092,CONTROLLER://:9093 \
  -e KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://127.0.0.1:19092 \
  -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER \
  -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT \
  -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@localhost:9093 \
  -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1 -e KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1 \
  -e KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1 -e KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS=0 \
  -e KAFKA_AUTO_CREATE_TOPICS_ENABLE=false apache/kafka:3.9.1)
export DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings
python manage.py migrate --noinput
python -m ci.kafka_probe /tmp/dmo-kafka-evidence.json

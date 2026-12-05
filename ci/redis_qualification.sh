#!/usr/bin/env bash
# Disposable Redis lab only. Never run against production.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
work=$(mktemp -d /tmp/dmo-redis.XXXXXXXX)
container=''
trap 'if [[ -n $container ]]; then docker rm -f "$container" >/dev/null; fi; rm -rf -- "$work"' EXIT
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=DMO-Redis-CI-CA -addext 'basicConstraints=critical,CA:TRUE' -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=DMO-Redis-CI -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' > "$work/server.ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$work/server.ext" -out "$work/server.crt" 2>/dev/null
openssl verify -CAfile "$work/ca.crt" "$work/server.crt"
mkdir "$work/tls"
cp "$work/ca.crt" "$work/server.crt" "$work/server.key" "$work/tls/"
container=$(docker run --detach --rm --user "$(id -u):$(id -g)" --publish 127.0.0.1::6379 --mount "type=bind,source=$work/tls,target=/tls,readonly" redis:7.2 redis-server --port 0 --tls-port 6379 --tls-cert-file /tls/server.crt --tls-key-file /tls/server.key --tls-ca-cert-file /tls/ca.crt --tls-auth-clients no --save '' --appendonly no --dir /tmp)
export DMO_REDIS_LAB_PORT=$(docker port "$container" 6379/tcp | sed -n 's/^127\.0\.0\.1://p')
[[ $DMO_REDIS_LAB_PORT =~ ^[0-9]+$ ]]
export DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings
python manage.py migrate --noinput
python -m ci.redis_probe /tmp/dmo-redis-evidence.json

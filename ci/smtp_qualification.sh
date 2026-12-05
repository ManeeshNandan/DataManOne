#!/usr/bin/env bash
# Disposable loopback STARTTLS mail server; no external email.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
work=$(mktemp -d /tmp/dmo-smtp.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=DMO-SMTP-CI-CA -addext 'basicConstraints=critical,CA:TRUE' -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=DMO-SMTP-CI -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' > "$work/server.ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$work/server.ext" -out "$work/server.crt" 2>/dev/null
openssl verify -CAfile "$work/ca.crt" "$work/server.crt"
export SSL_CERT_FILE="$work/ca.crt" DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings
python manage.py migrate --noinput
python -m ci.smtp_probe /tmp/dmo-smtp-evidence.json

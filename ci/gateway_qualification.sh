#!/usr/bin/env bash
# Called only by the disposable native PostgreSQL qualification workflow.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
work=$1
ca=$2
[[ $work == /tmp/dmo-ci.* && -d $work && $ca == /etc/ssl/certs/dmo-ci-root.pem ]] || exit 2
umask 077
lab=$(mktemp -d "$work/gateway.XXXXXXXX")
material=$(openssl rand -hex 24)
printf '::add-mask::%s\n' "$material"
sudo -u postgres psql -X -p 55431 -d dmo_monitor -v ON_ERROR_STOP=1 -v pw="$material" <<'SQL'
CREATE ROLE dmo_gateway_lab LOGIN PASSWORD :'pw';
CREATE ROLE dmo_gateway_priv LOGIN CREATEDB PASSWORD :'pw';
CREATE TABLE public.dmo_gateway_sample (id integer PRIMARY KEY, secret text, hidden text, nullable text);
INSERT INTO public.dmo_gateway_sample VALUES (1,'DMO_PRIVATE_SYNTHETIC','DMO_HIDDEN_SYNTHETIC','DMO_NULL_SYNTHETIC');
GRANT SELECT ON public.dmo_gateway_sample TO dmo_gateway_lab, dmo_gateway_priv;
SQL
for actor in reader reviewer outsider; do
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=DMO-CI-$actor" -keyout "$lab/$actor.key" -out "$lab/$actor.csr" >/dev/null 2>&1
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=clientAuth' > "$lab/client.ext"
    openssl x509 -req -in "$lab/$actor.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$lab/client.ext" -out "$lab/$actor.crt" >/dev/null 2>&1
done
DMO_WIRE_DSN_LAB="host=127.0.0.1 port=55431 dbname=dmo_monitor user=dmo_gateway_lab password=$material sslrootcert=$ca" \
DMO_GATEWAY_DSN_LAB="host=127.0.0.1 port=55431 dbname=dmo_monitor user=dmo_gateway_lab password=$material sslrootcert=$ca" \
DMO_WIRE_DSN_PRIV="host=127.0.0.1 port=55431 dbname=dmo_monitor user=dmo_gateway_priv password=$material sslrootcert=$ca" \
python -m ci.gateway_probe "$work" "$lab" /tmp/dmo-gateway-evidence.json

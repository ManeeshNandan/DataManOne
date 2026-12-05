#!/usr/bin/env bash
# Fresh installations only. Stage verified release files and local units; never start services or migrate.
set -euo pipefail
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PYTHONPATH PYTHONHOME
export PYTHONDONTWRITEBYTECODE=1
if [[ $# != 5 ]]; then
    echo 'Usage: sudo bash deploy/stage-native.sh HOST TLS_CERT TLS_KEY PRIVATE_ENV TRUSTED_WHEELHOUSE' >&2; exit 2
fi
[[ $(id -u) == 0 ]] || { echo 'Root required for staging.' >&2; exit 1; }
cd "$(dirname "$0")/.."
source /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] || { echo 'This fresh-install helper targets Ubuntu 24.04 LTS.' >&2; exit 1; }
site=$1; cert=$2; key=$3; envfile=$(realpath "$4"); wheels=$(realpath "$5")
[[ -f $cert && -f $key && -f $envfile && -d $wheels && -f $wheels/SHA256SUMS ]] || { echo 'Missing TLS, private configuration or wheelhouse files.' >&2; exit 1; }
[[ $(stat -c %a "$envfile") == 600 || $(stat -c %a "$envfile") == 400 ]] || { echo 'Environment file must be private (0600 or 0400).' >&2; exit 1; }
for bin in python3 nginx systemctl useradd sha256sum; do command -v "$bin" >/dev/null; done
units=(datamanone.service datamanone-prepare.service datamanone-maintenance.service datamanone-maintenance.timer datamanone-reports.service datamanone-reports.timer)
for dest in /opt/datamanone /etc/datamanone /etc/nginx/conf.d/datamanone.conf "${units[@]/#//etc/systemd/system/}"; do
    [[ ! -e $dest && ! -L $dest ]] || { echo "Refusing existing destination: $dest" >&2; exit 1; }
done
! getent passwd datamanone >/dev/null && ! getent group datamanone >/dev/null || { echo 'Fresh install requires unused datamanone user and group.' >&2; exit 1; }
# Verify trusted inputs before staging. The checksum list is NOT an authenticity proof.
python3 -m operations.release verify
python3 -m operations.native_install verify-wheelhouse "$wheels"
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
python3 -m operations.native_install bundle --out "$work/bundle" --host "$site" --cert "$cert" --key "$key"
# All mutations below are explicit staging only; a failure may leave partial files for manual cleanup.
useradd --system --user-group --no-create-home --home-dir /opt/datamanone --shell /usr/sbin/nologin datamanone
python3 -m operations.native_install copy-source --out /opt/datamanone
python3 -m venv /opt/datamanone/.venv
# Offline trusted wheel artifacts only; no source builds or network dependency installation.
/opt/datamanone/.venv/bin/python -m pip --isolated install --no-index --find-links "$wheels" --only-binary=:all: -r /opt/datamanone/requirements.txt
/opt/datamanone/.venv/bin/python -m pip check
install -d -m 0755 -o datamanone -g datamanone /opt/datamanone/staticfiles
install -d -m 0750 -o root -g datamanone /etc/datamanone
install -m 0600 -o root -g root "$envfile" /etc/datamanone/server.env
for unit in "${units[@]}"; do install -m 0644 "$work/bundle/$unit" "/etc/systemd/system/$unit"; done
install -m 0644 "$work/bundle/datamanone.conf" /etc/nginx/conf.d/datamanone.conf
nginx -t
systemctl daemon-reload
printf '%s\n' 'Staged only. No service started, enabled, or database migrated.' 'Review docs/RC8_UPGRADE.md before explicitly starting datamanone-prepare.service.'

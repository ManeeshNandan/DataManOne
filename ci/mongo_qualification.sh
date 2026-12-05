#!/usr/bin/env bash
# Disposable MongoDB service only. Never enable profiling on a real server here.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${DMO_MONGO_CONTAINER:-} =~ ^[a-f0-9]{64}$ ]] || exit 2
work=$(mktemp -d /tmp/dmo-mongo.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
umask 077
mongo() { docker exec -i "$DMO_MONGO_CONTAINER" mongosh --quiet --norc 'mongodb://localhost:27017/dmo_connector' "$@"; }
mongo --eval '
  db.createCollection("sample");
  db.setProfilingLevel(2);
  db.sample.insertOne({_id: 1, marker: "DMO_RAW_QUERY_MARKER"});
  if (db.sample.find({marker: "DMO_RAW_QUERY_MARKER"}).toArray().length !== 1) quit(2);
  db.sample.updateOne({_id: 1}, {$set: {value: 2}});
  db.sample.deleteOne({_id: 1});
  db.setProfilingLevel(0);
  if (db.system.profile.countDocuments({"command.filter.marker": "DMO_RAW_QUERY_MARKER"}) < 1) quit(3);
' >/dev/null
mongo --eval "$(cat agent/mongo_profile_projection.js)" > "$work/audit.jsonl"
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python manage.py migrate --noinput
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python -m ci.mongo_probe "$work/audit.jsonl" /tmp/dmo-mongo-evidence.json

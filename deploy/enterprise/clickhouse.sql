CREATE DATABASE IF NOT EXISTS datamanone;
CREATE TABLE IF NOT EXISTS datamanone.audit_events
(
  event_id String,
  organisation_id UInt64,
  payload String,
  inserted_at DateTime DEFAULT now()
)
ENGINE = ReplacingMergeTree(inserted_at)
PARTITION BY organisation_id % 32
ORDER BY (organisation_id,event_id);
-- Read using FINAL for immediate logical deduplication.
-- Set independently governed retention/backup policies; PostgreSQL remains authoritative.

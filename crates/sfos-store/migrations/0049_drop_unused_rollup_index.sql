-- The primary key (tenant_id, bucket, dimension, key) already serves the only reads of event_rollups;
-- this second index was about as large as the table and was updated on every ingest batch.
DROP INDEX IF EXISTS event_rollups_lookup_idx;

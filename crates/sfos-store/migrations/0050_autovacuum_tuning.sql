-- Large, constantly-changing tables: vacuum after a few % of changes (default 20%) so deleted rows are reused
-- sooner and the data folder stops growing from dead space.
ALTER TABLE minute_rollups SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE url_archive SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE hourly_activity SET (autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.05);
ALTER TABLE event_rollups SET (autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.05);
ALTER TABLE web_searches SET (autovacuum_vacuum_scale_factor = 0.05);
ALTER TABLE web_videos SET (autovacuum_vacuum_scale_factor = 0.05);

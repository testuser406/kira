-- v1.33: per firewall history length for the hourly data (NULL = 400 days). Separate from the older
-- retention_days column, whose default of 90 was never applied and must not start deleting data now.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS history_days integer CHECK (history_days BETWEEN 30 AND 3650);

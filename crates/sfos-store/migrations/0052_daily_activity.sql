-- v1.45: daily roll-up of hourly_activity so long-range reports read ~24x fewer rows.
CREATE TABLE IF NOT EXISTS daily_activity (
    tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    day        timestamptz NOT NULL, -- UTC midnight
    dimension  text NOT NULL,
    key        text NOT NULL,
    events     bigint NOT NULL DEFAULT 0,
    allowed    bigint NOT NULL DEFAULT 0,
    blocked    bigint NOT NULL DEFAULT 0,
    bytes_up   bigint NOT NULL DEFAULT 0,
    bytes_down bigint NOT NULL DEFAULT 0,
    minutes    bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day, dimension, key)
);
CREATE INDEX IF NOT EXISTS daily_activity_dim_idx ON daily_activity (tenant_id, dimension, day);

-- Recompute whole UTC days [floor(p_from), floor(p_to)) from hourly_activity. Idempotent (values replaced).
CREATE OR REPLACE FUNCTION sfos_roll_days(p_from timestamptz, p_to timestamptz) RETURNS bigint
LANGUAGE sql AS $$
    WITH ins AS (
        INSERT INTO daily_activity
            (tenant_id, day, dimension, key, events, allowed, blocked, bytes_up, bytes_down, minutes)
        SELECT tenant_id, date_trunc('day', hour AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', dimension, key,
               sum(events), sum(allowed), sum(blocked), sum(bytes_up), sum(bytes_down), sum(minutes)
        FROM hourly_activity
        WHERE hour >= date_trunc('day', p_from AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
          AND hour <  date_trunc('day', p_to   AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
        GROUP BY 1, 2, 3, 4
        ON CONFLICT (tenant_id, day, dimension, key) DO UPDATE SET
            events = EXCLUDED.events, allowed = EXCLUDED.allowed, blocked = EXCLUDED.blocked,
            bytes_up = EXCLUDED.bytes_up, bytes_down = EXCLUDED.bytes_down, minutes = EXCLUDED.minutes
        RETURNING 1)
    SELECT count(*) FROM ins
$$;

-- One dimension of a range as hourly-shaped rows: whole UTC days come from daily_activity (only where the
-- back-fill has reached, which is contiguous from yesterday backwards), the edges from hourly_activity.
-- `hour` of a daily row is the day's start, so group by day (or coarser) when using it.
CREATE OR REPLACE FUNCTION sfos_activity(p_tenant uuid, p_from timestamptz, p_to timestamptz, p_dim text)
RETURNS TABLE (tenant_id uuid, hour timestamptz, dimension text, key text, events bigint, allowed bigint,
               blocked bigint, bytes_up bigint, bytes_down bigint, minutes bigint)
LANGUAGE sql STABLE AS $$
    WITH b AS (
        SELECT date_trunc('hour', p_from) AS fh,
               GREATEST(
                   CASE WHEN date_trunc('hour', p_from) < COALESCE((SELECT min(h.hour) FROM hourly_activity h WHERE h.tenant_id = p_tenant), 'infinity')
                        THEN date_trunc('day', p_from AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                        ELSE (date_trunc('day', (p_from - interval '1 microsecond') AT TIME ZONE 'UTC') + interval '1 day') AT TIME ZONE 'UTC'
                   END,
                   COALESCE((SELECT min(d.day) FROM daily_activity d WHERE d.tenant_id = p_tenant), 'infinity')) AS d1,
               LEAST(date_trunc('day', p_to AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
                     date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AS d2
    )
    SELECT h.tenant_id, h.hour, h.dimension, h.key, h.events, h.allowed, h.blocked, h.bytes_up, h.bytes_down, h.minutes
    FROM hourly_activity h, b
    WHERE h.tenant_id = p_tenant AND h.dimension = p_dim AND h.hour >= b.fh
      AND h.hour < (CASE WHEN b.d1 < b.d2 THEN LEAST(b.d1, p_to) ELSE p_to END)
    UNION ALL
    SELECT h.tenant_id, h.hour, h.dimension, h.key, h.events, h.allowed, h.blocked, h.bytes_up, h.bytes_down, h.minutes
    FROM hourly_activity h, b
    WHERE b.d1 < b.d2 AND h.tenant_id = p_tenant AND h.dimension = p_dim AND h.hour >= b.d2 AND h.hour < p_to
    UNION ALL
    SELECT d.tenant_id, d.day, d.dimension, d.key, d.events, d.allowed, d.blocked, d.bytes_up, d.bytes_down, d.minutes
    FROM daily_activity d, b
    WHERE d.tenant_id = p_tenant AND d.dimension = p_dim AND d.day >= b.d1 AND d.day < b.d2
$$;

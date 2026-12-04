-- v1.34: AI tool usage per user and hour, and the unproductive-browsing alert.
CREATE TABLE IF NOT EXISTS ai_activity (
    tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    hour      timestamptz NOT NULL,
    user_key  text NOT NULL,
    tool      text NOT NULL,
    events    bigint NOT NULL DEFAULT 0,
    blocked   bigint NOT NULL DEFAULT 0,
    bytes     bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, hour, user_key, tool)
);

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_condition_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_condition_type_check CHECK (
    condition_type IN ('threat', 'blocked_category', 'large_transfer', 'user_bandwidth', 'site_visits', 'no_logs',
                       'anomaly', 'bruteforce', 'portscan', 'intel_match', 'watchlist', 'disk_low', 'safeguarding',
                       'collab_spike', 'unproductive')
);

-- Devices seen by hardware (MAC) address, learned from firewall logs, and watchlists of users,
-- domains and search keywords that raise findings when they show up.
CREATE TABLE IF NOT EXISTS devices (
    tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    mac        text NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    last_ip    text,
    last_user  text,
    label      text NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, mac)
);
CREATE INDEX IF NOT EXISTS devices_seen_idx ON devices (tenant_id, last_seen DESC);

CREATE TABLE IF NOT EXISTS watchlist_items (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('user', 'domain', 'keyword')),
    value      text NOT NULL,
    note       text NOT NULL DEFAULT '',
    severity   text NOT NULL DEFAULT 'medium' CHECK (severity IN ('low', 'medium', 'high')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, kind, value)
);

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_condition_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_condition_type_check CHECK (
    condition_type IN ('threat', 'blocked_category', 'large_transfer', 'user_bandwidth', 'site_visits', 'no_logs',
                       'anomaly', 'bruteforce', 'portscan', 'intel_match', 'watchlist')
);

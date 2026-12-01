-- v1.15: safeguarding keyword library. Built-in groups live in code; the database keeps per-tenant
-- custom terms, exclusions (words that cancel a match) and on/off state for each group.
CREATE TABLE IF NOT EXISTS safeguard_terms (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    group_key  text NOT NULL,
    term       text NOT NULL,
    exclude    boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, group_key, term, exclude)
);
CREATE TABLE IF NOT EXISTS safeguard_group_state (
    tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    group_key text NOT NULL,
    enabled   boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id, group_key)
);

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_condition_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_condition_type_check CHECK (
    condition_type IN ('threat', 'blocked_category', 'large_transfer', 'user_bandwidth', 'site_visits', 'no_logs',
                       'anomaly', 'bruteforce', 'portscan', 'intel_match', 'watchlist', 'disk_low', 'safeguarding')
);

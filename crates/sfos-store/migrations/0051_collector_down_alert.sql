-- v1.44: Kira health alert "collector_down".
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_condition_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_condition_type_check CHECK (
    condition_type IN ('threat', 'blocked_category', 'large_transfer', 'user_bandwidth', 'site_visits', 'no_logs',
                       'anomaly', 'bruteforce', 'portscan', 'intel_match', 'watchlist', 'disk_low', 'safeguarding',
                       'collab_spike', 'unproductive', 'collector_down')
);

-- v1.19: URL archive for forensic drill-down (who visited what, when). Filled by the collector when
-- URL_ARCHIVE_DAYS > 0 (default 30); old rows are pruned by the collector's maintenance task.
CREATE TABLE IF NOT EXISTS url_archive (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    ts        timestamptz NOT NULL,
    user_key  text NOT NULL,
    src_ip    text,
    domain    text NOT NULL DEFAULT '',
    url       text NOT NULL,
    category  text NOT NULL DEFAULT '',
    action    text NOT NULL DEFAULT '',
    bytes     bigint NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS url_archive_user_idx ON url_archive (tenant_id, user_key, ts DESC);
CREATE INDEX IF NOT EXISTS url_archive_domain_idx ON url_archive (tenant_id, domain, ts DESC);
CREATE INDEX IF NOT EXISTS url_archive_ts_idx ON url_archive (ts);

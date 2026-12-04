-- v1.28: user sessions learned from Windows logons, DHCP and RADIUS, and directory department/office history.
CREATE TABLE IF NOT EXISTS identity_sessions (
    id         bigserial PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    ip         text NOT NULL,
    username   text NOT NULL,
    mac        text NOT NULL DEFAULT '',
    source     text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    ended_at   timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS identity_sessions_open_idx ON identity_sessions (tenant_id, ip) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS identity_sessions_user_idx ON identity_sessions (tenant_id, username, started_at DESC);
CREATE INDEX IF NOT EXISTS identity_sessions_mac_idx ON identity_sessions (tenant_id, mac, last_seen DESC);

CREATE TABLE IF NOT EXISTS directory_user_history (
    id         bigserial PRIMARY KEY,
    username   text NOT NULL,
    department text NOT NULL,
    office     text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS directory_user_history_user_idx ON directory_user_history (username, id DESC);

CREATE OR REPLACE FUNCTION record_directory_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM (SELECT department, office FROM directory_user_history
                       WHERE username = NEW.username ORDER BY id DESC LIMIT 1) h
        WHERE h.department = NEW.department AND h.office = NEW.office
    ) THEN
        INSERT INTO directory_user_history (username, department, office) VALUES (NEW.username, NEW.department, NEW.office);
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS directory_users_history ON directory_users;
CREATE TRIGGER directory_users_history AFTER INSERT OR UPDATE ON directory_users
    FOR EACH ROW EXECUTE FUNCTION record_directory_history();
INSERT INTO directory_user_history (username, department, office, changed_at)
    SELECT username, department, office, updated_at FROM directory_users d
    WHERE NOT EXISTS (SELECT 1 FROM directory_user_history h WHERE h.username = d.username);

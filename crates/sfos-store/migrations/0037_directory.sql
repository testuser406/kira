-- v1.17: user directory (department, office, groups) imported from CSV or synced from LDAP / Active Directory.
-- Usernames are stored normalised (lower case, no DOMAIN\ prefix, no @suffix).
CREATE TABLE IF NOT EXISTS directory_users (
    username     text PRIMARY KEY,
    display_name text NOT NULL DEFAULT '',
    email        text NOT NULL DEFAULT '',
    department   text NOT NULL DEFAULT '',
    office       text NOT NULL DEFAULT '',
    groups       text[] NOT NULL DEFAULT '{}',
    source       text NOT NULL CHECK (source IN ('csv', 'ldap')),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS directory_users_department_idx ON directory_users (department);

CREATE TABLE IF NOT EXISTS directory_sync (
    id       integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    last_run timestamptz,
    ok       boolean NOT NULL DEFAULT true,
    message  text NOT NULL DEFAULT '',
    users    integer NOT NULL DEFAULT 0
);

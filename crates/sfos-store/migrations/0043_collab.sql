-- Daily e-mail / chat activity counts per user from Microsoft 365 and Google Workspace usage reports.
CREATE TABLE IF NOT EXISTS collab_activity (
    day             date NOT NULL,
    source          text NOT NULL CHECK (source IN ('m365', 'google')),
    username        text NOT NULL,
    emails_sent     integer NOT NULL DEFAULT 0,
    emails_received integer NOT NULL DEFAULT 0,
    chat_messages   integer NOT NULL DEFAULT 0,
    meetings        integer NOT NULL DEFAULT 0,
    PRIMARY KEY (day, source, username)
);
CREATE INDEX IF NOT EXISTS collab_activity_user_idx ON collab_activity (username, day);

CREATE TABLE IF NOT EXISTS collab_sync (
    source   text PRIMARY KEY,
    last_run timestamptz,
    ok       boolean NOT NULL DEFAULT true,
    message  text NOT NULL DEFAULT '',
    rows     integer NOT NULL DEFAULT 0
);

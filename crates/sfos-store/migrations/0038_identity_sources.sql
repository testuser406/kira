-- v1.18: Microsoft Entra ID and Google Workspace directory sources, and a device owner (Wi-Fi identity).
ALTER TABLE directory_users DROP CONSTRAINT IF EXISTS directory_users_source_check;
ALTER TABLE directory_users ADD CONSTRAINT directory_users_source_check CHECK (source IN ('csv', 'ldap', 'entra', 'google'));
-- directory_sync rows: 1 = ldap, 2 = entra, 3 = google
ALTER TABLE directory_sync DROP CONSTRAINT IF EXISTS directory_sync_id_check;
ALTER TABLE directory_sync ADD CONSTRAINT directory_sync_id_check CHECK (id IN (1, 2, 3));
ALTER TABLE devices ADD COLUMN IF NOT EXISTS owner text NOT NULL DEFAULT '';

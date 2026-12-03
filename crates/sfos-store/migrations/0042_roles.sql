-- v1.21: two more roles. safeguarding = read-only access to Safeguarding, URL Archive, Search and Reports (sees real names);
-- reports = read-only access to Reports only.
ALTER TABLE app_users DROP CONSTRAINT IF EXISTS app_users_role_check;
ALTER TABLE app_users ADD CONSTRAINT app_users_role_check CHECK (role IN ('admin', 'viewer', 'safeguarding', 'reports'));

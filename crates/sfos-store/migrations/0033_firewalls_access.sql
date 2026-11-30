-- Firewall source addresses managed in the database (hot-reloaded by the collector, no restart),
-- and optional per-user tenant restrictions (a user with no rows can see every tenant).
CREATE TABLE IF NOT EXISTS firewall_sources (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    cidr       text NOT NULL UNIQUE,
    label      text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS app_user_tenants (
    user_id   uuid NOT NULL REFERENCES app_users (id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, tenant_id)
);

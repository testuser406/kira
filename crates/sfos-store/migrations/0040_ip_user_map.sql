-- v1.19: static IP -> user map (Wi-Fi users), imported from a CSV that is re-uploaded from time to time.
-- The collector fills `user_name` from it for lines the firewall could not attribute to a user.
CREATE TABLE IF NOT EXISTS ip_user_map (
    tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    ip         text NOT NULL,
    username   text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, ip)
);

//! Writes identity events into `identity_sessions`.

use anyhow::Result;
use sfos_core::identity::Identity;
use uuid::Uuid;

use crate::Store;

impl Store {
    /// Apply one event and return the user now on that address (`None` when nobody is).
    /// `ttl_secs`: a session not seen for this long is over.
    pub async fn apply_identity(
        &self,
        tenant: Uuid,
        ev: &Identity,
        ttl_secs: i64,
    ) -> Result<(String, Option<String>)> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let ttl = ttl_secs as f64;
        let (ip, found): (&str, Option<(String, String, &str)>) = match ev {
            Identity::Seen {
                ip,
                user,
                mac,
                source,
            } => (
                ip,
                Some((user.clone(), mac.clone().unwrap_or_default(), source)),
            ),
            Identity::Ended { ip, user } => {
                tx.execute(
                    "UPDATE identity_sessions SET ended_at = now() WHERE tenant_id = $1 AND ip = $2 AND username = $3 AND ended_at IS NULL",
                    &[&tenant, ip, user],
                )
                .await?;
                (ip, None)
            }
            Identity::Lease { ip, mac } => {
                // The address now belongs to this device: end another device's session on it.
                tx.execute(
                    "UPDATE identity_sessions SET ended_at = now()
                     WHERE tenant_id = $1 AND ip = $2 AND ended_at IS NULL AND mac <> '' AND mac <> $3",
                    &[&tenant, ip, mac],
                )
                .await?;
                // Who uses the device: the owner set on the Devices page, else the last user seen with this MAC.
                let owner = tx
                    .query_opt(
                        "SELECT u FROM (
                            SELECT lower(owner) AS u, 0 AS rank, now() AS at FROM devices
                             WHERE tenant_id = $1 AND lower(replace(mac, '-', ':')) = $2 AND owner <> ''
                            UNION ALL
                            SELECT username, 1, last_seen FROM identity_sessions WHERE tenant_id = $1 AND mac = $2
                         ) c ORDER BY rank, at DESC LIMIT 1",
                        &[&tenant, mac],
                    )
                    .await?
                    .map(|r| r.get::<_, String>(0));
                (ip, owner.map(|u| (u, mac.clone(), "dhcp")))
            }
        };
        if let Some((user, mac, source)) = &found {
            tx.execute(
                "UPDATE identity_sessions SET ended_at = last_seen WHERE tenant_id = $1 AND ip = $2 AND ended_at IS NULL
                   AND (username <> $3 OR last_seen < now() - make_interval(secs => $4))",
                &[&tenant, &ip, user, &ttl],
            )
            .await?;
            tx.execute(
                "INSERT INTO identity_sessions (tenant_id, ip, username, mac, source) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (tenant_id, ip) WHERE ended_at IS NULL DO UPDATE SET last_seen = now(),
                   mac = CASE WHEN EXCLUDED.mac = '' THEN identity_sessions.mac ELSE EXCLUDED.mac END",
                &[&tenant, &ip, user, mac, source],
            )
            .await?;
        }
        let current = tx
            .query_opt(
                "SELECT username FROM identity_sessions WHERE tenant_id = $1 AND ip = $2 AND ended_at IS NULL",
                &[&tenant, &ip],
            )
            .await?
            .map(|r| r.get(0));
        tx.commit().await?;
        Ok((ip.to_string(), current))
    }

    /// Open sessions seen within `ttl_secs` (tenant, ip, username).
    pub async fn load_identity_users(&self, ttl_secs: i64) -> Result<Vec<(Uuid, String, String)>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT tenant_id, ip, username FROM identity_sessions
                 WHERE ended_at IS NULL AND last_seen >= now() - make_interval(secs => $1)",
                &[&(ttl_secs as f64)],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect())
    }
}

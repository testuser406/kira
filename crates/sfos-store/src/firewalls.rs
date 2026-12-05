//! Firewall sources (which address belongs to which tenant) and per-user tenant access.

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::store::{Store, Tenant};

#[derive(Debug, Clone, Serialize)]
pub struct FirewallSource {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub cidr: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TenantStatus {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub is_default: bool,
    pub last_event_at: Option<DateTime<Utc>>,
    pub events_24h: i64,
    /// Days of hourly history kept; null = the default of 400.
    pub history_days: Option<i32>,
}

impl Store {
    pub async fn create_tenant(&self, slug: &str, name: &str) -> Result<Tenant> {
        self.ensure_tenant(slug, name).await
    }

    pub async fn rename_tenant(&self, slug: &str, name: &str) -> Result<u64> {
        let c = self.pool().get().await?;
        Ok(c.execute(
            "UPDATE tenants SET name = $2 WHERE slug = $1",
            &[&slug, &name],
        )
        .await?)
    }

    pub async fn tenant_statuses(&self) -> Result<Vec<TenantStatus>> {
        let c = self.pool().get().await?;
        let rows = c
            .query(
                "SELECT t.id, t.slug, t.name, t.is_default, r.last_at, coalesce(r.events, 0)::bigint, t.history_days
                 FROM tenants t
                 LEFT JOIN (SELECT tenant_id, max(bucket) AS last_at,
                                   sum(events) FILTER (WHERE bucket >= now() - interval '24 hours') AS events
                            FROM minute_rollups
                            WHERE dimension = 'overview' AND bucket >= now() - interval '7 days'
                            GROUP BY tenant_id) r ON r.tenant_id = t.id
                 ORDER BY t.created_at",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| TenantStatus {
                id: r.get(0),
                slug: r.get(1),
                name: r.get(2),
                is_default: r.get(3),
                last_event_at: r.get(4),
                events_24h: r.get(5),
                history_days: r.get(6),
            })
            .collect())
    }

    pub async fn list_firewall_sources(&self) -> Result<Vec<FirewallSource>> {
        let c = self.pool().get().await?;
        let rows = c
            .query(
                "SELECT id, tenant_id, cidr, label, created_at FROM firewall_sources ORDER BY created_at",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| FirewallSource {
                id: r.get(0),
                tenant_id: r.get(1),
                cidr: r.get(2),
                label: r.get(3),
                created_at: r.get(4),
            })
            .collect())
    }

    pub async fn add_firewall_source(
        &self,
        tenant_id: Uuid,
        cidr: &str,
        label: &str,
    ) -> Result<FirewallSource> {
        let c = self.pool().get().await?;
        let r = c
            .query_one(
                "INSERT INTO firewall_sources (tenant_id, cidr, label) VALUES ($1, $2, $3)
                 RETURNING id, tenant_id, cidr, label, created_at",
                &[&tenant_id, &cidr, &label],
            )
            .await?;
        Ok(FirewallSource {
            id: r.get(0),
            tenant_id: r.get(1),
            cidr: r.get(2),
            label: r.get(3),
            created_at: r.get(4),
        })
    }

    pub async fn delete_firewall_source(&self, id: Uuid) -> Result<u64> {
        let c = self.pool().get().await?;
        Ok(
            c.execute("DELETE FROM firewall_sources WHERE id = $1", &[&id])
                .await?,
        )
    }

    /// Tenant slugs a user is restricted to; empty means unrestricted.
    pub async fn user_tenant_slugs(&self, user_id: Uuid) -> Result<Vec<String>> {
        let c = self.pool().get().await?;
        let rows = c
            .query(
                "SELECT t.slug FROM app_user_tenants u JOIN tenants t ON t.id = u.tenant_id
                 WHERE u.user_id = $1 ORDER BY t.created_at",
                &[&user_id],
            )
            .await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    pub async fn all_user_tenants(&self) -> Result<Vec<(Uuid, String)>> {
        let c = self.pool().get().await?;
        let rows = c
            .query(
                "SELECT u.user_id, t.slug FROM app_user_tenants u JOIN tenants t ON t.id = u.tenant_id
                 ORDER BY t.created_at",
                &[],
            )
            .await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    /// Replace a user's tenant restriction; unknown slugs are ignored, an empty list lifts it.
    pub async fn set_user_tenants(&self, user_id: Uuid, slugs: &[String]) -> Result<()> {
        let mut c = self.pool().get().await?;
        let tx = c.transaction().await?;
        tx.execute(
            "DELETE FROM app_user_tenants WHERE user_id = $1",
            &[&user_id],
        )
        .await?;
        tx.execute(
            "INSERT INTO app_user_tenants (user_id, tenant_id)
             SELECT $1, id FROM tenants WHERE slug = ANY($2)",
            &[&user_id, &slugs],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

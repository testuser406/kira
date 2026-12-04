//! Identity events (`IDENTITY_EVENTS=true`): taken out of the syslog stream before firewall parsing.
//! Off by default because anyone allowed to send syslog could otherwise claim to be any user.

use std::sync::OnceLock;

use sfos_core::identity::{parse_identity, Identity};
use sfos_store::Store;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::pipeline::IpUsers;

static SENDER: OnceLock<mpsc::Sender<(Uuid, Identity)>> = OnceLock::new();

pub fn ttl_secs() -> i64 {
    let hours = std::env::var("IDENTITY_TTL_HOURS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok());
    hours.unwrap_or(8).clamp(1, 168) * 3600
}

/// True when the line was an identity event (and must not be parsed as a firewall log).
pub fn submit(tenant: Uuid, line: &str) -> bool {
    let Some(tx) = SENDER.get() else {
        return false;
    };
    let Some(event) = parse_identity(line) else {
        return false;
    };
    if tx.try_send((tenant, event)).is_err() {
        tracing::warn!("identity queue full, event dropped");
    }
    true
}

pub fn spawn(store: Store, map: IpUsers, ttl: i64) {
    let on = std::env::var("IDENTITY_EVENTS").is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
    if !on {
        return;
    }
    let (tx, mut rx) = mpsc::channel(10_000);
    if SENDER.set(tx).is_err() {
        return;
    }
    tokio::spawn(async move {
        while let Some((tenant, event)) = rx.recv().await {
            match store.apply_identity(tenant, &event, ttl).await {
                // An ended session falls back to the static map at the next refresh.
                Ok((ip, user)) => {
                    if let Ok(mut m) = map.write() {
                        match user {
                            Some(u) => m.insert((tenant, ip), u),
                            None => m.remove(&(tenant, ip)),
                        };
                    }
                }
                Err(err) => tracing::warn!(%err, "saving an identity event failed"),
            }
        }
    });
}

//! Background tasks that keep destination labels current so firewall connections can be named
//! without DPI: refresh the in-memory map, learn from web-filter lines, and (optionally)
//! reverse-resolve the busiest unlabelled public addresses.

use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};

use hickory_resolver::proto::rr::RData;
use hickory_resolver::TokioResolver;
use sfos_core::classify;
use sfos_store::Store;
use tokio::sync::{Mutex, Semaphore};

use crate::pipeline::IpLabels;

/// Keep the imported Wi-Fi IP -> user map current (refreshed every minute).
pub fn spawn_ip_users(store: Store, map: crate::pipeline::IpUsers, identity_ttl: i64) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            // Live identity sessions override the static CSV map.
            let loaded = async {
                let mut rows = store.load_ip_users().await?;
                rows.extend(store.load_identity_users(identity_ttl).await?);
                anyhow::Ok(rows)
            };
            match loaded.await {
                Ok(rows) => {
                    let m = rows.into_iter().map(|(t, ip, u)| ((t, ip), u)).collect();
                    if let Ok(mut guard) = map.write() {
                        *guard = m;
                    }
                }
                Err(err) => tracing::warn!(%err, "loading the IP user map failed"),
            }
        }
    });
}

pub fn spawn(store: Store, labels: IpLabels, ptr_lookup: bool) {
    // Refresh the shared map every minute (also once right away).
    {
        let (store, labels) = (store.clone(), labels.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                match store.load_ip_labels().await {
                    Ok(rows) => {
                        let map = rows.into_iter().map(|(ip, a, c)| (ip, (a, c))).collect();
                        if let Ok(mut guard) = labels.write() {
                            *guard = map;
                        }
                    }
                    Err(err) => tracing::warn!(%err, "loading destination labels failed"),
                }
            }
        });
    }
    // Learn from web-filter lines; prune stale labels hourly.
    {
        let store = store.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(120));
            let mut round = 0u32;
            loop {
                tick.tick().await;
                if let Err(err) = store.learn_ip_labels_from_web(20).await {
                    tracing::warn!(%err, "learning destination labels failed");
                }
                round += 1;
                if round.is_multiple_of(30) {
                    let _ = store.prune_ip_labels(30).await;
                }
            }
        });
    }
    if ptr_lookup {
        tokio::spawn(async move {
            let resolver = match TokioResolver::builder_tokio().and_then(|b| b.build()) {
                Ok(r) => Arc::new(r),
                Err(err) => {
                    tracing::warn!(%err, "no system DNS resolver, destination lookups disabled");
                    return;
                }
            };
            let asn_cache: Arc<Mutex<HashMap<u32, String>>> = Arc::default();
            let gate = Arc::new(Semaphore::new(8));
            let mut tick = tokio::time::interval(Duration::from_secs(180));
            loop {
                tick.tick().await;
                let ips = match store.unlabelled_destinations(30, 60).await {
                    Ok(ips) => ips,
                    Err(err) => {
                        tracing::warn!(%err, "listing unlabelled destinations failed");
                        continue;
                    }
                };
                let mut jobs = Vec::new();
                for ip in ips {
                    let permit = gate.clone().acquire_owned().await;
                    let (store, resolver, cache) =
                        (store.clone(), resolver.clone(), asn_cache.clone());
                    jobs.push(tokio::spawn(async move {
                        let _permit = permit;
                        resolve_and_save(&store, &resolver, &cache, &ip).await;
                    }));
                }
                for job in jobs {
                    let _ = job.await;
                }
            }
        });
    }
}

async fn txt(resolver: &TokioResolver, name: &str) -> Option<String> {
    let answer = tokio::time::timeout(Duration::from_secs(3), resolver.txt_lookup(name))
        .await
        .ok()?
        .ok()?;
    answer.answers().iter().find_map(|r| match &r.data {
        RData::TXT(txt) => Some(
            txt.txt_data
                .iter()
                .map(|d| String::from_utf8_lossy(d).into_owned())
                .collect::<String>(),
        ),
        _ => None,
    })
}

/// Who owns the address's network (Team Cymru DNS service): `(AS number, organisation)`.
async fn asn_owner(
    resolver: &TokioResolver,
    cache: &Mutex<HashMap<u32, String>>,
    ip: &str,
) -> Option<(u32, String)> {
    let origin = txt(resolver, &classify::cymru_origin_name(ip)?).await?;
    let asn = classify::parse_cymru_origin(&origin)?;
    if let Some(org) = cache.lock().await.get(&asn) {
        return Some((asn, org.clone()));
    }
    let org = classify::parse_cymru_asn(&txt(resolver, &format!("AS{asn}.asn.cymru.com")).await?)?;
    cache.lock().await.insert(asn, org.clone());
    Some((asn, org))
}

/// Name an address: reverse DNS when it matches a known service, otherwise the network owner
/// (ASN), otherwise whatever the reverse name says. Misses are stored too and retried daily.
async fn resolve_and_save(
    store: &Store,
    resolver: &TokioResolver,
    cache: &Mutex<HashMap<u32, String>>,
    ip: &str,
) {
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return;
    };
    let ptr = tokio::time::timeout(Duration::from_secs(3), resolver.reverse_lookup(addr))
        .await
        .ok()
        .and_then(|r| r.ok())
        .and_then(|r| {
            r.answers().iter().find_map(|rec| match &rec.data {
                RData::PTR(name) => Some(name.to_string().trim_end_matches('.').to_string()),
                _ => None,
            })
        })
        .filter(|h| !h.is_empty() && h != ip);
    if let Some(h) = ptr.as_deref() {
        if let Some((a, c)) = classify::classify_host(h) {
            save(store, ip, ptr.as_deref(), a, c, "ptr").await;
            return;
        }
    }
    if let Some((asn, org)) = asn_owner(resolver, cache, ip).await {
        let (app, cat) = classify::classify_asn(&org);
        let host = ptr.clone().unwrap_or_else(|| format!("AS{asn} {org}"));
        save(store, ip, Some(&host), &app, &cat, "asn").await;
        return;
    }
    match ptr.as_deref() {
        Some(h) => {
            save(
                store,
                ip,
                Some(h),
                &classify::registrable_domain(h),
                "Unclassified (host)",
                "ptr",
            )
            .await
        }
        None => save(store, ip, None, "Unknown host", "Unclassified", "ptr").await,
    }
}

async fn save(store: &Store, ip: &str, host: Option<&str>, app: &str, cat: &str, source: &str) {
    if let Err(err) = store.save_ip_label(ip, host, app, cat, source).await {
        tracing::warn!(%err, "saving destination label failed");
    }
}

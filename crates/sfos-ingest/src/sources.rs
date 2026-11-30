use std::net::IpAddr;
use std::sync::RwLock;

use ipnet::IpNet;
use uuid::Uuid;

/// Routes an incoming syslog packet to a tenant. Multi-tenant deployments put
/// one collector in front of several firewalls (or relays) and distinguish them
/// by source address; single-tenant deployments use the default tenant.
pub struct SourceMap {
    default_tenant: Uuid,
    entries: Vec<(IpNet, Uuid)>,
    allowed: Vec<IpNet>,
    /// Sources managed in the database (Firewalls page); replaced as a whole on every refresh.
    managed: RwLock<Vec<(IpNet, Uuid)>>,
}

impl SourceMap {
    pub fn new(default_tenant: Uuid, entries: Vec<(IpNet, Uuid)>, allowed: Vec<IpNet>) -> Self {
        Self {
            default_tenant,
            entries,
            allowed,
            managed: RwLock::new(Vec::new()),
        }
    }

    pub fn set_managed(&self, entries: Vec<(IpNet, Uuid)>) {
        if let Ok(mut guard) = self.managed.write() {
            *guard = entries;
        }
    }

    pub fn resolve(&self, ip: IpAddr) -> Option<Uuid> {
        let managed = self.managed.read().ok();
        let managed: &[(IpNet, Uuid)] = managed.as_deref().map_or(&[], Vec::as_slice);
        let best = self
            .entries
            .iter()
            .chain(managed.iter())
            .filter(|(net, _)| net.contains(&ip))
            .max_by_key(|(net, _)| net.prefix_len());
        // A source added on the Firewalls page is allowed even when ALLOWED_SOURCES is set.
        let managed_hit = managed.iter().any(|(net, _)| net.contains(&ip));
        if !self.allowed.is_empty()
            && !managed_hit
            && !self.allowed.iter().any(|net| net.contains(&ip))
        {
            return None;
        }
        Some(best.map(|(_, id)| *id).unwrap_or(self.default_tenant))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_wins_and_allowed_sources_are_enforced() {
        let default = Uuid::new_v4();
        let acme = Uuid::new_v4();
        let beta = Uuid::new_v4();
        let map = SourceMap::new(
            default,
            vec![
                ("10.0.0.0/8".parse().unwrap(), acme),
                ("10.1.0.0/16".parse().unwrap(), beta),
            ],
            vec!["10.0.0.0/8".parse().unwrap()],
        );
        assert_eq!(map.resolve("10.2.3.4".parse().unwrap()), Some(acme));
        assert_eq!(map.resolve("10.1.2.3".parse().unwrap()), Some(beta));
        assert_eq!(map.resolve("192.168.1.1".parse().unwrap()), None);
    }

    #[test]
    fn managed_sources_route_and_are_allowed() {
        let default = Uuid::new_v4();
        let acme = Uuid::new_v4();
        let map = SourceMap::new(default, vec![], vec!["10.0.0.0/8".parse().unwrap()]);
        assert_eq!(map.resolve("172.16.0.9".parse().unwrap()), None);
        map.set_managed(vec![("172.16.0.0/24".parse().unwrap(), acme)]);
        assert_eq!(map.resolve("172.16.0.9".parse().unwrap()), Some(acme));
        assert_eq!(map.resolve("10.9.9.9".parse().unwrap()), Some(default));
        map.set_managed(vec![]);
        assert_eq!(map.resolve("172.16.0.9".parse().unwrap()), None);
    }
}

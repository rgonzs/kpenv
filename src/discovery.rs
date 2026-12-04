//! Ephemeral DNS-SD hints. Discovery never establishes trust or carries vault data.
use crate::{
    mobile::{Endpoint, hex, random_id},
    protocol::validate_hex,
};
use anyhow::{Context, Result};
use mdns_sd::{IfKind, ServiceDaemon, ServiceInfo};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const SERVICE_TYPE: &str = "_kpenv-unlock._tcp.local.";

pub fn target_tag(sid: &str, device: &str) -> String {
    hex(&Sha256::digest(
        format!("kpenv-discovery-v1:{sid}:{device}").as_bytes(),
    ))
}
fn service_info(endpoint: &Endpoint, device: &str, expires: u64, sid: &str) -> Result<ServiceInfo> {
    validate_hex(&endpoint.pc_spki_sha256)?;
    validate_hex(device)?;
    let properties = HashMap::from([
        ("v".to_string(), "1".to_string()),
        ("pc".into(), endpoint.pc_spki_sha256.clone()),
        ("sid".into(), sid.to_string()),
        ("target".into(), target_tag(sid, device)),
        ("expires".into(), expires.to_string()),
    ]);
    let mut info = ServiceInfo::new(
        SERVICE_TYPE,
        &format!("kpenv-{sid}"),
        &format!("kpenv-{sid}.local."),
        endpoint.host,
        endpoint.port,
        properties,
    )?;
    info.set_interfaces(vec![IfKind::Addr(endpoint.host)]);
    Ok(info)
}
/// Owns the thread and service for this single worker request; no persistent agent.
pub struct Advertisement {
    daemon: ServiceDaemon,
    fullname: String,
}
impl Advertisement {
    pub fn announce(endpoint: &Endpoint, device: &str, remaining: Duration) -> Result<Self> {
        let sid = random_id()[..32].to_string();
        let expires = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + remaining.as_secs();
        let info = service_info(endpoint, device, expires, &sid)?;
        let fullname = info.get_fullname().to_string();
        let daemon = ServiceDaemon::new().context("could not initialize LAN discovery")?;
        let guard = Self { daemon, fullname };
        guard.daemon.disable_interface(IfKind::All)?;
        guard.daemon.enable_interface(IfKind::Addr(endpoint.host))?;
        guard.daemon.register(info)?;
        Ok(guard)
    }
}
impl Drop for Advertisement {
    fn drop(&mut self) {
        if let Ok(done) = self.daemon.unregister(&self.fullname) {
            let _ = done.recv_timeout(Duration::from_millis(500));
        }
        if let Ok(done) = self.daemon.shutdown() {
            let _ = done.recv_timeout(Duration::from_millis(500));
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_contains_only_connection_hints_and_scoped_target() {
        let endpoint = Endpoint {
            protocol: "kpenv-unlock".into(),
            version: 1,
            host: "192.168.1.20".parse().unwrap(),
            port: 49152,
            pc_spki_sha256: "a".repeat(64),
        };
        let info = service_info(&endpoint, &"c".repeat(64), 2000000000, &"b".repeat(32)).unwrap();
        let keys: Vec<_> = info.get_properties().iter().map(|p| p.key()).collect();
        assert_eq!(keys.len(), 5);
        assert!(
            ["v", "pc", "sid", "target", "expires"]
                .iter()
                .all(|key| keys.contains(key))
        );
        assert_eq!(info.get_port(), 49152);
        assert_ne!(
            target_tag(&"b".repeat(32), &"c".repeat(64)),
            target_tag(&"d".repeat(32), &"c".repeat(64))
        );
    }
    #[test]
    fn target_tag_matches_android_fixture() {
        assert_eq!(
            target_tag(&"b".repeat(32), &"c".repeat(64)),
            include_str!("../docs/protocol/discovery-target.txt").trim()
        );
    }
}

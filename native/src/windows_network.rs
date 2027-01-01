//! Read-only Windows network inspection + platform-independent topology checks.
//! Raw IPs/routes never appear in exported diagnostics. No setters or process
//! termination APIs are present here. Sources: Microsoft MIB_IF_ROW2,
//! GetAdaptersAddresses, GetIpForwardTable2, GetIpInterfaceTable documentation.
use crate::{Error, Result};
use ipnet::IpNet;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::OnceLock,
};
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub prefix: u8,
    pub preferred: bool,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Family {
    pub version: u8,
    pub connected: bool,
    pub forwarding: bool,
    pub weak_send: bool,
    pub weak_receive: bool,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Adapter {
    pub luid: u64,
    pub index: u32,
    pub guid: String,
    pub name: String,
    pub description: String,
    pub hardware: bool,
    pub up: bool,
    pub loopback: bool,
    pub addresses: Vec<Address>,
    pub dns: Vec<IpAddr>,
    pub families: Vec<Family>,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Route {
    pub luid: u64,
    pub prefix: IpNet,
    pub next_hop: IpAddr,
    pub metric: u32,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    pub started: Option<u64>,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub admin: bool,
    pub proxy: bool,
    pub adapters: Vec<Adapter>,
    pub routes: Vec<Route>,
    pub processes: Vec<Process>,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Admin,
    SystemProxy,
    DefaultRoute,
    SplitRoute,
    Forwarding,
    WeakHost,
    UnknownIdentity,
    PublicRoute,
    AdapterDns,
    AdapterUnknown,
    LocalDns,
    OtherVpn,
    Ipv6Egress,
}
#[derive(Clone, Serialize)]
pub struct Conflict {
    pub reason: Reason,
    pub adapter_index: Option<u32>,
    pub name: Option<String>,
    pub pid: Option<u32>,
}
#[derive(Clone, Serialize)]
pub struct Readiness {
    pub admin: bool,
    pub proxy_clear: bool,
    pub network: bool,
    pub ipv4_only: bool,
    pub physical_index: Option<u32>,
    pub blockers: Vec<Conflict>,
    pub warnings: Vec<Conflict>,
    pub ignored_local_count: usize,
}
impl Readiness {
    pub fn ready(&self) -> bool {
        self.blockers.is_empty() && self.warnings.is_empty()
    }
    pub fn may_confirm(&self) -> bool {
        self.blockers.is_empty() && !self.warnings.is_empty()
    }
    pub fn report(&self) -> serde_json::Value {
        use serde_json::json;
        let mut counts = BTreeMap::<String, usize>::new();
        for c in self.blockers.iter().chain(&self.warnings) {
            let key = serde_json::to_value(c.reason)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string();
            *counts.entry(key).or_default() += 1
        }
        json!({"admin":self.admin,"proxy_clear":self.proxy_clear,"network":self.network,"ipv4_only":self.ipv4_only,"blockers":self.blockers.len(),"warnings":self.warnings.len(),"ignored_local_count":self.ignored_local_count,"categories":counts})
    }
}
fn version(ip: IpAddr) -> u8 {
    if ip.is_ipv4() {
        4
    } else {
        6
    }
}
fn subnet(n: IpNet, p: IpNet) -> bool {
    n.addr().is_ipv4() == p.addr().is_ipv4()
        && n.prefix_len() >= p.prefix_len()
        && p.contains(&n.network())
}
fn local_net(n: IpNet) -> bool {
    static LOCAL: OnceLock<Vec<IpNet>> = OnceLock::new();
    LOCAL
        .get_or_init(|| {
            [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "127.0.0.0/8",
                "224.0.0.0/4",
                "255.255.255.255/32",
                "fc00::/7",
                "fe80::/10",
                "ff00::/8",
                "::1/128",
            ]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect()
        })
        .iter()
        .any(|p| subnet(n, *p))
}
fn address_net(a: &Address) -> Option<IpNet> {
    IpNet::new(a.ip, a.prefix).ok().map(|n| n.trunc())
}
fn ip_local(ip: IpAddr) -> bool {
    IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 })
        .ok()
        .is_some_and(local_net)
}
fn capture(n: IpNet) -> bool {
    ["198.18.0.0/30", "fdfe:dcba:9876::/126"]
        .iter()
        .map(|s| s.parse::<IpNet>().unwrap())
        .any(|p| subnet(n, p) || subnet(p, n))
}
fn driver(a: &Adapter) -> Option<&'static str> {
    static VB: OnceLock<regex::Regex> = OnceLock::new();
    static HV: OnceLock<regex::Regex> = OnceLock::new();
    if VB
        .get_or_init(|| {
            regex::Regex::new(r"(?i)^VirtualBox Host-Only (Ethernet|Network) Adapter( #\d+)?$")
                .unwrap()
        })
        .is_match(&a.description)
    {
        Some("vbox")
    } else if HV
        .get_or_init(|| {
            regex::Regex::new(r"(?i)^Hyper-V Virtual Ethernet Adapter( #\d+)?$").unwrap()
        })
        .is_match(&a.description)
        && a.name.to_ascii_lowercase().starts_with("vethernet (")
        && a.name.ends_with(')')
    {
        Some("hyperv")
    } else {
        None
    }
}
fn defaults(r: &Route) -> bool {
    r.prefix.prefix_len() == 0
}
fn split(r: &Route) -> bool {
    r.prefix.prefix_len() == 1
}
fn identity(s: &Snapshot, a: &Adapter) -> bool {
    a.luid > 0
        && a.index > 0
        && uuid::Uuid::parse_str(a.guid.trim_matches(['{', '}'])).is_ok()
        && s.adapters
            .iter()
            .filter(|x| {
                x.luid == a.luid || x.index == a.index || x.guid.eq_ignore_ascii_case(&a.guid)
            })
            .count()
            == 1
}
fn local_adapter(s: &Snapshot, a: &Adapter) -> std::result::Result<bool, Reason> {
    if a.hardware || !identity(s, a) {
        return Err(Reason::UnknownIdentity);
    }
    if a.families.iter().any(|f| f.forwarding || f.weak_send) {
        return Err(Reason::Forwarding);
    }
    let routes: Vec<_> = s.routes.iter().filter(|r| r.luid == a.luid).collect();
    let kind = driver(a);
    if kind.is_none() && routes.is_empty() && a.addresses.is_empty() && a.dns.is_empty() {
        return Ok(false);
    }
    if a.families
        .iter()
        .map(|f| f.version)
        .collect::<BTreeSet<_>>()
        .len()
        != a.families.len()
        || !a.families.iter().any(|f| f.version == 4)
    {
        return Err(Reason::UnknownIdentity);
    }
    if routes.is_empty()
        || routes.iter().any(|r| {
            !local_net(r.prefix)
                || !r.next_hop.is_unspecified()
                || version(r.next_hop) != version(r.prefix.addr())
                || capture(r.prefix)
        })
    {
        return Err(Reason::PublicRoute);
    }
    if a.addresses.is_empty()
        || a.addresses
            .iter()
            .any(|a| !ip_local(a.ip) || address_net(a).is_none_or(|n| capture(n)))
    {
        return Err(Reason::AdapterUnknown);
    }
    let connected: Vec<_> = a
        .addresses
        .iter()
        .filter(|v| v.preferred)
        .filter_map(address_net)
        .collect();
    if kind != Some("vbox") {
        if !connected.iter().any(|n| n.addr().is_ipv4()) || connected.iter().any(|n| !local_net(*n))
        {
            return Err(Reason::AdapterUnknown);
        }
        let extras = [
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
            "fe80::/10",
            "ff00::/8",
        ]
        .map(|s| s.parse::<IpNet>().unwrap());
        if routes.iter().any(|r| {
            !connected
                .iter()
                .chain(extras.iter())
                .any(|n| subnet(r.prefix, *n))
        }) {
            return Err(Reason::PublicRoute);
        }
        if a.addresses.iter().any(|addr| {
            !a.families
                .iter()
                .any(|f| f.version == version(addr.ip) && f.connected)
        }) {
            return Err(Reason::AdapterUnknown);
        }
    }
    let legacy: BTreeSet<IpAddr> = ["fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"]
        .map(|s| s.parse().unwrap())
        .into_iter()
        .collect();
    let v6: BTreeSet<_> = a.dns.iter().copied().filter(IpAddr::is_ipv6).collect();
    let legacy_only = v6 == legacy
        && !legacy
            .iter()
            .any(|ip| routes.iter().any(|r| r.prefix.contains(ip)));
    let mut dns = false;
    for ip in &a.dns {
        if legacy_only && legacy.contains(ip) {
            continue;
        }
        if kind != Some("hyperv")
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_loopback()
            || !a
                .families
                .iter()
                .any(|f| f.version == version(*ip) && f.connected)
            || !connected.iter().any(|n| n.contains(ip))
            || !routes.iter().any(|r| r.prefix.contains(ip))
        {
            return Err(Reason::AdapterDns);
        }
        dns = true;
    }
    Ok(dns)
}
fn conflict(reason: Reason, a: Option<&Adapter>, p: Option<&Process>) -> Conflict {
    Conflict {
        reason,
        adapter_index: a.map(|v| v.index),
        name: a
            .map(|v| v.name.clone())
            .or_else(|| p.map(|v| v.name.clone())),
        pid: p.map(|v| v.pid),
    }
}
pub fn assess(s: &Snapshot) -> Readiness {
    let mut out = Readiness {
        admin: s.admin,
        proxy_clear: !s.proxy,
        network: false,
        ipv4_only: false,
        physical_index: None,
        blockers: vec![],
        warnings: vec![],
        ignored_local_count: 0,
    };
    if !s.admin {
        out.blockers.push(conflict(Reason::Admin, None, None))
    }
    if s.proxy {
        out.blockers.push(conflict(Reason::SystemProxy, None, None))
    }
    let v4: BTreeSet<_> = s
        .routes
        .iter()
        .filter(|r| defaults(r) && r.prefix.addr().is_ipv4())
        .map(|r| r.luid)
        .collect();
    let all: BTreeSet<_> = s
        .routes
        .iter()
        .filter(|r| defaults(r))
        .map(|r| r.luid)
        .collect();
    let physical = if v4.len() == 1 && v4 == all {
        s.adapters.iter().find(|a| {
            a.up && a.hardware
                && !a.loopback
                && driver(a).is_none()
                && v4.contains(&a.luid)
                && identity(s, a)
        })
    } else {
        None
    };
    if let Some(a) = physical {
        out.network = true;
        out.physical_index = Some(a.index);
        if !a.families.iter().any(|f| f.version == 4 && f.connected)
            || !a.addresses.iter().any(|r| r.preferred && r.ip.is_ipv4())
        {
            out.blockers
                .push(conflict(Reason::UnknownIdentity, Some(a), None))
        }
        if a.families.iter().any(|f| f.weak_send || f.weak_receive) {
            out.blockers.push(conflict(Reason::WeakHost, Some(a), None))
        }
    } else {
        out.blockers
            .push(conflict(Reason::DefaultRoute, None, None))
    }
    let mut local = BTreeSet::new();
    for a in &s.adapters {
        if !a.up || a.loopback {
            continue;
        }
        if !identity(s, a) {
            out.blockers
                .push(conflict(Reason::UnknownIdentity, Some(a), None));
            continue;
        }
        if a.families.iter().any(|f| f.connected && f.forwarding) {
            out.blockers
                .push(conflict(Reason::Forwarding, Some(a), None))
        }
        if a.hardware && driver(a).is_none() {
            continue;
        }
        match local_adapter(s, a) {
            Ok(false) => {
                local.insert(a.luid);
                out.ignored_local_count += 1
            }
            Ok(true) => {
                local.insert(a.luid);
                out.warnings.push(conflict(Reason::LocalDns, Some(a), None))
            }
            Err(e) => out.blockers.push(conflict(e, Some(a), None)),
        }
    }
    for r in &s.routes {
        if split(r) {
            out.blockers.push(conflict(
                Reason::SplitRoute,
                s.adapters.iter().find(|a| a.luid == r.luid),
                None,
            ))
        }
        if !s.adapters.iter().any(|a| a.luid == r.luid) {
            out.blockers
                .push(conflict(Reason::UnknownIdentity, None, None))
        }
    }
    let dual = s
        .routes
        .iter()
        .any(|r| defaults(r) && r.prefix.addr().is_ipv6());
    let local6 = |n: IpNet, luid: u64| {
        ["::1/128", "::/128", "fe80::/10", "ff00::/8"]
            .iter()
            .map(|p| p.parse::<IpNet>().unwrap())
            .any(|p| subnet(n, p))
            || local.contains(&luid) && subnet(n, "fc00::/7".parse().unwrap())
    };
    if !dual {
        let safe = s
            .routes
            .iter()
            .filter(|r| r.prefix.addr().is_ipv6())
            .all(|r| r.next_hop.is_unspecified() && local6(r.prefix, r.luid))
            && s.adapters.iter().all(|a| {
                a.addresses.iter().filter(|a| a.ip.is_ipv6()).all(|addr| {
                    IpNet::new(addr.ip, 128)
                        .ok()
                        .is_some_and(|n| local6(n, a.luid))
                })
            });
        out.ipv4_only = safe;
        if !safe {
            out.blockers.push(conflict(Reason::Ipv6Egress, None, None))
        }
    } else if physical.is_some_and(|a| {
        !a.families.iter().any(|f| f.version == 6 && f.connected)
            || !a.addresses.iter().any(|a| a.ip.is_ipv6() && a.preferred)
    }) {
        out.blockers
            .push(conflict(Reason::Ipv6Egress, physical, None))
    }
    for p in &s.processes {
        out.warnings.push(conflict(Reason::OtherVpn, None, Some(p)))
    }
    out
}
#[cfg(not(windows))]
pub fn read_snapshot(_owned: &[u32]) -> Result<Snapshot> {
    Err(Error::Platform)
}
#[cfg(windows)]
mod native;
#[cfg(windows)]
pub use native::read_snapshot;
#[cfg(test)]
mod tests {
    use super::*;
    fn a(luid: u64, hardware: bool, name: &str, descr: &str, ip: &str, dns: &[&str]) -> Adapter {
        Adapter {
            luid,
            index: luid as u32,
            guid: format!("00000000-0000-4000-8000-{luid:012}"),
            name: name.into(),
            description: descr.into(),
            hardware,
            up: true,
            loopback: false,
            addresses: vec![Address {
                ip: ip.parse().unwrap(),
                prefix: 24,
                preferred: true,
            }],
            dns: dns.iter().map(|s| s.parse().unwrap()).collect(),
            families: vec![Family {
                version: 4,
                connected: true,
                forwarding: false,
                weak_send: false,
                weak_receive: false,
            }],
        }
    }
    fn route(luid: u64, prefix: &str, hop: &str) -> Route {
        Route {
            luid,
            prefix: prefix.parse().unwrap(),
            next_hop: hop.parse().unwrap(),
            metric: 25,
        }
    }
    fn base() -> Snapshot {
        Snapshot {
            admin: true,
            proxy: false,
            adapters: vec![a(
                1,
                true,
                "Ethernet",
                "Real adapter",
                "192.168.1.10",
                &["192.168.1.1"],
            )],
            routes: vec![
                route(1, "0.0.0.0/0", "192.168.1.1"),
                route(1, "192.168.1.0/24", "0.0.0.0"),
            ],
            processes: vec![],
        }
    }
    #[test]
    fn ipv4_without_ipv6_is_fine() {
        let s = base();
        let r = assess(&s);
        assert!(r.ready());
        assert!(r.ipv4_only);
        assert!(!r.report().to_string().contains("192.168"));
    }
    #[test]
    fn vbox_and_hyperv_local_only() {
        let mut s = base();
        s.adapters.push(a(
            2,
            false,
            "Ethernet 3",
            "VirtualBox Host-Only Ethernet Adapter",
            "192.168.55.1",
            &[],
        ));
        s.routes.push(route(2, "192.168.55.0/24", "0.0.0.0"));
        assert!(assess(&s).ready());
        assert_eq!(assess(&s).ignored_local_count, 1);
        s.adapters.push(a(
            3,
            false,
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter",
            "172.24.0.1",
            &["172.24.0.2"],
        ));
        s.routes.push(route(3, "172.24.0.0/24", "0.0.0.0"));
        let r = assess(&s);
        assert!(r.may_confirm());
        assert_eq!(r.warnings[0].reason, Reason::LocalDns);
        s.routes.push(route(3, "0.0.0.0/1", "172.24.0.2"));
        assert!(!assess(&s).may_confirm());
    }
    #[test]
    fn no_identity_based_exemptions() {
        let mut s = base();
        s.adapters.push(a(
            2,
            false,
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter",
            "172.24.0.1",
            &["8.8.8.8"],
        ));
        s.routes.push(route(2, "172.24.0.0/24", "0.0.0.0"));
        assert!(assess(&s)
            .blockers
            .iter()
            .any(|c| c.reason == Reason::AdapterDns));
        s.adapters[1].dns.clear();
        s.routes.push(route(2, "10.0.0.0/8", "0.0.0.0"));
        assert!(assess(&s)
            .blockers
            .iter()
            .any(|c| c.reason == Reason::PublicRoute));
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Ready,
    AdapterMissing,
    Identity,
    Ipv4Capture,
    Ipv6Capture,
    Dns,
    ForeignConflict,
    NewWarning,
    PhysicalChanged,
    Forwarding,
    NotRestored,
}
fn route_identity(s: &Snapshot, luid: u64) -> BTreeSet<(IpNet, IpAddr, u32)> {
    s.routes
        .iter()
        .filter(|r| r.luid == luid)
        .map(|r| (r.prefix, r.next_hop, r.metric))
        .collect()
}
fn default_identity(s: &Snapshot) -> BTreeSet<(u64, IpNet, IpAddr, u32)> {
    s.routes
        .iter()
        .filter(|r| defaults(r))
        .map(|r| (r.luid, r.prefix, r.next_hop, r.metric))
        .collect()
}
fn process_identity(s: &Snapshot) -> BTreeSet<(u32, String, Option<u64>)> {
    s.processes
        .iter()
        .map(|p| (p.pid, p.name.clone(), p.started))
        .collect()
}
fn warning_identity(
    r: &Readiness,
) -> BTreeSet<(ReasonKey, Option<u32>, Option<String>, Option<u32>)> {
    r.warnings
        .iter()
        .map(|w| {
            (
                ReasonKey(w.reason as u8),
                w.adapter_index,
                w.name.clone(),
                w.pid,
            )
        })
        .collect()
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ReasonKey(u8);
fn physical_unchanged(before: &Snapshot, after: &Snapshot) -> bool {
    let rb = assess(before);
    let ra = assess(after);
    let Some(b) = before
        .adapters
        .iter()
        .find(|a| Some(a.index) == rb.physical_index)
    else {
        return false;
    };
    let Some(a) = after
        .adapters
        .iter()
        .find(|a| Some(a.index) == ra.physical_index)
    else {
        return false;
    };
    b == a
        && route_identity(before, b.luid) == route_identity(after, a.luid)
        && default_identity(before) == default_identity(after)
}
pub fn observed_tun(
    before: &Snapshot,
    after: &Snapshot,
    device: &str,
    allow_new_local_dns: bool,
) -> Observation {
    let matches: Vec<_> = after
        .adapters
        .iter()
        .filter(|a| a.name == device && a.up)
        .collect();
    if matches.len() != 1 {
        return Observation::AdapterMissing;
    }
    let own = matches[0];
    if own.hardware
        || own.loopback
        || !identity(after, own)
        || before.adapters.iter().any(|a| {
            a.name == device || a.luid == own.luid || a.guid == own.guid || a.index == own.index
        })
    {
        return Observation::Identity;
    }
    let v4addr: IpAddr = "198.18.0.1".parse().unwrap();
    let v6addr: IpAddr = "fdfe:dcba:9876::1".parse().unwrap();
    if !own
        .addresses
        .iter()
        .any(|a| a.ip == v4addr && a.prefix == 30)
    {
        return Observation::Identity;
    }
    let routes: BTreeSet<_> = after
        .routes
        .iter()
        .filter(|r| r.luid == own.luid)
        .map(|r| r.prefix)
        .collect();
    if !["0.0.0.0/1", "128.0.0.0/1"]
        .iter()
        .all(|n| routes.contains(&n.parse().unwrap()))
    {
        return Observation::Ipv4Capture;
    }
    let v6required = before
        .routes
        .iter()
        .any(|r| r.prefix.addr().is_ipv6() && defaults(r));
    let v6 = ["::/1", "8000::/1"]
        .iter()
        .all(|n| routes.contains(&n.parse().unwrap()));
    if v6required
        && (!v6
            || !own
                .addresses
                .iter()
                .any(|a| a.ip == v6addr && a.prefix == 126))
    {
        return Observation::Ipv6Capture;
    }
    let v4dns: IpAddr = "198.18.0.2".parse().unwrap();
    let v6dns: IpAddr = "fdfe:dcba:9876::2".parse().unwrap();
    if !own.dns.contains(&v4dns) || v6required && !own.dns.contains(&v6dns) {
        return Observation::Dns;
    }
    if !own.families.iter().any(|f| f.version == 4 && f.connected)
        || own.families.iter().any(|f| f.version == 6 && f.forwarding)
        || (v6 || own.dns.contains(&v6dns))
            && !own.families.iter().any(|f| f.version == 6 && f.connected)
    {
        return Observation::Forwarding;
    }
    let mut outside = after.clone();
    outside.adapters.retain(|a| a.luid != own.luid);
    outside.routes.retain(|r| r.luid != own.luid);
    let pre = assess(before);
    let post = assess(&outside);
    if !post.blockers.is_empty() {
        return Observation::ForeignConflict;
    }
    if !physical_unchanged(before, &outside) {
        return Observation::PhysicalChanged;
    }
    if !process_identity(&outside).is_subset(&process_identity(before)) {
        return Observation::NewWarning;
    }
    let old = warning_identity(&pre);
    let new = warning_identity(&post);
    if !new.is_subset(&old)
        && (!allow_new_local_dns
            || post.warnings.iter().any(|w| {
                !old.contains(&(
                    ReasonKey(w.reason as u8),
                    w.adapter_index,
                    w.name.clone(),
                    w.pid,
                )) && w.reason != Reason::LocalDns
            }))
    {
        return Observation::NewWarning;
    }
    Observation::Ready
}
pub fn observed_restored(before: &Snapshot, after: &Snapshot, device: &str) -> Observation {
    if after.adapters.iter().any(|a| a.name == device && a.up)
        || after.routes.iter().any(|r| {
            split(r)
                || ["198.18.0.0/30", "fdfe:dcba:9876::/126"]
                    .iter()
                    .map(|s| s.parse::<IpNet>().unwrap())
                    .any(|p| subnet(r.prefix, p))
        })
        || after.adapters.iter().any(|a| {
            a.dns
                .iter()
                .any(|ip| ip.to_string() == "198.18.0.2" || ip.to_string() == "fdfe:dcba:9876::2")
        })
    {
        return Observation::NotRestored;
    }
    let r = assess(after);
    if !r.blockers.is_empty() || !physical_unchanged(before, after) {
        return Observation::NotRestored;
    }
    Observation::Ready
}
#[cfg(test)]
mod observation_tests {
    use super::*;
    fn a(luid: u64, hardware: bool, name: &str, ip: &str, prefix: u8, dns: &[&str]) -> Adapter {
        Adapter {
            luid,
            index: luid as u32,
            guid: format!("00000000-0000-4000-8000-{luid:012}"),
            name: name.into(),
            description: name.into(),
            hardware,
            up: true,
            loopback: false,
            addresses: vec![Address {
                ip: ip.parse().unwrap(),
                prefix,
                preferred: true,
            }],
            dns: dns.iter().map(|s| s.parse().unwrap()).collect(),
            families: vec![Family {
                version: 4,
                connected: true,
                forwarding: false,
                weak_send: false,
                weak_receive: false,
            }],
        }
    }
    fn r(luid: u64, prefix: &str, hop: &str) -> Route {
        Route {
            luid,
            prefix: prefix.parse().unwrap(),
            next_hop: hop.parse().unwrap(),
            metric: 25,
        }
    }
    #[test]
    fn capture_requires_real_new_adapter_and_dns() {
        let before = Snapshot {
            admin: true,
            proxy: false,
            adapters: vec![a(1, true, "Ethernet", "192.168.1.10", 24, &["192.168.1.1"])],
            routes: vec![
                r(1, "0.0.0.0/0", "192.168.1.1"),
                r(1, "192.168.1.0/24", "0.0.0.0"),
            ],
            processes: vec![],
        };
        let mut after = before.clone();
        let mut own = a(
            2,
            false,
            "SmartRoute-12345678",
            "198.18.0.1",
            30,
            &["198.18.0.2"],
        );
        own.families[0].forwarding = true;
        after.adapters.push(own);
        after.routes.extend([
            r(2, "0.0.0.0/1", "198.18.0.2"),
            r(2, "128.0.0.0/1", "198.18.0.2"),
            r(2, "198.18.0.0/30", "0.0.0.0"),
        ]);
        assert_eq!(
            observed_tun(&before, &after, "SmartRoute-12345678", false),
            Observation::Ready
        );
        after.adapters[1].dns.clear();
        assert_eq!(
            observed_tun(&before, &after, "SmartRoute-12345678", false),
            Observation::Dns
        );
        assert_eq!(
            observed_restored(&before, &after, "SmartRoute-12345678"),
            Observation::NotRestored
        );
        assert_eq!(
            observed_restored(&before, &before, "SmartRoute-12345678"),
            Observation::Ready
        );
    }
}

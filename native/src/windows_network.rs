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
#[derive(Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize, Debug)]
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

#[derive(Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Ready,
    AdapterMissing,
    Identity,
    IdentityPreviousAlias,
    IdentityPreviousLuid,
    IdentityPreviousGuid,
    IdentityPreviousIndex,
    IdentityAddress,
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
// A process name/PID is not evidence that it has installed a route, DNS
// server or proxy. Keep process warnings in readiness, but never tear down
// a verified capture solely because a VPN application's GUI started.
fn new_network_warning(before: &Readiness, after: &Readiness, allow_new_local_dns: bool) -> bool {
    after.warnings.iter().any(|w| {
        w.reason != Reason::OtherVpn
            && !(allow_new_local_dns && w.reason == Reason::LocalDns)
            && !before.warnings.iter().any(|b| {
                b.reason == w.reason
                    && b.adapter_index == w.adapter_index
                    && b.name == w.name
                    && b.pid == w.pid
            })
    })
}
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
// Drivers and VPN GUIs can add a dormant interface in the middle of
// activation. Ignore only interfaces that have no routes/DNS and are down,
// or active virtual interfaces with independently verified host-only evidence.
// Never ignore an interface merely because of its display name.
fn noncritical_adapters(s: &Snapshot) -> BTreeSet<u64> {
    s.adapters
        .iter()
        .filter(|a| {
            identity(s, a)
                && ((!a.up
                    && a.dns.is_empty()
                    && !s.routes.iter().any(|r| r.luid == a.luid)
                    && !a.families.iter().any(|f| f.connected || f.forwarding || f.weak_send || f.weak_receive))
                    || (a.up && !a.loopback && !a.hardware && local_adapter(s, a).is_ok()))
        })
        .map(|a| a.luid)
        .collect()
}
fn stable_nonlocal_topology(before: &Snapshot, after: &Snapshot) -> bool {
    let a = noncritical_adapters(before);
    let b = noncritical_adapters(after);
    let before_adapters: BTreeMap<_, _> = before.adapters.iter()
        .filter(|x| !a.contains(&x.luid)).map(|x| (x.luid, x)).collect();
    let after_adapters: BTreeMap<_, _> = after.adapters.iter()
        .filter(|x| !b.contains(&x.luid)).map(|x| (x.luid, x)).collect();
    let before_routes: BTreeSet<_> = before.routes.iter().filter(|x| !a.contains(&x.luid))
        .map(|r| (r.luid, r.prefix, r.next_hop, r.metric)).collect();
    let after_routes: BTreeSet<_> = after.routes.iter().filter(|x| !b.contains(&x.luid))
        .map(|r| (r.luid, r.prefix, r.next_hop, r.metric)).collect();
    before_adapters == after_adapters && before_routes == after_routes
}
/// Revalidate the exact network assumptions of an already reviewed plan.
/// A changing process list (or inert local adapter) isn't a changed route.
pub(crate) fn activation_current(before: &Snapshot, after: &Snapshot, allow_new_local_dns: bool) -> bool {
    let pre = assess(before);
    let post = assess(after);
    pre.blockers.is_empty()
        && post.blockers.is_empty()
        && before.admin == after.admin
        && before.proxy == after.proxy
        && physical_unchanged(before, after)
        && stable_nonlocal_topology(before, after)
        && !new_network_warning(&pre, &post, allow_new_local_dns)
}
// Microsoft documents NET_IFINDEX as nonpersistent, but NET_LUID is the
// persistent identification for an interface:
// https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_if_row2
// https://learn.microsoft.com/en-us/windows-hardware/drivers/network/mapping-a-net-luid-value-to-an-interface-index
// Reusing only an index is safe if a previous inert virtual adapter demonstrably
// disappeared; never omit a preexisting live adapter or one with matching LUID/GUID.
fn recycled_index_safe(before: &Snapshot, after: &Snapshot, previous: &Adapter) -> bool {
    !previous.up
        && !previous.hardware
        && !previous.loopback
        && identity(before, previous)
        && previous.dns.is_empty()
        && !previous.families.iter().any(|f| f.connected || f.forwarding || f.weak_send || f.weak_receive)
        && !before.routes.iter().any(|r| r.luid == previous.luid)
        && !after.adapters.iter().any(|a| {
            a.luid == previous.luid
                || a.guid.eq_ignore_ascii_case(&previous.guid)
                || a.name.eq_ignore_ascii_case(&previous.name)
        })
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
        .filter(|a| a.name.eq_ignore_ascii_case(device))
        .collect();
    if matches.is_empty() || matches.len() == 1 && !matches[0].up {
        return Observation::AdapterMissing;
    }
    if matches.len() != 1 {
        return Observation::Identity;
    }
    let own = matches[0];
    if own.name != device || own.hardware || own.loopback || !identity(after, own) {
        return Observation::Identity;
    }
    if before.adapters.iter().any(|a| a.name.eq_ignore_ascii_case(device)) {
        return Observation::IdentityPreviousAlias;
    }
    if before.adapters.iter().any(|a| a.luid == own.luid) {
        return Observation::IdentityPreviousLuid;
    }
    if before.adapters.iter().any(|a| a.guid.eq_ignore_ascii_case(&own.guid)) {
        return Observation::IdentityPreviousGuid;
    }
    if before.adapters.iter().any(|a| {
        a.index == own.index && !recycled_index_safe(before, after, a)
    }) {
        return Observation::IdentityPreviousIndex;
    }
    let v4addr: IpAddr = "198.18.0.1".parse().unwrap();
    let v6addr: IpAddr = "fdfe:dcba:9876::1".parse().unwrap();
    if !own
        .addresses
        .iter()
        .any(|a| a.ip == v4addr && a.prefix == 30)
    {
        return Observation::IdentityAddress;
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
    if new_network_warning(&pre, &post, allow_new_local_dns) {
        return Observation::NewWarning;
    }
    Observation::Ready
}
/// Report the outside network only after exact own capture is independently
/// confirmed. Own TUN's DNS/split routes/IPv4 forwarding are not foreign blockers.
pub fn active_readiness(before: &Snapshot, after: &Snapshot, device: &str, allow_new_local_dns: bool) -> Result<Readiness> {
    if observed_tun(before, after, device, allow_new_local_dns) != Observation::Ready {
        return Err(Error::Conflict);
    }
    let own = after.adapters.iter().find(|a| a.name == device && a.up).ok_or(Error::Conflict)?;
    let mut outside = after.clone();
    outside.adapters.retain(|a| a.luid != own.luid);
    outside.routes.retain(|r| r.luid != own.luid);
    Ok(assess(&outside))
}
/// Old recovery markers may survive a real conflict or transient Windows
/// topology change during stop. Permit removing one only after a new verified
/// snapshot proves that the previous SmartRoute capture is absent.
pub(crate) fn marker_recovery_safe(s: &Snapshot, device: &str) -> bool {
    let own: Vec<_> = s.adapters.iter().filter(|a| a.name.eq_ignore_ascii_case(device)).collect();
    if own.len() > 1 || own.iter().any(|a| a.up || !identity(s, a) || !a.dns.is_empty()
        || s.routes.iter().any(|r| r.luid == a.luid)) {
        return false;
    }
    let r = assess(s);
    !r.blockers.iter().any(|c| c.reason != Reason::Admin)
        && !s.routes.iter().any(|r| split(r)
            || ["198.18.0.0/30", "fdfe:dcba:9876::/126"].iter()
                .map(|n| n.parse::<IpNet>().unwrap()).any(|n| subnet(r.prefix, n)))
        && !s.adapters.iter().any(|a| a.dns.iter().any(|ip| {
            matches!(ip.to_string().as_str(), "198.18.0.2" | "fdfe:dcba:9876::2")
        }))
}
pub fn observed_restored(before: &Snapshot, after: &Snapshot, device: &str) -> Observation {
    if !marker_recovery_safe(after, device) {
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
    fn fixture() -> (Snapshot, Snapshot, &'static str) {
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
        (before, after, "SmartRoute-12345678")
    }
    #[test]
    fn capture_requires_real_new_adapter_and_dns() {
        let (before, mut after, device) = fixture();
        assert_eq!(observed_tun(&before, &after, device, false), Observation::Ready);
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
    fn clash(pid: u32) -> Process {
        Process { pid, name: "clash-verge".into(), started: Some(u64::from(pid)) }
    }
    #[test]
    fn opening_or_restarting_vpn_gui_does_not_interrupt_owned_capture() {
        let (before, mut after, device) = fixture();
        after.processes.push(clash(200));
        assert_eq!(observed_tun(&before, &after, device, false), Observation::Ready);
        let readiness = active_readiness(&before, &after, device, false).unwrap();
        assert!(readiness.blockers.is_empty());
        assert_eq!(readiness.warnings.len(), 1);
        assert_eq!(readiness.warnings[0].reason, Reason::OtherVpn);
        assert_eq!(readiness.warnings[0].pid, Some(200));
        after.processes[0] = clash(201);
        assert_eq!(observed_tun(&before, &after, device, false), Observation::Ready);
        after.processes.clear();
        assert_eq!(observed_tun(&before, &after, device, false), Observation::Ready);
    }
    #[test]
    fn dormant_adapter_and_process_churn_do_not_stale_safe_plan() {
        let (before, _, device) = fixture();
        let mut after = before.clone();
        after.processes.push(clash(200));
        assert!(assess(&after).may_confirm());
        assert!(activation_current(&before, &after, false));
        let mut dormant = a(3, false, "Clash Wintun", "10.0.0.1", 24, &[]);
        dormant.up = false;
        dormant.addresses.clear();
        dormant.families[0].connected = false;
        after.adapters.push(dormant);
        assert!(activation_current(&before, &after, false));
        after.processes.clear();
        assert!(activation_current(&before, &after, false));
        assert_eq!(observed_restored(&before, &after, device), Observation::Ready);
        assert!(marker_recovery_safe(&after, device));
    }
    #[test]
    fn competing_network_and_own_residue_still_block() {
        let (before, after, device) = fixture();
        let mut proxy = after.clone();
        proxy.processes.push(clash(200));
        proxy.proxy = true;
        assert_eq!(observed_tun(&before, &proxy, device, false), Observation::ForeignConflict);
        assert!(active_readiness(&before, &proxy, device, false).is_err());
        let mut route = after.clone();
        route.processes.push(clash(200));
        route.routes.push(r(1, "0.0.0.0/1", "192.168.1.1"));
        assert_eq!(observed_tun(&before, &route, device, false), Observation::ForeignConflict);
        let mut forwarded = after.clone();
        forwarded.adapters[0].families[0].forwarding = true;
        assert_eq!(observed_tun(&before, &forwarded, device, false), Observation::ForeignConflict);
        let mut external_dns = after.clone();
        external_dns.adapters.push(a(3, false, "Clash Tun", "10.0.0.1", 24, &["8.8.8.8"]));
        external_dns.routes.push(r(3, "10.0.0.0/24", "0.0.0.0"));
        assert_eq!(observed_tun(&before, &external_dns, device, false), Observation::ForeignConflict);
        assert!(!marker_recovery_safe(&after, device));
        let mut residue = before.clone();
        let mut dormant = after.adapters[1].clone();
        dormant.up = false;
        residue.adapters.push(dormant);
        assert!(!marker_recovery_safe(&residue, device));
        residue.adapters[1].dns.clear();
        residue.routes.push(r(2, "198.18.0.0/30", "0.0.0.0"));
        assert!(!marker_recovery_safe(&residue, device));
        assert!(!activation_current(&before, &residue, false));
        residue.routes.pop();
        assert!(marker_recovery_safe(&residue, device));
        let mut physical = before.clone();
        physical.adapters[0].dns = vec!["8.8.8.8".parse().unwrap()];
        assert!(!activation_current(&before, &physical, false));
        assert_eq!(observed_restored(&before, &physical, device), Observation::NotRestored);
        // Current topology is healthy after the external change, so a stale marker
        // does not prevent an explicitly requested new preflight/start.
        assert!(marker_recovery_safe(&physical, device));
    }
    #[test]
    fn new_local_dns_still_requires_explicit_review() {
        let (before, mut after, device) = fixture();
        let mut local = a(3, false, "vEthernet (WSL)", "172.20.0.1", 24, &["172.20.0.2"]);
        local.description = "Hyper-V Virtual Ethernet Adapter".into();
        after.adapters.push(local.clone());
        after.routes.push(r(3, "172.20.0.0/24", "0.0.0.0"));
        assert_eq!(observed_tun(&before, &after, device, false), Observation::NewWarning);
        assert_eq!(observed_tun(&before, &after, device, true), Observation::Ready);
        let mut inactive_capture = before.clone();
        inactive_capture.adapters.push(local);
        inactive_capture.routes.push(r(3, "172.20.0.0/24", "0.0.0.0"));
        assert!(!activation_current(&before, &inactive_capture, false));
        assert!(activation_current(&before, &inactive_capture, true));
    }

    #[test]
    fn recycled_index_requires_new_stable_ids_and_proven_inactive_disappearance() {
        let (mut before, after, device) = fixture();
        let mut old = a(3, false, "SmartRoute-87654321", "198.18.0.1", 30, &[]);
        old.index = after.adapters[1].index;
        old.up = false;
        old.addresses.clear();
        old.families[0].connected = false;
        before.adapters.push(old.clone());
        // Windows assigned the new GUID/LUID the old, nonpersistent index.
        assert_eq!(observed_tun(&before, &after, device, false), Observation::Ready);
        let mut old_still_present = after.clone();
        let mut reindexed = old.clone();
        reindexed.index = 4;
        old_still_present.adapters.push(reindexed);
        assert_eq!(observed_tun(&before, &old_still_present, device, false), Observation::IdentityPreviousIndex);
        let mut old_active = before.clone();
        old_active.adapters[1].up = true;
        assert_eq!(observed_tun(&old_active, &after, device, false), Observation::IdentityPreviousIndex);
        let mut old_dns = before.clone();
        old_dns.adapters[1].dns.push("192.168.1.1".parse().unwrap());
        assert_eq!(observed_tun(&old_dns, &after, device, false), Observation::IdentityPreviousIndex);
        let mut old_route = before.clone();
        old_route.routes.push(r(3, "192.168.5.0/24", "0.0.0.0"));
        assert_eq!(observed_tun(&old_route, &after, device, false), Observation::IdentityPreviousIndex);
        let mut old_luid = before.clone();
        old_luid.adapters[1].luid = after.adapters[1].luid;
        assert_eq!(observed_tun(&old_luid, &after, device, false), Observation::IdentityPreviousLuid);
        let mut old_guid = before.clone();
        old_guid.adapters[1].guid = after.adapters[1].guid.clone();
        assert_eq!(observed_tun(&old_guid, &after, device, false), Observation::IdentityPreviousGuid);
        let mut alias_duplicate = after.clone();
        let mut duplicate = old;
        duplicate.name = device.to_ascii_uppercase();
        duplicate.index = 4;
        alias_duplicate.adapters.push(duplicate);
        assert_eq!(observed_tun(&before, &alias_duplicate, device, false), Observation::Identity);
    }

}

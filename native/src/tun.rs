//! Explicit native TUN review. A prepared plan holds only private in-memory
//! topology and address data. An exact reviewed snapshot gates activation.
use crate::{
    config::{self, Compiled, Ports},
    hybrid::{self, Dns, Resolution},
    policy::{self, RouteReview},
    runtime::VerifiedCore,
    state::State,
    windows_network::{self, Snapshot},
    Error, Result,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
pub struct PreparedTun {
    pub(crate) before: Snapshot,
    pub(crate) state: State,
    pub(crate) dns: Dns,
    pub(crate) resolution: Resolution,
    pub(crate) alias: String,
    pub(crate) routes: RouteReview,
    created: Instant,
}
#[derive(Serialize)]
pub struct Summary {
    pub warnings: usize,
    pub blocked_groups: Vec<String>,
    pub unverified_groups: Vec<String>,
    pub selected_nodes: usize,
    pub xray_resolved: usize,
    pub xray_resolution: Value,
    pub ipv4_only: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all="snake_case")]
pub enum PrepareStage { Snapshot, Configuration, WindowsBlockers, PhysicalAdapter, EligibleNodes, RoutePlan }
pub struct PreparationFailure {
    pub error: Error,
    pub stage: PrepareStage,
    pub readiness: Option<crate::windows_network::Readiness>,
}
pub struct AuthorizedTun {
    pub(crate) plan: PreparedTun,
    pub(crate) allow_new_local_dns: bool,
}
impl PreparedTun {
    /// Real preflight before switching any OS state. `healthy` is only data
    /// from authenticated selected-route probes, never an assumed success.
    pub fn prepare(
        state: &State,
        dns: Dns,
        hybrid: bool,
        healthy: impl Fn(&str, &str) -> bool,
    ) -> Result<Self> {
        Self::prepare_detailed(state,dns,hybrid,healthy).map_err(|f|f.error)
    }
    pub fn prepare_detailed(
        state: &State, dns: Dns, hybrid: bool, healthy: impl Fn(&str, &str) -> bool,
    ) -> std::result::Result<Self,PreparationFailure> {
        let before = windows_network::read_snapshot(&[]).map_err(|error|PreparationFailure {error,stage:PrepareStage::Snapshot,readiness:None})?;
        Self::from_snapshot_detailed(state,dns,hybrid,before,healthy)
    }
    #[cfg(test)]
    fn from_snapshot(
        state: &State, dns: Dns, hybrid: bool, before: Snapshot, healthy: impl Fn(&str, &str) -> bool,
    ) -> Result<Self> {
        Self::from_snapshot_detailed(state,dns,hybrid,before,healthy).map_err(|f|f.error)
    }
    fn from_snapshot_detailed(
        state: &State,
        dns: Dns,
        hybrid: bool,
        before: Snapshot,
        healthy: impl Fn(&str, &str) -> bool,
    ) -> std::result::Result<Self,PreparationFailure> {
        state.validate().map_err(|error|PreparationFailure{error,stage:PrepareStage::Configuration,readiness:None})?;
        let review = windows_network::assess(&before);
        let fail=|stage,error|PreparationFailure{error,stage,readiness:Some(review.clone())};
        if !review.blockers.is_empty() {
            return Err(fail(PrepareStage::WindowsBlockers,Error::Conflict));
        }
        let alias = before
            .adapters
            .iter()
            .find(|a| Some(a.index) == review.physical_index)
            .ok_or_else(||fail(PrepareStage::PhysicalAdapter,Error::Conflict))?
            .name
            .clone();
        let nodes = state.all_nodes();
        let resolution = if hybrid {
            hybrid::resolve_nodes(&nodes, dns, !review.ipv4_only)
        } else {
            Resolution {
                ips: BTreeMap::new(),
                failures: BTreeMap::new(),
            }
        };
        let eligible = |n: &crate::state::Node| {
            if n.is_xray() {
                resolution.ips.contains_key(&n.id)
            } else {
                policy::encrypted_mihomo(n) && config::validate_mihomo(n).is_ok()
            }
        };
        let permitted: Vec<_> = nodes
            .iter()
            .copied()
            .filter(|n| !n.excluded && eligible(n))
            .collect();
        let selected: BTreeMap<_, _> = state
            .groups
            .iter()
            .map(|(g, v)| {
                let route = if !v.pin.is_empty() {
                    v.pin.clone()
                } else if !v.selected.is_empty() {
                    v.selected.clone()
                } else {
                    let critical = crate::state::sensitive(g) || g == "default";
                    let opts = policy::allowed(v, &permitted, g);
                    opts.iter()
                        .find(|n| !matches!(n.as_str(), "DIRECT" | "REJECT") && healthy(g, n))
                        .cloned()
                        .or_else(|| {
                            opts.iter()
                                .find(|n| {
                                    n.as_str() == "DIRECT"
                                        && (!critical || v.allow_direct)
                                        && matches!(
                                            v.mode,
                                            crate::state::Mode::Direct
                                                | crate::state::Mode::DirectFirst
                                        )
                                })
                                .cloned()
                        })
                        .or_else(|| {
                            opts.iter()
                                .find(|n| !matches!(n.as_str(), "DIRECT" | "REJECT"))
                                .cloned()
                        })
                        .unwrap_or_else(|| "REJECT".into())
                };
                (g.clone(), route)
            })
            .collect();
        let route_review = policy::review_tun_with(state, &selected, healthy, true, eligible);
        let mut next = state.clone();
        for sub in &mut next.subs {
            for n in &mut sub.nodes {
                if !eligible(n) {
                    n.excluded = true;
                }
            }
        }
        if next.all_nodes().iter().all(|n| n.excluded) {
            return Err(fail(PrepareStage::EligibleNodes,Error::Missing));
        }
        for (g, route) in &route_review.selected {
            let p = next.groups.get_mut(g).ok_or_else(||fail(PrepareStage::RoutePlan,Error::Invalid))?;
            p.selected = route.clone();
            if p.mode == crate::state::Mode::Fixed && p.pin != *route {
                p.mode = crate::state::Mode::Block;
                p.pin.clear();
            }
        }
        Ok(Self {
            before,
            state: next,
            dns,
            resolution,
            alias,
            routes: route_review,
            created: Instant::now(),
        })
    }
    pub fn planned_routes(&self) -> BTreeMap<String, String> {
        self.routes.selected.clone()
    }
    pub fn readiness(&self) -> windows_network::Readiness {
        windows_network::assess(&self.before)
    }
    pub fn summary(&self) -> Summary {
        let r = windows_network::assess(&self.before);
        let blocked = self
            .routes
            .selected
            .iter()
            .filter(|(g, n)| {
                (*n == "REJECT")
                    && (self.routes.blocked.contains(g) || self.routes.degraded.contains(g))
            })
            .map(|(g, _)| g.clone())
            .collect();
        let unverified = self
            .routes
            .blocked
            .iter()
            .chain(&self.routes.degraded)
            .filter(|g| {
                self.routes
                    .selected
                    .get(*g)
                    .is_some_and(|n| !matches!(n.as_str(), "DIRECT" | "REJECT"))
            })
            .cloned()
            .collect();
        Summary {
            warnings: r.warnings.len(),
            blocked_groups: blocked,
            unverified_groups: unverified,
            selected_nodes: self
                .state
                .all_nodes()
                .iter()
                .filter(|n| !n.excluded)
                .count(),
            xray_resolved: self.resolution.count(),
            xray_resolution: self.resolution.report(),
            ipv4_only: r.ipv4_only,
        }
    }
    /// Distinct user confirmation for unresolved routes and nonblocking Windows warnings.
    pub fn confirm(
        self,
        accept_warnings: bool,
        accept_unverified: bool,
        allow_new_local_dns: bool,
    ) -> Result<AuthorizedTun> {
        let r = windows_network::assess(&self.before);
        let summary = self.summary();
        if self.created.elapsed() > Duration::from_secs(120)
            || !r.blockers.is_empty()
            || !r.warnings.is_empty() && !accept_warnings
            || (!summary.blocked_groups.is_empty() || !summary.unverified_groups.is_empty())
                && !accept_unverified
        {
            return Err(Error::Conflict);
        }
        Ok(AuthorizedTun {
            plan: self,
            allow_new_local_dns,
        })
    }
}
impl AuthorizedTun {
    pub fn requires_xray(&self) -> bool {
        self.plan.resolution.count() > 0
    }
    pub(crate) fn fresh(&self, owned: &[u32]) -> Result<Snapshot> {
        if self.plan.created.elapsed() > Duration::from_secs(120) {
            return Err(Error::Conflict);
        }
        let snapshot = windows_network::read_snapshot(owned)?;
        if !windows_network::activation_current(
            &self.plan.before,
            &snapshot,
            self.allow_new_local_dns,
        ) {
            return Err(Error::Conflict);
        }
        Ok(snapshot)
    }
}
pub(crate) fn compile(
    plan: &AuthorizedTun,
    ports: Ports,
    secret: String,
    device: &str,
    xray_core: Option<&VerifiedCore>,
) -> Result<Compiled> {
    if !device.starts_with("SmartRoute-")
        || device.len() != 19
        || !device[11..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Error::Invalid);
    }
    let mut cfg = config::compile_isolated(&plan.plan.state, ports, secret)?;
    let ipv6 = !windows_network::assess(&plan.plan.before).ipv4_only;
    if let Some(bridge) = cfg.xray.as_mut() {
        let core = xray_core.ok_or(Error::Missing)?;
        let nodes = plan.plan.state.all_nodes();
        hybrid::bound_outbounds(
            bridge,
            &nodes,
            &plan.plan.resolution,
            &plan.plan.alias,
            ipv6,
        )?;
        let path = core.path_for_guard()?;
        let mut rules = hybrid::guard_rules(&plan.plan.resolution, &path)?;
        let current = cfg.mihomo["rules"].as_array().ok_or(Error::Invalid)?;
        rules.extend(
            current
                .iter()
                .map(|v| v.as_str().map(str::to_owned).ok_or(Error::Invalid))
                .collect::<Result<Vec<_>>>()?,
        );
        cfg.mihomo["rules"] = json!(rules);
    } else if plan.plan.resolution.count() != 0 {
        return Err(Error::Conflict);
    }
    let groups = cfg.mihomo["proxy-groups"]
        .as_array_mut()
        .ok_or(Error::Invalid)?;
    for row in groups {
        let name = row["name"].as_str().ok_or(Error::Invalid)?;
        let Some(group) = name.strip_prefix("SR-") else {
            return Err(Error::Invalid);
        };
        if group.starts_with("probe-") {
            continue;
        }
        let selected = plan.plan.routes.selected.get(group).ok_or(Error::Invalid)?;
        let critical = crate::state::sensitive(group) || group == "default";
        let allow_direct = plan.plan.state.groups[group].allow_direct;
        let opts = row["proxies"].as_array_mut().ok_or(Error::Invalid)?;
        if critical && !allow_direct {
            opts.retain(|v| v != "DIRECT");
        }
        if !opts.iter().any(|v| v == "REJECT") {
            opts.push(json!("REJECT"));
        }
        if !opts.iter().any(|v| v == selected) {
            return Err(Error::Conflict);
        }
        row["default-selected"] = json!(selected);
    }
    let doh = plan.plan.dns.urls();
    cfg.mihomo["ipv6"] = json!(true);
    cfg.mihomo["tun"] = json!({"enable":false,"device":device,"stack":"mixed","auto-route":true,"auto-detect-interface":true,"strict-route":true,"dns-mode":"hijack","dns-hijack":["any:53","tcp://any:53"],"inet6-address":["fdfe:dcba:9876::1/126"],"route-address":["0.0.0.0/1","128.0.0.0/1","::/1","8000::/1"]});
    cfg.mihomo["dns"] = json!({"enable":true,"ipv6":true,"enhanced-mode":"redir-host","respect-rules":false,"use-hosts":true,"use-system-hosts":true,"prefer-h3":false,"default-nameserver":doh,"nameserver":doh,"proxy-server-nameserver":doh});
    cfg.mihomo["sniffer"] = json!({"enable":true,"force-dns-mapping":true,"parse-pure-ip":true,"override-destination":false,"sniff":{"HTTP":{"ports":[80,"8080-8880"]},"TLS":{"ports":[443,"8443"]},"QUIC":{"ports":[443,8443]}}});
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        subscription,
        windows_network::{Adapter, Address, Family, Route},
    };
    #[test]
    fn explicit_unverified_plan_and_bound_hybrid_config() {
        let before = Snapshot {
            admin: true,
            proxy: false,
            adapters: vec![Adapter {
                luid: 1,
                index: 1,
                guid: "00000000-0000-4000-8000-000000000001".into(),
                name: "Ethernet".into(),
                description: "Physical".into(),
                hardware: true,
                up: true,
                loopback: false,
                addresses: vec![Address {
                    ip: "192.168.1.10".parse().unwrap(),
                    prefix: 24,
                    preferred: true,
                }],
                dns: vec!["192.168.1.1".parse().unwrap()],
                families: vec![Family {
                    version: 4,
                    connected: true,
                    forwarding: false,
                    weak_send: false,
                    weak_receive: false,
                }],
            }],
            routes: vec![Route {
                luid: 1,
                prefix: "0.0.0.0/0".parse().unwrap(),
                next_hop: "192.168.1.1".parse().unwrap(),
                metric: 25,
            }],
            processes: vec![],
        };
        let mut s = State::initial();
        let mut without_admin=before.clone();
        without_admin.admin=false;
        match PreparedTun::from_snapshot_detailed(&s,Dns::Cloudflare,false,without_admin,|_,_|false) {
            Err(f) => {assert_eq!(f.stage,PrepareStage::WindowsBlockers); assert!(f.readiness.unwrap().blockers.iter().any(|x| x.reason==windows_network::Reason::Admin));}
            Ok(_) => panic!("non-admin snapshot must fail preparation"),
        }
        let uri="vless://00000000-0000-4000-8000-000000000033@8.8.8.8:443?security=tls&sni=example.com&type=ws&heartbeatPeriod=30";
        let parsed = subscription::parse(uri).unwrap();
        assert_eq!(parsed.report.accepted, 1);
        let id = parsed.nodes[0].id.clone();
        s.add_subscription("Synthetic", parsed, 0.).unwrap();
        let prepared =
            PreparedTun::from_snapshot(&s, Dns::Cloudflare, true, before.clone(), |_, _| false)
                .unwrap();
        assert_eq!(prepared.summary().xray_resolved, 1);
        assert!(!prepared.summary().unverified_groups.is_empty());
        assert!(prepared.confirm(true, false, false).is_err());
        let prepared =
            PreparedTun::from_snapshot(&s, Dns::Cloudflare, true, before, |_, _| false).unwrap();
        let plan = prepared.confirm(true, true, false).unwrap();
        let root =
            std::env::temp_dir().join(format!("sr-tun-fixture-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&root).unwrap();
        let exe = root.join("xray-test.exe");
        std::fs::write(&exe, b"fixture only").unwrap();
        use sha2::{Digest, Sha256};
        let core = VerifiedCore::from_verified_digest(
            &exe,
            &format!("{:x}", Sha256::digest(b"fixture only")),
        )
        .unwrap();
        let ports = Ports {
            mixed: 19100,
            controller: 19200,
            probes: vec![19300],
            bridges: BTreeMap::from([(id.clone(), 19400)]),
        };
        let c = compile(
            &plan,
            ports,
            "A".repeat(32),
            "SmartRoute-12345678",
            Some(&core),
        )
        .unwrap();
        assert_eq!(c.mihomo["tun"]["enable"], false);
        assert_eq!(c.mihomo["dns"]["nameserver"], json!(Dns::Cloudflare.urls()));
        let x = c.xray.unwrap();
        assert_eq!(
            x["outbounds"][1]["streamSettings"]["sockopt"]["interface"],
            "Ethernet"
        );
        assert_eq!(
            x["outbounds"][1]["streamSettings"]["tlsSettings"]["serverName"],
            "example.com"
        );
        assert_eq!(c.mihomo["rules"][1], "IP-CIDR,8.8.8.8/32,REJECT,no-resolve");
        let default = c.mihomo["proxy-groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"] == "SR-default")
            .unwrap();
        assert_eq!(default["default-selected"], id);
        assert!(!default["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n == "DIRECT"));
        // Validate config with the actual pinned binaries, never create a TUN
        // adapter or open a remote connection during this CI test.
        if let (Some(m), Some(xexe)) = (
            std::env::var_os("SMARTROUTE_TEST_CORE"),
            std::env::var_os("SMARTROUTE_TEST_XRAY"),
        ) {
            let mp = root.join("mihomo.json");
            let xp = root.join("xray.json");
            std::fs::write(&mp, serde_json::to_vec(&c.mihomo).unwrap()).unwrap();
            std::fs::write(&xp, serde_json::to_vec(&x).unwrap()).unwrap();
            let m = std::process::Command::new(m)
                .arg("-t")
                .arg("-d")
                .arg(&root)
                .arg("-f")
                .arg(&mp)
                .output()
                .unwrap();
            assert!(
                m.status.success(),
                "Pinned Mihomo rejected synthetic TUN profile"
            );
            let x = std::process::Command::new(xexe)
                .arg("run")
                .arg("-test")
                .arg("-config")
                .arg(&xp)
                .output()
                .unwrap();
            assert!(
                x.status.success(),
                "Pinned Xray rejected bound synthetic profile"
            );
        }
        drop(core);
        std::fs::remove_dir_all(root).unwrap();
    }
}

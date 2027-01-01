//! Native compilation of a strictly loopback-only Mihomo/Xray configuration.
//! No system TUN/DNS activation in this module. Unsupported state blocks compile.
use crate::{
    policy,
    state::{self, Node, State},
    subscription::canonical,
    xray, Error, Result,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};
const LAN: &[&str] = &[
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "DOMAIN,localhost,DIRECT",
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN-SUFFIX,lan,DIRECT",
    "DOMAIN-SUFFIX,home,DIRECT",
    "DOMAIN-SUFFIX,home.arpa,DIRECT",
];
const FIELDS: &[&str] = &[
    "name",
    "type",
    "server",
    "port",
    "uuid",
    "password",
    "cipher",
    "alterId",
    "tls",
    "servername",
    "sni",
    "network",
    "flow",
    "udp",
    "client-fingerprint",
    "fingerprint",
    "alpn",
    "reality-opts",
    "ws-opts",
    "grpc-opts",
    "h2-opts",
    "http-opts",
    "xhttp-opts",
    "obfs",
    "obfs-password",
    "up",
    "down",
    "congestion-controller",
    "udp-relay-mode",
    "reduce-rtt",
    "heartbeat-interval",
    "disable-sni",
    "ip-version",
    "packet-encoding",
    "global-padding",
    "authenticated-length",
    "username",
    "name-cert-verify",
    "encryption",
    "packet-addr",
    "xudp",
    "ports",
    "hop-interval",
    "plugin",
    "plugin-opts",
    "udp-over-tcp",
    "udp-over-tcp-version",
    "token",
    "request-timeout",
    "max-udp-relay-packet-size",
    "fast-open",
    "max-open-streams",
];
fn ensure_keys(v: &Value, keys: &[&str]) -> Result<()> {
    let m = v.as_object().ok_or(Error::Invalid)?;
    if m.keys().any(|k| !keys.contains(&k.as_str())) {
        return Err(Error::Unsupported);
    }
    Ok(())
}
fn validate_values(v: &Value, depth: usize) -> Result<()> {
    if depth > 10 {
        return Err(Error::Limit);
    }
    match v {
        Value::String(s) => {
            if s.len() > 65536 || s.chars().any(|c| c.is_control()) {
                return Err(Error::Invalid);
            }
        }
        Value::Array(a) => {
            if a.len() > 1024 {
                return Err(Error::Limit);
            }
            for x in a {
                validate_values(x, depth + 1)?;
            }
        }
        Value::Object(o) => {
            if o.len() > 128 {
                return Err(Error::Limit);
            }
            for (k, x) in o {
                if k.len() > 128 || k.chars().any(|c| c.is_control()) {
                    return Err(Error::Invalid);
                }
                validate_values(x, depth + 1)?;
            }
        }
        _ => (),
    }
    Ok(())
}
fn headers(v: &Value) -> Result<()> {
    let map = v.as_object().ok_or(Error::Invalid)?;
    if map.len() > 16 {
        return Err(Error::Limit);
    }
    for (k, v) in map {
        if k.is_empty()
            || k.len() > 64
            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || matches!(
                k.to_ascii_lowercase().as_str(),
                "proxy-authorization" | "transfer-encoding" | "connection" | "content-length"
            )
        {
            return Err(Error::Unsupported);
        }
        if !v.is_string() && !v.as_array().is_some_and(|a| a.iter().all(Value::is_string)) {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}
fn realm(v: &Value) -> Result<()> {
    ensure_keys(v, &["public-key", "short-id", "support-x25519mlkem768"])?;
    let public = v["public-key"].as_str().ok_or(Error::Invalid)?;
    let sid = v.get("short-id").and_then(Value::as_str).unwrap_or("");
    if public.is_empty()
        || sid.len() > 16
        || sid.len() % 2 != 0
        || !sid.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn xhttp(v: &Value) -> Result<()> {
    ensure_keys(
        v,
        &[
            "path",
            "host",
            "mode",
            "x-padding-bytes",
            "x-padding-key",
            "x-padding-header",
            "x-padding-placement",
            "x-padding-method",
            "uplink-http-method",
            "session-placement",
            "session-key",
            "session-table",
            "session-length",
            "seq-placement",
            "seq-key",
            "uplink-data-placement",
            "uplink-data-key",
            "uplink-chunk-size",
            "sc-max-each-post-bytes",
            "sc-min-posts-interval-ms",
            "headers",
            "no-grpc-header",
            "x-padding-obfs-mode",
            "max-receive-buffer-per-stream",
            "reuse-settings",
            "download-settings",
        ],
    )?;
    if let Some(h) = v.get("headers") {
        headers(h)?
    }
    if let Some(r) = v.get("reuse-settings") {
        ensure_keys(
            r,
            &[
                "max-concurrency",
                "max-connections",
                "c-max-reuse-times",
                "h-max-request-times",
                "h-max-reusable-secs",
                "h-keep-alive-period",
            ],
        )?;
    }
    if let Some(d) = v.get("download-settings") {
        ensure_keys(
            d,
            &[
                "server",
                "port",
                "tls",
                "alpn",
                "servername",
                "client-fingerprint",
                "fingerprint",
                "reality-opts",
                "name-cert-verify",
                "path",
                "host",
                "headers",
                "reuse-settings",
                "max-receive-buffer-per-stream",
            ],
        )?;
        if let Some(r) = d.get("reality-opts") {
            realm(r)?
        }
        if let Some(h) = d.get("headers") {
            headers(h)?
        }
        if let Some(r) = d.get("reuse-settings") {
            ensure_keys(
                r,
                &[
                    "max-concurrency",
                    "max-connections",
                    "c-max-reuse-times",
                    "h-max-request-times",
                    "h-max-reusable-secs",
                    "h-keep-alive-period",
                ],
            )?;
        }
        if d.get("tls").and_then(Value::as_bool) == Some(false) {
            return Err(Error::Insecure);
        }
    }
    Ok(())
}
pub fn validate_mihomo(n: &Node) -> Result<Value> {
    if n.is_xray() {
        return Err(Error::Invalid);
    }
    let c = &n.config;
    ensure_keys(c, FIELDS)?;
    validate_values(c, 0)?;
    if c["name"] != n.id || !state::node_id(&n.id) {
        return Err(Error::Invalid);
    }
    let host = c["server"].as_str().ok_or(Error::Invalid)?;
    if host.is_empty()
        || host.len() > 253
        || host.parse::<IpAddr>().is_err()
            && !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(Error::Invalid);
    }
    if !c["port"].as_u64().is_some_and(|p| (1..=65535).contains(&p)) {
        return Err(Error::Invalid);
    }
    let typ = n.protocol();
    if !matches!(
        typ,
        "vless" | "vmess" | "trojan" | "ss" | "hysteria2" | "tuic" | "socks5" | "http" | "anytls"
    ) {
        return Err(Error::Unsupported);
    }
    if matches!(typ, "vless" | "vmess") || typ == "tuic" && c.get("token").is_none() {
        uuid::Uuid::parse_str(c["uuid"].as_str().ok_or(Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
    }
    if matches!(typ, "trojan" | "ss" | "hysteria2" | "anytls")
        || typ == "tuic" && c.get("token").is_none()
    {
        if c["password"].as_str().is_none_or(str::is_empty) {
            return Err(Error::Invalid);
        }
    }
    if matches!(typ, "trojan" | "hysteria2" | "tuic" | "anytls")
        && c.get("tls").and_then(Value::as_bool) == Some(false)
    {
        return Err(Error::Insecure);
    }
    if let Some(v) = c.get("reality-opts") {
        realm(v)?;
        if c["tls"] != json!(true) {
            return Err(Error::Insecure);
        }
    }
    for (field, allow) in [
        (
            "ws-opts",
            &[
                "path",
                "headers",
                "max-early-data",
                "early-data-header-name",
                "v2ray-http-upgrade",
                "v2ray-http-upgrade-fast-open",
            ][..],
        ),
        (
            "grpc-opts",
            &[
                "grpc-service-name",
                "grpc-user-agent",
                "ping-interval",
                "max-connections",
                "min-streams",
                "max-streams",
            ][..],
        ),
        ("h2-opts", &["path", "host"][..]),
        ("http-opts", &["path", "headers", "method"][..]),
    ] {
        if let Some(o) = c.get(field) {
            ensure_keys(o, allow)?;
            if let Some(h) = o.get("headers") {
                headers(h)?;
            }
        }
    }
    if let Some(v) = c.get("xhttp-opts") {
        xhttp(v)?;
    }
    if let Some(plugin) = c.get("plugin") {
        if typ != "ss" {
            return Err(Error::Unsupported);
        }
        let empty = json!({});
        let opts = c.get("plugin-opts").unwrap_or(&empty);
        match plugin.as_str() {
            Some("obfs") => {
                ensure_keys(opts, &["mode", "host"])?;
                if !matches!(opts["mode"].as_str(), Some("http" | "tls")) {
                    return Err(Error::Unsupported);
                }
            }
            Some("v2ray-plugin") => {
                ensure_keys(
                    opts,
                    &[
                        "mode",
                        "host",
                        "path",
                        "tls",
                        "headers",
                        "mux",
                        "fingerprint",
                    ],
                )?;
                if opts
                    .get("mode")
                    .and_then(Value::as_str)
                    .is_some_and(|m| m != "websocket")
                {
                    return Err(Error::Unsupported);
                }
                if let Some(h) = opts.get("headers") {
                    headers(h)?
                }
            }
            _ => return Err(Error::Unsupported),
        }
    } else if c.get("plugin-opts").is_some() {
        return Err(Error::Invalid);
    }
    // Verify the stable identity after finite-schema checks. Never pass arbitrary provider document into core.
    let mut original = c.as_object().unwrap().clone();
    original.remove("name");
    let mut repr = String::new();
    canonical(&Value::Object(original), &mut repr)?;
    let hash = format!("{:x}", Sha256::digest(repr.as_bytes()));
    if n.id != format!("N-{}", &hash[..20]) {
        return Err(Error::Invalid);
    }
    Ok(c.clone())
}
#[derive(Clone)]
pub struct Ports {
    pub mixed: u16,
    pub controller: u16,
    pub probes: Vec<u16>,
    pub bridges: BTreeMap<String, u16>,
}
impl Ports {
    fn validate(&self) -> Result<()> {
        if !(1..=4).contains(&self.probes.len()) {
            return Err(Error::Invalid);
        }
        let mut set = BTreeSet::new();
        for p in std::iter::once(self.mixed)
            .chain(std::iter::once(self.controller))
            .chain(self.probes.iter().copied())
            .chain(self.bridges.values().copied())
        {
            if p < 1024 || !set.insert(p) {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
}
pub struct Compiled {
    pub(crate) mihomo: Value,
    pub(crate) xray: Option<Value>,
    pub(crate) ports: Ports,
    pub(crate) secret: String,
}
impl Compiled {
    pub fn node_count(&self) -> usize {
        self.mihomo["proxies"].as_array().map(Vec::len).unwrap_or(0)
    }
    pub fn bridge_count(&self) -> usize {
        self.ports.bridges.len()
    }
}
pub fn validate_rule(r: &state::Rule) -> Result<String> {
    let s = &r.value;
    if s.len() > 512 || s.is_empty() || s.contains(',') || s.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid);
    }
    let v = match r.kind.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" => {
            let v = url::Host::parse(s.trim_start_matches('.'))
                .map_err(|_| Error::Invalid)?
                .to_string()
                .to_ascii_lowercase();
            if !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return Err(Error::Invalid);
            }
            v
        }
        "IP-CIDR" | "IP-CIDR6" => {
            let n = s.parse::<ipnet::IpNet>().map_err(|_| Error::Invalid)?;
            if matches!(n, ipnet::IpNet::V6(_)) != (r.kind == "IP-CIDR6") {
                return Err(Error::Invalid);
            }
            n.trunc().to_string()
        }
        "NETWORK" if matches!(s.to_ascii_lowercase().as_str(), "tcp" | "udp") => s.clone(),
        "DST-PORT" if s.parse::<u16>().is_ok_and(|v| v > 0) => s.clone(),
        "GEOIP" | "GEOSITE"
            if s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'-')) =>
        {
            s.clone()
        }
        "PROCESS-NAME" | "PROCESS-PATH" => s.clone(),
        _ => return Err(Error::Invalid),
    };
    let target = if state::known_group(&r.group) {
        format!("SR-{}", r.group)
    } else if matches!(r.group.as_str(), "DIRECT" | "REJECT") {
        r.group.clone()
    } else {
        return Err(Error::Invalid);
    };
    Ok(format!("{},{},{}", r.kind, v, target))
}
pub fn compile_isolated(state: &State, ports: Ports, secret: String) -> Result<Compiled> {
    state.validate()?;
    ports.validate()?;
    if secret.len() < 32 || secret.len() > 128 || !secret.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(Error::Invalid);
    }
    let app_rules = crate::apps::rules(&state.app_routes)?;
    let nodes: Vec<_> = state
        .all_nodes()
        .into_iter()
        .filter(|n| !n.excluded)
        .collect();
    let mut rules = LAN.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    rules.extend(app_rules);
    let mut user_rules: Vec<_> = state.rules.iter().filter(|r| r.enabled).collect();
    user_rules.sort_by_key(|r| r.priority);
    for r in user_rules {
        if matches!(r.kind.as_str(), "GEOIP" | "GEOSITE") && !state.settings.geo {
            continue;
        }
        rules.push(validate_rule(r)?);
    }
    for p in state::presets()
        .iter()
        .filter(|p| p.0 != "ru")
        .chain(state::presets().iter().filter(|p| p.0 == "ru"))
    {
        for d in &p.5 {
            let d = url::Host::parse(d).map_err(|_| Error::Invalid)?.to_string();
            rules.push(format!("DOMAIN-SUFFIX,{d},SR-{}", p.0));
        }
    }
    if state.settings.geo {
        rules.extend(["GEOSITE,category-ru,SR-ru".into(), "GEOIP,RU,SR-ru".into()]);
    }
    for (g, processes) in [
        (
            "opencode",
            &[
                "opencode-cli.exe",
                "opencode-desktop.exe",
                "opencode-pty.exe",
            ][..],
        ),
        (
            "discord",
            &["Discord.exe", "DiscordCanary.exe", "DiscordPTB.exe"][..],
        ),
        (
            "steam",
            &["steam.exe", "steamwebhelper.exe", "steamservice.exe"][..],
        ),
    ] {
        for p in processes {
            rules.push(format!("PROCESS-NAME,{p},SR-{g}"));
        }
    }
    rules.push("MATCH,SR-default".into());
    let mut policies = vec![];
    for preset in state::presets() {
        let g = &preset.0;
        let group = &state.groups[g];
        let mut opts = policy::allowed(group, &nodes, g);
        let requested = if group.pin.is_empty() {
            &group.selected
        } else {
            &group.pin
        };
        let default = if opts.contains(requested) {
            requested.clone()
        } else if opts.first().is_some_and(|s| s == "DIRECT") {
            "DIRECT".into()
        } else {
            "REJECT".into()
        };
        if !opts.contains(&default) {
            opts.push(default.clone())
        }
        policies.push(json!({"name":format!("SR-{g}"),"type":"select","proxies":opts,"default-selected":default}));
    }
    let mut listeners = vec![];
    for (i, port) in ports.probes.iter().enumerate() {
        let name = format!("SR-probe-{i}");
        let mut opts = vec!["REJECT".to_owned(), "DIRECT".to_owned()];
        opts.extend(nodes.iter().map(|n| n.id.clone()));
        policies
            .push(json!({"name":name,"type":"select","proxies":opts,"default-selected":"REJECT"}));
        listeners.push(json!({"name":name,"type":"mixed","port":port,"listen":"127.0.0.1","udp":false,"proxy":name,"users":[{"username":"smartroute","password":secret}]}));
    }
    let mut proxies = vec![];
    let mut inbounds = vec![];
    let mut outbounds = vec![json!({"tag":"reject","protocol":"blackhole","settings":{}})];
    let mut bridge_rules = vec![];
    for n in nodes {
        if n.is_xray() {
            let port = ports.bridges.get(&n.id).ok_or(Error::Missing)?;
            let ob = xray::validate_node(n)?;
            let tag = format!("in-{}", n.id);
            proxies.push(json!({"name":n.id,"type":"socks5","server":"127.0.0.1","port":port,"username":"smartroute","password":secret,"udp":true}));
            inbounds.push(json!({"tag":tag,"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"smartroute","pass":secret}],"udp":true}}));
            outbounds.push(ob);
            bridge_rules.push(json!({"type":"field","inboundTag":[tag],"outboundTag":n.id}));
        } else {
            proxies.push(validate_mihomo(n)?);
        }
    }
    if ports.bridges.len() != inbounds.len() {
        return Err(Error::Conflict);
    }
    let xray = if inbounds.is_empty() {
        None
    } else {
        Some(
            json!({"log":{"loglevel":"none"},"inbounds":inbounds,"outbounds":outbounds,"routing":{"domainStrategy":"AsIs","rules":bridge_rules}}),
        )
    };
    let mihomo = json!({"listeners":listeners,"mixed-port":ports.mixed,"bind-address":"127.0.0.1","allow-lan":false,"mode":"rule","log-level":"silent","external-controller":format!("127.0.0.1:{}",ports.controller),"secret":secret,"tun":{"enable":false},"dns":{"enable":false},"profile":{"store-selected":false,"store-fake-ip":false},"find-process-mode":"strict","geodata-mode":true,"proxies":proxies,"proxy-groups":policies,"rules":rules});
    Ok(Compiled {
        mihomo,
        xray,
        ports,
        secret,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isolated() {
        let p = Ports {
            mixed: 19000,
            controller: 19100,
            probes: vec![19200],
            bridges: BTreeMap::new(),
        };
        let c = compile_isolated(&State::initial(), p, "A".repeat(32)).unwrap();
        assert_eq!(c.mihomo["tun"]["enable"], false);
        assert_eq!(c.mihomo["dns"]["enable"], false);
        assert_eq!(c.mihomo["allow-lan"], false);
        assert_eq!(c.mihomo["proxy-groups"].as_array().unwrap().len(), 21);
        assert_eq!(
            c.mihomo["rules"].as_array().unwrap().last().unwrap(),
            "MATCH,SR-default"
        );
        assert!(c.xray.is_none());
    }
}

#[cfg(test)]
mod full_uri_test {
    use super::*;
    #[test]
    fn pinned_core_accepts_62_synthetic_nodes() {
        let Some(exe) = std::env::var_os("SMARTROUTE_TEST_CORE") else {
            return;
        };
        let rows: Vec<Value> =
            serde_json::from_str(include_str!("../tests/python_mihomo_parity.json")).unwrap();
        let text = rows
            .iter()
            .take(62)
            .map(|v| v["uri"].as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
        let parsed = crate::subscription::parse(&encoded).unwrap();
        assert_eq!(parsed.report.accepted, 62);
        let mut s = State::initial();
        s.add_subscription("Synthetic", parsed, 0.).unwrap();
        let c = compile_isolated(
            &s,
            Ports {
                mixed: 19100,
                controller: 19200,
                probes: vec![19300],
                bridges: BTreeMap::new(),
            },
            "A".repeat(32),
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!("sr-62-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("cfg.json");
        std::fs::write(&path, serde_json::to_vec(&c.mihomo).unwrap()).unwrap();
        let result = std::process::Command::new(exe)
            .arg("-t")
            .arg("-d")
            .arg(&dir)
            .arg("-f")
            .arg(path)
            .output()
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            result.status.success(),
            "Pinned core rejected synthetic 62-node config"
        );
    }
}

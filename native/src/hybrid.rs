//! Session-only Xray endpoint resolution and interface binding. No system DNS,
//! no plaintext fallback, no requests until explicitly preparing a session.
use crate::{state::Node, xray, Error, Result};
use ipnet::IpNet;
use reqwest::{blocking::Client, redirect::Policy, Version};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dns {
    Cloudflare,
    Quad9,
}
impl Dns {
    pub fn urls(self) -> [&'static str; 2] {
        match self {
            Self::Cloudflare => ["https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"],
            Self::Quad9 => [
                "https://9.9.9.9/dns-query",
                "https://149.112.112.112/dns-query",
            ],
        }
    }
    fn identity(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare-dns.com",
            Self::Quad9 => "dns.quad9.net",
        }
    }
}
fn subnet(n: IpAddr, p: IpNet) -> bool {
    n.is_ipv4() == p.addr().is_ipv4() && p.contains(&n)
}
pub fn public_ip(ip: IpAddr) -> bool {
    static BLOCK: OnceLock<Vec<IpNet>> = OnceLock::new();
    let blocked = BLOCK.get_or_init(|| {
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.88.99.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "2001::/23",
            "2001:db8::/32",
            "2002::/16",
            "3fff::/20",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect()
    });
    (!ip.is_ipv6() || subnet(ip, "2000::/3".parse().unwrap()))
        && !blocked.iter().any(|p| subnet(ip, *p))
}
fn hostname(host: &str) -> Result<String> {
    let s = host.trim_end_matches('.').to_ascii_lowercase();
    if s.len() > 253
        || !s.contains('.')
        || s.split('.').any(|l| {
            l.is_empty()
                || l.len() > 63
                || !l.as_bytes()[0].is_ascii_alphanumeric()
                || !l.as_bytes()[l.len() - 1].is_ascii_alphanumeric()
                || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || [
            ".local",
            ".lan",
            ".home",
            ".internal",
            ".arpa",
            ".localhost",
            ".invalid",
            ".test",
        ]
        .iter()
        .any(|p| s.ends_with(p))
    {
        return Err(Error::Invalid);
    }
    Ok(s)
}
pub fn eligible(node: &Node, ipv6: bool) -> bool {
    if !node.is_xray() {
        return false;
    }
    let Ok(out) = xray::validate_node(node) else {
        return false;
    };
    let s = &out["streamSettings"];
    let sec = s["security"].as_str().unwrap_or("");
    if !matches!(sec, "tls" | "reality") {
        return false;
    }
    let t = &s[if sec == "tls" {
        "tlsSettings"
    } else {
        "realitySettings"
    }];
    if t["serverName"].as_str().is_none_or(str::is_empty) || t.get("echConfigList").is_some() {
        return false;
    }
    let address = out["settings"]["address"].as_str().unwrap_or("");
    let literal = address.parse::<IpAddr>().ok();
    if s["network"] == "grpc"
        && sec == "reality"
        && literal.is_none()
        && s["grpcSettings"]["authority"]
            .as_str()
            .is_none_or(str::is_empty)
    {
        return false;
    }
    if !matches!(
        s["network"].as_str(),
        Some("raw" | "ws" | "httpupgrade" | "grpc" | "xhttp" | "hysteria")
    ) {
        return false;
    }
    match literal {
        Some(ip) => public_ip(ip) && (!ip.is_ipv6() || ipv6),
        None => hostname(address).is_ok(),
    }
}
fn qname(host: &str) -> Result<Vec<u8>> {
    let s = hostname(host)?;
    let mut out = vec![];
    for label in s.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes())
    }
    out.push(0);
    Ok(out)
}
fn u16at(b: &[u8], o: usize) -> Result<u16> {
    let x = b.get(o..o + 2).ok_or(Error::Invalid)?;
    Ok(u16::from_be_bytes([x[0], x[1]]))
}
fn name(b: &[u8], mut at: usize) -> Result<(String, usize)> {
    let mut labels = vec![];
    let mut seen = BTreeSet::new();
    let mut end = None;
    for _ in 0..128 {
        if !seen.insert(at) {
            return Err(Error::Invalid);
        }
        let n = *b.get(at).ok_or(Error::Invalid)?;
        if n & 0xc0 == 0xc0 {
            let target =
                ((n as usize & 0x3f) << 8) | *b.get(at + 1).ok_or(Error::Invalid)? as usize;
            if target >= at {
                return Err(Error::Invalid);
            }
            if end.is_none() {
                end = Some(at + 2)
            }
            at = target;
            continue;
        }
        if n & 0xc0 != 0 {
            return Err(Error::Invalid);
        }
        at += 1;
        if n == 0 {
            let s = labels.join(".").to_ascii_lowercase();
            if s.len() > 253 {
                return Err(Error::Invalid);
            }
            return Ok((s, end.unwrap_or(at)));
        }
        let label = b.get(at..at + n as usize).ok_or(Error::Invalid)?;
        if !label.is_ascii() {
            return Err(Error::Invalid);
        }
        labels.push(std::str::from_utf8(label).map_err(|_| Error::Invalid)?);
        at += n as usize;
    }
    Err(Error::Invalid)
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    InvalidHostname,
    Deadline,
    Http2,
    HttpStatus,
    Transport,
    ContentType,
    Malformed,
    Nxdomain,
    Servfail,
    Refused,
    NoAddress,
    Nonpublic,
    HostLimit,
}
pub fn parse_response(
    b: &[u8],
    ident: u16,
    host: &str,
    qtype: u16,
) -> std::result::Result<Vec<IpAddr>, Failure> {
    parse_inner(b, ident, host, qtype).map_err(|_| Failure::Malformed)?
}
fn parse_inner(
    b: &[u8],
    ident: u16,
    host: &str,
    qtype: u16,
) -> Result<std::result::Result<Vec<IpAddr>, Failure>> {
    if b.len() < 12 || b.len() > 65535 || !matches!(qtype, 1 | 28) {
        return Err(Error::Invalid);
    }
    let flags = u16at(b, 2)?;
    let an = u16at(b, 6)?;
    let ns = u16at(b, 8)?;
    let ar = u16at(b, 10)?;
    if u16at(b, 0)? != ident
        || flags & 0x8000 == 0
        || flags & 0x0200 != 0
        || flags & 0x7800 != 0
        || u16at(b, 4)? != 1
        || an > 64
        || u32::from(ns) + u32::from(ar) > 128
    {
        return Err(Error::Invalid);
    }
    let (n, mut offset) = name(b, 12)?;
    if n != host || u16at(b, offset)? != qtype || u16at(b, offset + 2)? != 1 {
        return Err(Error::Invalid);
    }
    match flags & 0xf {
        0 => (),
        2 => return Ok(Err(Failure::Servfail)),
        3 => return Ok(Err(Failure::Nxdomain)),
        5 => return Ok(Err(Failure::Refused)),
        _ => return Ok(Err(Failure::Malformed)),
    }
    offset += 4;
    let mut answers = BTreeMap::<String, Vec<IpAddr>>::new();
    let mut aliases = BTreeMap::<String, String>::new();
    let mut nonpublic = BTreeSet::new();
    for i in 0..usize::from(an) + usize::from(ns) + usize::from(ar) {
        let (n, o) = name(b, offset)?;
        offset = o;
        let typ = u16at(b, offset)?;
        let cls = u16at(b, offset + 2)?;
        let len = u16at(b, offset + 8)? as usize;
        offset += 10;
        let end = offset + len;
        let bytes = b.get(offset..end).ok_or(Error::Invalid)?;
        if i < an as usize && cls == 1 {
            if typ == 5 {
                let (cname, cursor) = name(b, offset)?;
                if cursor != end
                    || hostname(&cname).is_err()
                    || aliases.get(&n).is_some_and(|s| s != &cname)
                {
                    return Err(Error::Invalid);
                }
                aliases.insert(n, cname);
            } else if typ == qtype {
                let ip: IpAddr = if qtype == 1 {
                    Ipv4Addr::from(<[u8; 4]>::try_from(bytes).map_err(|_| Error::Invalid)?).into()
                } else {
                    Ipv6Addr::from(<[u8; 16]>::try_from(bytes).map_err(|_| Error::Invalid)?).into()
                };
                if public_ip(ip) {
                    answers.entry(n).or_default().push(ip);
                } else {
                    nonpublic.insert(n);
                }
            }
        }
        offset = end;
    }
    if offset != b.len() {
        return Err(Error::Invalid);
    }
    let mut current = host;
    let mut seen = BTreeSet::new();
    for _ in 0..16 {
        if !seen.insert(current) {
            return Err(Error::Invalid);
        }
        if let Some(c) = aliases.get(current) {
            if answers.contains_key(current) {
                return Err(Error::Invalid);
            }
            current = c;
            continue;
        }
        if let Some(v) = answers.get(current) {
            return Ok(Ok(v.clone()));
        }
        return Ok(Err(if nonpublic.contains(current) {
            Failure::Nonpublic
        } else {
            Failure::NoAddress
        }));
    }
    Err(Error::Invalid)
}
fn doh(
    host: &str,
    provider: Dns,
    qtype: u16,
    deadline: Instant,
) -> std::result::Result<IpAddr, Failure> {
    let host = hostname(host).map_err(|_| Failure::InvalidHostname)?;
    let ident = u16::from_be_bytes(uuid::Uuid::new_v4().as_bytes()[..2].try_into().unwrap());
    let mut packet = vec![];
    for n in [ident, 0x0100, 1, 0, 0, 0] {
        packet.extend(n.to_be_bytes())
    }
    packet.extend(qname(&host).map_err(|_| Failure::InvalidHostname)?);
    packet.extend(qtype.to_be_bytes());
    packet.extend(1u16.to_be_bytes());
    let mut failure = Failure::Transport;
    for endpoint in provider.urls() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Failure::Deadline);
        }
        let u = url::Url::parse(endpoint).map_err(|_| Failure::Malformed)?;
        let ip = u
            .host_str()
            .ok_or(Failure::Malformed)?
            .parse::<IpAddr>()
            .map_err(|_| Failure::Malformed)?;
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .resolve(provider.identity(), SocketAddr::new(ip, 443))
            .http2_prior_knowledge()
            .connect_timeout(remaining.min(Duration::from_secs(3)))
            .timeout(remaining.min(Duration::from_secs(5)))
            .build()
            .map_err(|_| Failure::Http2)?;
        let r = client
            .post(format!("https://{}/dns-query", provider.identity()))
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(packet.clone())
            .send();
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                failure = if e.is_timeout() {
                    Failure::Deadline
                } else {
                    Failure::Transport
                };
                continue;
            }
        };
        if r.version() != Version::HTTP_2 {
            failure = Failure::Http2;
            continue;
        }
        if !r.status().is_success() {
            failure = Failure::HttpStatus;
            continue;
        }
        if !r
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| {
                s.split(';')
                    .next()
                    .is_some_and(|x| x.trim().eq_ignore_ascii_case("application/dns-message"))
            })
        {
            failure = Failure::ContentType;
            continue;
        }
        let mut b = vec![];
        if r.take(65536).read_to_end(&mut b).is_err() {
            failure = Failure::Transport;
            continue;
        }
        match parse_response(&b, ident, &host, qtype) {
            Ok(v) => return v.first().copied().ok_or(Failure::NoAddress),
            Err(e) => {
                failure = e;
                if matches!(
                    e,
                    Failure::Nxdomain | Failure::Refused | Failure::NoAddress | Failure::Nonpublic
                ) {
                    break;
                }
            }
        }
    }
    Err(failure)
}
pub struct Resolution {
    pub(crate) ips: BTreeMap<String, IpAddr>,
    pub(crate) failures: BTreeMap<String, usize>,
}
impl Resolution {
    pub fn count(&self) -> usize {
        self.ips.len()
    }
    pub fn report(&self) -> Value {
        json!({"resolved":self.ips.len(),"failures":self.failures})
    }
}
pub fn resolve_nodes(nodes: &[&Node], provider: Dns, ipv6: bool) -> Resolution {
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut ips = BTreeMap::new();
    let mut by_host = BTreeMap::<String, Vec<String>>::new();
    for n in nodes.iter().filter(|n| !n.excluded && eligible(n, ipv6)) {
        let out = n.outbound.as_ref().unwrap();
        let address = out["settings"]["address"].as_str().unwrap_or("");
        if let Ok(ip) = address.parse() {
            ips.insert(n.id.clone(), ip);
        } else {
            by_host
                .entry(address.into())
                .or_default()
                .push(n.id.clone());
        }
    }
    let mut failures = BTreeMap::new();
    let tasks = Mutex::new(VecDeque::from(
        by_host
            .iter()
            .take(64)
            .map(|(h, ids)| (h.clone(), ids.clone()))
            .collect::<Vec<_>>(),
    ));
    let results = Mutex::new(Vec::new());
    let skipped: usize = by_host.iter().skip(64).map(|(_, ids)| ids.len()).sum();
    if skipped > 0 {
        failures.insert("host_limit".into(), skipped);
    }
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let tasks = &tasks;
            let results = &results;
            scope.spawn(move || loop {
                let task = tasks.lock().unwrap().pop_front();
                let Some((host, ids)) = task else { break };
                let result = doh(&host, provider, 1, deadline).or_else(|e| {
                    if ipv6 && Instant::now() < deadline {
                        doh(&host, provider, 28, deadline)
                    } else {
                        Err(e)
                    }
                });
                results.lock().unwrap().push((ids, result));
            });
        }
    });
    for (ids, result) in results.into_inner().unwrap() {
        match result {
            Ok(ip) => {
                for id in ids {
                    ips.insert(id, ip);
                }
            }
            Err(e) => {
                let key = serde_json::to_value(e)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string();
                *failures.entry(key).or_default() += ids.len();
            }
        }
    }
    Resolution { ips, failures }
}
pub(crate) fn bound_outbounds(
    config: &mut Value,
    nodes: &[&Node],
    resolution: &Resolution,
    alias: &str,
    ipv6: bool,
) -> Result<()> {
    if alias.is_empty() || alias.len() > 120 || alias.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid);
    }
    let out = config["outbounds"].as_array_mut().ok_or(Error::Invalid)?;
    if out.len() != resolution.ips.len() + 1
        || out.first().is_none_or(|o| o["protocol"] != "blackhole")
    {
        return Err(Error::Invalid);
    }
    for ob in out.iter_mut().skip(1) {
        let id = ob["tag"].as_str().ok_or(Error::Invalid)?;
        let node = nodes.iter().find(|n| n.id == id).ok_or(Error::Invalid)?;
        if !eligible(node, ipv6) || xray::validate_node(node)? != *ob {
            return Err(Error::Insecure);
        }
        let ip = *resolution.ips.get(id).ok_or(Error::Missing)?;
        if !public_ip(ip) || ip.is_ipv6() && !ipv6 {
            return Err(Error::Insecure);
        }
        if let Some(old) = ob["settings"]["address"]
            .as_str()
            .and_then(|a| a.parse::<IpAddr>().ok())
        {
            if old != ip {
                return Err(Error::Insecure);
            }
        }
        ob["settings"]["address"] = json!(ip.to_string());
        ob["streamSettings"]["sockopt"] = json!({"interface":alias});
    }
    Ok(())
}
pub(crate) fn guard_rules(resolution: &Resolution, path: &str) -> Result<Vec<String>> {
    if path.is_empty()
        || path.len() > 1024
        || path.contains(',')
        || path.chars().any(|c| c.is_control())
    {
        return Err(Error::Invalid);
    }
    let mut rules = vec![format!("PROCESS-PATH,{path},REJECT")];
    for ip in resolution.ips.values().copied().collect::<BTreeSet<_>>() {
        if !public_ip(ip) {
            return Err(Error::Insecure);
        }
        rules.push(format!(
            "{},{}/{},REJECT,no-resolve",
            if ip.is_ipv4() { "IP-CIDR" } else { "IP-CIDR6" },
            ip,
            if ip.is_ipv4() { 32 } else { 128 }
        ));
    }
    Ok(rules)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deny_nonpublic_and_mapped() {
        for s in [
            "127.0.0.1",
            "10.0.0.1",
            "192.0.2.1",
            "198.18.0.2",
            "::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2001:db8::1",
        ] {
            assert!(!public_ip(s.parse().unwrap()), "{s}")
        }
        assert!(public_ip("8.8.8.8".parse().unwrap()));
        assert!(public_ip("2606:4700:4700::1111".parse().unwrap()));
    }
    #[test]
    fn strict_dns_wire() {
        let mut b = vec![];
        for n in [123u16, 0x8180, 1, 1, 0, 0] {
            b.extend(n.to_be_bytes())
        }
        b.extend(qname("example.com").unwrap());
        b.extend([0, 1, 0, 1]);
        b.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 8, 8, 8, 8]);
        assert_eq!(
            parse_response(&b, 123, "example.com", 1).unwrap(),
            vec!["8.8.8.8".parse::<IpAddr>().unwrap()]
        );
        assert!(parse_response(&b, 124, "example.com", 1).is_err());
        let n = b.len();
        b[n - 4] = 127;
        assert_eq!(
            parse_response(&b, 123, "example.com", 1),
            Err(Failure::Nonpublic)
        );
        b.push(0);
        assert_eq!(
            parse_response(&b, 123, "example.com", 1),
            Err(Failure::Malformed)
        );
    }
}

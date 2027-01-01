//! Bounded native URI subset. Unsupported advanced parameters are rejected, never stripped.
//! No subscription fetch, DNS, external connections or credential logging in this module.
use crate::{
    state::{Node, INPUT_LIMIT},
    Error, Result,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE},
    Engine as _,
};
use percent_encoding::percent_decode_str;
use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

type Query = BTreeMap<String, String>;
pub(crate) fn clean(s: &str) -> bool {
    !s.chars().any(|c| c.is_control())
}
pub(crate) fn dec(s: &str, plus: bool) -> Result<String> {
    let x = if plus {
        s.replace('+', " ")
    } else {
        s.to_owned()
    };
    for (i, b) in x.bytes().enumerate() {
        if b == b'%'
            && !x
                .as_bytes()
                .get(i + 1..i + 3)
                .is_some_and(|p| p.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(Error::Invalid);
        }
    }
    let d = percent_decode_str(&x)
        .decode_utf8()
        .map_err(|_| Error::Invalid)?
        .into_owned();
    if !clean(&d) {
        return Err(Error::Invalid);
    }
    Ok(d)
}
fn decode64(s: &str) -> Result<String> {
    let mut t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if t.is_empty()
        || t.len() > INPUT_LIMIT
        || !t
            .trim_end_matches('=')
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
        || t.len() - t.trim_end_matches('=').len() > 2
    {
        return Err(Error::Invalid);
    }
    t.truncate(t.trim_end_matches('=').len());
    if t.len() % 4 == 1 {
        return Err(Error::Invalid);
    }
    while t.len() % 4 != 0 {
        t.push('=')
    }
    let bytes = STANDARD
        .decode(&t)
        .or_else(|_| URL_SAFE.decode(&t))
        .map_err(|_| Error::Invalid)?;
    let text = String::from_utf8(bytes).map_err(|_| Error::Invalid)?;
    Ok(text.trim_start_matches('\u{feff}').to_owned())
}
fn query(raw: Option<&str>) -> Result<Query> {
    let mut q = Query::new();
    let raw = raw.unwrap_or("");
    if raw.is_empty() {
        return Ok(q);
    }
    for (i, pair) in raw.split('&').enumerate() {
        if i >= 100 {
            return Err(Error::Limit);
        }
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = dec(k, true)?;
        let v = dec(v, true)?;
        if let Some(old) = q.get(&k) {
            if old != &v || matches!(k.as_str(), "fm" | "heartbeatPeriod") {
                return Err(Error::Invalid);
            }
        }
        q.insert(k, v);
    }
    Ok(q)
}
fn take(q: &mut Query, key: &str, default: &str) -> String {
    q.remove(key).unwrap_or_else(|| default.into())
}
fn alias(q: &mut Query, keys: &[&str], default: &str) -> Result<String> {
    let mut out = None;
    for key in keys {
        if let Some(v) = q.remove(*key) {
            match &out {
                None => out = Some(v),
                Some(old) if old.is_empty() => out = Some(v),
                Some(old) if v.is_empty() || old == &v => (),
                _ => return Err(Error::Invalid),
            }
        }
    }
    Ok(out.unwrap_or_else(|| default.into()))
}
fn boolean(v: &str) -> Result<bool> {
    match v.to_ascii_lowercase().as_str() {
        "" | "false" | "0" | "no" => Ok(false),
        "true" | "1" | "yes" => Ok(true),
        _ => Err(Error::Invalid),
    }
}
fn insecure(q: &mut Query) -> Result<()> {
    for key in [
        "allowInsecure",
        "allow_insecure",
        "insecure",
        "skip-cert-verify",
        "skipCertVerify",
        "insecureSkipVerify",
    ] {
        if let Some(v) = q.remove(key) {
            if boolean(&v)? {
                return Err(Error::Insecure);
            }
        }
    }
    Ok(())
}
fn uint(v: &str, min: u32, max: u32) -> Result<u32> {
    let n = v.parse::<u32>().map_err(|_| Error::Invalid)?;
    if !(min..=max).contains(&n) {
        return Err(Error::Invalid);
    }
    Ok(n)
}
fn put(x: &mut Map<String, Value>, key: &str, v: String) {
    if !v.is_empty() {
        x.insert(key.into(), v.into());
    }
}
// Match Python json.dumps(sort_keys=True, ensure_ascii=False) separators exactly to preserve existing node IDs.
pub(crate) fn canonical(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Object(m) => {
            out.push('{');
            let mut keys: Vec<_> = m.keys().collect();
            keys.sort();
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ")
                }
                out.push_str(&serde_json::to_string(k).map_err(|_| Error::Invalid)?);
                out.push_str(": ");
                canonical(&m[k], out)?;
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, val) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ")
                }
                canonical(val, out)?;
            }
            out.push(']');
        }
        _ => out.push_str(&serde_json::to_string(v).map_err(|_| Error::Invalid)?),
    }
    Ok(())
}
fn finish(mut x: Map<String, Value>, label: &str) -> Result<Node> {
    let mut repr = String::new();
    canonical(&Value::Object(x.clone()), &mut repr)?;
    if repr.len() > 65536 {
        return Err(Error::Limit);
    }
    let hash = format!("{:x}", Sha256::digest(repr.as_bytes()));
    let id = format!("N-{}", &hash[..20]);
    let label: String = label
        .trim()
        .chars()
        .take(100)
        .filter(|c| !c.is_control())
        .collect();
    let secretlike = label.contains("://")
        || label
            .split(|c: char| !(c.is_ascii_alphanumeric() || "_=-".contains(c)))
            .any(|s| s.len() >= 32)
        || label
            .split_whitespace()
            .any(|s| uuid::Uuid::parse_str(s).is_ok());
    let label = if label.is_empty() || secretlike {
        id.clone()
    } else {
        label
    };
    x.insert("name".into(), id.clone().into());
    Ok(Node {
        id,
        label,
        config: Value::Object(x),
        backend: None,
        outbound: None,
        excluded: false,
        extra: Map::new(),
    })
}
fn tls(q: &mut Query, x: &mut Map<String, Value>, typ: &str, sec: &str) -> Result<()> {
    if !matches!(sec, "none" | "tls" | "reality") {
        return Err(Error::Unsupported);
    }
    if matches!(typ, "trojan" | "hysteria2" | "tuic" | "anytls") && sec == "none" {
        return Err(Error::Insecure);
    }
    if sec == "reality" && !matches!(typ, "vless" | "vmess" | "trojan") {
        return Err(Error::Unsupported);
    }
    if matches!(
        typ,
        "vless" | "vmess" | "trojan" | "hysteria2" | "tuic" | "http" | "socks5"
    ) {
        x.insert("tls".into(), json!(sec != "none"));
    }
    let sni = alias(q, &["sni", "servername", "peer"], "")?;
    let fp = alias(q, &["fp", "client-fingerprint"], "")?;
    let pin = alias(q, &["pcs", "pinSHA256", "fingerprint"], "")?;
    let alpn = take(q, "alpn", "");
    if sec == "none" && [&sni, &fp, &pin, &alpn].iter().any(|s| !s.is_empty()) {
        return Err(Error::Invalid);
    }
    if matches!(typ, "hysteria2" | "tuic") && !fp.is_empty() {
        return Err(Error::Unsupported);
    }
    put(
        x,
        if matches!(typ, "vless" | "vmess") {
            "servername"
        } else {
            "sni"
        },
        sni,
    );
    put(x, "client-fingerprint", fp);
    put(x, "fingerprint", pin);
    if !alpn.is_empty() {
        let a: Vec<_> = alpn.split(',').map(str::trim).collect();
        if a.iter().any(|v| v.is_empty()) {
            return Err(Error::Invalid);
        }
        x.insert("alpn".into(), json!(a));
    }
    let key = alias(q, &["pbk", "publicKey"], "")?;
    let sid = take(q, "sid", "");
    let spx = alias(q, &["spx", "spiderX"], "")?;
    if sec == "reality" {
        if key.is_empty()
            || sid.len() > 16
            || sid.len() % 2 != 0
            || !sid.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Invalid);
        }
        let mut reality = json!({"public-key":key,"short-id":sid});
        if let Some(v) = q.remove("support-x25519mlkem768") {
            reality["support-x25519mlkem768"] = json!(boolean(&v)?)
        }
        x.insert("reality-opts".into(), reality);
        x.entry("client-fingerprint").or_insert(json!("chrome"));
        for k in ["pqv", "mldsa65Verify"] {
            if q.get(k).is_some_and(String::is_empty) {
                q.remove(k);
            }
        }
    } else if !key.is_empty() || !sid.is_empty() || !spx.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn transport(q: &mut Query, x: &mut Map<String, Value>, typ: &str) -> Result<()> {
    let mut net = take(q, "type", "tcp").to_ascii_lowercase();
    if net.is_empty() || net == "raw" {
        net = "tcp".into()
    }
    let header = take(q, "headerType", "").to_ascii_lowercase();
    if net == "tcp" && header == "http" {
        net = "http".into()
    } else if net == "http" && matches!(header.as_str(), "" | "none") {
        net = "h2".into()
    } else if !matches!(header.as_str(), "" | "none") {
        return Err(Error::Unsupported);
    }
    if !matches!(typ, "vless" | "vmess" | "trojan") {
        return if net == "tcp" {
            Ok(())
        } else {
            Err(Error::Unsupported)
        };
    }
    if matches!(net.as_str(), "http" | "h2") && typ == "trojan" {
        return Err(Error::Unsupported);
    }
    let host = take(q, "host", "");
    let path = take(q, "path", "");
    x.insert(
        "network".into(),
        json!(if net == "httpupgrade" { "ws" } else { &net }),
    );
    match net.as_str() {
        "tcp" => {
            if !matches!(path.as_str(), "" | "/")
                || !host.is_empty()
                    && !([x.get("servername"), x.get("server")]
                        .iter()
                        .any(|v| v.and_then(Value::as_str) == Some(host.as_str())))
            {
                return Err(Error::Unsupported);
            }
        }
        "ws" | "httpupgrade" => {
            let path = if path.is_empty() { "/".into() } else { path };
            let mut opts = json!({"path":path});
            if !host.is_empty() {
                opts["headers"] = json!({"Host":host})
            }
            if path.split_once('?').is_some_and(|(_, query)| {
                query
                    .split('&')
                    .any(|p| p.starts_with("ed=") || p.starts_with("eh="))
            }) {
                return Err(Error::Unsupported);
            }
            let ed = take(q, "ed", "");
            let eh = take(q, "eh", "");
            if net == "httpupgrade" {
                opts["v2ray-http-upgrade"] = json!(true)
            }
            if !ed.is_empty() {
                let n = uint(&ed, 0, 65535)?;
                if net == "httpupgrade" {
                    opts["v2ray-http-upgrade-fast-open"] = json!(n != 0)
                } else {
                    opts["max-early-data"] = json!(n);
                    opts["early-data-header-name"] = json!(if eh.is_empty() {
                        "Sec-WebSocket-Protocol"
                    } else {
                        &eh
                    })
                }
            } else if !eh.is_empty() {
                opts["early-data-header-name"] = json!(eh)
            }
            x.insert("ws-opts".into(), opts);
        }
        "grpc" => {
            let service = alias(q, &["serviceName", "service-name"], &path)?;
            if !path.is_empty() && service != path {
                return Err(Error::Invalid);
            }
            let authority = alias(q, &["authority"], &host)?;
            if !authority.is_empty()
                && !["servername", "sni", "server"]
                    .iter()
                    .any(|k| x.get(*k).and_then(Value::as_str) == Some(authority.as_str()))
            {
                return Err(Error::Unsupported);
            }
            if !matches!(take(q, "mode", "").as_str(), "" | "gun" | "single")
                || boolean(&take(q, "multiMode", "false"))?
            {
                return Err(Error::Unsupported);
            }
            x.insert("grpc-opts".into(), json!({"grpc-service-name":service}));
        }
        "h2" => {
            let mut o = json!({"path":if path.is_empty(){"/"}else{&path}});
            if !host.is_empty() {
                o["host"] = json!(host.split(',').collect::<Vec<_>>())
            }
            x.insert("h2-opts".into(), o);
        }
        "http" => {
            let mut o = json!({"path":[if path.is_empty(){"/"}else{&path}]});
            if !host.is_empty() {
                o["headers"] = json!({"Host":[host]})
            }
            if let Some(v) = q.remove("method") {
                o["method"] = json!(v)
            }
            x.insert("http-opts".into(), o);
        }
        "xhttp" | "splithttp" => {
            if typ != "vless" || q.contains_key("extra") || q.contains_key("downloadSettings") {
                return Err(Error::Unsupported);
            }
            x.insert("network".into(), json!("xhttp"));
            let mode = take(q, "mode", "");
            if !matches!(
                mode.as_str(),
                "" | "auto" | "stream-one" | "stream-up" | "packet-up"
            ) {
                return Err(Error::Unsupported);
            }
            let mut opts = Map::new();
            put(&mut opts, "host", host);
            put(&mut opts, "path", path);
            put(&mut opts, "mode", mode);
            x.insert("xhttp-opts".into(), Value::Object(opts));
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}
fn uri(line: &str) -> Result<Node> {
    if line.len() > 65536 {
        return Err(Error::Limit);
    }
    let (prefix, body) = line.split_once("://").ok_or(Error::Invalid)?;
    let lower = prefix.to_ascii_lowercase();
    let typ = match lower.as_str() {
        "hy2" => "hysteria2",
        "https" => "http",
        "socks" | "socks5h" => "socks5",
        "vless" | "vmess" | "trojan" | "ss" | "hysteria2" | "tuic" | "http" | "socks5"
        | "anytls" => &lower,
        _ => return Err(Error::Unsupported),
    };
    if typ == "vmess" && !body.split('#').next().unwrap_or("").contains('@') {
        return Err(Error::Unsupported);
    }
    if !body.split(['#', '?']).next().unwrap_or("").contains('@') && typ == "ss" {
        return Err(Error::Unsupported);
    }
    let u = Url::parse(&format!("{typ}://{body}")).map_err(|_| Error::Invalid)?;
    if !matches!(u.path(), "" | "/") {
        return Err(Error::Unsupported);
    }
    let host = u.host_str().ok_or(Error::Invalid)?.trim_matches(['[', ']']);
    if host.is_empty()
        || host.len() > 253
        || (!host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':')))
    {
        return Err(Error::Invalid);
    }
    let port = u
        .port()
        .or(if typ == "hysteria2" { Some(443) } else { None })
        .ok_or(Error::Invalid)?;
    if port == 0 {
        return Err(Error::Invalid);
    }
    let mut q = query(u.query())?;
    insecure(&mut q)?;
    // Only syntactically empty mask is known to do nothing. Nonempty mask arrays and heartbeat require the native Xray converter.
    if matches!(typ, "vless" | "hysteria2")
        && q.get("fm").is_some_and(|v| crate::xray::empty_mask(v))
    {
        q.remove("fm");
    }
    if typ == "vless"
        && q.get("type").is_some_and(|v| v.eq_ignore_ascii_case("ws"))
        && q.get("heartbeatPeriod").is_some_and(|v| v == "0")
    {
        q.remove("heartbeatPeriod");
    }
    let mut x = json!({"type":typ,"server":host,"port":port,"udp":true})
        .as_object()
        .unwrap()
        .clone();
    let user = dec(u.username(), false)?;
    let pass = u.password().map(|p| dec(p, false)).transpose()?;
    if matches!(typ, "vless" | "vmess") {
        if pass.is_some() {
            return Err(Error::Invalid);
        }
        let id = uuid::Uuid::parse_str(&user)
            .map_err(|_| Error::Invalid)?
            .hyphenated()
            .to_string();
        x.insert("uuid".into(), json!(id));
    } else if typ == "ss" {
        let auth = if let Some(p) = pass {
            format!("{user}:{p}")
        } else {
            decode64(&user)?
        };
        let (cipher, password) = auth.split_once(':').ok_or(Error::Invalid)?;
        if cipher.is_empty() || password.is_empty() {
            return Err(Error::Invalid);
        }
        x.insert("cipher".into(), json!(cipher));
        x.insert("password".into(), json!(password));
        if q.get("plugin").is_some_and(String::is_empty) {
            q.remove("plugin");
        }
        let uot = alias(&mut q, &["uot", "udp-over-tcp"], "")?;
        if !uot.is_empty() {
            x.insert("udp-over-tcp".into(), json!(boolean(&uot)?));
        }
        if let Some(v) = q.remove("udp-over-tcp-version") {
            x.insert("udp-over-tcp-version".into(), json!(uint(&v, 1, 2)?));
        }
    } else if matches!(typ, "http" | "socks5") {
        if !u.username().is_empty() {
            put(&mut x, "username", user)
        }
        if let Some(p) = pass {
            x.insert("password".into(), json!(p));
        }
    } else if typ == "tuic" {
        if user.is_empty() {
            return Err(Error::Invalid);
        }
        if let Some(p) = pass {
            if p.is_empty() {
                return Err(Error::Invalid);
            }
            let id = uuid::Uuid::parse_str(&user)
                .map_err(|_| Error::Invalid)?
                .hyphenated()
                .to_string();
            x.insert("uuid".into(), json!(id));
            x.insert("password".into(), json!(p));
        } else {
            x.insert("token".into(), json!(user));
        }
    } else {
        let auth = if let Some(p) = pass {
            format!("{user}:{p}")
        } else {
            user
        };
        if auth.is_empty() {
            return Err(Error::Invalid);
        }
        x.insert("password".into(), json!(auth));
    }
    if typ != "ss" {
        let default =
            if matches!(typ, "vless" | "vmess" | "socks5") || typ == "http" && lower != "https" {
                "none"
            } else {
                "tls"
            };
        let sec = take(&mut q, "security", default).to_ascii_lowercase();
        if lower == "https" && sec != "tls" {
            return Err(Error::Insecure);
        }
        tls(&mut q, &mut x, typ, &sec)?;
    }
    if matches!(typ, "vless" | "vmess") {
        let enc = take(
            &mut q,
            "encryption",
            if typ == "vless" { "none" } else { "auto" },
        );
        if typ == "vless" {
            if !matches!(enc.as_str(), "" | "none") {
                return Err(Error::Unsupported);
            }
            let flow = take(&mut q, "flow", "");
            if !matches!(flow.as_str(), "" | "xtls-rprx-vision") {
                return Err(Error::Unsupported);
            }
            put(&mut x, "flow", flow);
        } else {
            x.insert(
                "cipher".into(),
                json!(if enc.is_empty() { "auto" } else { &enc }),
            );
            x.insert(
                "alterId".into(),
                json!(uint(&take(&mut q, "alterId", "0"), 0, 65535)?),
            );
        }
        let packet = alias(&mut q, &["packetEncoding", "packet-encoding"], "")?;
        match packet.as_str() {
            "" => (),
            "none" => {
                x.insert("xudp".into(), json!(false));
            }
            "packet" | "packetaddr" | "xudp" => {
                x.insert(
                    "packet-encoding".into(),
                    json!(if packet == "packet" {
                        "packetaddr"
                    } else {
                        &packet
                    }),
                );
            }
            _ => return Err(Error::Unsupported),
        }
    }
    if matches!(typ, "vless" | "vmess" | "trojan") {
        transport(&mut q, &mut x, typ)?
    } else if !matches!(take(&mut q, "type", "tcp").as_str(), "" | "tcp") {
        return Err(Error::Unsupported);
    }
    if typ == "hysteria2" {
        for k in ["obfs", "obfs-password", "up", "down"] {
            if let Some(v) = q.remove(k) {
                put(&mut x, k, v);
            }
        }
    }
    if !q.is_empty() {
        return Err(Error::Unsupported);
    }
    let label = dec(u.fragment().unwrap_or(""), false)?;
    finish(x, &label)
}
#[derive(Default, Serialize, Debug, PartialEq, Eq)]
pub struct Report {
    pub format: String,
    pub total: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub duplicates: usize,
    pub unsupported: usize,
    pub invalid: usize,
    pub insecure: usize,
    pub protocols: BTreeMap<String, usize>,
}
pub struct Import {
    pub nodes: Vec<Node>,
    pub report: Report,
}
pub fn parse(text: &str) -> Result<Import> {
    if text.len() > INPUT_LIMIT {
        return Err(Error::Limit);
    }
    let mut text = text.trim().trim_start_matches('\u{feff}').to_owned();
    if text.is_empty() {
        return Err(Error::Invalid);
    }
    let mut fmt = "URI";
    if !text.contains("://") {
        if let Ok(decoded) = decode64(&text) {
            if decoded.contains("://") {
                text = decoded;
                fmt = "Base64 URI";
            }
        }
    }
    if text.starts_with(['{', '[']) || text.lines().any(|l| l.trim_start().starts_with("proxies:"))
    {
        return Err(Error::Unsupported);
    }
    let mut report = Report {
        format: fmt.into(),
        ..Default::default()
    };
    let mut nodes = Vec::new();
    let mut seen = BTreeSet::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        report.total += 1;
        if report.total > 500 {
            report.unsupported += 1;
            continue;
        }
        match uri(line).or_else(|e| {
            if e == Error::Unsupported && crate::xray::has_advanced(line) {
                crate::xray::convert_uri(line)
            } else {
                Err(e)
            }
        }) {
            Ok(n) => {
                if seen.insert(n.id.clone()) {
                    *report.protocols.entry(n.protocol().into()).or_default() += 1;
                    nodes.push(n);
                } else {
                    report.duplicates += 1
                }
            }
            Err(Error::Insecure) => report.insecure += 1,
            Err(Error::Unsupported | Error::Limit) => report.unsupported += 1,
            Err(_) => report.invalid += 1,
        }
    }
    report.accepted = nodes.len();
    report.rejected = report.insecure + report.unsupported + report.invalid;
    if report.total == 0 {
        return Err(Error::Invalid);
    }
    Ok(Import { nodes, report })
}
#[cfg(test)]
mod tests {
    use super::*;
    const A:&str="vless://00000000-0000-4000-8000-000000000033@example.invalid:443?security=tls&type=ws&path=%2Ftest&sni=example.invalid#One";
    #[test]
    fn stable_id_and_duplicates() {
        let result = parse(&format!("{A}\n{A}")).unwrap();
        assert_eq!(result.report.accepted, 1);
        assert_eq!(result.report.duplicates, 1);
        assert_eq!(result.nodes[0].config["network"], "ws");
        assert_eq!(
            parse(&STANDARD.encode(A)).unwrap().nodes[0].id,
            result.nodes[0].id
        );
    }
    #[test]
    fn unsafe_and_advanced_rejected() {
        let a = A.replace("#One", "&allowInsecure=1#test");
        let b = A.replace("#One", "&fm=%7B%22tcp%22%3A%5B%7B%7D%5D%7D#test");
        let c = A.replace("#One", "&heartbeatPeriod=9#test");
        let r = parse(&format!("{a}\n{b}\n{c}")).unwrap().report;
        assert_eq!(r.insecure, 1);
        assert_eq!(r.invalid, 1);
        assert_eq!(r.accepted, 1);
    }
}

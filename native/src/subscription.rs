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
    let node = Node {
        id,
        label,
        config: Value::Object(x),
        backend: None,
        outbound: None,
        excluded: false,
        extra: Map::new(),
    };
    crate::config::validate_mihomo(&node)?;
    Ok(node)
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
            if let Some((base, query_text)) = path.split_once('?') {
                let mut inner = query(Some(query_text))?;
                for key in ["ed", "eh"] {
                    if let Some(v) = inner.remove(key) {
                        if q.get(key).is_some_and(|old| old != &v) {
                            return Err(Error::Invalid);
                        }
                        q.insert(key.into(), v);
                    }
                }
                let remaining = query_text
                    .split('&')
                    .filter(|part| {
                        dec(part.split_once('=').map(|p| p.0).unwrap_or(part), true)
                            .is_ok_and(|k| !matches!(k.as_str(), "ed" | "eh"))
                    })
                    .collect::<Vec<_>>()
                    .join("&");
                opts["path"] = json!(if remaining.is_empty() {
                    base.to_owned()
                } else {
                    format!("{base}?{remaining}")
                });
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
            if typ != "vless" {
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
            if let Some(extra) = q.remove("extra") {
                if !extra.is_empty() {
                    for (k, v) in xhttp_extra(&crate::xray::bounded_json(&extra)?, x)? {
                        merge(&mut opts, &k, v)?;
                    }
                }
            }
            if let Some(d) = q.remove("downloadSettings") {
                merge(
                    &mut opts,
                    "download-settings",
                    xhttp_download(&crate::xray::bounded_json(&d)?, x)?,
                )?;
            }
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
        return vmess_json(body.split('#').next().unwrap_or(""));
    }
    let mut body = body.to_owned();
    if typ == "ss" && !body.split(['#', '?']).next().unwrap_or("").contains('@') {
        let (raw, fragment) = body.split_once('#').unwrap_or((&body, ""));
        let (encoded, query) = raw.split_once('?').unwrap_or((raw, ""));
        let raw = decode64(&dec(encoded.trim_end_matches('/'), false)?)?;
        let (auth, dest) = raw.rsplit_once('@').ok_or(Error::Invalid)?;
        let (cipher, password) = auth.split_once(':').ok_or(Error::Invalid)?;
        body = format!(
            "{}:{}@{}{}{}",
            quote(cipher),
            quote(password),
            dest,
            if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            },
            if fragment.is_empty() {
                String::new()
            } else {
                format!("#{fragment}")
            }
        );
    }
    let mut hopping = None;
    let mut explicit_port = None;
    {
        let authority = body.split(['/', '?', '#']).next().unwrap_or("");
        let dest = authority.rsplit('@').next().unwrap_or("");
        if let Some((host, raw_port)) = dest.rsplit_once(':') {
            if !host.contains(':') || host.starts_with('[') && host.ends_with(']') {
                if typ == "hysteria2" && raw_port.contains([',', '-']) {
                    let ports = range_ports(raw_port)?;
                    let first = ports.split([',', '-']).next().unwrap();
                    let at = authority.len() - raw_port.len();
                    body.replace_range(at..at + raw_port.len(), first);
                    explicit_port = Some(uint(first, 1, 65535)? as u16);
                    hopping = Some(ports);
                } else if !raw_port.is_empty() {
                    explicit_port = Some(uint(raw_port, 1, 65535)? as u16);
                }
            }
        }
    }
    let u = Url::parse(&format!("{typ}://{body}")).map_err(|_| Error::Invalid)?;
    if !matches!(u.path(), "" | "/") {
        return Err(Error::Unsupported);
    }
    let host = host_value(u.host_str().ok_or(Error::Invalid)?)?;
    let port = u
        .port()
        .or(explicit_port)
        .or(if typ == "hysteria2" { Some(443) } else { None })
        .filter(|p| *p > 0)
        .ok_or(Error::Invalid)?;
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
        if let Some(plugin) = q.remove("plugin") {
            if !plugin.is_empty() {
                x.extend(ss_plugin(&plugin)?);
            }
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
                put(&mut x, "encryption", enc);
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
        if let Some(p) = hopping {
            merge(&mut x, "ports", json!(p))?;
        }
        for key in ["mport", "ports"] {
            if let Some(p) = q.remove(key) {
                merge(&mut x, "ports", json!(range_ports(&p)?))?;
            }
        }
        if let Some(v) = q.remove("hop-interval") {
            x.insert("hop-interval".into(), json!(range_string(&json!(v))?));
        }
        for k in ["obfs", "obfs-password", "up", "down"] {
            if let Some(v) = q.remove(k) {
                put(&mut x, k, v);
            }
        }
    }
    if typ == "tuic" {
        for (keys, dst, kind) in [
            (
                &["congestion_control", "congestion-controller"][..],
                "congestion-controller",
                0,
            ),
            (
                &["udp_relay_mode", "udp-relay-mode"][..],
                "udp-relay-mode",
                0,
            ),
            (&["disable_sni", "disable-sni"][..], "disable-sni", 1),
            (&["reduce_rtt", "reduce-rtt"][..], "reduce-rtt", 1),
            (
                &["heartbeat_interval", "heartbeat-interval"][..],
                "heartbeat-interval",
                2,
            ),
            (
                &["request_timeout", "request-timeout"][..],
                "request-timeout",
                2,
            ),
        ] {
            let v = alias(&mut q, keys, "")?;
            if !v.is_empty() {
                x.insert(
                    dst.into(),
                    match kind {
                        1 => json!(boolean(&v)?),
                        2 => json!(uint(&v, 0, i32::MAX as u32)?),
                        _ => json!(v),
                    },
                );
            }
        }
    }
    if !q.is_empty() {
        return Err(Error::Unsupported);
    }
    let label = dec(u.fragment().unwrap_or(""), false)?;
    finish(x, &label)
}
#[derive(Default, Serialize, serde::Deserialize, Debug, PartialEq, Eq)]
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
    pub backends: BTreeMap<String, usize>,
    pub unsupported_fields: BTreeMap<String, usize>,
    pub hidden_fields: usize,
}
#[derive(Serialize, serde::Deserialize)]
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
    let mut records = Vec::new();
    let is_uri = !text.starts_with(['{', '['])
        && !text.lines().any(|l| l.trim_start().starts_with("proxies:"))
        && text.lines().any(|l| {
            l.trim_start().split_once("://").is_some_and(|(scheme, _)| {
                !scheme.is_empty()
                    && scheme
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))
            })
        });
    if is_uri {
        records.extend(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| Record::Text(l.to_owned())),
        );
    } else {
        let doc = match crate::xray::strict_document(&text, false) {
            Ok(d) => {
                fmt = "JSON";
                d
            }
            Err(_) if !text.starts_with(['{', '[']) => {
                fmt = "Clash/YAML";
                crate::xray::strict_document(&text, true)?
            }
            Err(e) => return Err(e),
        };
        let docs = if let Value::Array(a) = doc {
            a
        } else {
            vec![doc]
        };
        for d in docs {
            if let Some(p) = d.get("proxies").and_then(Value::as_array) {
                records.extend(p.iter().cloned().map(Record::Object));
            } else if let Some(o) = d.get("outbounds") {
                fmt = "Xray JSON";
                let remarks = d
                    .get("remarks")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if let Some(a) = o.as_array() {
                    for ob in a {
                        if !matches!(
                            ob["protocol"].as_str(),
                            Some("freedom" | "blackhole" | "dns")
                        ) {
                            records.push(Record::Xray(ob.clone(), remarks.clone()));
                        }
                    }
                } else {
                    records.push(Record::Invalid)
                }
            } else if d.get("type").is_some() {
                records.push(Record::Object(d));
            } else if let Value::String(s) = d {
                records.push(Record::Text(s));
            } else {
                records.push(Record::Invalid)
            }
        }
    }
    let mut report = Report {
        format: fmt.into(),
        ..Default::default()
    };
    let mut nodes = Vec::new();
    let mut seen = BTreeSet::new();
    for record in records {
        report.total += 1;
        if report.total > 500 {
            report.unsupported += 1;
            continue;
        }
        let result = match &record {
            Record::Text(line) => uri(line).or_else(|e| {
                if e == Error::Unsupported && crate::xray::has_advanced(line) {
                    crate::xray::convert_uri(line)
                } else {
                    Err(e)
                }
            }),
            Record::Object(v) => normalize_document(v),
            Record::Xray(v, remarks) => xray_document(v, remarks),
            Record::Invalid => Err(Error::Invalid),
        };
        match result {
            Ok(n) => {
                if seen.insert(n.id.clone()) {
                    *report.protocols.entry(n.protocol().into()).or_default() += 1;
                    *report
                        .backends
                        .entry(if n.is_xray() {
                            "xray".into()
                        } else {
                            "mihomo".into()
                        })
                        .or_default() += 1;
                    nodes.push(n);
                } else {
                    report.duplicates += 1
                }
            }
            Err(Error::Insecure) => report.insecure += 1,
            Err(Error::Unsupported | Error::Limit) => {
                report.unsupported += 1;
                if let Record::Text(line) = record {
                    record_unknown(&line, &mut report);
                }
            }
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

fn quote(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}
fn host_value(s: &str) -> Result<String> {
    let s = s.trim_matches(['[', ']']);
    if s.parse::<std::net::IpAddr>().is_ok() {
        return Ok(s.to_owned());
    }
    let host = url::Host::parse(s).map_err(|_| Error::Invalid)?.to_string();
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(Error::Invalid);
    }
    Ok(host)
}
fn merge(target: &mut Map<String, Value>, key: &str, v: Value) -> Result<()> {
    if target.get(key).is_some_and(|old| old != &v) {
        return Err(Error::Invalid);
    }
    target.insert(key.into(), v);
    Ok(())
}
fn range_ports(s: &str) -> Result<String> {
    if s.is_empty() || s.len() > 1024 {
        return Err(Error::Invalid);
    }
    for p in s.split(',') {
        let (a, b) = p.split_once('-').unwrap_or((p, p));
        if uint(a, 1, 65535)? > uint(b, 1, 65535)? {
            return Err(Error::Invalid);
        }
    }
    Ok(s.into())
}
fn value_uint(v: &Value, min: u32, max: u32) -> Result<u32> {
    if let Some(s) = v.as_str() {
        uint(s, min, max)
    } else if let Some(n) = v.as_u64() {
        uint(&n.to_string(), min, max)
    } else {
        Err(Error::Invalid)
    }
}
fn value_bool(v: &Value) -> Result<bool> {
    if let Some(b) = v.as_bool() {
        Ok(b)
    } else if let Some(s) = v.as_str() {
        boolean(s)
    } else if let Some(n) = v.as_u64() {
        boolean(&n.to_string())
    } else {
        Err(Error::Invalid)
    }
}
fn range_string(v: &Value) -> Result<String> {
    if let Some(n) = v.as_u64() {
        return Ok(value_uint(&json!(n), 0, i32::MAX as u32)?.to_string());
    }
    let s = v.as_str().ok_or(Error::Invalid)?;
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    if uint(a, 0, i32::MAX as u32)? > uint(b, 0, i32::MAX as u32)? {
        return Err(Error::Invalid);
    }
    Ok(s.into())
}
fn metadata_text(v: &Value) -> Result<String> {
    let s = v.as_str().ok_or(Error::Invalid)?;
    if !clean(s) {
        return Err(Error::Invalid);
    }
    Ok(s.into())
}
fn ss_plugin(value: &str) -> Result<Map<String, Value>> {
    let mut p = value.split(';');
    let kind = p.next().ok_or(Error::Invalid)?;
    let mut q = Query::new();
    for row in p {
        if row.is_empty() {
            continue;
        }
        let (k, v) = row.split_once('=').unwrap_or((row, "true"));
        if let Some(old) = q.insert(k.into(), v.into()) {
            if old != v {
                return Err(Error::Invalid);
            }
        }
    }
    insecure(&mut q)?;
    let mut opts = Map::new();
    let plugin = match kind {
        "simple-obfs" | "obfs-local" | "obfs" => {
            let mode = alias(&mut q, &["obfs", "mode"], "")?;
            if !matches!(mode.as_str(), "http" | "tls") {
                return Err(Error::Unsupported);
            }
            opts.insert("mode".into(), json!(mode));
            let host = alias(&mut q, &["obfs-host", "host"], "")?;
            put(&mut opts, "host", host);
            "obfs"
        }
        "v2ray-plugin" => {
            let mode = alias(&mut q, &["mode", "obfs"], "websocket")?;
            if mode != "websocket" {
                return Err(Error::Unsupported);
            }
            opts.insert("mode".into(), json!(mode));
            for k in ["tls", "mux"] {
                if let Some(v) = q.remove(k) {
                    opts.insert(k.into(), json!(boolean(&v)?));
                }
            }
            let host = alias(&mut q, &["host", "obfs-host"], "")?;
            put(&mut opts, "host", host);
            if let Some(path) = q.remove("path") {
                opts.insert("path".into(), json!(path));
            }
            "v2ray-plugin"
        }
        _ => return Err(Error::Unsupported),
    };
    if !q.is_empty() {
        return Err(Error::Unsupported);
    }
    Ok(Map::from_iter([
        ("plugin".into(), json!(plugin)),
        ("plugin-opts".into(), Value::Object(opts)),
    ]))
}
fn vmess_json(encoded: &str) -> Result<Node> {
    let mut d = crate::xray::bounded_json(&decode64(encoded)?)?
        .as_object()
        .ok_or(Error::Invalid)?
        .clone();
    for k in [
        "allowInsecure",
        "allow_insecure",
        "insecure",
        "skip-cert-verify",
        "skipCertVerify",
        "insecureSkipVerify",
    ] {
        if let Some(v) = d.remove(k) {
            if value_bool(&v)? {
                return Err(Error::Insecure);
            }
        }
    }
    let label = d
        .remove("ps")
        .as_ref()
        .map(metadata_text)
        .transpose()?
        .unwrap_or_default();
    let host = host_value(
        d.remove("add")
            .as_ref()
            .and_then(Value::as_str)
            .ok_or(Error::Invalid)?,
    )?;
    let port = value_uint(&d.remove("port").ok_or(Error::Invalid)?, 1, 65535)?;
    let id = uuid::Uuid::parse_str(
        d.remove("id")
            .as_ref()
            .and_then(Value::as_str)
            .ok_or(Error::Invalid)?,
    )
    .map_err(|_| Error::Invalid)?
    .hyphenated()
    .to_string();
    let alter = value_uint(&d.remove("aid").unwrap_or(json!(0)), 0, 65535)?;
    let cipher = d
        .remove("scy")
        .as_ref()
        .map(metadata_text)
        .transpose()?
        .filter(|v| !v.is_empty())
        .unwrap_or("auto".into());
    d.remove("v");
    let mut x=json!({"type":"vmess","server":host,"port":port,"uuid":id,"alterId":alter,"cipher":cipher,"udp":true}).as_object().unwrap().clone();
    let mut q = Query::new();
    for (a, b) in [
        ("type", "headerType"),
        ("host", "host"),
        ("path", "path"),
        ("sni", "sni"),
        ("fp", "fp"),
        ("alpn", "alpn"),
        ("ed", "ed"),
        ("eh", "eh"),
        ("mode", "mode"),
        ("serviceName", "serviceName"),
    ] {
        if let Some(v) = d.remove(a) {
            let v = if v.is_null() {
                String::new()
            } else if v.is_u64() {
                v.to_string()
            } else {
                metadata_text(&v)?
            };
            q.insert(b.into(), v);
        }
    }
    let sec = d
        .remove("tls")
        .as_ref()
        .map(metadata_text)
        .transpose()?
        .filter(|v| !v.is_empty())
        .unwrap_or("none".into())
        .to_ascii_lowercase();
    tls(&mut q, &mut x, "vmess", &sec)?;
    q.insert(
        "type".into(),
        d.remove("net")
            .as_ref()
            .map(metadata_text)
            .transpose()?
            .unwrap_or("tcp".into()),
    );
    transport(&mut q, &mut x, "vmess")?;
    if !d.is_empty() || !q.is_empty() {
        return Err(Error::Unsupported);
    }
    finish(x, &label)
}
fn xhttp_reuse(v: &Value) -> Result<Value> {
    let o = v.as_object().ok_or(Error::Invalid)?;
    let mut x = Map::new();
    for (k, v) in o {
        if v.is_null() || v.as_str() == Some("") {
            continue;
        }
        let dst = match k.as_str() {
            "maxConcurrency" => "max-concurrency",
            "maxConnections" => "max-connections",
            "cMaxReuseTimes" => "c-max-reuse-times",
            "hMaxRequestTimes" => "h-max-request-times",
            "hMaxReusableSecs" => "h-max-reusable-secs",
            "hKeepAlivePeriod" => "h-keep-alive-period",
            _ => return Err(Error::Unsupported),
        };
        x.insert(
            dst.into(),
            if k == "hKeepAlivePeriod" {
                json!(value_uint(v, 0, i32::MAX as u32)?)
            } else {
                json!(range_string(v)?)
            },
        );
    }
    Ok(Value::Object(x))
}
fn xray_security_mihomo(sec: &str, v: &Value) -> Result<Map<String, Value>> {
    let mut d = v.as_object().ok_or(Error::Invalid)?.clone();
    for k in [
        "allowInsecure",
        "allow_insecure",
        "insecure",
        "skip-cert-verify",
        "skipCertVerify",
        "insecureSkipVerify",
    ] {
        if let Some(v) = d.remove(k) {
            if value_bool(&v)? {
                return Err(Error::Insecure);
            }
        }
    }
    let mut x = Map::new();
    if let Some(v) = d.remove("serverName") {
        put(&mut x, "servername", metadata_text(&v)?)
    }
    if let Some(v) = d.remove("fingerprint") {
        put(&mut x, "client-fingerprint", metadata_text(&v)?)
    }
    if let Some(v) = d.remove("alpn") {
        let a = v.as_array().ok_or(Error::Invalid)?;
        if a.iter().any(|v| v.as_str().is_none_or(str::is_empty)) {
            return Err(Error::Invalid);
        }
        if !a.is_empty() {
            x.insert("alpn".into(), v);
        }
    }
    if sec == "reality" {
        let a = d
            .remove("publicKey")
            .as_ref()
            .map(metadata_text)
            .transpose()?;
        let b = d
            .remove("password")
            .as_ref()
            .map(metadata_text)
            .transpose()?;
        if a.as_ref().zip(b.as_ref()).is_some_and(|(a, b)| a != b) {
            return Err(Error::Invalid);
        }
        let key = a.or(b).filter(|v| !v.is_empty()).ok_or(Error::Invalid)?;
        let sid = d
            .remove("shortId")
            .as_ref()
            .map(metadata_text)
            .transpose()?
            .unwrap_or_default();
        if sid.len() > 16 || sid.len() % 2 != 0 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid);
        }
        let mut cfg = json!({"public-key":key,"short-id":sid});
        if let Some(v) = d.remove("supportX25519MLKEM768") {
            cfg["support-x25519mlkem768"] = json!(value_bool(&v)?)
        }
        d.remove("spiderX");
        d.remove("show");
        if d.get("mldsa65Verify")
            .is_some_and(|v| v.as_str() == Some(""))
        {
            d.remove("mldsa65Verify");
        }
        x.insert("reality-opts".into(), cfg);
        x.entry("client-fingerprint").or_insert(json!("chrome"));
    }
    if !d.is_empty() {
        return Err(Error::Unsupported);
    }
    Ok(x)
}
fn xhttp_download(v: &Value, orig: &Map<String, Value>) -> Result<Value> {
    let o = v.as_object().ok_or(Error::Invalid)?;
    if o.keys().any(|k| {
        !matches!(
            k.as_str(),
            "address"
                | "port"
                | "network"
                | "security"
                | "tlsSettings"
                | "realitySettings"
                | "xhttpSettings"
        )
    }) {
        return Err(Error::Unsupported);
    }
    if o.get("network")
        .and_then(Value::as_str)
        .is_some_and(|s| !matches!(s, "xhttp" | "splithttp"))
    {
        return Err(Error::Unsupported);
    }
    let mut x = Map::new();
    if let Some(v) = o.get("address") {
        x.insert("server".into(), json!(host_value(&metadata_text(v)?)?));
    }
    if let Some(v) = o.get("port") {
        x.insert("port".into(), json!(value_uint(v, 1, 65535)?));
    }
    if let Some(sec) = o.get("security").and_then(Value::as_str) {
        if !matches!(sec, "tls" | "reality") || sec == "tls" && orig.contains_key("reality-opts") {
            return Err(Error::Unsupported);
        }
        x.insert("tls".into(), json!(true));
        let empty = json!({});
        x.extend(xray_security_mihomo(
            sec,
            o.get(if sec == "tls" {
                "tlsSettings"
            } else {
                "realitySettings"
            })
            .unwrap_or(&empty),
        )?);
    } else if o.contains_key("tlsSettings") || o.contains_key("realitySettings") {
        return Err(Error::Unsupported);
    }
    if let Some(transport) = o.get("xhttpSettings") {
        let transport = transport.as_object().ok_or(Error::Invalid)?;
        for (k, v) in transport {
            match k.as_str() {
                "path" | "host" | "headers" => {
                    x.insert(k.clone(), v.clone());
                }
                "extra" => {
                    let parsed = if let Some(s) = v.as_str() {
                        crate::xray::bounded_json(s)?
                    } else {
                        v.clone()
                    };
                    for (k, v) in parsed.as_object().ok_or(Error::Invalid)? {
                        match k.as_str() {
                            "xmux" => {
                                x.insert("reuse-settings".into(), xhttp_reuse(v)?);
                            }
                            "maxReceiveBufferPerStream" => {
                                x.insert(
                                    "max-receive-buffer-per-stream".into(),
                                    json!(value_uint(v, 0, i32::MAX as u32)?),
                                );
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    }
                }
                _ => return Err(Error::Unsupported),
            }
        }
    }
    Ok(Value::Object(x))
}
fn xhttp_extra(v: &Value, orig: &Map<String, Value>) -> Result<Map<String, Value>> {
    let o = v.as_object().ok_or(Error::Invalid)?;
    let mut x = Map::new();
    for (k, v) in o {
        let dst = match k.as_str() {
            "xPaddingBytes" => "x-padding-bytes",
            "xPaddingKey" => "x-padding-key",
            "xPaddingHeader" => "x-padding-header",
            "xPaddingPlacement" => "x-padding-placement",
            "xPaddingMethod" => "x-padding-method",
            "uplinkHTTPMethod" => "uplink-http-method",
            "sessionIDPlacement" | "sessionPlacement" => "session-placement",
            "sessionIDKey" | "sessionKey" => "session-key",
            "sessionIDTable" => "session-table",
            "sessionIDLength" => "session-length",
            "seqPlacement" => "seq-placement",
            "seqKey" => "seq-key",
            "uplinkDataPlacement" => "uplink-data-placement",
            "uplinkDataKey" => "uplink-data-key",
            "uplinkChunkSize" => "uplink-chunk-size",
            "scMaxEachPostBytes" => "sc-max-each-post-bytes",
            "scMinPostsIntervalMs" => "sc-min-posts-interval-ms",
            "noGRPCHeader" => "no-grpc-header",
            "xPaddingObfsMode" => "x-padding-obfs-mode",
            "maxReceiveBufferPerStream" => "max-receive-buffer-per-stream",
            "headers" => "headers",
            "xmux" => "reuse-settings",
            "downloadSettings" => "download-settings",
            "noSSEHeader"
            | "scMaxBufferedPosts"
            | "scStreamUpServerSecs"
            | "serverMaxHeaderBytes" => continue,
            _ => return Err(Error::Unsupported),
        };
        let val = match k.as_str() {
            "xPaddingBytes"
            | "sessionIDLength"
            | "uplinkChunkSize"
            | "scMaxEachPostBytes"
            | "scMinPostsIntervalMs" => json!(range_string(v)?),
            "noGRPCHeader" | "xPaddingObfsMode" => json!(value_bool(v)?),
            "maxReceiveBufferPerStream" => json!(value_uint(v, 0, i32::MAX as u32)?),
            "headers" => v.clone(),
            "xmux" => xhttp_reuse(v)?,
            "downloadSettings" => xhttp_download(v, orig)?,
            _ => json!(metadata_text(v)?),
        };
        merge(&mut x, dst, val)?;
    }
    Ok(x)
}

enum Record {
    Text(String),
    Object(Value),
    Xray(Value, String),
    Invalid,
}
fn record_unknown(line: &str, report: &mut Report) {
    let Some(q) = line
        .split('?')
        .nth(1)
        .map(|s| s.split('#').next().unwrap_or(""))
    else {
        return;
    };
    let known = [
        "security",
        "sni",
        "servername",
        "peer",
        "fp",
        "client-fingerprint",
        "pcs",
        "pinSHA256",
        "fingerprint",
        "alpn",
        "pbk",
        "publicKey",
        "sid",
        "spx",
        "spiderX",
        "support-x25519mlkem768",
        "type",
        "headerType",
        "host",
        "path",
        "ed",
        "eh",
        "mode",
        "serviceName",
        "service-name",
        "authority",
        "multiMode",
        "extra",
        "downloadSettings",
        "encryption",
        "flow",
        "packetEncoding",
        "packet-encoding",
        "alterId",
        "mport",
        "ports",
        "hop-interval",
        "obfs",
        "obfs-password",
        "up",
        "down",
        "plugin",
        "uot",
        "udp-over-tcp",
        "udp-over-tcp-version",
        "congestion_control",
        "congestion-controller",
        "udp_relay_mode",
        "udp-relay-mode",
        "disable_sni",
        "disable-sni",
        "reduce_rtt",
        "reduce-rtt",
        "heartbeat_interval",
        "heartbeat-interval",
        "request_timeout",
        "request-timeout",
        "allowInsecure",
        "allow_insecure",
        "insecure",
        "skip-cert-verify",
        "skipCertVerify",
        "insecureSkipVerify",
    ];
    static SAFE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static PRIVATE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let safe = SAFE.get_or_init(|| regex::Regex::new(r"^[A-Za-z][A-Za-z0-9_-]{0,24}$").unwrap());
    let private=PRIVATE.get_or_init(||regex::Regex::new(r"(?i)^(ghp_|github_pat_|eyJ)|\d{5,}|[0-9a-f]{12,}|secret|pass(word|wd)|token|credential|private[-_]?key|api[-_]?key|authorization|bearer").unwrap());
    for part in q.split('&').take(100) {
        let Ok(k) = dec(part.split_once('=').map(|p| p.0).unwrap_or(part), true) else {
            continue;
        };
        if known.contains(&k.as_str()) {
            continue;
        }
        if safe.is_match(&k)
            && !private.is_match(&k)
            && (k.len() <= 16
                || k.contains(['-', '_'])
                || k.as_bytes()
                    .windows(2)
                    .any(|s| s[0].is_ascii_lowercase() && s[1].is_ascii_uppercase()))
            && (report.unsupported_fields.len() < 64 || report.unsupported_fields.contains_key(&k))
        {
            *report.unsupported_fields.entry(k).or_default() += 1;
        } else {
            report.hidden_fields += 1;
        }
    }
}
fn document_insecure(x: &mut Map<String, Value>) -> Result<()> {
    for k in [
        "skip-cert-verify",
        "allowInsecure",
        "allow_insecure",
        "insecure",
        "skipCertVerify",
        "insecureSkipVerify",
    ] {
        if let Some(v) = x.remove(k) {
            if value_bool(&v)? {
                return Err(Error::Insecure);
            }
        }
    }
    Ok(())
}
fn normalize_document(v: &Value) -> Result<Node> {
    let mut x = v.as_object().ok_or(Error::Invalid)?.clone();
    let label = x
        .remove("name")
        .as_ref()
        .map(metadata_text)
        .transpose()?
        .unwrap_or_default();
    document_insecure(&mut x)?;
    let typ = x
        .get("type")
        .and_then(Value::as_str)
        .ok_or(Error::Invalid)?
        .to_owned();
    if let Some(v) = x.get("tls") {
        let b = value_bool(v)?;
        x.insert("tls".into(), json!(b));
        if !b && matches!(typ.as_str(), "trojan" | "hysteria2" | "tuic" | "anytls") {
            return Err(Error::Insecure);
        }
    }
    if let Some(v) = x.get_mut("plugin-opts") {
        document_insecure(v.as_object_mut().ok_or(Error::Invalid)?)?;
    }
    let parent_tls = x.get("tls").and_then(Value::as_bool) == Some(true);
    if let Some(v) = x
        .get_mut("xhttp-opts")
        .and_then(|v| v.get_mut("download-settings"))
    {
        let d = v.as_object_mut().ok_or(Error::Invalid)?;
        document_insecure(d)?;
        if let Some(v) = d.get("server") {
            d.insert("server".into(), json!(host_value(&metadata_text(v)?)?));
        }
        if let Some(v) = d.get("port") {
            d.insert("port".into(), json!(value_uint(v, 1, 65535)?));
        }
        if let Some(v) = d.get("tls") {
            let b = value_bool(v)?;
            if !b && parent_tls {
                return Err(Error::Insecure);
            }
            d.insert("tls".into(), json!(b));
        }
    }
    let host = host_value(
        x.get("server")
            .and_then(Value::as_str)
            .ok_or(Error::Invalid)?,
    )?;
    x.insert("server".into(), json!(host));
    let port = if let Some(v) = x
        .get("port")
        .filter(|v| !v.is_null() && v.as_str() != Some(""))
    {
        value_uint(v, 1, 65535)?
    } else if typ == "hysteria2" {
        let p = range_ports(
            x.get("ports")
                .and_then(Value::as_str)
                .ok_or(Error::Invalid)?,
        )?;
        uint(p.split([',', '-']).next().unwrap(), 1, 65535)?
    } else {
        return Err(Error::Invalid);
    };
    x.insert("port".into(), json!(port));
    if matches!(typ.as_str(), "vless" | "vmess") || typ == "tuic" && !x.contains_key("token") {
        let id = uuid::Uuid::parse_str(
            x.get("uuid")
                .and_then(Value::as_str)
                .ok_or(Error::Invalid)?,
        )
        .map_err(|_| Error::Invalid)?
        .hyphenated()
        .to_string();
        x.insert("uuid".into(), json!(id));
    }
    if typ == "vless" && x.get("encryption").and_then(Value::as_str) == Some("none") {
        x.remove("encryption");
    }
    if let Some(v) = x.get("ports") {
        range_ports(v.as_str().ok_or(Error::Invalid)?)?;
    }
    let net = x.get("network").and_then(Value::as_str).unwrap_or("tcp");
    if !matches!(net, "tcp" | "ws" | "grpc" | "http" | "h2" | "xhttp")
        || net == "xhttp" && typ != "vless"
        || net != "tcp" && !matches!(typ.as_str(), "vless" | "vmess" | "trojan")
    {
        return Err(Error::Unsupported);
    }
    for (key, transport) in [
        ("ws-opts", "ws"),
        ("grpc-opts", "grpc"),
        ("http-opts", "http"),
        ("h2-opts", "h2"),
        ("xhttp-opts", "xhttp"),
    ] {
        if x.contains_key(key) && net != transport {
            return Err(Error::Invalid);
        }
    }
    finish(x, &label)
}
fn obj_keys<'a>(v: &'a Value, allowed: &[&str]) -> Result<&'a Map<String, Value>> {
    let o = v.as_object().ok_or(Error::Invalid)?;
    if o.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(Error::Unsupported);
    }
    Ok(o)
}
fn one(v: &Value) -> Result<&Value> {
    let a = v.as_array().ok_or(Error::Invalid)?;
    if a.len() != 1 {
        return Err(Error::Unsupported);
    }
    Ok(&a[0])
}
fn xray_document(v: &Value, remarks: &str) -> Result<Node> {
    let o = obj_keys(v, &["protocol", "settings", "streamSettings", "tag"])?;
    let typ = o
        .get("protocol")
        .and_then(Value::as_str)
        .ok_or(Error::Invalid)?;
    let label = o
        .get("tag")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .unwrap_or(remarks);
    let settings = o.get("settings").ok_or(Error::Invalid)?;
    let mut x = Map::new();
    x.insert("name".into(), json!(label));
    x.insert("udp".into(), json!(true));
    x.insert(
        "type".into(),
        json!(if typ == "shadowsocks" { "ss" } else { typ }),
    );
    if matches!(typ, "vless" | "vmess") {
        obj_keys(settings, &["vnext"])?;
        let server = one(&settings["vnext"])?;
        obj_keys(server, &["address", "port", "users"])?;
        let u = one(&server["users"])?;
        obj_keys(
            u,
            &[
                "id",
                "encryption",
                "flow",
                "security",
                "alterId",
                "level",
                "email",
            ],
        )?;
        if u.get("level").is_some_and(|v| v.as_u64() != Some(0)) {
            return Err(Error::Unsupported);
        }
        x.insert("server".into(), server["address"].clone());
        x.insert("port".into(), server["port"].clone());
        x.insert("uuid".into(), u["id"].clone());
        if typ == "vmess" {
            x.insert(
                "cipher".into(),
                u.get("security").cloned().unwrap_or(json!("auto")),
            );
            x.insert(
                "alterId".into(),
                u.get("alterId").cloned().unwrap_or(json!(0)),
            );
        } else {
            if let Some(v) = u.get("flow").filter(|v| v.as_str() != Some("")) {
                x.insert("flow".into(), v.clone());
            }
            if let Some(v) = u
                .get("encryption")
                .filter(|v| !matches!(v.as_str(), Some("" | "none")))
            {
                x.insert("encryption".into(), v.clone());
            }
        }
    } else if matches!(typ, "trojan" | "shadowsocks") {
        obj_keys(settings, &["servers"])?;
        let v = one(&settings["servers"])?;
        obj_keys(
            v,
            &["address", "port", "password", "method", "email", "level"],
        )?;
        if v.get("level").is_some_and(|v| v.as_u64() != Some(0)) {
            return Err(Error::Unsupported);
        }
        for (a, b) in [
            ("address", "server"),
            ("port", "port"),
            ("password", "password"),
        ] {
            x.insert(b.into(), v[a].clone());
        }
        if typ == "shadowsocks" {
            x.insert("cipher".into(), v["method"].clone());
        }
    } else {
        return Err(Error::Unsupported);
    }
    let empty = json!({});
    let stream = o.get("streamSettings").unwrap_or(&empty);
    obj_keys(
        stream,
        &[
            "network",
            "security",
            "tlsSettings",
            "realitySettings",
            "wsSettings",
            "grpcSettings",
            "tcpSettings",
            "rawSettings",
            "xhttpSettings",
            "splithttpSettings",
        ],
    )?;
    let network = match stream
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
    {
        "raw" => "tcp",
        "splithttp" => "xhttp",
        n => n,
    };
    let security = stream
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none");
    if !matches!(network, "tcp" | "ws" | "grpc" | "xhttp")
        || !matches!(security, "none" | "tls" | "reality")
    {
        return Err(Error::Unsupported);
    }
    x.insert("network".into(), json!(network));
    for key in ["tcpSettings", "rawSettings"] {
        if let Some(v) = stream.get(key) {
            if !v.is_null() && v != &json!({}) && v != &json!({"header":{"type":"none"}}) {
                return Err(Error::Unsupported);
            }
        }
    }
    if matches!(security, "tls" | "reality") {
        if typ == "shadowsocks" {
            return Err(Error::Unsupported);
        }
        x.insert("tls".into(), json!(true));
        x.extend(xray_security_mihomo(
            security,
            stream
                .get(if security == "tls" {
                    "tlsSettings"
                } else {
                    "realitySettings"
                })
                .unwrap_or(&empty),
        )?);
    } else if typ == "trojan" {
        return Err(Error::Insecure);
    }
    match network {
        "ws" => {
            let ws = stream.get("wsSettings").unwrap_or(&empty);
            obj_keys(ws, &["path", "headers", "host"])?;
            let mut opts = json!({"path":ws.get("path").cloned().unwrap_or(json!("/"))});
            if let Some(h) = ws
                .get("headers")
                .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
            {
                opts["headers"] = h.clone()
            } else if let Some(host) = ws
                .get("host")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                opts["headers"] = json!({"Host":host})
            }
            x.insert("ws-opts".into(), opts);
        }
        "grpc" => {
            let g = stream.get("grpcSettings").unwrap_or(&empty);
            obj_keys(g, &["serviceName", "multiMode"])?;
            if g.get("multiMode")
                .is_some_and(|v| v.as_bool() != Some(false))
            {
                return Err(Error::Unsupported);
            }
            x.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name":g.get("serviceName").cloned().unwrap_or(json!(""))}),
            );
        }
        "xhttp" => {
            if typ != "vless" {
                return Err(Error::Unsupported);
            }
            let h = stream
                .get("xhttpSettings")
                .or_else(|| stream.get("splithttpSettings"))
                .unwrap_or(&empty)
                .as_object()
                .ok_or(Error::Invalid)?;
            let mut opts = Map::new();
            for k in ["host", "path", "mode"] {
                if let Some(v) = h.get(k) {
                    put(&mut opts, k, metadata_text(v)?);
                }
            }
            let mut extra = if let Some(v) = h.get("extra") {
                if let Some(s) = v.as_str() {
                    if s.is_empty() {
                        Map::new()
                    } else {
                        crate::xray::bounded_json(s)?
                            .as_object()
                            .ok_or(Error::Invalid)?
                            .clone()
                    }
                } else {
                    v.as_object().ok_or(Error::Invalid)?.clone()
                }
            } else {
                Map::new()
            };
            for (k, v) in h {
                if !matches!(k.as_str(), "host" | "path" | "mode" | "extra") {
                    merge(&mut extra, k, v.clone())?
                }
            }
            opts.extend(xhttp_extra(&Value::Object(extra), &x)?);
            x.insert("xhttp-opts".into(), Value::Object(opts));
        }
        _ => (),
    }
    normalize_document(&Value::Object(x))
}

/// Private subscription response. The URL and body never appear in diagnostics.
#[derive(Serialize, serde::Deserialize)]
pub struct RemoteImport {
    pub url: String,
    pub import: Import,
    pub expiry: Option<u64>,
}
fn remote_url(raw: &str) -> Result<url::Url> {
    let raw = raw.trim();
    if raw.len() > 65536 || !clean(raw) {
        return Err(Error::Invalid);
    }
    let u = Url::parse(raw).map_err(|_| Error::Invalid)?;
    if u.scheme() != "https"
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
    {
        return Err(Error::Insecure);
    }
    Ok(u)
}
fn expiry(info: &str) -> Option<u64> {
    info.split(';')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("expire=").and_then(|v| v.parse().ok()))
}
pub fn fetch(raw: &str) -> Result<RemoteImport> {
    use reqwest::{blocking::Client, redirect::Policy};
    use std::{io::Read, time::Duration};
    let u = remote_url(raw)?;
    let client = Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .user_agent("SmartRoute/0.1 (Mihomo)")
        .build()
        .map_err(|_| Error::Io)?;
    let r = client.get(u).send().map_err(|_| Error::Io)?;
    if !r.status().is_success() {
        return Err(Error::Io);
    }
    if r.content_length().is_some_and(|n| n > INPUT_LIMIT as u64) {
        return Err(Error::Limit);
    }
    let expiry = r
        .headers()
        .get("subscription-userinfo")
        .and_then(|h| h.to_str().ok())
        .and_then(expiry);
    let mut bytes = Vec::new();
    r.take(INPUT_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() > INPUT_LIMIT {
        return Err(Error::Limit);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::Invalid)?;
    let import = parse(text)?;
    Ok(RemoteImport {
        url: raw.trim().to_owned(),
        import,
        expiry,
    })
}
#[cfg(test)]
mod remote_tests {
    use super::*;
    #[test]
    fn enforce_https_and_expiry() {
        assert!(remote_url("https://example.invalid/sub?k=synthetic").is_ok());
        for bad in [
            "http://example.invalid/sub",
            "https://user:pass@example.invalid/",
            "https://example.invalid/#key",
            "file:///etc/passwd",
        ] {
            assert!(remote_url(bad).is_err());
        }
        assert_eq!(
            expiry("upload=10; expire=1800000000; total=100"),
            Some(1800000000)
        );
    }
}

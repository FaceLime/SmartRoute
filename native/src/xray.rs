//! Strict native translation of VLESS and Hysteria2 advanced share links to Xray outbounds.
//! No import of arbitrary executable paths, listeners, routing, scripts, DNS or dialer chains.
use crate::{
    state::Node,
    subscription::{canonical, clean, dec},
    Error, Result,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};
use url::Url;
type Q = BTreeMap<String, String>;
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("bounded JSON")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(v)))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                if v.is_finite() {
                    Ok(Unique(json!(v)))
                } else {
                    Err(E::custom("nonfinite"))
                }
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(v)))
            }
            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(v)))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut m: M,
            ) -> std::result::Result<Unique, M::Error> {
                let mut o = Map::new();
                while let Some((k, Unique(v))) = m.next_entry::<String, Unique>()? {
                    if o.len() >= 128 || o.insert(k, v).is_some() {
                        return Err(de::Error::custom("duplicate/oversize object"));
                    }
                }
                Ok(Unique(Value::Object(o)))
            }
            fn visit_seq<S: SeqAccess<'de>>(
                self,
                mut s: S,
            ) -> std::result::Result<Unique, S::Error> {
                let mut a = vec![];
                while let Some(Unique(v)) = s.next_element::<Unique>()? {
                    if a.len() >= 1024 {
                        return Err(de::Error::custom("oversize array"));
                    }
                    a.push(v);
                }
                Ok(Unique(Value::Array(a)))
            }
        }
        d.deserialize_any(V)
    }
}
pub(crate) fn bounded_json(s: &str) -> Result<Value> {
    if s.len() > 16384 {
        return Err(Error::Limit);
    }
    let Unique(v) = serde_json::from_str::<Unique>(s).map_err(|_| Error::Invalid)?;
    fn walk(v: &Value, d: u32) -> Result<()> {
        if d > 8 {
            return Err(Error::Limit);
        }
        match v {
            Value::Object(o) => {
                if o.len() > 32 {
                    return Err(Error::Limit);
                }
                for v in o.values() {
                    walk(v, d + 1)?;
                }
            }
            Value::Array(a) => {
                if a.len() > 32 && !a.iter().all(|v| v.as_i64().is_some()) {
                    return Err(Error::Limit);
                }
                for v in a {
                    walk(v, d + 1)?;
                }
            }
            Value::String(s) if s.chars().count() > 4096 => return Err(Error::Limit),
            _ => (),
        }
        Ok(())
    }
    walk(&v, 0)?;
    if !v.is_object() {
        return Err(Error::Invalid);
    }
    Ok(v)
}
fn keys<'a>(v: &'a Value, allow: &[&str]) -> Result<&'a Map<String, Value>> {
    let o = v.as_object().ok_or(Error::Invalid)?;
    if o.keys().any(|k| !allow.contains(&k.as_str())) {
        return Err(Error::Unsupported);
    }
    Ok(o)
}
fn strv(v: &Value, limit: usize, empty: bool) -> Result<&str> {
    let v = v.as_str().ok_or(Error::Invalid)?;
    if v.chars().count() > limit || !empty && v.is_empty() || !clean(v) {
        return Err(Error::Invalid);
    }
    Ok(v)
}
fn strict_number(s: &str) -> Result<u32> {
    if s.is_empty()
        || s.len() > 10
        || s.len() > 1 && s.starts_with('0')
        || !s.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(Error::Invalid);
    }
    s.parse().map_err(|_| Error::Invalid)
}
fn integer(v: &Value, lo: u32, hi: u32) -> Result<u32> {
    let n = if let Some(s) = v.as_str() {
        strict_number(s)?
    } else {
        u32::try_from(v.as_u64().ok_or(Error::Invalid)?).map_err(|_| Error::Invalid)?
    };
    if !(lo..=hi).contains(&n) {
        return Err(Error::Invalid);
    }
    Ok(n)
}
fn range(v: &Value, lo: u32, hi: u32) -> Result<Value> {
    if let Some(s) = v.as_str() {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        let (a, b) = (strict_number(a)?, strict_number(b)?);
        if a > b || a < lo || b > hi {
            return Err(Error::Invalid);
        }
    } else {
        integer(v, lo, hi)?;
    }
    Ok(v.clone())
}
fn qfields(raw: &str) -> Result<Q> {
    let mut q = Q::new();
    if raw.is_empty() {
        return Ok(q);
    }
    for (i, p) in raw.split('&').enumerate() {
        if i >= 100 {
            return Err(Error::Limit);
        }
        if p.is_empty() {
            continue;
        }
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        if q.insert(dec(k, true)?, dec(v, true)?).is_some() {
            return Err(Error::Invalid);
        }
    }
    Ok(q)
}
fn take(q: &mut Q, k: &str, d: &str) -> String {
    q.remove(k).unwrap_or(d.into())
}
fn alias(q: &mut Q, keys: &[&str], default: &str) -> Result<String> {
    let mut old = None;
    for k in keys {
        if let Some(v) = q.remove(*k) {
            if old.as_ref().is_some_and(|o| o != &v) {
                return Err(Error::Invalid);
            }
            old = Some(v)
        }
    }
    Ok(old.unwrap_or(default.into()))
}
fn strict_bool(s: &str) -> Result<bool> {
    match s {
        "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => Err(Error::Invalid),
    }
}
fn checked_path(s: &str) -> Result<String> {
    if s.is_empty()
        || s.len() > 2048
        || !s.starts_with('/')
        || s.starts_with("//")
        || s.contains(['\\', '#'])
        || !clean(s)
    {
        Err(Error::Invalid)
    } else {
        Ok(s.into())
    }
}
fn host_value(v: &str) -> Result<String> {
    let v = v.trim_matches(['[', ']']);
    if v.parse::<std::net::IpAddr>().is_ok() {
        return Ok(v.into());
    }
    let h = url::Host::parse(v).map_err(|_| Error::Invalid)?.to_string();
    if h.is_empty()
        || h.len() > 253
        || !h
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Err(Error::Invalid);
    }
    Ok(h)
}
fn rawkey(v: &str, n: usize) -> Result<String> {
    if URL_SAFE_NO_PAD.decode(v).map_err(|_| Error::Invalid)?.len() != n {
        return Err(Error::Invalid);
    }
    Ok(v.into())
}
fn tls(q: &mut Q, host: &str, security: &str) -> Result<(&'static str, Value)> {
    let sni = host_value(&alias(q, &["sni", "servername", "peer"], host)?)?;
    let fp = alias(q, &["fp", "client-fingerprint"], "chrome")?;
    if !matches!(
        fp.as_str(),
        "chrome"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
    ) {
        return Err(Error::Unsupported);
    }
    let alpn = take(q, "alpn", "");
    if !alias(q, &["pcs", "pinSHA256", "fingerprint"], "")?.is_empty() {
        return Err(Error::Unsupported);
    }
    let vcn = take(q, "vcn", "");
    if !vcn.is_empty() && vcn != sni {
        return Err(Error::Unsupported);
    }
    let ech = take(q, "ech", "");
    let key = alias(q, &["pbk", "publicKey"], "")?;
    let sid = take(q, "sid", "");
    let spider = alias(q, &["spx", "spiderX"], "")?;
    let pqv = alias(q, &["pqv", "mldsa65Verify"], "")?;
    let mut cfg = json!({"serverName":sni,"fingerprint":fp});
    if security == "reality" {
        if !ech.is_empty()
            || !alpn.is_empty()
            || !vcn.is_empty()
            || key.is_empty()
            || sid.len() > 16
            || sid.len() % 2 != 0
            || !sid.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Invalid);
        }
        cfg["password"] = json!(rawkey(&key, 32)?);
        cfg["shortId"] = json!(sid);
        if !spider.is_empty() {
            cfg["spiderX"] = json!(checked_path(&spider)?)
        }
        if !pqv.is_empty() {
            cfg["mldsa65Verify"] = json!(rawkey(&pqv, 1952)?)
        }
        Ok(("realitySettings", cfg))
    } else {
        if [&key, &sid, &spider, &pqv].iter().any(|s| !s.is_empty()) {
            return Err(Error::Unsupported);
        }
        if !alpn.is_empty() {
            let a: Vec<_> = alpn.split(',').collect();
            if a.len() > 4
                || a.iter().collect::<BTreeSet<_>>().len() != a.len()
                || a.iter().any(|x| !matches!(*x, "h2" | "http/1.1" | "h3"))
            {
                return Err(Error::Unsupported);
            }
            cfg["alpn"] = json!(a)
        }
        if !vcn.is_empty() {
            cfg["verifyPeerCertByName"] = json!(vcn)
        }
        if !ech.is_empty() {
            if ech.len() > 4096 || STANDARD.decode(&ech).is_err() {
                return Err(Error::Invalid);
            }
            cfg["echConfigList"] = json!(ech)
        }
        Ok(("tlsSettings", cfg))
    }
}
fn fragment(v: &Value) -> Result<Value> {
    let o = keys(
        v,
        &[
            "packets", "length", "delay", "lengths", "delays", "maxSplit",
        ],
    )?;
    let mut out = Map::new();
    if let Some(v) = o.get("packets") {
        let s = strv(v, 32, true)?;
        if !matches!(s, "" | "tlshello") {
            range(v, 1, 1024)?;
        }
        out.insert("packets".into(), v.clone());
    }
    if o.contains_key("length") == o.contains_key("lengths")
        || o.contains_key("delay") && o.contains_key("delays")
    {
        return Err(Error::Invalid);
    }
    for (k, lo, hi) in [
        ("length", 1, 65536),
        ("delay", 0, 1000),
        ("maxSplit", 0, 1024),
    ] {
        if let Some(v) = o.get(k) {
            out.insert(k.into(), range(v, lo, hi)?);
        }
    }
    for (k, hi) in [("lengths", 65536), ("delays", 1000)] {
        if let Some(v) = o.get(k) {
            let a = v.as_array().ok_or(Error::Invalid)?;
            if a.is_empty() || a.len() > 16 {
                return Err(Error::Invalid);
            }
            let vals = a
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    range(
                        v,
                        if k == "lengths" && i == a.len() - 1 {
                            1
                        } else {
                            0
                        },
                        hi,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            out.insert(k.into(), json!(vals));
        }
    }
    Ok(Value::Object(out))
}
fn salamander(v: &Value) -> Result<Value> {
    let o = keys(v, &["password", "packetSize"])?;
    let pass = strv(o.get("password").ok_or(Error::Invalid)?, 1024, false)?;
    let mut cfg = json!({"password":pass});
    if let Some(v) = o.get("packetSize") {
        cfg["packetSize"] = range(v, 1, 2048)?
    }
    Ok(cfg)
}
fn ports(v: &Value) -> Result<Value> {
    let s = strv(v, 256, false)?;
    let a: Vec<_> = s.split(',').collect();
    if a.len() > 16 {
        return Err(Error::Limit);
    }
    for p in a {
        range(&json!(p), 1, 65535)?;
    }
    Ok(v.clone())
}
fn udphop(v: &Value) -> Result<Value> {
    let o = keys(v, &["mode", "interval", "remotePorts"])?;
    let mode = strv(o.get("mode").ok_or(Error::Invalid)?, 50, false)?;
    if !matches!(
        mode,
        "intervallocal" | "intervalremote" | "intervallocal,intervalremote" | "perconnremote"
    ) {
        return Err(Error::Unsupported);
    }
    let mut cfg = json!({"mode":mode});
    if let Some(v) = o.get("interval") {
        cfg["interval"] = range(v, 5, 600)?
    }
    if let Some(v) = o.get("remotePorts") {
        cfg["remotePorts"] = ports(v)?
    }
    Ok(cfg)
}
fn bandwidth(v: &Value) -> Result<Value> {
    if v.as_str() == Some("") || v.as_u64() == Some(0) {
        return Ok(json!(""));
    }
    let s = strv(v, 24, false)?.to_ascii_lowercase();
    for (unit, factor) in [("gbps", 1e9), ("mbps", 1e6), ("kbps", 1e3), ("bps", 1.0)] {
        if let Some(n) = s.strip_suffix(unit) {
            let n = n.trim_end();
            let mut pieces = n.split('.');
            let whole = pieces.next().unwrap_or("");
            let frac = pieces.next();
            if whole.is_empty()
                || whole.len() > 10
                || !whole.bytes().all(|b| b.is_ascii_digit())
                || frac.is_some_and(|f| {
                    f.is_empty() || f.len() > 3 || !f.bytes().all(|b| b.is_ascii_digit())
                })
                || pieces.next().is_some()
            {
                return Err(Error::Invalid);
            }
            let value = n.parse::<f64>().map_err(|_| Error::Invalid)? * factor;
            if !(524288.0..=1e10).contains(&value) {
                return Err(Error::Invalid);
            }
            return Ok(v.clone());
        }
    }
    Err(Error::Invalid)
}
fn quic(v: &Value) -> Result<Value> {
    let o = v.as_object().ok_or(Error::Invalid)?;
    let mut cfg = Map::new();
    for (k, v) in o {
        let n = match k.as_str() {
            "maxIdleTimeout" => Some((4, 120)),
            "keepAlivePeriod" => Some((2, 60)),
            "maxIncomingStreams" => Some((8, 1024)),
            "initStreamReceiveWindow" | "maxStreamReceiveWindow" => Some((16384, 67_108_864)),
            "initConnectionReceiveWindow" | "maxConnectionReceiveWindow" => {
                Some((16384, 134_217_728))
            }
            _ => None,
        };
        let out = if let Some((lo, hi)) = n {
            json!(if v.as_u64() == Some(0) {
                0
            } else {
                integer(v, lo, hi)?
            })
        } else {
            match k.as_str() {
                "brutalDisableLossCompensation"
                | "disablePathMTUDiscovery"
                | "disableChromeParrot"
                | "disableGSO"
                | "disableStatelessReset" => json!(v.as_bool().ok_or(Error::Invalid)?),
                "debug" if v.as_bool() == Some(false) => json!(false),
                "congestion"
                    if matches!(
                        v.as_str(),
                        Some("" | "reno" | "bbr" | "brutal" | "force-brutal")
                    ) =>
                {
                    v.clone()
                }
                "bbrProfile"
                    if matches!(
                        v.as_str(),
                        Some("" | "standard" | "conservative" | "aggressive")
                    ) =>
                {
                    v.clone()
                }
                "brutalUp" | "brutalDown" => bandwidth(v)?,
                _ => return Err(Error::Unsupported),
            }
        };
        cfg.insert(k.clone(), out);
    }
    if cfg.get("congestion").and_then(Value::as_str) == Some("force-brutal")
        && cfg
            .get("brutalUp")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(Error::Invalid);
    }
    Ok(Value::Object(cfg))
}
fn mask(v: &Value, is_quic: bool) -> Result<Value> {
    let o = keys(v, &["tcp", "udp", "quicParams"])?;
    let mut out = Map::new();
    for family in ["tcp", "udp"] {
        if let Some(v) = o.get(family) {
            let a = v.as_array().ok_or(Error::Invalid)?;
            if a.len() > 4 || !a.is_empty() && (family == "tcp") == is_quic {
                return Err(Error::Unsupported);
            }
            let mut result = vec![];
            for v in a {
                let row = keys(v, &["type", "settings"])?;
                let name = strv(row.get("type").ok_or(Error::Invalid)?, 50, false)?;
                let settings = row.get("settings").ok_or(Error::Invalid)?;
                let cfg = match (family, name) {
                    ("tcp", "fragment") => fragment(settings)?,
                    ("udp", "salamander") => salamander(settings)?,
                    ("udp", "udphop") => udphop(settings)?,
                    ("tcp", "header-custom") => header_custom(settings)?,
                    (_, "sudoku") => sudoku(settings)?,
                    _ => return Err(Error::Unsupported),
                };
                result.push(json!({"type":name,"settings":cfg}));
            }
            if !result.is_empty() {
                out.insert(family.into(), json!(result));
            }
        }
    }
    if let Some(params) = o.get("quicParams") {
        if !is_quic {
            return Err(Error::Unsupported);
        }
        let mut p = params.as_object().ok_or(Error::Invalid)?.clone();
        if let Some(hop) = p.remove("udpHop") {
            let h = keys(&hop, &["ports", "interval"])?;
            let mut cfg = json!({"mode":"intervallocal,intervalremote","remotePorts":ports(h.get("ports").ok_or(Error::Invalid)?)?});
            if let Some(v) = h.get("interval") {
                cfg["interval"] = range(v, 5, 600)?
            }
            let a = out
                .entry("udp")
                .or_insert(json!([]))
                .as_array_mut()
                .ok_or(Error::Invalid)?;
            if a.len() >= 4 || a.iter().any(|v| v["type"] == "udphop") {
                return Err(Error::Invalid);
            }
            a.push(json!({"type":"udphop","settings":cfg}));
        }
        out.insert("quicParams".into(), quic(&Value::Object(p))?);
    }
    Ok(Value::Object(out))
}
fn transport(q: &mut Q, sec: &str) -> Result<Value> {
    let typ = take(q, "type", "tcp").to_ascii_lowercase();
    let typ = match typ.as_str() {
        "tcp" => "raw",
        "splithttp" => "xhttp",
        t => t,
    };
    if !matches!(take(q, "headerType", "").as_str(), "" | "none") {
        return Err(Error::Unsupported);
    }
    let host = take(q, "host", "");
    if !host.is_empty() {
        host_value(&host)?;
    }
    let path = take(q, "path", "");
    let mut out = json!({"network":typ});
    match typ {
        "raw" => {
            if !host.is_empty() || !matches!(path.as_str(), "" | "/") {
                return Err(Error::Unsupported);
            }
        }
        "ws" | "httpupgrade" => {
            if sec == "reality" {
                return Err(Error::Unsupported);
            }
            let mut p = checked_path(if path.is_empty() { "/" } else { &path })?;
            let mut cfg = json!({});
            if !host.is_empty() {
                cfg["host"] = json!(host)
            }
            if typ == "ws" {
                if let Some(n) = q.remove("heartbeatPeriod") {
                    cfg["heartbeatPeriod"] = json!(integer(&json!(n), 0, 3600)?)
                }
                let ed = take(q, "ed", "");
                let eh = take(q, "eh", "");
                if !eh.is_empty() && eh != "Sec-WebSocket-Protocol" {
                    return Err(Error::Unsupported);
                }
                let inner = qfields(p.split_once('?').map(|(_, q)| q).unwrap_or(""))?;
                if let Some(existing) = inner.get("ed") {
                    integer(&json!(existing), 0, 65535)?;
                    if !ed.is_empty() && &ed != existing {
                        return Err(Error::Invalid);
                    }
                } else if !ed.is_empty() {
                    integer(&json!(ed), 0, 65535)?;
                    p.push(if p.contains('?') { '&' } else { '?' });
                    p.push_str("ed=");
                    p.push_str(&ed);
                }
            }
            cfg["path"] = json!(p);
            out[if typ == "ws" {
                "wsSettings"
            } else {
                "httpupgradeSettings"
            }] = cfg;
        }
        "grpc" => {
            if !host.is_empty() || !path.is_empty() {
                return Err(Error::Unsupported);
            }
            let svc = alias(q, &["serviceName", "service-name"], "")?;
            if svc.len() > 256 {
                return Err(Error::Limit);
            }
            let mut cfg = json!({"serviceName":svc});
            if let Some(a) = q.remove("authority") {
                if a.len() > 256 {
                    return Err(Error::Limit);
                }
                cfg["authority"] = json!(a)
            }
            let mode = take(q, "mode", "");
            if !matches!(mode.as_str(), "" | "gun" | "multi") {
                return Err(Error::Unsupported);
            }
            if mode == "multi" {
                cfg["multiMode"] = json!(true)
            }
            if let Some(v) = q.remove("multiMode") {
                let b = strict_bool(&v)?;
                if !mode.is_empty() && b != (mode == "multi") {
                    return Err(Error::Invalid);
                }
                cfg["multiMode"] = json!(b)
            }
            out["grpcSettings"] = cfg;
        }
        "xhttp" => {
            let mode = take(q, "mode", "auto");
            if !matches!(
                mode.as_str(),
                "" | "auto" | "packet-up" | "stream-up" | "stream-one"
            ) {
                return Err(Error::Unsupported);
            }
            let mut cfg = json!({"host":host,"path":checked_path(if path.is_empty(){"/"}else{&path})?,"mode":if mode.is_empty(){"auto"}else{&mode}});
            let extra = take(q, "extra", "");
            if !extra.is_empty() {
                cfg.as_object_mut()
                    .unwrap()
                    .extend(xhttp_extra(&bounded_json(&extra)?)?);
            }
            if matches!(
                cfg["uplinkDataPlacement"].as_str(),
                Some("cookie" | "header")
            ) && cfg["mode"] != "packet-up"
            {
                return Err(Error::Unsupported);
            }
            out["xhttpSettings"] = cfg;
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(out)
}
pub fn has_advanced(line: &str) -> bool {
    Url::parse(line)
        .ok()
        .and_then(|u| qfields(u.query().unwrap_or("")).ok())
        .is_some_and(|q| q.contains_key("fm") || q.get("heartbeatPeriod").is_some_and(|v| v != "0"))
}
pub fn convert_uri(line: &str) -> Result<Node> {
    if line.len() > 65536 || !clean(line) {
        return Err(Error::Invalid);
    }
    let u = Url::parse(line).map_err(|_| Error::Invalid)?;
    let typ = match u.scheme() {
        "vless" => "vless",
        "hy2" | "hysteria2" => "hysteria2",
        _ => return Err(Error::Unsupported),
    };
    if !matches!(u.path(), "" | "/") {
        return Err(Error::Unsupported);
    }
    let host = host_value(u.host_str().ok_or(Error::Invalid)?)?;
    let port = u
        .port()
        .or(if typ == "hysteria2" { Some(443) } else { None })
        .filter(|n| *n > 0)
        .ok_or(Error::Invalid)?;
    let mut q = qfields(u.query().unwrap_or(""))?;
    for k in [
        "allowInsecure",
        "allow_insecure",
        "insecure",
        "skip-cert-verify",
        "skipCertVerify",
        "insecureSkipVerify",
    ] {
        if let Some(v) = q.remove(k) {
            if strict_bool(&v)? {
                return Err(Error::Insecure);
            }
        }
    }
    let sec = take(
        &mut q,
        "security",
        if typ == "hysteria2" { "tls" } else { "none" },
    )
    .to_ascii_lowercase();
    if !matches!(sec.as_str(), "tls" | "reality") || typ == "hysteria2" && sec != "tls" {
        return Err(Error::Insecure);
    }
    let (tls_key, tls) = tls(&mut q, &host, &sec)?;
    let fm = q.remove("fm");
    let mut stream;
    let settings;
    let is_quic;
    if typ == "vless" {
        if u.password().is_some() {
            return Err(Error::Invalid);
        }
        let id = uuid::Uuid::parse_str(&dec(u.username(), false)?)
            .map_err(|_| Error::Invalid)?
            .hyphenated()
            .to_string();
        let enc = take(&mut q, "encryption", "none");
        let flow = take(&mut q, "flow", "");
        if enc != "none" || !matches!(flow.as_str(), "" | "xtls-rprx-vision") {
            return Err(Error::Unsupported);
        }
        stream = transport(&mut q, &sec)?;
        if !flow.is_empty() && stream["network"] != "raw" {
            return Err(Error::Unsupported);
        }
        is_quic = stream["network"] == "xhttp" && tls["alpn"] == json!(["h3"]);
        settings = json!({"address":host,"port":port,"id":id,"encryption":enc,"flow":flow});
    } else {
        let mut auth = dec(u.username(), false)?;
        if let Some(p) = u.password() {
            auth.push(':');
            auth.push_str(&dec(p, false)?)
        }
        if auth.is_empty()
            || auth.len() > 1024
            || !matches!(
                take(&mut q, "type", "tcp").as_str(),
                "" | "tcp" | "hysteria"
            )
        {
            return Err(Error::Invalid);
        }
        if tls.get("alpn").is_some() && tls["alpn"] != json!(["h3"]) {
            return Err(Error::Unsupported);
        }
        stream = json!({"network":"hysteria","hysteriaSettings":{"version":2,"auth":auth}});
        settings = json!({"address":host,"port":port,"version":2});
        is_quic = true;
    }
    stream["security"] = json!(sec);
    stream[tls_key] = tls;
    let mut masks = if let Some(fm) = fm {
        mask(&bounded_json(&fm)?, is_quic)?
    } else {
        json!({})
    };
    if typ == "hysteria2" {
        let obfs = take(&mut q, "obfs", "");
        let pass = take(&mut q, "obfs-password", "");
        if !obfs.is_empty() || !pass.is_empty() {
            if obfs != "salamander" || pass.is_empty() {
                return Err(Error::Unsupported);
            }
            let native =
                json!([{"type":"salamander","settings":salamander(&json!({"password":pass}))?}]);
            if masks.get("udp").is_some() && masks["udp"] != native {
                return Err(Error::Conflict);
            }
            masks["udp"] = native;
        }
        if q.contains_key("up") || q.contains_key("down") {
            return Err(Error::Unsupported);
        }
    }
    if stream["network"] == "xhttp"
        && masks
            .pointer("/quicParams/congestion")
            .and_then(Value::as_str)
            == Some("brutal")
    {
        return Err(Error::Unsupported);
    }
    if masks.as_object().is_some_and(|m| !m.is_empty()) {
        stream["finalmask"] = masks
    }
    if !q.is_empty() {
        return Err(Error::Unsupported);
    }
    let mut out = json!({"protocol":if typ=="hysteria2"{"hysteria"}else{typ},"settings":settings,"streamSettings":stream});
    let mut repr = "xray:".to_owned();
    canonical(&out, &mut repr)?;
    let hash = format!("{:x}", Sha256::digest(repr.as_bytes()));
    let id = format!("N-{}", &hash[..20]);
    out["tag"] = json!(id);
    let label = dec(u.fragment().unwrap_or(""), false)?;
    let label: String = label.trim().chars().take(100).collect();
    let label = if label.is_empty()
        || label.contains("://")
        || label
            .split(|c: char| !(c.is_ascii_alphanumeric() || "_=-".contains(c)))
            .any(|s| s.len() >= 32)
    {
        id.clone()
    } else {
        label
    };
    Ok(Node {
        id: id.clone(),
        label,
        config: json!({"name":id,"type":typ,"udp":true}),
        backend: Some("xray".into()),
        outbound: Some(out),
        excluded: false,
        extra: Map::from_iter([("protocol".into(), json!(typ))]),
    })
}

pub(crate) fn empty_mask(s: &str) -> bool {
    bounded_json(s)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .is_some_and(|o| {
            o.iter().all(|(k, v)| {
                matches!(k.as_str(), "tcp" | "udp") && v.as_array().is_some_and(Vec::is_empty)
            })
        })
}
/// Reconstruct only allowed share-link fields, then require a byte-equivalent
/// normalized outbound and identifier. The stored JSON is never passed through blindly.
pub fn validate_node(node: &Node) -> Result<Value> {
    if !node.is_xray() {
        return Err(Error::Invalid);
    }
    let ob = node.outbound.as_ref().ok_or(Error::Invalid)?;
    let st = ob.get("settings").ok_or(Error::Invalid)?;
    let stream = ob.get("streamSettings").ok_or(Error::Invalid)?;
    let proto = node.protocol();
    if !matches!(proto, "vless" | "hysteria2") {
        return Err(Error::Invalid);
    }
    let host = host_value(strv(&st["address"], 253, false)?)?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let port = integer(&st["port"], 1, 65535)?;
    let sec = strv(&stream["security"], 10, false)?;
    let tls = &stream[if sec == "reality" {
        "realitySettings"
    } else {
        "tlsSettings"
    }];
    let mut q = BTreeMap::<String, String>::new();
    q.insert("security".into(), sec.into());
    for (src, dst) in [
        ("serverName", "sni"),
        ("fingerprint", "fp"),
        ("verifyPeerCertByName", "vcn"),
        ("echConfigList", "ech"),
        ("password", "pbk"),
        ("shortId", "sid"),
        ("spiderX", "spx"),
        ("mldsa65Verify", "pqv"),
    ] {
        if let Some(v) = tls.get(src) {
            q.insert(dst.into(), strv(v, 4096, true)?.into());
        }
    }
    if let Some(alpn) = tls.get("alpn") {
        let values = alpn
            .as_array()
            .ok_or(Error::Invalid)?
            .iter()
            .map(|v| strv(v, 20, false))
            .collect::<Result<Vec<_>>>()?;
        q.insert("alpn".into(), values.join(","));
    }
    let auth = if proto == "vless" {
        for (k, v) in [
            ("flow", &st["flow"]),
            ("encryption", &st["encryption"]),
            ("type", &stream["network"]),
        ] {
            q.insert(k.into(), strv(v, 100, true)?.into());
        }
        let network = strv(&stream["network"], 30, false)?;
        let cfg = &stream[match network {
            "ws" => "wsSettings",
            "httpupgrade" => "httpupgradeSettings",
            "grpc" => "grpcSettings",
            "xhttp" => "xhttpSettings",
            "raw" => "rawSettings",
            _ => return Err(Error::Unsupported),
        }];
        match network {
            "ws" | "httpupgrade" => {
                for k in ["path", "host"] {
                    if let Some(v) = cfg.get(k) {
                        q.insert(k.into(), strv(v, 2048, true)?.into());
                    }
                }
                if let Some(v) = cfg.get("heartbeatPeriod") {
                    q.insert("heartbeatPeriod".into(), integer(v, 0, 3600)?.to_string());
                }
            }
            "grpc" => {
                for k in ["serviceName", "authority"] {
                    if let Some(v) = cfg.get(k) {
                        q.insert(k.into(), strv(v, 256, true)?.into());
                    }
                }
                if let Some(v) = cfg.get("multiMode") {
                    q.insert(
                        "multiMode".into(),
                        if v.as_bool().ok_or(Error::Invalid)? {
                            "1"
                        } else {
                            "0"
                        }
                        .into(),
                    );
                }
            }
            "xhttp" => {
                for k in ["host", "path", "mode"] {
                    q.insert(k.into(), strv(&cfg[k], 2048, true)?.into());
                }
                let extra: Map<String, Value> = cfg
                    .as_object()
                    .ok_or(Error::Invalid)?
                    .iter()
                    .filter(|(k, _)| !matches!(k.as_str(), "host" | "path" | "mode"))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if !extra.is_empty() {
                    q.insert(
                        "extra".into(),
                        serde_json::to_string(&extra).map_err(|_| Error::Invalid)?,
                    );
                }
            }
            _ => (),
        }
        strv(&st["id"], 64, false)?
    } else {
        strv(&stream["hysteriaSettings"]["auth"], 1024, false)?
    };
    if let Some(v) = stream.get("finalmask") {
        q.insert(
            "fm".into(),
            serde_json::to_string(v).map_err(|_| Error::Invalid)?,
        );
    }
    let auth =
        percent_encoding::utf8_percent_encode(auth, percent_encoding::NON_ALPHANUMERIC).to_string();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(q.iter())
        .finish();
    let rebuilt = convert_uri(&format!("{proto}://{auth}@{host}:{port}?{query}"))?;
    if rebuilt.id != node.id || rebuilt.outbound.as_ref() != Some(ob) {
        return Err(Error::Invalid);
    }
    rebuilt.outbound.ok_or(Error::Invalid)
}

fn header_custom(v: &Value) -> Result<Value> {
    let o = keys(v, &["clients", "servers", "errors"])?;
    let mut result = Map::new();
    for (k, v) in o {
        let a = v.as_array().ok_or(Error::Invalid)?;
        if a.len() > 8 {
            return Err(Error::Limit);
        }
        let mut seqs = vec![];
        for seq in a {
            let seq = seq.as_array().ok_or(Error::Invalid)?;
            if seq.is_empty() || seq.len() > 8 {
                return Err(Error::Limit);
            }
            let mut items = vec![];
            for item in seq {
                let row = keys(item, &["delay", "rand", "randRange", "type", "packet"])?;
                let mut out = Map::new();
                if let Some(v) = row.get("delay") {
                    out.insert("delay".into(), range(v, 0, 1000)?);
                }
                let rand = if let Some(v) = row.get("rand") {
                    let n = integer(v, 0, 1024)?;
                    out.insert("rand".into(), json!(n));
                    n
                } else {
                    0
                };
                if let Some(v) = row.get("randRange") {
                    out.insert("randRange".into(), range(v, 0, 255)?);
                }
                if let Some(v) = row.get("packet") {
                    if rand != 0 {
                        return Err(Error::Conflict);
                    }
                    let fmt = row
                        .get("type")
                        .map(|v| strv(v, 20, true))
                        .transpose()?
                        .unwrap_or("array");
                    let packet = match fmt {
                        "" | "array" => {
                            let a = v.as_array().ok_or(Error::Invalid)?;
                            if a.len() > 1024 {
                                return Err(Error::Limit);
                            }
                            json!(a
                                .iter()
                                .map(|n| integer(n, 0, 255))
                                .collect::<Result<Vec<_>>>()?)
                        }
                        "str" => {
                            let s = v.as_str().ok_or(Error::Invalid)?;
                            if s.len() > 1024 {
                                return Err(Error::Limit);
                            }
                            v.clone()
                        }
                        "hex" => {
                            let s = v.as_str().ok_or(Error::Invalid)?;
                            if s.len() > 2048
                                || s.len() % 2 != 0
                                || !s.bytes().all(|b| b.is_ascii_hexdigit())
                            {
                                return Err(Error::Invalid);
                            }
                            v.clone()
                        }
                        "base64" => {
                            let s = v.as_str().ok_or(Error::Invalid)?;
                            if s.len() > 1368
                                || STANDARD.decode(s).map_err(|_| Error::Invalid)?.len() > 1024
                            {
                                return Err(Error::Invalid);
                            }
                            v.clone()
                        }
                        _ => return Err(Error::Unsupported),
                    };
                    out.insert("packet".into(), packet);
                    if row.contains_key("type") {
                        out.insert("type".into(), json!(fmt));
                    }
                } else if row.contains_key("type") {
                    return Err(Error::Invalid);
                }
                items.push(Value::Object(out));
            }
            seqs.push(json!(items));
        }
        result.insert(k.clone(), json!(seqs));
    }
    if result
        .get("clients")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
    {
        return Err(Error::Unsupported);
    }
    Ok(Value::Object(result))
}
fn sudoku(v: &Value) -> Result<Value> {
    let o = keys(
        v,
        &[
            "password",
            "ascii",
            "customTable",
            "customTables",
            "paddingMin",
            "paddingMax",
            "custom_table",
            "custom_tables",
            "padding_min",
            "padding_max",
        ],
    )?;
    let mut out = Map::new();
    if let Some(v) = o.get("password") {
        out.insert("password".into(), json!(strv(v, 1024, true)?));
    }
    if let Some(v) = o.get("ascii") {
        if !matches!(
            v.as_str(),
            Some(
                "" | "prefer_entropy"
                    | "prefer_ascii"
                    | "up_ascii_down_entropy"
                    | "up_entropy_down_ascii"
            )
        ) {
            return Err(Error::Unsupported);
        }
        out.insert("ascii".into(), v.clone());
    }
    fn table(v: &Value) -> Result<Value> {
        let s = strv(v, 8, true)?;
        if !s.is_empty()
            && (s.len() != 8
                || s.matches('x').count() != 2
                || s.matches('p').count() != 2
                || s.matches('v').count() != 4)
        {
            return Err(Error::Invalid);
        }
        Ok(v.clone())
    }
    for (m, l) in [
        ("customTable", "custom_table"),
        ("customTables", "custom_tables"),
        ("paddingMin", "padding_min"),
        ("paddingMax", "padding_max"),
    ] {
        if o.contains_key(m) && o.contains_key(l) {
            return Err(Error::Conflict);
        }
        if let Some(v) = o.get(m).or_else(|| o.get(l)) {
            let val = match m {
                "customTable" => table(v)?,
                "customTables" => {
                    let a = v.as_array().ok_or(Error::Invalid)?;
                    if a.len() > 8 {
                        return Err(Error::Limit);
                    }
                    json!(a.iter().map(table).collect::<Result<Vec<_>>>()?)
                }
                _ => json!(integer(v, 0, 100)?),
            };
            out.insert(m.into(), val);
        }
    }
    if out.get("paddingMin").and_then(Value::as_u64).unwrap_or(0)
        > out.get("paddingMax").and_then(Value::as_u64).unwrap_or(0)
    {
        return Err(Error::Invalid);
    }
    Ok(Value::Object(out))
}
fn xhttp_extra(v: &Value) -> Result<Map<String, Value>> {
    let o = v.as_object().ok_or(Error::Invalid)?;
    let mut out = Map::new();
    for (k, v) in o {
        let ranges = match k.as_str() {
            "xPaddingBytes" => Some((1, 4096)),
            "sessionIDLength" => Some((1, 256)),
            "uplinkChunkSize" | "scMaxEachPostBytes" => Some((1, 8_388_608)),
            "scMinPostsIntervalMs" => Some((0, 10000)),
            "scStreamUpServerSecs" => Some((0, 600)),
            _ => None,
        };
        let val = if let Some((lo, hi)) = ranges {
            range(v, lo, hi)?
        } else {
            match k.as_str() {
                "xPaddingPlacement"
                    if matches!(
                        v.as_str(),
                        Some("header" | "cookie" | "query" | "queryInHeader")
                    ) =>
                {
                    v.clone()
                }
                "xPaddingMethod" if matches!(v.as_str(), Some("repeat-x" | "tokenish")) => {
                    v.clone()
                }
                "uplinkHTTPMethod" if matches!(v.as_str(), Some("POST" | "PUT" | "PATCH")) => {
                    v.clone()
                }
                "sessionIDPlacement" | "seqPlacement"
                    if matches!(v.as_str(), Some("path" | "header" | "cookie" | "query")) =>
                {
                    v.clone()
                }
                "uplinkDataPlacement"
                    if matches!(v.as_str(), Some("auto" | "body" | "header" | "cookie")) =>
                {
                    v.clone()
                }
                "xPaddingKey" | "xPaddingHeader" | "sessionIDKey" | "sessionIDTable" | "seqKey"
                | "uplinkDataKey" => json!(strv(v, 256, true)?),
                "noGRPCHeader" | "noSSEHeader" | "xPaddingObfsMode" => {
                    json!(v.as_bool().ok_or(Error::Invalid)?)
                }
                "headers" => {
                    let headers = v.as_object().ok_or(Error::Invalid)?;
                    if headers.len() > 16 {
                        return Err(Error::Limit);
                    }
                    let mut seen = BTreeSet::new();
                    for (k, v) in headers {
                        let lower = k.to_ascii_lowercase();
                        if k.is_empty()
                            || k.len() > 64
                            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            || matches!(
                                lower.as_str(),
                                "host"
                                    | "proxy-authorization"
                                    | "transfer-encoding"
                                    | "connection"
                                    | "content-length"
                            )
                            || !seen.insert(lower)
                        {
                            return Err(Error::Unsupported);
                        }
                        strv(v, 1024, true)?;
                    }
                    v.clone()
                }
                "scMaxBufferedPosts" => json!(integer(v, 0, 1000)?),
                "serverMaxHeaderBytes" => json!(integer(v, 0, 65536)?),
                "xmux" => {
                    let o = v.as_object().ok_or(Error::Invalid)?;
                    let mut x = Map::new();
                    for (kk, vv) in o {
                        let hi = match kk.as_str() {
                            "maxConcurrency" => 128,
                            "maxConnections" => 32,
                            "cMaxReuseTimes" | "hMaxRequestTimes" => 100000,
                            "hMaxReusableSecs" => 86400,
                            "hKeepAlivePeriod" => {
                                let i = if vv.as_i64() == Some(-1) {
                                    -1
                                } else {
                                    i64::from(integer(vv, 0, 600)?)
                                };
                                x.insert(kk.clone(), json!(i));
                                continue;
                            }
                            _ => return Err(Error::Unsupported),
                        };
                        x.insert(kk.clone(), range(vv, 0, hi)?);
                    }
                    let nonzero = |k: &str| {
                        x.get(k)
                            .is_some_and(|v| v.as_u64() != Some(0) && v.as_str() != Some("0"))
                    };
                    if nonzero("maxConcurrency") && nonzero("maxConnections") {
                        return Err(Error::Conflict);
                    }
                    Value::Object(x)
                }
                _ => return Err(Error::Unsupported),
            }
        };
        out.insert(k.clone(), val);
    }
    Ok(out)
}

/// Strict duplicate-key rejection and bounded YAML without aliases/tags.
pub(crate) fn strict_document(s: &str, yaml: bool) -> Result<Value> {
    if s.len() > crate::state::INPUT_LIMIT {
        return Err(Error::Limit);
    }
    if yaml {
        use yaml_rust2::scanner::{Scanner, TokenType};
        let mut scanner = Scanner::new(s.chars());
        let mut depth = 0u32;
        let mut count = 0usize;
        for token in scanner.by_ref() {
            count += 1;
            if count > 250_000 {
                return Err(Error::Limit);
            }
            match token.1 {
                TokenType::Alias(_)
                | TokenType::Anchor(_)
                | TokenType::Tag(..)
                | TokenType::TagDirective(..) => return Err(Error::Unsupported),
                TokenType::BlockMappingStart
                | TokenType::BlockSequenceStart
                | TokenType::FlowMappingStart
                | TokenType::FlowSequenceStart => {
                    depth += 1;
                    if depth > 32 {
                        return Err(Error::Limit);
                    }
                }
                TokenType::BlockEnd | TokenType::FlowMappingEnd | TokenType::FlowSequenceEnd => {
                    depth = depth.saturating_sub(1)
                }
                _ => (),
            }
        }
        if scanner.get_error().is_some() {
            return Err(Error::Invalid);
        }
    }
    let Unique(v) = if yaml {
        serde_yaml::from_str::<Unique>(s).map_err(|_| Error::Invalid)?
    } else {
        serde_json::from_str::<Unique>(s).map_err(|_| Error::Invalid)?
    };
    fn walk(v: &Value, d: u32) -> Result<()> {
        if d > 32 {
            return Err(Error::Limit);
        }
        match v {
            Value::Object(o) => {
                for v in o.values() {
                    walk(v, d + 1)?;
                }
            }
            Value::Array(a) => {
                for v in a {
                    walk(v, d + 1)?;
                }
            }
            Value::String(s) if s.len() > 65536 => return Err(Error::Limit),
            _ => (),
        }
        Ok(())
    }
    walk(&v, 0)?;
    Ok(v)
}

//! Routing decisions are pure. A positive service probe is never inferred from a socket or origin error.
use crate::state::{self, Group, Mode, Node, Settings, State};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub fn allowed(group: &Group, nodes: &[&Node], id: &str) -> Vec<String> {
    if group.mode == Mode::Block {
        return vec!["REJECT".into()];
    }
    if group.mode == Mode::Direct {
        return vec!["DIRECT".into()];
    }
    let mut candidates: Vec<String> = nodes
        .iter()
        .filter(|n| {
            !n.excluded
                && (group.mode != Mode::Region
                    || !group.region.is_empty()
                        && n.label
                            .to_lowercase()
                            .contains(&group.region.to_lowercase()))
        })
        .map(|n| n.id.clone())
        .collect();
    let direct = matches!(group.mode, Mode::DirectFirst | Mode::VpnFirst)
        && (!state::sensitive(id) || group.allow_direct);
    if group.mode == Mode::Fixed {
        return if candidates.contains(&group.pin) {
            vec![group.pin.clone(), "REJECT".into()]
        } else {
            vec!["REJECT".into()]
        };
    };
    if direct {
        if group.mode == Mode::DirectFirst {
            candidates.insert(0, "DIRECT".into())
        } else {
            candidates.push("DIRECT".into())
        }
    }
    candidates.push("REJECT".into());
    candidates
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reachability {
    Responded,
    /// A verified proxy CONNECT and TLS handshake succeeded, but no HTTP
    /// status was received. Neither service health nor transport failure.
    Connected,
    TransportFailed,
    Unknown,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    ExpectedResponse,
    RegionalRestriction,
    LegalRestriction,
    Restricted,
    ServiceError,
    UnexpectedResponse,
    Unknown,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub struct Evidence {
    pub reachability: Reachability,
    pub service_status: ServiceStatus,
}
#[derive(Clone, Deserialize, Serialize)]
pub struct Probe {
    pub status: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub http_code: Option<u16>,
    #[serde(default)]
    pub delay: Option<f64>,
    /// Successful route connection establishment (CONNECT + TLS), not ICMP RTT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_delay: Option<f64>,
}
impl Probe {
    pub fn evidence(&self) -> Evidence {
        use Reachability::*;
        use ServiceStatus as S;
        let reason = self.reason.as_deref().unwrap_or("");
        let status = self.status.as_str();
        let http = self
            .http_code
            .filter(|c| (100..=599).contains(c) && *c != 407);
        let evidence = |reachability, service_status| Evidence {
            reachability,
            service_status,
        };
        if let Some(code) = http {
            let restricted = matches!(code, 401 | 403 | 405 | 429 | 451);
            if status == "ok"
                && reason == "expected_http_status"
                && code < 500
                && !matches!(code, 403 | 429 | 451)
            {
                return evidence(Responded, S::ExpectedResponse);
            }
            if status == "uncertain" && reason == "http_region_denied" && matches!(code, 403 | 301 | 302 | 303 | 307 | 308) {
                return evidence(Responded, S::RegionalRestriction);
            }
            if code == 451
                && matches!(status, "uncertain" | "fail")
                && matches!(
                    reason,
                    "http_legal_restriction"
                        | "http_access_or_rate_limit"
                        | "unexpected_http_status"
                )
            {
                return evidence(Responded, S::LegalRestriction);
            }
            if status == "uncertain"
                && restricted
                && (reason == "http_access_or_rate_limit"
                    || matches!((code, reason),
                        (401, "http_auth_required") | (403, "http_forbidden")
                        | (403, "http_api_key_required")
                        | (405, "http_method_not_allowed") | (429, "http_rate_limit")))
            {
                return evidence(Responded, S::Restricted);
            }
            if status == "fail" && reason == "unexpected_http_status" {
                return evidence(
                    Responded,
                    if restricted {
                        S::Restricted
                    } else if code >= 500 {
                        S::ServiceError
                    } else {
                        S::UnexpectedResponse
                    },
                );
            }
        }
        // Old portable histories used "fail" for any request error after
        // a successful connector. Preserve the actual partial connectivity
        // evidence, not the old overbroad transport label. No HTTP response
        // means we cannot infer service availability or regional denial.
        if self.http_code.is_none()
            && matches!(status, "fail" | "uncertain")
            && matches!(reason, "network_timeout" | "proxy_connect_failed"
                | "connection_reset" | "network_error" | "invalid_http_response")
            && self.connect_delay.is_some_and(|d| d.is_finite() && d > 0.0 && d <= 120000.0)
        {
            return evidence(Connected, S::Unknown);
        }
        if status == "fail"
            && matches!(
                reason,
                "tls_certificate"
                    | "tls_handshake"
                    | "network_timeout"
                    | "proxy_connect_failed"
                    | "connection_reset"
                    | "network_error"
                    | "invalid_http_response"
            )
        {
            return evidence(TransportFailed, S::Unknown);
        }
        evidence(Unknown, S::Unknown)
    }
    pub fn backoff(&self) -> u32 {
        match self.evidence().service_status {
            ServiceStatus::RegionalRestriction | ServiceStatus::LegalRestriction => 900,
            ServiceStatus::Restricted if self.http_code == Some(429) => 900,
            ServiceStatus::Restricted => 600,
            _ => 0,
        }
    }
}
pub fn score(history: &[Probe], mode: Mode) -> Option<f64> {
    // A latest partial/uncertain result cannot nominate an alternative
    // using an older successful sample.
    if history.first()?.evidence().service_status != ServiceStatus::ExpectedResponse {
        return None;
    }
    let known: Vec<_> = history
        .iter()
        .filter(|h| {
            h.evidence().service_status == ServiceStatus::ExpectedResponse
                || h.evidence().reachability == Reachability::TransportFailed
        })
        .collect();
    if known.first()?.status != "ok" {
        return None;
    }
    let samples: Vec<_> = known
        .iter()
        .filter(|h| h.status == "ok")
        .map(|h| h.delay.filter(|v| v.is_finite() && *v >= 0.0))
        .collect::<Option<Vec<_>>>()?;
    let ratio = samples.len() as f64 / known.len() as f64;
    let lag = samples.iter().sum::<f64>() / samples.len() as f64;
    let w = match mode {
        Mode::Stable => 0.85,
        Mode::Latency => 0.4,
        _ => 0.65,
    };
    Some((1000.0 * (w * ratio + (1.0 - w) * (1.0 - lag / 1000.0).max(0.0))).round() / 10.0)
}
fn streak(h: &[Probe], status: &str, n: usize) -> bool {
    n > 0 && h.len() >= n && h[..n].iter().all(|p| p.status == status)
}
type Histories = BTreeMap<String, Vec<Probe>>;
fn history<'a>(h: &'a Histories, n: &str) -> &'a [Probe] {
    h.get(n).map(Vec::as_slice).unwrap_or_default()
}
fn best<'a>(
    opts: impl Iterator<Item = &'a String>,
    hist: &Histories,
    mode: Mode,
) -> Option<String> {
    let mut top: Option<(&String, f64)> = None;
    for n in opts {
        if let Some(v) = score(history(hist, n), mode) {
            if top.is_none_or(|(_, s)| v > s) {
                top = Some((n, v));
            }
        }
    }
    top.map(|(n, _)| n.clone())
}
/// Candidate for ordinary auto repair. Never switches protected groups in this new runtime until the owner explicitly enables their policy; no unchecked fallback.
pub fn choose(
    id: &str,
    group: &Group,
    current: &str,
    opts: &[String],
    hist: &Histories,
    settings: &Settings,
    last_change: f64,
    now: f64,
) -> Option<String> {
    if state::protected(id)
        || group.paused
        || !group.pin.is_empty()
        || matches!(group.mode, Mode::Fixed | Mode::Direct | Mode::Block)
        || !now.is_finite()
        || !last_change.is_finite()
        || now - last_change < f64::from(settings.cooldown)
    {
        return None;
    }
    let direct =
        opts.iter().any(|x| x == "DIRECT") && (!state::sensitive(id) || group.allow_direct);
    let successes = settings.successes;
    let failures = settings.errors;
    if group.mode == Mode::DirectFirst
        && current != "DIRECT"
        && direct
        && streak(history(hist, "DIRECT"), "ok", successes)
    {
        return Some("DIRECT".into());
    }
    if group.mode == Mode::VpnFirst && current == "DIRECT" {
        if let Some(v) = best(
            opts.iter().filter(|n| {
                !matches!(n.as_str(), "DIRECT" | "REJECT")
                    && streak(history(hist, n), "ok", successes)
            }),
            hist,
            group.mode,
        ) {
            return Some(v);
        }
    }
    if !matches!(current, "REJECT" | "") {
        let h = history(hist, current);
        if h.len() < failures
            || h[..failures]
                .iter()
                .any(|p| p.evidence().reachability != Reachability::TransportFailed)
        {
            return None;
        }
    }
    if let Some(v) = best(
        opts.iter()
            .filter(|n| !matches!(n.as_str(), "DIRECT" | "REJECT") && n.as_str() != current),
        hist,
        group.mode,
    ) {
        return Some(v);
    }
    if current != "DIRECT" && direct && streak(history(hist, "DIRECT"), "ok", successes) {
        return Some("DIRECT".into());
    }
    None
}
/// Regional repair requires explicit geography evidence, fresh positive evidence and unchanged intent.
pub fn regional_candidate(
    id: &str,
    original: &Group,
    draft: &Group,
    applied: &Group,
    current: &str,
    current_probe: &Probe,
    measured: &Histories,
    opts: &[String],
    pool: &[String],
    settings: &Settings,
    last_change: f64,
    now: f64,
) -> Option<String> {
    if state::protected(id)
        || original.paused
        || applied.paused
        || !original.pin.is_empty()
        || !applied.pin.is_empty()
        || matches!(original.mode, Mode::Direct | Mode::Fixed | Mode::Block)
        || current_probe.evidence().service_status != ServiceStatus::RegionalRestriction
        || !last_change.is_finite()
        || !now.is_finite()
        || now - last_change < f64::from(settings.cooldown)
    {
        return None;
    }
    if original.mode != draft.mode
        || original.pin != draft.pin
        || original.region != draft.region
        || original.allow_direct != draft.allow_direct
        || original.paused != draft.paused
    {
        return None;
    }
    best(
        opts.iter().filter(|n| {
            n.as_str() != current
                && !matches!(n.as_str(), "DIRECT" | "REJECT")
                && pool.contains(n)
                && history(measured, n)
                    .first()
                    .is_some_and(|p| p.evidence().service_status == ServiceStatus::ExpectedResponse)
        }),
        measured,
        applied.mode,
    )
}
/// A route snapshot does not start a core. Non-native or unvalidated TLS variants are blocked until their own native validation is implemented.
pub fn encrypted_mihomo(n: &Node) -> bool {
    if n.is_xray() {
        return false;
    }
    let c = &n.config;
    if c.get("skip-cert-verify")
        .is_some_and(|v| !v.is_null() && v.as_bool() != Some(false))
        || c.pointer("/xhttp-opts/download-settings/skip-cert-verify")
            .is_some_and(|v| !v.is_null() && v.as_bool() != Some(false))
    {
        return false;
    }
    match n.protocol() {
        "vless" | "vmess" | "http" | "socks5" => {
            c.get("tls").and_then(|v| v.as_bool()) == Some(true)
                && c.pointer("/xhttp-opts/download-settings/tls")
                    .and_then(|v| v.as_bool())
                    != Some(false)
        }
        "trojan" | "hysteria2" | "tuic" | "anytls" => {
            c.get("tls").and_then(|v| v.as_bool()) != Some(false)
        }
        "ss" => {
            c.get("cipher").and_then(|v| v.as_str()).is_some_and(|s| {
                matches!(
                    s,
                    "aes-128-gcm"
                        | "aes-192-gcm"
                        | "aes-256-gcm"
                        | "chacha20-ietf-poly1305"
                        | "xchacha20-ietf-poly1305"
                        | "2022-blake3-aes-128-gcm"
                        | "2022-blake3-aes-256-gcm"
                        | "2022-blake3-chacha20-poly1305"
                )
            }) && c
                .pointer("/plugin-opts/skip-cert-verify")
                .is_none_or(|v| v.is_null() || v.as_bool() == Some(false))
        }
        _ => false,
    }
}
#[derive(Serialize)]
pub struct RouteReview {
    pub selected: BTreeMap<String, String>,
    pub blocked: Vec<String>,
    pub degraded: Vec<String>,
}
pub fn review_tun(
    state: &State,
    routes: &BTreeMap<String, String>,
    healthy: impl Fn(&str, &str) -> bool,
    allow_unverified: bool,
) -> RouteReview {
    review_tun_with(state, routes, healthy, allow_unverified, encrypted_mihomo)
}
pub(crate) fn review_tun_with(
    state: &State,
    routes: &BTreeMap<String, String>,
    healthy: impl Fn(&str, &str) -> bool,
    allow_unverified: bool,
    eligible: impl Fn(&Node) -> bool,
) -> RouteReview {
    let nodes = state.all_nodes();
    let permitted: Vec<_> = nodes
        .into_iter()
        .filter(|n| eligible(n) && !n.excluded)
        .collect();
    let mut result = RouteReview {
        selected: BTreeMap::new(),
        blocked: vec![],
        degraded: vec![],
    };
    for (g, group) in &state.groups {
        let opts = allowed(group, &permitted, g);
        let cur = routes.get(g).map(String::as_str).unwrap_or("REJECT");
        let critical = state::sensitive(g) || g == "default";
        let unsafe_direct = critical
            && matches!(
                group.mode,
                Mode::Direct | Mode::DirectFirst | Mode::VpnFirst
            )
            && !group.allow_direct;
        let direct_ok = cur == "DIRECT"
            && opts.iter().any(|n| n == "DIRECT")
            && matches!(
                group.mode,
                Mode::Direct | Mode::DirectFirst | Mode::VpnFirst
            )
            && !unsafe_direct;
        let eligible = permitted.iter().any(|n| n.id == cur) && opts.iter().any(|n| n == cur);
        let selected = if group.mode == Mode::Block {
            "REJECT"
        } else if !unsafe_direct && (direct_ok || eligible && healthy(g, cur)) {
            cur
        } else {
            if critical {
                result.blocked.push(g.clone())
            } else {
                result.degraded.push(g.clone())
            }
            if allow_unverified && eligible && group.mode != Mode::Direct {
                cur
            } else {
                "REJECT"
            }
        };
        result.selected.insert(g.clone(), selected.into());
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    fn probe(status: &str, reason: &str, code: Option<u16>) -> Probe {
        Probe {
            status: status.into(),
            reason: Some(reason.into()),
            http_code: code,
            delay: Some(50.),
            connect_delay: None,
        }
    }
    #[test]
    fn http_semantics() {
        let p = probe("uncertain", "http_access_or_rate_limit", Some(403));
        assert_eq!(p.evidence().reachability, Reachability::Responded);
        assert_eq!(p.evidence().service_status, ServiceStatus::Restricted);
        assert_eq!(p.backoff(), 600);
        for (code, reason) in [(401, "http_auth_required"), (403, "http_forbidden"), (405, "http_method_not_allowed"), (429, "http_rate_limit")] {
            let p = probe("uncertain", reason, Some(code));
            assert_eq!(p.evidence().reachability, Reachability::Responded);
            assert_eq!(p.evidence().service_status, ServiceStatus::Restricted);
        }
        assert_eq!(probe("uncertain", "http_forbidden", Some(401)).evidence().service_status, ServiceStatus::Unknown);
        assert_eq!(
            probe("uncertain", "http_region_denied", Some(403))
                .evidence()
                .service_status,
            ServiceStatus::RegionalRestriction
        );
        assert_eq!(
            probe("ok", "expected_http_status", Some(401))
                .evidence()
                .service_status,
            ServiceStatus::ExpectedResponse
        );
        assert_eq!(
            probe("fail", "proxy_connect_failed", Some(407))
                .evidence()
                .reachability,
            Reachability::TransportFailed
        );
    }
    #[test]
    fn connected_without_http_is_never_transport_failure_or_success() {
        let mut partial = probe("fail", "network_error", None);
        partial.delay = None;
        partial.connect_delay = Some(450.);
        assert_eq!(partial.evidence().reachability, Reachability::Connected);
        assert_eq!(partial.evidence().service_status, ServiceStatus::Unknown);
        let mut recent = partial.clone();
        recent.status = "uncertain".into();
        recent.reason = Some("network_timeout".into());
        assert_eq!(recent.evidence().reachability, Reachability::Connected);
        assert_eq!(score(&[partial.clone()], Mode::Stable), None);
        let ok = probe("ok", "expected_http_status", Some(200));
        // A latest partial result may not nominate a candidate using an
        // older success. Older partial results do not count as transport
        // failures after a new successful observation.
        assert_eq!(score(&[partial.clone(),ok.clone()], Mode::Stable), None);
        assert_eq!(score(&[ok.clone(),partial.clone()], Mode::Stable), score(&[ok.clone()], Mode::Stable));
        let state = State::initial();
        let opts = vec!["N-current".to_owned(), "N-alt".to_owned(), "REJECT".to_owned()];
        let mut h = Histories::new();
        h.insert("N-current".into(), vec![partial.clone(); state.settings.errors]);
        h.insert("N-alt".into(), vec![ok; state.settings.successes]);
        assert_eq!(choose("gemini", &state.groups["gemini"], "N-current", &opts, &h, &state.settings, 0., 10_000.), None);
        partial.connect_delay = None;
        assert_eq!(partial.evidence().reachability, Reachability::TransportFailed);
        partial.connect_delay = Some(0.);
        assert_eq!(partial.evidence().reachability, Reachability::TransportFailed);
        partial.connect_delay = Some(450.);
        partial.reason = Some("tls_certificate".into());
        assert_eq!(partial.evidence().reachability, Reachability::TransportFailed);
    }
    #[test]
    fn protected_and_regional() {
        let s = State::initial();
        let g = &s.groups["anthropic"];
        let regional = probe("uncertain", "http_region_denied", Some(403));
        let generic = probe("uncertain", "http_access_or_rate_limit", Some(403));
        let mut h = Histories::new();
        h.insert(
            "N-alt".into(),
            vec![probe("ok", "expected_http_status", Some(200))],
        );
        let opts = vec!["DIRECT".into(), "N-alt".into(), "REJECT".into()];
        let choose_region = |id, p: &Probe| {
            regional_candidate(
                id,
                g,
                g,
                g,
                "N-current",
                p,
                &h,
                &opts,
                &opts,
                &s.settings,
                0.,
                400.,
            )
        };
        assert_eq!(choose_region("anthropic", &regional), Some("N-alt".into()));
        assert_eq!(choose_region("anthropic", &generic), None);
        for id in ["chatgpt", "openai", "default"] {
            assert_eq!(choose_region(id, &regional), None)
        }
    }
    #[test]
    fn no_implicit_direct() {
        let mut s = State::initial();
        s.groups.get_mut("chatgpt").unwrap().mode = Mode::Direct;
        let routes = BTreeMap::from([("chatgpt".into(), "DIRECT".into())]);
        let r = review_tun(&s, &routes, |_, _| true, true);
        assert_eq!(r.selected["chatgpt"], "REJECT");
        assert!(r.blocked.contains(&"chatgpt".into()));
    }
}

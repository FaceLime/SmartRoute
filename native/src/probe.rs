//! Bounded authenticated HTTPS probe. Never follows redirects, relaxes TLS, or
//! sends subscription/core credentials to an origin. Only outcome categories
//! and HTTP code/latency survive the response.
use crate::policy::Probe;
use reqwest::{
    blocking::{Client, Response},
    header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, SERVER},
    redirect::Policy,
};
use std::{
    future::Future,
    io::Read,
    pin::Pin,
    sync::{Arc, OnceLock, atomic::{AtomicU64, Ordering}},
    task::{Context, Poll},
    time::{Duration, Instant},
};
const BODY_LIMIT: usize = 16 * 1024;

/// Observe reqwest's actual connector, not the loopback socket in isolation.
/// For HTTPS via a local HTTP proxy its successful future includes CONNECT
/// and the authenticated TLS handshake to the origin. A raw proxy CONNECT
/// response alone may be optimistic; never call this ICMP or TCP RTT.
/// Only a single successful connection is attributable to this fresh request.
#[derive(Clone, Default)]
struct ConnectTiming {
    micros: Arc<AtomicU64>,
    successes: Arc<AtomicU64>,
}
impl ConnectTiming {
    fn record(&self, time: Duration) {
        self.micros.store(time.as_micros().clamp(1, u64::MAX as u128) as u64, Ordering::Release);
        self.successes.fetch_add(1, Ordering::AcqRel);
    }
    fn milliseconds(&self) -> Option<f64> {
        if self.successes.load(Ordering::Acquire) != 1 { return None; }
        let micros = self.micros.load(Ordering::Acquire);
        (micros > 0).then_some(((micros as f64) / 1000.0).ceil())
    }
}
#[derive(Clone)]
struct TimedConnector<S> {
    inner: S,
    timing: ConnectTiming,
}
impl<S> tower::Layer<S> for ConnectTiming {
    type Service = TimedConnector<S>;
    fn layer(&self, inner: S) -> Self::Service {
        TimedConnector { inner, timing: self.clone() }
    }
}
impl<S, Request> tower::Service<Request> for TimedConnector<S>
where
    S: tower::Service<Request>,
    S::Future: Send + 'static,
    S::Response: 'static,
    S::Error: 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output=Result<Self::Response,Self::Error>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(),Self::Error>> {
        self.inner.poll_ready(cx)
    }
    fn call(&mut self, request: Request) -> Self::Future {
        let started = Instant::now();
        let response = self.inner.call(request);
        let timing = self.timing.clone();
        Box::pin(async move {
            let result = response.await;
            if result.is_ok() { timing.record(started.elapsed()); }
            result
        })
    }
}

pub(crate) fn outcome(status: &str, reason: &str, delay: Option<f64>, code: Option<u16>) -> Probe {
    Probe {
        status: status.into(),
        reason: Some(reason.into()),
        http_code: code,
        delay,
        connect_delay: None,
    }
}
fn visible_region_marker(body: &str) -> bool {
    use scraper::{ElementRef, Html, Selector};
    let doc = Html::parse_document(body);
    let ignored = |n: scraper::ElementRef<'_>| {
        matches!(
            n.value().name(),
            "script" | "style" | "template" | "noscript"
        ) || n.value().attr("hidden").is_some()
            || n.value().attr("aria-hidden") == Some("true")
    };
    let selector=Selector::parse(".cf-error-code, .cf-error-details, .cf-error-type, #cf-error-code, #cf-error-details, #cf-error-type").unwrap();
    if !doc
        .select(&selector)
        .any(|e| !ignored(e) && !e.ancestors().filter_map(ElementRef::wrap).any(ignored))
    {
        return false;
    }
    let mut visible = String::new();
    for node in doc.root_element().descendants() {
        if let Some(t) = node.value().as_text() {
            if !node.ancestors().filter_map(ElementRef::wrap).any(ignored) {
                visible.push_str(t);
                visible.push(' ');
            }
        }
    }
    let norm = visible
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    static MARKER: OnceLock<regex::Regex> = OnceLock::new();
    static DENIED: OnceLock<regex::Regex> = OnceLock::new();
    MARKER.get_or_init(||regex::Regex::new(r"\berror\s+1009\b").unwrap()).is_match(&norm)&&DENIED.get_or_init(||regex::Regex::new(r"\baccess denied\s*[:–—-]?\s*country or region banned\b|\bhas banned the country or region your ip address is in\b.{0,220}\bfrom accessing this website\b").unwrap()).is_match(&norm)
}
fn region_denial(mut response: Response, timeout: Duration) -> bool {
    let h = response.headers();
    let header = |k| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !header(SERVER).trim().eq_ignore_ascii_case("cloudflare")
        || !header(CONTENT_TYPE)
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/html")
        || !matches!(
            header(CONTENT_ENCODING)
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "" | "identity"
        )
    {
        return false;
    }
    let len = match h.get(CONTENT_LENGTH) {
        Some(v) => match v.to_str().ok().and_then(|s| s.parse::<usize>().ok()) {
            Some(n) if n <= BODY_LIMIT => Some(n),
            _ => return false,
        },
        None => None,
    };
    let deadline = Instant::now() + timeout.min(Duration::from_secs(2));
    let mut body = vec![];
    let mut chunk = [0; 4096];
    loop {
        if Instant::now() > deadline || body.len() > BODY_LIMIT {
            return false;
        }
        let max = chunk.len().min(BODY_LIMIT + 1 - body.len());
        let n = match response.read(&mut chunk[..max]) {
            Ok(n) => n,
            Err(_) => return false,
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    if body.len() > BODY_LIMIT || len.is_some_and(|n| n != body.len()) || Instant::now() > deadline
    {
        return false;
    }
    std::str::from_utf8(&body).is_ok_and(visible_region_marker)
}
/// A redirect from Claude Web to its official unsupported-region notice
/// is service-specific evidence (rather than a guessed HTTP 403 meaning).
/// Never follow the redirect or transfer credentials.
fn claude_region_redirect(origin: &url::Url, code: u16, location: &str) -> bool {
    if origin.scheme() != "https" || origin.host_str() != Some("claude.ai")
        || !matches!(code, 301 | 302 | 303 | 307 | 308) { return false; }
    origin.join(location).ok().is_some_and(|url| url.scheme()=="https"
        && matches!(url.host_str(), Some("anthropic.com" | "www.anthropic.com" | "claude.com" | "www.claude.com"))
        && url.username().is_empty() && url.password().is_none()
        && url.port_or_known_default() == Some(443)
        && url.path().trim_end_matches('/') == "/app-unavailable-in-region")
}
/// Optional, service-owned endpoint may disappear or change shape. Treat
/// only a bounded structured unsupported-country response as evidence.
fn openai_region_json(body: &[u8]) -> bool {
    if body.len() > BODY_LIMIT { return false; }
    serde_json::from_slice::<serde_json::Value>(body).ok()
        .and_then(|v| v.pointer("/error/code").and_then(|c| c.as_str()).map(str::to_owned))
        .is_some_and(|code| matches!(code.as_str(), "unsupported_country" | "unsupported_country_region_territory"))
}
fn openai_region_response(mut response: Response) -> bool {
    if !response.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.split(';').next().is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json")))
        || response.content_length().is_some_and(|len| len > BODY_LIMIT as u64)
    { return false; }
    let mut body = Vec::new();
    if response.by_ref().take((BODY_LIMIT+1) as u64).read_to_end(&mut body).is_err() { return false; }
    openai_region_json(&body)
}
// This exact public origin is checked separately from Gemini Developer API.
// Match the old Python probe's HTTP/1.1 + close behavior: a successful TLS
// handshake followed by a failed HTTP/2 stream is not a failed VPN route.
fn gemini_web_target(target: &url::Url) -> bool {
    target.scheme() == "https"
        && target.host_str() == Some("gemini.google.com")
        && target.port_or_known_default() == Some(443)
        && target.path() == "/"
        && target.username().is_empty()
        && target.password().is_none()
        && target.fragment().is_none()
        && target.query().is_none()
}
fn gemini_api_target(target: &url::Url) -> bool {
    target.scheme() == "https"
        && target.host_str() == Some("generativelanguage.googleapis.com")
        && target.port_or_known_default() == Some(443)
        && target.path() == "/v1beta/models"
        && target.username().is_empty()
        && target.password().is_none()
        && target.fragment().is_none()
        && target.query().is_none()
}
// Anonymous metadata requests may receive a Google RPC missing-consumer
// identity error. Never infer a country restriction or usable generation
// from arbitrary 403, permission denied, or billing-related responses.
fn gemini_api_key_required_json(body: &[u8]) -> bool {
    if body.len() > BODY_LIMIT { return false; }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else { return false; };
    let Some(error) = value.get("error") else { return false; };
    if error.get("code").and_then(|v| v.as_u64()) != Some(403)
        || error.get("status").and_then(|v| v.as_str()) != Some("PERMISSION_DENIED")
    { return false; }
    let explicit = error.get("details").and_then(|v| v.as_array()).is_some_and(|details| {
        details.iter().any(|d| {
            d.get("@type").and_then(|v| v.as_str()) == Some("type.googleapis.com/google.rpc.ErrorInfo")
                && d.get("domain").and_then(|v| v.as_str()) == Some("googleapis.com")
                && d.get("reason").and_then(|v| v.as_str()) == Some("API_KEY_REQUIRED")
        })
    });
    let missing_consumer = error.get("message").and_then(|v| v.as_str()).is_some_and(|s| {
        s == "Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other form of API consumer identity to call this API."
    });
    explicit || missing_consumer
}
fn gemini_api_key_required_response(mut response: Response) -> bool {
    let h = response.headers();
    let header = |k| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !header(CONTENT_TYPE).split(';').next().is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
        || !matches!(header(CONTENT_ENCODING).trim().to_ascii_lowercase().as_str(), "" | "identity")
    { return false; }
    let len = match h.get(CONTENT_LENGTH) {
        Some(v) => match v.to_str().ok().and_then(|s| s.parse::<usize>().ok()) {
            Some(n) if n <= BODY_LIMIT => Some(n),
            _ => return false,
        },
        None => None,
    };
    let mut body = Vec::new();
    if response.by_ref().take((BODY_LIMIT+1) as u64).read_to_end(&mut body).is_err()
        || body.len() > BODY_LIMIT || len.is_some_and(|n| n != body.len())
    { return false; }
    gemini_api_key_required_json(&body)
}
fn expected(code: u16, spec: &str) -> bool {
    spec.split('/').any(|p| {
        let (l, h) = p.split_once('-').unwrap_or((p, p));
        l.parse::<u16>()
            .ok()
            .zip(h.parse::<u16>().ok())
            .is_some_and(|(l, h)| (l..=h).contains(&code))
    })
}
fn classify(code: u16, region: bool, spec: &str, delay: Option<f64>) -> Probe {
    let codeopt = Some(code);
    if code == 407 {
        return outcome("error", "local_proxy_auth", delay, codeopt);
    }
    if code == 451 {
        return outcome("uncertain", "http_legal_restriction", delay, codeopt);
    }
    if region && matches!(code, 403 | 301 | 302 | 303 | 307 | 308) {
        return outcome("uncertain", "http_region_denied", delay, codeopt);
    }
    if code == 403 {
        return outcome("uncertain", "http_forbidden", delay, codeopt);
    }
    if code == 429 {
        return outcome("uncertain", "http_rate_limit", delay, codeopt);
    }
    if code < 500 && expected(code, spec) {
        return outcome("ok", "expected_http_status", delay, codeopt);
    }
    if code == 401 {
        return outcome("uncertain", "http_auth_required", delay, codeopt);
    }
    if code == 405 {
        return outcome("uncertain", "http_method_not_allowed", delay, codeopt);
    }
    outcome("fail", "unexpected_http_status", delay, codeopt)
}
pub(crate) fn https(port: u16, secret: &str, target: &str, spec: &str, timeout: Duration) -> Probe {
    let target = match url::Url::parse(target) {
        Ok(u)
            if u.scheme() == "https"
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none() =>
        {
            u
        }
        _ => return outcome("error", "invalid_target", None, None),
    };
    if !(Duration::from_secs(2)..=Duration::from_secs(20)).contains(&timeout) {
        return outcome("error", "invalid_target", None, None);
    }
    // Proxy credentials are CONNECT-only. Default certificate verification stays on.
    let proxy = match reqwest::Proxy::https(format!("http://127.0.0.1:{port}"))
        .map(|p| p.basic_auth("smartroute", secret))
    {
        Ok(p) => p,
        Err(_) => return outcome("error", "probe_internal_error", None, None),
    };
    let timing = ConnectTiming::default();
    let gemini_web = gemini_web_target(&target);
    let gemini_api = gemini_api_target(&target);
    let builder = Client::builder()
        .connector_layer(timing.clone())
        .no_proxy()
        .proxy(proxy)
        .redirect(Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent("SmartRoute-HTTPS-Probe/1");
    // Match the existing Python HTTP/1.1 probe for the exact Gemini Web
    // origin; other service protocols and all TLS checks stay unchanged.
    let builder = if gemini_web { builder.http1_only() } else { builder };
    let client = match builder.build()
    {
        Ok(c) => c,
        Err(_) => return outcome("error", "probe_internal_error", None, None),
    };
    let started = Instant::now();
    let anthropic_api = target.host_str() == Some("api.anthropic.com") && target.path() == "/v1/models";
    let mut request = client.get(target)
        .header("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
        .header("Accept-Encoding", "identity");
    if anthropic_api { request = request.header("anthropic-version", "2023-06-01"); }
    if gemini_web { request = request.header("Connection", "close"); }
    let response = match request.send()
    {
        Ok(r) => r,
        Err(e) => {
            let connection = timing.milliseconds();
            let mut failure = outcome(
                if connection.is_some() { "uncertain" } else { "fail" },
                if e.is_timeout() {
                    "network_timeout"
                } else if e.is_connect() {
                    "proxy_connect_failed"
                } else {
                    "network_error"
                },
                None,
                None,
            );
            failure.connect_delay = connection;
            return failure;
        }
    };
    let delay = Some((started.elapsed().as_micros() as f64 / 1000.0).ceil().max(1.0));
    let code = response.status().as_u16();
    let explicit_redirect = response.headers().get(LOCATION).and_then(|v| v.to_str().ok())
        .is_some_and(|location| claude_region_redirect(response.url(), code, location));
    let openai_endpoint = response.url().host_str() == Some("api.openai.com") && response.url().path() == "/compliance/cookie_requirements";
    // For ordinary 2xx/3xx responses the request is a headers-only
    // availability diagnostic. Never download the potentially large Web body.
    // Restricted Gemini API metadata is separate, and a 403 becomes
    // missing-key evidence only from the strict bounded Google RPC body.
    let mut probe = if code == 403 && gemini_api {
        if gemini_api_key_required_response(response) {
            outcome("uncertain", "http_api_key_required", delay, Some(code))
        } else {
            classify(code, false, spec, delay)
        }
    } else {
        let region = explicit_redirect || (code == 403 && if openai_endpoint { openai_region_response(response) } else { region_denial(response, timeout) });
        classify(code, region, spec, delay)
    };
    probe.connect_delay = timing.milliseconds().filter(|v| delay.is_some_and(|total| *v <= total));
    probe
}

const GEO_BODY_LIMIT: usize = 4096;
fn trace_country(body: &str) -> Option<String> {
    // ISO 3166-1 alpha-2, plus Kosovo's widely used XK. Never mistake the
    // Cloudflare data-center code (colo), raw IP, XX, or Tor marker for a country.
    const CODES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW";
    let mut loc = None;
    for line in body.lines() {
        if let Some(value) = line.strip_prefix("loc=") {
            if loc.is_some() || !CODES.split_whitespace().any(|c| c == value) {
                return None;
            }
            loc = Some(value.to_owned());
        }
    }
    loc
}
/// Optional explicit diagnostic of the exit IP's approximate country. The
/// authenticated probe selector must already point at the selected route.
/// No response bytes, raw IP, headers, or other geolocation are retained.
pub(crate) fn geo_country(port: u16, secret: &str, target: &str, timeout: Duration) -> Option<String> {
    if !matches!(target, "https://cloudflare.com/cdn-cgi/trace" | "https://claude.ai/cdn-cgi/trace" | "https://chatgpt.com/cdn-cgi/trace" | "https://api.openai.com/cdn-cgi/trace") { return None; }
    let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{port}")).ok()?
        .basic_auth("smartroute", secret);
    let timeout = timeout.clamp(Duration::from_secs(2), Duration::from_secs(5));
    let client = Client::builder().no_proxy().proxy(proxy)
        .redirect(Policy::none()).connect_timeout(timeout).timeout(timeout)
        .user_agent("SmartRoute-HTTPS-Probe/1").build().ok()?;
    // This is the official Cloudflare trace endpoint. Use loc (IP country),
    // not colo (data center). DNS/TLS verification remains enabled.
    let response = client.get(target)
        .header("Accept", "text/plain").header("Accept-Encoding", "identity")
        .send().ok()?;
    if response.status().as_u16() != 200
        || !response.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.split(';').next().is_some_and(|v| v.trim().eq_ignore_ascii_case("text/plain")))
        || response.content_length().is_some_and(|len| len > GEO_BODY_LIMIT as u64)
    { return None; }
    let mut bytes = Vec::new();
    response.take((GEO_BODY_LIMIT + 1) as u64).read_to_end(&mut bytes).ok()?;
    if bytes.len() > GEO_BODY_LIMIT { return None; }
    trace_country(std::str::from_utf8(&bytes).ok()?)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Reachability, ServiceStatus};
    #[test]
    fn connector_timing_excludes_origin_response_wait() {
        use std::{io::Write, net::TcpListener};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") && header.len() < 4096 {
                let mut byte = [0u8;1]; socket.read_exact(&mut byte).unwrap(); header.push(byte[0]);
            }
            std::thread::sleep(Duration::from_millis(200));
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK").unwrap();
        });
        let timing = ConnectTiming::default();
        let client = Client::builder().no_proxy().connector_layer(timing.clone())
            .timeout(Duration::from_secs(3)).build().unwrap();
        let start = Instant::now();
        let result = client.get(format!("http://{addr}/")).send().unwrap();
        let total = start.elapsed().as_secs_f64()*1000.0;
        assert_eq!(result.status().as_u16(),200);
        let connect = timing.milliseconds().expect("actual connector timed");
        assert!(total >= connect + 150.0, "connector must exclude origin wait");
        assert_eq!(result.text().unwrap(),"OK");
        server.join().unwrap();
    }
    #[test]
    fn multi_connection_time_is_unattributable() {
        let timing=ConnectTiming::default();
        assert_eq!(timing.milliseconds(),None);
        timing.record(Duration::from_millis(12));
        assert_eq!(timing.milliseconds(),Some(12.));
        timing.record(Duration::from_millis(20));
        assert_eq!(timing.milliseconds(),None);
    }
    #[test]
    fn openai_requires_explicit_structured_country_error() {
        assert!(openai_region_json(br#"{"error":{"code":"unsupported_country_region_territory"}}"#));
        assert!(openai_region_json(br#"{"error":{"code":"unsupported_country"}}"#));
        assert!(!openai_region_json(br#"{"error":{"message":"unsupported_country","code":"permission_error"}}"#));
        assert!(!openai_region_json(br#"{"message":"unsupported_country"}"#));
    }
    #[test]
    fn exact_claude_region_redirect_only() {
        let origin = url::Url::parse("https://claude.ai/").unwrap();
        assert!(claude_region_redirect(&origin, 302, "https://claude.com/app-unavailable-in-region"));
        assert!(claude_region_redirect(&origin, 302, "https://www.anthropic.com/app-unavailable-in-region"));
        for location in ["https://claude.com.evil.invalid/app-unavailable-in-region", "http://claude.com/app-unavailable-in-region", "https://claude.com/login", "https://claude.com:444/app-unavailable-in-region", "https://claude.com@evil.invalid/app-unavailable-in-region"] {
            assert!(!claude_region_redirect(&origin, 302, location));
        }
        assert!(!claude_region_redirect(&url::Url::parse("https://example.com").unwrap(), 302, "https://claude.com/app-unavailable-in-region"));
        assert_eq!(classify(302, true, "200-399", None).evidence().service_status, ServiceStatus::RegionalRestriction);
    }
    #[test]
    fn http1_header_probe_does_not_wait_for_incomplete_body() {
        use std::{io::Write, net::TcpListener, sync::mpsc};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done, wait) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") && headers.len() < 4096 {
                let mut byte = [0u8;1];
                socket.read_exact(&mut byte).unwrap();
                headers.push(byte[0]);
            }
            let request = String::from_utf8(headers).unwrap();
            assert!(request.starts_with("GET / HTTP/1.1\r\n"));
            assert!(request.to_ascii_lowercase().contains("connection: close"));
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\nfirst bytes only").unwrap();
            // The body deliberately never completes before the client
            // reports headers. An implementation reading the body blocks.
            wait.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        let client = Client::builder().no_proxy().http1_only()
            .timeout(Duration::from_secs(2)).build().unwrap();
        let response = client.get(format!("http://{addr}/"))
            .header("Connection","close").send().unwrap();
        assert_eq!(response.status().as_u16(),200);
        done.send(()).unwrap();
        drop(response);
        server.join().unwrap();
    }
    #[test]
    fn exact_gemini_web_and_metadata_origins_are_distinct() {
        let web = url::Url::parse("https://gemini.google.com/").unwrap();
        let api = url::Url::parse("https://generativelanguage.googleapis.com/v1beta/models").unwrap();
        assert!(gemini_web_target(&web));
        assert!(!gemini_api_target(&web));
        assert!(gemini_api_target(&api));
        assert!(!gemini_web_target(&api));
        for other in ["https://gemini.google.com.evil.invalid/", "https://gemini.google.com:444/", "https://gemini.google.com/?x=1", "http://gemini.google.com/", "https://generativelanguage.googleapis.com/v1beta/models?key=fake", "https://generativelanguage.googleapis.com/v1beta/models/a:generateContent"] {
            let other = url::Url::parse(other).unwrap();
            assert!(!gemini_web_target(&other));
            assert!(!gemini_api_target(&other));
        }
    }
    #[test]
    fn google_anonymous_key_evidence_not_generic_403() {
        assert!(gemini_api_key_required_json(br#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"googleapis.com","reason":"API_KEY_REQUIRED"}]}}"#));
        assert!(gemini_api_key_required_json(br#"{"error":{"code":403,"status":"PERMISSION_DENIED","message":"Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other form of API consumer identity to call this API."}}"#));
        for body in [
            br#"{"error":{"code":403,"status":"PERMISSION_DENIED","message":"quota limit"}}"#.as_slice(),
            br#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"googleapis.com","reason":"API_KEY_SERVICE_BLOCKED"}]}}"#.as_slice(),
            br#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"wrong.example","reason":"API_KEY_REQUIRED"}]}}"#.as_slice(),
            br#"{"error":{"code":400,"status":"FAILED_PRECONDITION","message":"User location is not supported for the API use."}}"#.as_slice(),
            br#"{"error":{"code":403,"status":"PERMISSION_DENIED","message":"API_KEY_REQUIRED"}}"#.as_slice(),
        ] { assert!(!gemini_api_key_required_json(body)); }
        let p = outcome("uncertain", "http_api_key_required", Some(100.), Some(403));
        assert_eq!(p.evidence().reachability, Reachability::Responded);
        assert_eq!(p.evidence().service_status, ServiceStatus::Restricted);
    }
    #[test]
    fn trace_only_retains_valid_country() {
        assert_eq!(trace_country("ip=203.0.113.1\ncolo=SJC\nloc=FI\n"), Some("FI".into()));
        assert_eq!(trace_country("loc=PL\nip=2001:db8::1\n"), Some("PL".into()));
        for invalid in ["colo=SJC", "loc=XX", "loc=T1", "loc=ZZ", "loc=foo", "loc=FI\nloc=US", "loc=FI<script>"] {
            assert_eq!(trace_country(invalid), None);
        }
    }
    #[test]
    fn http_codes() {
        for code in [403, 429, 451] {
            let p = classify(code, false, "200-499", Some(8.));
            assert_eq!(p.evidence().reachability, Reachability::Responded);
            assert_ne!(p.evidence().service_status, ServiceStatus::ExpectedResponse);
        }
        for (code, reason) in [(401, "http_auth_required"), (403, "http_forbidden"), (405, "http_method_not_allowed"), (429, "http_rate_limit")] {
            let p = classify(code, false, "200-299", Some(8.));
            assert_eq!(p.reason.as_deref(), Some(reason));
            assert_eq!(p.evidence().reachability, Reachability::Responded);
            assert_eq!(p.evidence().service_status, ServiceStatus::Restricted);
        }
        assert_eq!(
            classify(401, false, "401", None).evidence().service_status,
            ServiceStatus::ExpectedResponse
        );
        assert_eq!(
            classify(403, true, "200-399", None)
                .evidence()
                .service_status,
            ServiceStatus::RegionalRestriction
        );
        assert_eq!(
            classify(407, false, "200-399", None)
                .evidence()
                .reachability,
            Reachability::Unknown
        );
    }
    #[test]
    fn region_evidence_is_visible_and_specific() {
        assert!(visible_region_marker("<html><body><div class='cf-error-details'><h1>Error 1009</h1><h2>Access Denied: Country or region banned</h2></div></body></html>"));
        assert!(!visible_region_marker("<div class='cf-error-code'><script>Error 1009 Access Denied: Country or region banned</script></div>"));
        assert!(!visible_region_marker("<div hidden class='cf-error-code'>Error 1009 Access Denied: Country or region banned</div>"));
        assert!(!visible_region_marker(
            "<h1>Error 1009 Access Denied: Country or region banned</h1>"
        ));
        assert!(!visible_region_marker(
            "<div class='cf-error-code'>Error 1010 Access Denied</div>"
        ));
    }
}

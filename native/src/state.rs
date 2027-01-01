use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

pub const INPUT_LIMIT: usize = 4_000_000;
pub const VAULT_LIMIT: usize = 200 * 1024 * 1024;
pub type Preset = (String, String, String, String, String, Vec<String>);
pub fn presets() -> &'static [Preset] {
    static PRESETS: OnceLock<Vec<Preset>> = OnceLock::new();
    PRESETS.get_or_init(|| {
        serde_json::from_str(include_str!("presets.json")).expect("built-in presets")
    })
}
pub fn known_group(g: &str) -> bool {
    presets().iter().any(|p| p.0 == g)
}
pub fn sensitive(g: &str) -> bool {
    matches!(
        g,
        "opencode" | "openai" | "chatgpt" | "anthropic" | "gemini" | "github" | "other_ai"
    )
}
pub fn protected(g: &str) -> bool {
    matches!(g, "chatgpt" | "openai" | "default")
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Direct,
    Vpn,
    DirectFirst,
    VpnFirst,
    Latency,
    Stable,
    Fixed,
    Region,
    Auto,
    Block,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Group {
    pub mode: Mode,
    #[serde(default)]
    pub pin: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub allow_direct: bool,
    #[serde(default)]
    pub selected: String,
    #[serde(default)]
    pub paused: bool,
    #[serde(flatten)]
    extra: Map<String, Value>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Settings {
    pub active: u32,
    pub reserve: u32,
    pub inactive: u32,
    pub recover: u32,
    pub timeout: u32,
    pub errors: usize,
    pub successes: usize,
    pub cooldown: u32,
    pub parallel: u32,
    pub candidates: u32,
    pub geo: bool,
    pub auto: bool,
    #[serde(flatten)]
    extra: Map<String, Value>,
}
impl Settings {
    fn validate(&self) -> Result<()> {
        for (v, min, max) in [
            (self.active, 15, 3600),
            (self.reserve, 60, 86400),
            (self.inactive, 120, 86400),
            (self.recover, 30, 3600),
            (self.timeout, 2, 20),
            (self.cooldown, 60, 3600),
            (self.parallel, 1, 4),
            (self.candidates, 1, 8),
        ] {
            if !(min..=max).contains(&v) {
                return Err(Error::Invalid);
            }
        }
        if !(2..=10).contains(&self.errors) || !(2..=10).contains(&self.successes) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub label: String,
    pub config: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<Value>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub excluded: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl Node {
    pub fn is_xray(&self) -> bool {
        self.backend.as_deref() == Some("xray")
    }
    pub fn protocol(&self) -> &str {
        self.config
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub nodes: Vec<Node>,
    pub report: Value,
    pub expiry: Option<u64>,
    pub updated: f64,
    pub auto: bool,
    #[serde(flatten)]
    extra: Map<String, Value>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub group: String,
    pub priority: i32,
    pub enabled: bool,
    #[serde(flatten)]
    extra: Map<String, Value>,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct TunPreferences {
    pub quad9: bool,
    pub hybrid: bool,
    #[serde(default = "default_recovery")]
    pub auto_recover: bool,
}
fn default_recovery() -> bool {
    true
}
impl Default for TunPreferences {
    fn default() -> Self {
        Self {
            quad9: false,
            hybrid: true,
            auto_recover: true,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct State {
    pub subs: Vec<Subscription>,
    pub groups: BTreeMap<String, Group>,
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub app_routes: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps_inventory: Option<crate::apps::Known>,
    pub settings: Settings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_tun: Option<TunPreferences>,
    #[serde(default)]
    pub last_good: Option<Value>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}
#[derive(Serialize, PartialEq, Eq, Debug)]
pub struct Summary {
    pub subscriptions: usize,
    pub nodes: usize,
    pub mihomo: usize,
    pub xray: usize,
    pub excluded: usize,
    pub groups: usize,
    pub rules: usize,
    pub app_rules: usize,
}

fn bounded_string(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control())
}
pub(crate) fn node_id(s: &str) -> bool {
    s.strip_prefix("N-").is_some_and(|x| {
        x.len() == 20
            && x.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
fn valid_selection(s: &str) -> bool {
    s.is_empty() || matches!(s, "DIRECT" | "REJECT") || node_id(s)
}
fn protocol(s: &str) -> bool {
    matches!(
        s,
        "vless" | "vmess" | "trojan" | "ss" | "hysteria2" | "tuic" | "socks5" | "http" | "anytls"
    )
}
impl State {
    pub fn initial() -> Self {
        serde_json::from_str(include_str!("../tests/initial.json")).expect("built-in settings")
    }
    pub fn from_json(data: &[u8]) -> Result<Self> {
        if data.len() > VAULT_LIMIT {
            return Err(Error::Limit);
        }
        let state: Self = serde_json::from_slice(data).map_err(|_| Error::Invalid)?;
        state.validate()?;
        Ok(state)
    }
    pub fn validate(&self) -> Result<()> {
        self.settings.validate()?;
        if self.subs.len() > 500 || self.rules.len() > 10_000 || self.app_routes.len() > 10_000 {
            return Err(Error::Limit);
        }
        if self.groups.len() != presets().len() || self.groups.keys().any(|g| !known_group(g)) {
            return Err(Error::Invalid);
        }
        for group in self.groups.values() {
            if !valid_selection(&group.pin)
                || !valid_selection(&group.selected)
                || !bounded_string(&group.region, 512)
            {
                return Err(Error::Invalid);
            }
        }
        let mut subs = BTreeSet::new();
        for sub in &self.subs {
            if !subs.insert(&sub.id)
                || sub.id.is_empty()
                || !bounded_string(&sub.id, 128)
                || !bounded_string(&sub.name, 400)
                || !bounded_string(&sub.url, 65536)
                || !sub.updated.is_finite()
                || sub.nodes.len() > 500
            {
                return Err(Error::Invalid);
            }
            let mut ids = BTreeSet::new();
            for n in &sub.nodes {
                // Imported Python vault is preserved, not reinterpreted as a trusted runtime config.
                if !node_id(&n.id)
                    || !ids.insert(&n.id)
                    || !bounded_string(&n.label, 400)
                    || !protocol(n.protocol())
                    || n.config.get("name").and_then(Value::as_str) != Some(&n.id)
                {
                    return Err(Error::Invalid);
                }
                if n.backend
                    .as_deref()
                    .is_some_and(|x| !matches!(x, "mihomo" | "xray"))
                    || (n.is_xray() && !n.outbound.as_ref().is_some_and(Value::is_object))
                {
                    return Err(Error::Invalid);
                }
            }
        }
        for r in &self.rules {
            if r.id.is_empty()
                || !bounded_string(&r.id, 128)
                || !known_group(&r.group) && !matches!(r.group.as_str(), "DIRECT" | "REJECT")
                || !matches!(
                    r.kind.as_str(),
                    "DOMAIN"
                        | "DOMAIN-SUFFIX"
                        | "IP-CIDR"
                        | "IP-CIDR6"
                        | "GEOIP"
                        | "GEOSITE"
                        | "PROCESS-NAME"
                        | "PROCESS-PATH"
                        | "NETWORK"
                        | "DST-PORT"
                )
                || !bounded_string(&r.value, 2048)
                || r.value.contains(',')
                || r.value.is_empty()
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
    pub fn add_rule(&mut self, kind: &str, value: &str, group: &str, priority: i32) -> Result<()> {
        use sha2::{Digest, Sha256};
        let id = format!(
            "native-{:x}",
            Sha256::digest(format!("{kind}\x1f{value}\x1f{group}").as_bytes())
        );
        let mut rule = Rule {
            id,
            kind: kind.into(),
            value: value.into(),
            group: group.into(),
            priority,
            enabled: true,
            extra: Map::new(),
        };
        crate::config::validate_rule(&rule)?;
        if self.rules.iter().any(|r| r.id == rule.id) {
            return Err(Error::Conflict);
        }
        rule.id.truncate(40);
        if self.rules.iter().any(|r| r.id == rule.id) {
            return Err(Error::Conflict);
        }
        self.rules.push(rule);
        self.validate()
    }
    pub fn remove_rule(&mut self, id: &str) -> Result<()> {
        let n = self.rules.len();
        self.rules.retain(|r| r.id != id);
        if self.rules.len() == n {
            return Err(Error::Missing);
        }
        self.validate()
    }
    pub fn all_nodes(&self) -> Vec<&Node> {
        let mut seen = BTreeSet::new();
        self.subs
            .iter()
            .flat_map(|s| &s.nodes)
            .filter(|n| seen.insert(&n.id))
            .collect()
    }
    pub fn summary(&self) -> Summary {
        let n = self.all_nodes();
        let x = n.iter().filter(|n| n.is_xray()).count();
        Summary {
            subscriptions: self.subs.len(),
            nodes: n.len(),
            mihomo: n.len() - x,
            xray: x,
            excluded: n.iter().filter(|n| n.excluded).count(),
            groups: self.groups.len(),
            rules: self.rules.len(),
            app_rules: self.app_routes.len(),
        }
    }
    pub fn json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| Error::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn python_empty_fixture_roundtrips() {
        let s = State::initial();
        assert!(s.validate().is_ok());
        assert_eq!(s.summary().groups, 20);
        assert_eq!(
            serde_json::from_slice::<Value>(&s.json().unwrap()).unwrap(),
            serde_json::from_str::<Value>(include_str!("../tests/initial.json")).unwrap()
        );
    }
    #[test]
    fn unknown_settings_preserved() {
        let mut v = serde_json::to_value(State::initial()).unwrap();
        v["future"] = serde_json::json!({"example":3});
        v["settings"]["extra"] = Value::Bool(true);
        let s = State::from_json(&serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(serde_json::to_value(s).unwrap(), v);
    }
    #[test]
    fn partial_import_requires_explicit_review_and_preserves_counts() {
        let input="vless://00000000-0000-4000-8000-000000000033@example.invalid:443?security=tls&type=tcp\nvless://invalid@bad.invalid:443?security=tls";
        let parsed = crate::subscription::parse(input).unwrap();
        assert_eq!(parsed.report.accepted, 1);
        assert_eq!(parsed.report.rejected, 1);
        let mut state = State::initial();
        assert_eq!(
            state.add_subscription("test", parsed, 0.),
            Err(Error::Unsupported)
        );
        assert!(state.subs.is_empty());
        state
            .add_subscription_reviewed("test", crate::subscription::parse(input).unwrap(), 0., true)
            .unwrap();
        assert_eq!(state.subs[0].nodes.len(), 1);
        assert_eq!(state.subs[0].report["rejected"], 1);
    }
    #[test]
    fn reject_bad_policy() {
        let mut s = State::initial();
        s.groups.remove("chatgpt");
        assert_eq!(s.validate(), Err(Error::Invalid));
    }
}

impl State {
    /// Append only after the user previews a fully supported import. Partial imports cannot silently discard entries.
    pub fn add_subscription(
        &mut self,
        label: &str,
        imported: crate::subscription::Import,
        now: f64,
    ) -> Result<()> {
        self.add_subscription_reviewed(label, imported, now, false)
    }
    /// Accepted nodes only; an explicitly acknowledged partial import retains
    /// rejected counts and never weakens node validation or TLS settings.
    pub fn add_subscription_reviewed(
        &mut self,
        label: &str,
        imported: crate::subscription::Import,
        now: f64,
        accept_partial: bool,
    ) -> Result<()> {
        if (imported.report.rejected > 0 && !accept_partial)
            || imported.nodes.is_empty()
            || !now.is_finite()
        {
            return Err(Error::Unsupported);
        }
        let label = label.trim();
        if label.is_empty() || !bounded_string(label, 400) || label.contains("://") {
            return Err(Error::Invalid);
        }
        let mut next = self.clone();
        let id = uuid::Uuid::new_v4().simple().to_string();
        let report = serde_json::to_value(imported.report).map_err(|_| Error::Invalid)?;
        next.subs.push(Subscription {
            id,
            name: label.to_owned(),
            url: String::new(),
            nodes: imported.nodes,
            report,
            expiry: None,
            updated: now,
            auto: false,
            extra: Map::new(),
        });
        next.validate()?;
        *self = next;
        Ok(())
    }
}

impl State {
    /// A preview has to be explicitly accepted before adding an HTTPS source.
    /// No source is retained outside encrypted DPAPI state.
    pub fn add_remote(
        &mut self,
        label: &str,
        remote: crate::subscription::RemoteImport,
        now: f64,
    ) -> Result<()> {
        self.add_remote_reviewed(label, remote, now, false)
    }
    pub fn add_remote_reviewed(
        &mut self,
        label: &str,
        remote: crate::subscription::RemoteImport,
        now: f64,
        accept_partial: bool,
    ) -> Result<()> {
        let mut next = self.clone();
        let url = remote.url;
        let expiry = remote.expiry;
        next.add_subscription_reviewed(label, remote.import, now, accept_partial)?;
        let last = next.subs.last_mut().ok_or(Error::Invalid)?;
        last.url = url;
        last.expiry = expiry;
        next.validate()?;
        *self = next;
        Ok(())
    }
    /// Preserve old data on failed/partially unsupported refresh, and carry
    /// exclusions forward by stable ID. A removed provider node is not silently
    /// replaced by an unrelated node in an existing route group.
    pub fn refresh_remote(
        &mut self,
        id: &str,
        remote: crate::subscription::RemoteImport,
        now: f64,
    ) -> Result<()> {
        if !now.is_finite() || remote.import.report.rejected > 0 || remote.import.nodes.is_empty() {
            return Err(Error::Unsupported);
        }
        let mut next = self.clone();
        let sub = next
            .subs
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(Error::Missing)?;
        if sub.url != remote.url {
            return Err(Error::Conflict);
        }
        let excluded: BTreeSet<_> = sub
            .nodes
            .iter()
            .filter(|n| n.excluded)
            .map(|n| n.id.clone())
            .collect();
        sub.nodes = remote
            .import
            .nodes
            .into_iter()
            .map(|mut n| {
                n.excluded = excluded.contains(&n.id);
                n
            })
            .collect();
        sub.report = serde_json::to_value(remote.import.report).map_err(|_| Error::Invalid)?;
        sub.expiry = remote.expiry;
        sub.updated = now;
        next.validate()?;
        *self = next;
        Ok(())
    }
    pub fn remove_subscription(&mut self, id: &str) -> Result<()> {
        let mut next = self.clone();
        let count = next.subs.len();
        next.subs.retain(|s| s.id != id);
        if next.subs.len() == count {
            return Err(Error::Missing);
        }
        next.validate()?;
        *self = next;
        Ok(())
    }
}

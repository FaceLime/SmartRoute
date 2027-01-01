//! Bounded portable SQLite history. No node URI, address, label, password,
//! UUID, exception text or raw OS configuration enters the database/report.
use crate::{
    policy::Probe,
    safe_fs::{self, DirectoryLock},
    state, Error, Result,
};
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.)
}
/// Display only the local test time, never an address or origin response.
pub fn local_time_label() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}
fn revision(group: &str) -> i32 {
    if matches!(group, "steam_chat" | "discord_media" | "anthropic") {
        1
    } else {
        0
    }
}
const REASONS: &[&str] = &[
    "expected_http_status",
    "http_region_denied",
    "http_legal_restriction",
    "http_access_or_rate_limit",
    "http_auth_required",
    "http_api_key_required",
    "http_forbidden",
    "http_rate_limit",
    "http_method_not_allowed",
    "unexpected_http_status",
    "tls_certificate",
    "tls_handshake",
    "network_timeout",
    "proxy_connect_failed",
    "connection_reset",
    "network_error",
    "invalid_http_response",
    "local_proxy_auth",
    "local_listener_unavailable",
    "probe_selector_failed",
    "probe_slot_unavailable",
    "invalid_target",
    "probe_internal_error",
    "xray_not_running",
];
fn valid(g: &str, n: &str, p: &Probe) -> bool {
    state::known_group(g)
        && (state::node_id(n) || n == "DIRECT")
        && matches!(p.status.as_str(), "ok" | "fail" | "uncertain" | "error")
        && p.reason
            .as_ref()
            .is_some_and(|r| REASONS.contains(&r.as_str()))
        && p.delay
            .is_none_or(|d| d.is_finite() && (0.0..=120000.0).contains(&d))
        && p.connect_delay.is_none_or(|d| d.is_finite() && (0.0..=120000.0).contains(&d) && p.delay.is_none_or(|total| d <= total))
        && p.http_code.is_none_or(|c| (100..=599).contains(&c))
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    CoreInstall,
    IsolatedStart,
    TunPrepare,
    TunStart,
    TunStartPreflight,
    TunStartRecoveryMarker,
    TunStartCompile,
    TunStartCoreBootstrap,
    TunStartPostBootstrap,
    TunStartRouteSelection,
    TunStartEnable,
    TunStartCapture,
    TunStartRollback,
    TunStopObservation,
    Stop,
    RouteSelect,
    Probe,
    NodeProbe,
    ChatgptRegionProbe,
    AnthropicApiProbe,
    GeminiApiProbe,
    SubscriptionFetch,
    NetworkRecovery,
    WindowsSnapshot,
    AutoSwitch,
    HistoryImport,
    Updater,
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Error,
    Uncertain,
    Cancelled,
}
fn enum_name<T: Serialize>(v: T) -> String {
    serde_json::to_value(v).unwrap().as_str().unwrap().into()
}
#[derive(Serialize, serde::Deserialize)]
pub struct Entry {
    pub timestamp: String,
    pub action: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub context: Option<EventContext>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub diagnostic: Option<DiagnosticContext>,
}
/// Only bounded internal categories and numeric durations; no raw OS/core text.
#[derive(Clone, Default, Debug, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticContext {
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub error: Option<Error>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub observation: Option<crate::windows_network::Observation>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub elapsed_ms: Option<u64>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub capture_ms: Option<u64>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub rollback_confirmed: Option<bool>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub original_stage: Option<crate::runtime::TunStartStage>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub original_error: Option<Error>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub recovery_scheduled: Option<bool>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub readiness: Option<ReadinessSummary>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub prepare_stage: Option<crate::tun::PrepareStage>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub route_review: Option<RouteReviewSummary>,
}
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteReviewSummary {
    pub eligible_nodes: usize,
    pub xray_resolved: usize,
    pub unverified_groups: usize,
    pub blocked_groups: usize,
}
impl RouteReviewSummary {
    pub fn from_summary(s: &crate::tun::Summary) -> Self {
        Self{eligible_nodes:s.selected_nodes,xray_resolved:s.xray_resolved,unverified_groups:s.unverified_groups.len(),blocked_groups:s.blocked_groups.len()}
    }
}
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessSummary {
    pub blockers: Vec<crate::windows_network::Reason>,
    pub warnings: Vec<crate::windows_network::Reason>,
    pub ipv4_only: bool,
    pub network: bool,
}
impl ReadinessSummary {
    /// Each category once; no names, interface/PID identifiers or IPs.
    pub fn from_readiness(r: &crate::windows_network::Readiness) -> Self {
        fn reasons(c: &[crate::windows_network::Conflict]) -> Vec<crate::windows_network::Reason> {
            let mut result = Vec::new();
            for x in c { if !result.contains(&x.reason) { result.push(x.reason); } }
            result
        }
        Self { blockers: reasons(&r.blockers), warnings: reasons(&r.warnings), ipv4_only:r.ipv4_only, network:r.network }
    }
}
impl DiagnosticContext {
    fn valid(&self) -> bool {
        self.elapsed_ms.is_none_or(|t|t<=3_600_000)
            && self.capture_ms.is_none_or(|t|t<=3_600_000)
            && self.readiness.as_ref().is_none_or(|r|r.blockers.len()<=13 && r.warnings.len()<=13)
            && self.route_review.as_ref().is_none_or(|r|r.eligible_nodes<=250_000 && r.xray_resolved<=250_000 && r.unverified_groups<=100 && r.blocked_groups<=100)
            && (self.error.is_some() || self.observation.is_some() || self.elapsed_ms.is_some()
                || self.capture_ms.is_some() || self.rollback_confirmed.is_some()
                || self.original_stage.is_some() || self.original_error.is_some()
                || self.recovery_scheduled.is_some() || self.readiness.is_some() || self.prepare_stage.is_some() || self.route_review.is_some())
    }
}
/// Local journal context uses validated service and node identifiers. It is
/// resolved into node labels only in the local UI, never in diagnostic export.
#[derive(Clone, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventContext {
    pub group: String,
    pub node: String,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub probe: Option<Probe>,
}
impl EventContext {
    fn valid(&self) -> bool {
        state::known_group(&self.group)
            && (state::node_id(&self.node) || matches!(self.node.as_str(), "DIRECT" | "REJECT"))
            && self.probe.as_ref().is_none_or(|p|valid(&self.group,&self.node,p))
    }
}
pub fn event_local_time(timestamp: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(timestamp).ok()
        .map(|date|date.with_timezone(&chrono::Local).format("%d.%m.%Y %H:%M:%S%.3f").to_string())
        .unwrap_or_else(||timestamp.to_owned())
}
pub struct History {
    db: Connection,
    _dir: DirectoryLock,
}
fn sql_err(_: rusqlite::Error) -> Error {
    Error::Io
}
fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    let sql=match table { "probes"=>"PRAGMA table_info(probes)", "events"=>"PRAGMA table_info(events)", _=>return Err(Error::Invalid) };
    let mut query = db.prepare(sql).map_err(sql_err)?;
    let rows = query.query_map([], |r| r.get::<_, String>(1)).map_err(sql_err)?;
    for row in rows { if row.map_err(sql_err)? == column { return Ok(true); } }
    Ok(false)
}
impl History {
    pub fn open(data: &Path) -> Result<Self> {
        let dir = DirectoryLock::open(data)?;
        let path = dir.path.join("native-history.sqlite3");
        for name in [
            "native-history.sqlite3",
            "native-history.sqlite3-journal",
            "native-history.sqlite3-wal",
            "native-history.sqlite3-shm",
        ] {
            match safe_fs::plain_file(&dir.path.join(name)) {
                Ok(m) if m.len() <= 128 * 1024 * 1024 => (),
                Err(Error::Missing) => (),
                Err(e) => return Err(e),
                _ => return Err(Error::Limit),
            }
        }
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sql_err)?;
        db.busy_timeout(Duration::from_secs(2)).map_err(sql_err)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE; PRAGMA temp_store=MEMORY; PRAGMA max_page_count=32768; CREATE TABLE IF NOT EXISTS probes(t REAL NOT NULL,g TEXT NOT NULL,n TEXT NOT NULL,status TEXT NOT NULL,delay REAL,reason TEXT NOT NULL,http_code INTEGER,probe_revision INTEGER NOT NULL,connect_delay REAL); CREATE INDEX IF NOT EXISTS pg ON probes(g,n,t); CREATE INDEX IF NOT EXISTS pt ON probes(t); CREATE TABLE IF NOT EXISTS events(t REAL NOT NULL,action TEXT NOT NULL,outcome TEXT NOT NULL,context TEXT);").map_err(sql_err)?;
        // Preserve existing portable 0.3.1 histories; old measurements have no connector timing.
        if !has_column(&db,"probes","connect_delay")? {
            db.execute("ALTER TABLE probes ADD COLUMN connect_delay REAL", []).map_err(sql_err)?;
        }
        if !has_column(&db,"events","context")? {
            db.execute("ALTER TABLE events ADD COLUMN context TEXT", []).map_err(sql_err)?;
        }
        Ok(Self { db, _dir: dir })
    }
    pub fn record(&self, g: &str, n: &str, p: &Probe, t: f64) -> Result<()> {
        if !valid(g, n, p) || !t.is_finite() || t < 0. || t > now() + 3600. {
            return Err(Error::Invalid);
        }
        self.db.execute("INSERT INTO probes(t,g,n,status,delay,reason,http_code,probe_revision,connect_delay) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![t,g,n,p.status,p.delay,p.reason,p.http_code,revision(g),p.connect_delay]).map_err(sql_err)?;
        self.db.execute("DELETE FROM probes WHERE t < ?1 OR rowid <= (SELECT rowid FROM probes ORDER BY rowid DESC LIMIT 1 OFFSET 200000)",params![now()-7.*86400.]).map_err(sql_err)?;
        Ok(())
    }
    pub fn recent(&self, g: &str, n: &str) -> Result<Vec<(f64, Probe)>> {
        if !state::known_group(g) || !(state::node_id(n) || n == "DIRECT") {
            return Err(Error::Invalid);
        }
        let mut q=self.db.prepare("SELECT t,status,delay,reason,http_code,connect_delay FROM probes WHERE g=?1 AND n=?2 AND probe_revision=?3 ORDER BY t DESC LIMIT 12").map_err(sql_err)?;
        let rows = q
            .query_map(params![g, n, revision(g)], |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    Probe {
                        status: r.get(1)?,
                        delay: r.get(2)?,
                        reason: r.get(3)?,
                        http_code: r.get(4)?,
                        connect_delay: r.get(5)?,
                    },
                ))
            })
            .map_err(sql_err)?;
        let mut results = vec![];
        for row in rows {
            let (t, p) = row.map_err(sql_err)?;
            if t.is_finite() && t >= now() - 7. * 86400. && t <= now() + 60. && valid(g, n, &p) {
                results.push((t, p));
            }
        }
        Ok(results)
    }
    pub fn event(&self, action: Action, outcome: Outcome) -> Result<()> {
        self.write_event(action, outcome, None, None)
    }
    pub fn event_probe(&self, action: Action, outcome: Outcome, group: &str, node: &str, p: &Probe) -> Result<()> {
        if !matches!(action,Action::Probe|Action::NodeProbe|Action::ChatgptRegionProbe|Action::AnthropicApiProbe|Action::GeminiApiProbe) { return Err(Error::Invalid); }
        let ctx=EventContext{group:group.into(),node:node.into(),probe:Some(p.clone())};
        self.write_event(action,outcome,Some(ctx),None)
    }
    pub fn event_route(&self, action: Action, outcome: Outcome, group: &str, node: &str) -> Result<()> {
        if !matches!(action,Action::RouteSelect|Action::AutoSwitch) { return Err(Error::Invalid); }
        self.write_event(action,outcome,Some(EventContext{group:group.into(),node:node.into(),probe:None}),None)
    }
    pub fn event_diagnostic(&self, action: Action, outcome: Outcome, detail: DiagnosticContext) -> Result<()> {
        self.write_event(action, outcome, None, Some(detail))
    }
    fn write_event(&self, action: Action, outcome: Outcome, context: Option<EventContext>, diagnostic: Option<DiagnosticContext>) -> Result<()> {
        let context=match (context,diagnostic) {
            (Some(ctx),None) if ctx.valid() => Some(serde_json::to_string(&ctx).map_err(|_|Error::Invalid)?),
            (None,Some(detail)) if detail.valid() => Some(serde_json::to_string(&detail).map_err(|_|Error::Invalid)?),
            (None,None)=>None,
            _ => return Err(Error::Invalid),
        };
        self.db
            .execute(
                "INSERT INTO events(t,action,outcome,context) VALUES(?1,?2,?3,?4)",
                params![now(), enum_name(action), enum_name(outcome), context],
            )
            .map_err(sql_err)?;
        self.db.execute("DELETE FROM events WHERE rowid NOT IN (SELECT rowid FROM events ORDER BY t DESC LIMIT 1000)",[]).map_err(sql_err)?;
        Ok(())
    }
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let mut q = self
            .db
            .prepare("SELECT t,action,outcome,context FROM events ORDER BY rowid DESC LIMIT 250")
            .map_err(sql_err)?;
        let mut out = vec![];
        for row in q
            .query_map([], |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(sql_err)?
        {
            let (t, a, o, raw_context) = row.map_err(sql_err)?;
            if [
                "core_install",
                "isolated_start",
                "tun_prepare",
                "tun_start",
                "tun_start_preflight",
                "tun_start_recovery_marker",
                "tun_start_compile",
                "tun_start_core_bootstrap",
                "tun_start_post_bootstrap",
                "tun_start_route_selection",
                "tun_start_enable",
                "tun_start_capture",
                "tun_start_rollback",
                "tun_stop_observation",
                "stop",
                "route_select",
                "probe",
                "node_probe",
                "chatgpt_region_probe",
                "anthropic_api_probe",
                "gemini_api_probe",
                "subscription_fetch",
                "network_recovery",
                "windows_snapshot",
                "auto_switch",
                "history_import",
                "updater",
            ]
            .contains(&a.as_str())
                && ["ok", "error", "uncertain", "cancelled"].contains(&o.as_str())
                && t.is_finite()
            {
                if let Some(date) = chrono::DateTime::from_timestamp_millis((t*1000.).floor() as i64) {
                    let raw=raw_context.as_deref().filter(|s|s.len()<=4096);
                    out.push(Entry {
                        timestamp: date.to_rfc3339(),
                        action: a,
                        outcome: o,
                        context: raw.and_then(|s|serde_json::from_str::<EventContext>(s).ok()).filter(|ctx|ctx.valid()),
                        diagnostic: raw.and_then(|s|serde_json::from_str::<DiagnosticContext>(s).ok()).filter(|ctx|ctx.valid()),
                    });
                }
            }
        }
        Ok(out)
    }
    /// The diagnostic is finite categories/counts only. Legacy payload, labels,
    /// route identifiers and arbitrary data are deliberately excluded.
    pub fn export(&self, network: Option<&crate::windows_network::Readiness>) -> Result<PathBuf> {
        let count: i64 = self
            .db
            .query_row("SELECT count(*) FROM probes", [], |r| r.get(0))
            .map_err(sql_err)?;
        // Never serialize the local route identifier or user-supplied label.
        let events=self.entries()?.into_iter().map(|entry| {
            let mut e=json!({"timestamp":entry.timestamp,"action":entry.action,"outcome":entry.outcome});
            if let Some(ctx)=entry.context {
                e["group"]=json!(ctx.group);
                e["route_mode"]=json!(match ctx.node.as_str() { "DIRECT"=>"DIRECT","REJECT"=>"REJECT",_=>"VPN" });
                if let Some(probe)=ctx.probe { e["probe"]=json!(probe); }
            }
            if let Some(detail)=entry.diagnostic { e["diagnostic"]=json!(detail); }
            e
        }).collect::<Vec<_>>();
        let value = json!({"format":"smartroute-native-diagnostic-v1","created_at":chrono::Utc::now().to_rfc3339(),"probe_count":count,"events":events,"network":network.map(|n|n.report())});
        let dir = self._dir.child("diagnostics")?;
        let file = format!(
            "SmartRoute-diagnostic-{}-{}.json",
            chrono::Utc::now().format("%Y%m%d-%H%M%S-%3f"),
            &uuid::Uuid::new_v4().simple().to_string()[..6]
        );
        safe_fs::atomic_replace(
            &dir,
            &file,
            &serde_json::to_vec_pretty(&value).map_err(|_| Error::Invalid)?,
        )
    }
    /// Explicit copy-only import of valid old probe rows. Never transfers raw
    /// event messages, raw diagnostic payloads or unknown schema fields.
    pub fn import_legacy(&mut self, path: &Path) -> Result<usize> {
        let _dir = DirectoryLock::open(path.parent().ok_or(Error::Invalid)?)?;
        let _file = safe_fs::lock_file(path)?;
        if _file.metadata().map_err(|_| Error::Access)?.len() > 128 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        let source = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sql_err)?;
        source
            .execute_batch(
                "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;",
            )
            .map_err(sql_err)?;
        let sql = if has_column(&source,"probes","connect_delay")? {
            "SELECT t,g,n,status,delay,reason,http_code,probe_revision,connect_delay FROM probes WHERE t>=?1 ORDER BY t DESC LIMIT 200000"
        } else {
            "SELECT t,g,n,status,delay,reason,http_code,probe_revision,NULL FROM probes WHERE t>=?1 ORDER BY t DESC LIMIT 200000"
        };
        let mut q=source.prepare(sql).map_err(sql_err)?;
        let rows = q
            .query_map(params![now() - 7. * 86400.], |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    Probe {
                        status: r.get(3)?,
                        delay: r.get(4)?,
                        reason: r.get(5)?,
                        http_code: r.get(6)?,
                        connect_delay: r.get(8)?,
                    },
                    r.get::<_, i32>(7)?,
                ))
            })
            .map_err(sql_err)?;
        let tx = self.db.transaction().map_err(sql_err)?;
        let mut count = 0;
        for row in rows {
            let Ok((t, g, n, p, rev)) = row else { continue };
            if t.is_finite()
                && t >= now() - 7. * 86400.
                && t <= now() + 60.
                && rev == revision(&g)
                && valid(&g, &n, &p)
            {
                count+=tx.execute("INSERT INTO probes(t,g,n,status,delay,reason,http_code,probe_revision,connect_delay) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE NOT EXISTS(SELECT 1 FROM probes WHERE t=?1 AND g=?2 AND n=?3 AND status=?4 AND probe_revision=?8)",params![t,g,n,p.status,p.delay,p.reason,p.http_code,rev,p.connect_delay]).map_err(sql_err)?;
            }
        }
        tx.commit().map_err(sql_err)?;
        self.event(Action::HistoryImport, Outcome::Ok)?;
        Ok(count)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn migrates_existing_history_without_inventing_timings() {
        let dir = std::env::temp_dir().join(format!("sr-db-old-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        let id = "N-0123456789abcdef0123";
        {
            let db = Connection::open(dir.join("native-history.sqlite3")).unwrap();
            db.execute_batch("CREATE TABLE probes(t REAL NOT NULL,g TEXT NOT NULL,n TEXT NOT NULL,status TEXT NOT NULL,delay REAL,reason TEXT NOT NULL,http_code INTEGER,probe_revision INTEGER NOT NULL); CREATE TABLE events(t REAL NOT NULL,action TEXT NOT NULL,outcome TEXT NOT NULL);").unwrap();
            db.execute("INSERT INTO events VALUES(?1,\'probe\',\'ok\')",params![now()]).unwrap();
            db.execute("INSERT INTO probes VALUES(?1,'github',?2,'ok',329,'expected_http_status',200,?3)",params![now(),id,revision("github")]).unwrap();
        }
        {
            let history=History::open(&dir).unwrap();
            assert!(history.entries().unwrap()[0].context.is_none());
            let before=history.recent("github",id).unwrap();
            assert_eq!(before[0].1.delay,Some(329.));
            assert_eq!(before[0].1.connect_delay,None);
            let mut fresh=before[0].1.clone();
            fresh.connect_delay=Some(60.);
            history.record("github",id,&fresh,now()).unwrap();
            assert!(history.recent("github",id).unwrap().iter().any(|row|row.1.connect_delay==Some(60.)));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn gemini_api_is_local_diagnostic_event_not_web_health_sample() {
        let dir = std::env::temp_dir().join(format!("sr-db-gemini-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        {
            let h = History::open(&dir).unwrap();
            let id = "N-0123456789abcdef0123";
            let p = Probe {
                status: "uncertain".into(),
                reason: Some("http_api_key_required".into()),
                http_code: Some(403),
                delay: Some(7500.),
                connect_delay: Some(4400.),
            };
            h.event_probe(Action::GeminiApiProbe, Outcome::Uncertain, "gemini", id, &p).unwrap();
            let entry = h.entries().unwrap().remove(0);
            assert_eq!(entry.action, "gemini_api_probe");
            assert_eq!(entry.context.unwrap().probe.unwrap().reason.as_deref(), Some("http_api_key_required"));
            assert!(h.recent("gemini", id).unwrap().is_empty());
            let report = std::fs::read_to_string(h.export(None).unwrap()).unwrap();
            assert!(!report.contains(id));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn typed_tun_diagnostics_round_trip_and_export() {
        let dir = std::env::temp_dir().join(format!("sr-db-tun-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        {
            use crate::windows_network::Observation;
            let h=History::open(&dir).unwrap();
            h.event_diagnostic(Action::TunStartCapture, Outcome::Error, DiagnosticContext {
                error:Some(Error::Conflict), observation:Some(Observation::Dns),
                elapsed_ms:Some(12000), capture_ms:Some(8051), rollback_confirmed:Some(true),
                ..DiagnosticContext::default()
            }).unwrap();
            let entry=h.entries().unwrap().remove(0);
            assert!(entry.context.is_none());
            let d=entry.diagnostic.unwrap();
            assert_eq!(d.error,Some(Error::Conflict));
            assert_eq!(d.observation,Some(Observation::Dns));
            assert_eq!(d.capture_ms,Some(8051));
            assert_eq!(d.rollback_confirmed,Some(true));
            assert!(h.event_diagnostic(Action::TunStartCapture,Outcome::Error,DiagnosticContext{elapsed_ms:Some(u64::MAX),..DiagnosticContext::default()}).is_err());
            h.db.execute("INSERT INTO events(t,action,outcome,context) VALUES(?1,'tun_start_capture','error',?2)",params![now(),r#"{"error":"Conflict","address":"secret://example"}"#]).unwrap();
            let entries=h.entries().unwrap();
            assert!(entries[0].diagnostic.is_none());
            let report=std::fs::read_to_string(h.export(None).unwrap()).unwrap();
            assert!(report.contains("capture_ms") && report.contains("dns"));
            assert!(!report.contains("secret://example"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn safe_history_report() {
        let dir = std::env::temp_dir().join(format!("sr-db-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        {
            let h = History::open(&dir).unwrap();
            let p = Probe {
                status: "ok".into(),
                reason: Some("expected_http_status".into()),
                http_code: Some(200),
                delay: Some(12.),
                connect_delay: Some(3.),
            };
            let n = "N-0123456789abcdef0123";
            h.record("github", n, &p, now()).unwrap();
            let recent=h.recent("github", n).unwrap();
            assert_eq!(recent.len(), 1);
            assert_eq!(recent[0].1.connect_delay, Some(3.));
            assert!(h.record("github", "not-a-node-secret", &p, now()).is_err());
            h.event_probe(Action::Probe, Outcome::Ok, "github", n, &p).unwrap();
            assert_eq!(h.entries().unwrap()[0].context.as_ref().unwrap().group,"github");
            assert!(h.event_probe(Action::Probe, Outcome::Ok, "github", "secret://invalid", &p).is_err());
            let export = h.export(None).unwrap();
            let report = std::fs::read_to_string(export).unwrap();
            assert!(!report.contains(n));
            assert!(!report.contains("not-a-node-secret"));
            assert_eq!(h.entries().unwrap().len(), 1);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

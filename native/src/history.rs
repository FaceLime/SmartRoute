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
    AnthropicApiProbe,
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
}
pub struct History {
    db: Connection,
    _dir: DirectoryLock,
}
fn sql_err(_: rusqlite::Error) -> Error {
    Error::Io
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
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE; PRAGMA temp_store=MEMORY; PRAGMA max_page_count=32768; CREATE TABLE IF NOT EXISTS probes(t REAL NOT NULL,g TEXT NOT NULL,n TEXT NOT NULL,status TEXT NOT NULL,delay REAL,reason TEXT NOT NULL,http_code INTEGER,probe_revision INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS pg ON probes(g,n,t); CREATE INDEX IF NOT EXISTS pt ON probes(t); CREATE TABLE IF NOT EXISTS events(t REAL NOT NULL,action TEXT NOT NULL,outcome TEXT NOT NULL);").map_err(sql_err)?;
        Ok(Self { db, _dir: dir })
    }
    pub fn record(&self, g: &str, n: &str, p: &Probe, t: f64) -> Result<()> {
        if !valid(g, n, p) || !t.is_finite() || t < 0. || t > now() + 3600. {
            return Err(Error::Invalid);
        }
        self.db.execute("INSERT INTO probes(t,g,n,status,delay,reason,http_code,probe_revision) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![t,g,n,p.status,p.delay,p.reason,p.http_code,revision(g)]).map_err(sql_err)?;
        self.db.execute("DELETE FROM probes WHERE t < ?1 OR rowid <= (SELECT rowid FROM probes ORDER BY rowid DESC LIMIT 1 OFFSET 200000)",params![now()-7.*86400.]).map_err(sql_err)?;
        Ok(())
    }
    pub fn recent(&self, g: &str, n: &str) -> Result<Vec<(f64, Probe)>> {
        if !state::known_group(g) || !(state::node_id(n) || n == "DIRECT") {
            return Err(Error::Invalid);
        }
        let mut q=self.db.prepare("SELECT t,status,delay,reason,http_code FROM probes WHERE g=?1 AND n=?2 AND probe_revision=?3 ORDER BY t DESC LIMIT 12").map_err(sql_err)?;
        let rows = q
            .query_map(params![g, n, revision(g)], |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    Probe {
                        status: r.get(1)?,
                        delay: r.get(2)?,
                        reason: r.get(3)?,
                        http_code: r.get(4)?,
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
        self.db
            .execute(
                "INSERT INTO events VALUES(?1,?2,?3)",
                params![now(), enum_name(action), enum_name(outcome)],
            )
            .map_err(sql_err)?;
        self.db.execute("DELETE FROM events WHERE rowid NOT IN (SELECT rowid FROM events ORDER BY t DESC LIMIT 1000)",[]).map_err(sql_err)?;
        Ok(())
    }
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let mut q = self
            .db
            .prepare("SELECT t,action,outcome FROM events ORDER BY rowid DESC LIMIT 250")
            .map_err(sql_err)?;
        let mut out = vec![];
        for row in q
            .query_map([], |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(sql_err)?
        {
            let (t, a, o) = row.map_err(sql_err)?;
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
                "anthropic_api_probe",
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
                if let Some(date) = chrono::DateTime::from_timestamp(t as i64, 0) {
                    out.push(Entry {
                        timestamp: date.to_rfc3339(),
                        action: a,
                        outcome: o,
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
        let value = json!({"format":"smartroute-native-diagnostic-v1","created_at":chrono::Utc::now().to_rfc3339(),"probe_count":count,"events":self.entries()?,"network":network.map(|n|n.report())});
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
        let mut q=source.prepare("SELECT t,g,n,status,delay,reason,http_code,probe_revision FROM probes WHERE t>=?1 ORDER BY t DESC LIMIT 200000").map_err(sql_err)?;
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
                count+=tx.execute("INSERT INTO probes SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE NOT EXISTS(SELECT 1 FROM probes WHERE t=?1 AND g=?2 AND n=?3 AND status=?4 AND probe_revision=?8)",params![t,g,n,p.status,p.delay,p.reason,p.http_code,rev]).map_err(sql_err)?;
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
            };
            let n = "N-0123456789abcdef0123";
            h.record("github", n, &p, now()).unwrap();
            assert_eq!(h.recent("github", n).unwrap().len(), 1);
            assert!(h.record("github", "not-a-node-secret", &p, now()).is_err());
            h.event(Action::Probe, Outcome::Ok).unwrap();
            let export = h.export(None).unwrap();
            let report = std::fs::read_to_string(export).unwrap();
            assert!(!report.contains(n));
            assert!(!report.contains("not-a-node-secret"));
            assert_eq!(h.entries().unwrap().len(), 1);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

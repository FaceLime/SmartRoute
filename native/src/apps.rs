//! Read-only installed app metadata; registry strings are hints, never commands.
//! Exact PROCESS-PATH only after revalidating local fixed-drive executable.
use crate::{state, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct App {
    pub id: String,
    pub name: String,
    pub path: Option<String>,
    pub source: String,
    pub reason: Option<String>,
}
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    #[serde(default)]
    pub baseline: bool,
    #[serde(default)]
    pub known: Vec<String>,
    #[serde(default)]
    pub new_ids: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Inventory {
    pub supported: bool,
    pub complete: bool,
    pub apps: Vec<App>,
}
#[cfg(any(windows, test))]
#[derive(Clone)]
struct Record {
    source: String,
    hive: String,
    key: String,
    name: String,
    executable: Option<String>,
    hidden: bool,
}
fn id(kind: &str, value: &str) -> String {
    let h = format!(
        "{:x}",
        Sha256::digest(format!("{kind}\x1f{value}").as_bytes())
    );
    format!("app-{}", &h[..24])
}
pub fn valid_id(s: &str) -> bool {
    s.strip_prefix("app-").is_some_and(|x| {
        x.len() == 24
            && x.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
#[cfg(any(windows, test))]
fn safe_label(s: &str) -> String {
    s.chars()
        .take(420)
        .map(|c| {
            if c.is_control() || matches!(c,'<'|'>'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(140)
        .collect()
}
fn canonical(s: &str) -> Option<String> {
    if s.is_empty()
        || s.len() > 512
        || s.chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
    {
        return None;
    }
    let s = s.replace('/', "\\");
    let b = s.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    static DEVICE: OnceLock<regex::Regex> = OnceLock::new();
    static SHORT: OnceLock<regex::Regex> = OnceLock::new();
    let device = DEVICE.get_or_init(|| {
        regex::Regex::new(r"(?i)^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)").unwrap()
    });
    let short = SHORT.get_or_init(|| regex::Regex::new(r"~[0-9]+(?:\.|$)").unwrap());
    if s[3..].split('\\').any(|p| {
        p.is_empty()
            || matches!(p, "." | "..")
            || p.trim() != p
            || p.ends_with('.')
            || device.is_match(p)
            || short.is_match(p)
            || p.contains([',', ':', '"', '<', '>', '|', '?', '*', '%'])
    }) {
        return None;
    }
    Some(format!("{}{}", s[..1].to_ascii_uppercase(), &s[1..]))
}
fn safe_exe(s: &str) -> bool {
    if !s.to_ascii_lowercase().ends_with(".exe") {
        return false;
    }
    let low = s.to_lowercase();
    let first = low[3..].split('\\').next().unwrap_or("");
    if matches!(first, "windows" | "winnt") {
        return false;
    }
    for key in ["SystemRoot", "WINDIR"] {
        if let Ok(v) = std::env::var(key) {
            if let Some(root) = canonical(v.trim_end_matches(['\\', '/'])) {
                let root = root.to_lowercase();
                if low.starts_with(&(root + "\\")) {
                    return false;
                }
            }
        }
    }
    let stem = low
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .trim_end_matches(".exe");
    static INSTALL: OnceLock<regex::Regex> = OnceLock::new();
    let rx=INSTALL.get_or_init(||regex::Regex::new(r"(?i)^(?:unins(?:t(?:all(?:er)?)?)?[0-9_-]*|uninstall(?:er)?|install(?:er)?|setup|maintenancetool|repair|updat(?:e|er))(?:[_.-]?(?:x86|x64|arm64|win64|win32|[0-9]+))*$|(?:^|[-_. ])(?:uninstall(?:er)?|unins[0-9]+|setup|installer)(?:[-_. ]|$)").unwrap());
    !rx.is_match(stem)
        && !matches!(
            stem,
            "msiexec"
                | "rundll32"
                | "regsvr32"
                | "cmd"
                | "powershell"
                | "pwsh"
                | "wscript"
                | "cscript"
                | "mshta"
                | "dllhost"
                | "svchost"
                | "conhost"
                | "explorer"
        )
}
#[cfg(any(windows, test))]
fn expand(s: &str) -> Option<String> {
    static ENV: OnceLock<regex::Regex> = OnceLock::new();
    let rx = ENV.get_or_init(|| regex::Regex::new(r"%([^%]{1,80})%").unwrap());
    let result = rx.replace_all(s, |c: &regex::Captures| {
        std::env::vars()
            .find(|(k, _)| k.eq_ignore_ascii_case(&c[1]))
            .map(|(_, v)| v)
            .unwrap_or_else(|| c[0].to_owned())
    });
    if result.contains('%') {
        None
    } else {
        Some(result.into_owned())
    }
}
#[cfg(any(windows, test))]
fn resolve(
    s: Option<&str>,
    icon: bool,
    exists: impl Fn(&str) -> bool,
) -> std::result::Result<String, &'static str> {
    let mut s = s.ok_or("no_executable")?.trim().to_owned();
    if s.is_empty() || s.len() > 1024 {
        return Err("no_executable");
    }
    if icon {
        static ICON: OnceLock<regex::Regex> = OnceLock::new();
        let re = ICON
            .get_or_init(|| regex::Regex::new(r#"^"([^"]+)"(?:\s*,\s*[+-]?\d{1,10})?$"#).unwrap());
        if let Some(c) = re.captures(&s) {
            s = c[1].into()
        } else if !s.contains('"') {
            static END: OnceLock<regex::Regex> = OnceLock::new();
            s = END
                .get_or_init(|| regex::Regex::new(r"\s*,\s*[+-]?\d{1,10}\s*$").unwrap())
                .replace(&s, "")
                .into_owned()
        } else {
            return Err("unsafe_executable");
        }
    } else if s.starts_with('"') && s.ends_with('"') && s.matches('"').count() == 2 {
        s = s[1..s.len() - 1].into()
    }
    let path = canonical(&expand(&s).ok_or("unsafe_executable")?).ok_or("unsafe_executable")?;
    if !path.to_ascii_lowercase().ends_with(".exe") {
        return Err("unsafe_executable");
    }
    if !safe_exe(&path) {
        return Err("installer_or_host");
    }
    if !exists(&path) {
        return Err("missing_executable");
    }
    Ok(path)
}
#[cfg(any(windows, test))]
fn discover(
    records: Vec<Record>,
    exists: impl Fn(&str) -> bool,
    deadline: std::time::Instant,
) -> (Vec<App>, bool) {
    let mut by_entry = BTreeMap::new();
    let mut complete = true;
    for r in records.into_iter().take(4096) {
        if std::time::Instant::now() > deadline {
            complete = false;
            break;
        }
        if r.hidden
            || !matches!(r.source.as_str(), "app_path" | "uninstall")
            || !matches!(r.hive.as_str(), "HKCU" | "HKLM")
            || r.key.is_empty()
            || r.key.len() > 512
            || r.key.chars().any(|c| c.is_control() || c == '\\')
        {
            continue;
        }
        let key = format!("{}|{}|{}", r.source, r.hive, r.key.to_lowercase());
        let mut name = safe_label(&r.name);
        if r.source == "app_path" {
            if !r.key.to_ascii_lowercase().ends_with(".exe") {
                continue;
            }
            if name.is_empty() {
                name = safe_label(&r.key[..r.key.len() - 4]);
            }
        }
        if name.is_empty() {
            continue;
        }
        let (path, reason) =
            match resolve(r.executable.as_deref(), r.source == "uninstall", &exists) {
                Ok(p) => (Some(p), None),
                Err(e) => (None, Some(e.to_owned())),
            };
        let id = if let Some(p) = &path {
            id("path", &p.to_lowercase())
        } else {
            id("registry", &key)
        };
        let row = App {
            id,
            name,
            path: path.clone(),
            source: r.source,
            reason,
        };
        let entry = (
            key,
            path.as_ref().map(|p| p.to_lowercase()).unwrap_or_default(),
        );
        if by_entry.get(&entry).is_none_or(|old: &App| {
            (row.name.to_lowercase(), &row.name) < (old.name.to_lowercase(), &old.name)
        }) {
            by_entry.insert(entry, row);
        }
    }
    let resolved: BTreeSet<_> = by_entry
        .keys()
        .filter(|(_, path)| !path.is_empty())
        .map(|(key, _)| key.clone())
        .collect();
    let mut map = BTreeMap::new();
    for ((key, path), row) in by_entry {
        if path.is_empty() && resolved.contains(&key) {
            continue;
        }
        let order = |a: &App| {
            (
                a.source != "uninstall",
                a.name.to_lowercase(),
                a.name.clone(),
                a.path.clone(),
            )
        };
        if map.get(&row.id).is_none_or(|old| order(&row) < order(old)) {
            map.insert(row.id.clone(), row);
        }
    }
    let mut rows: Vec<_> = map.into_values().collect();
    rows.sort_by_key(|a| (a.name.to_lowercase(), a.name.clone(), a.id.clone()));
    if rows.len() >= 2048 {
        complete = false;
        rows.truncate(2048)
    }
    (rows, complete)
}
impl Known {
    pub fn merge(&self, scan: &Inventory) -> Self {
        let mut out = self.clone();
        out.known.retain(|v| valid_id(v));
        out.new_ids.retain(|v| valid_id(v));
        if !scan.supported {
            return out;
        }
        if !out.baseline {
            if scan.complete {
                out.known = scan.apps.iter().map(|a| a.id.clone()).collect();
                out.new_ids.clear();
                out.baseline = true;
            }
            return out;
        }
        let mut set: BTreeSet<_> = out.known.iter().cloned().collect();
        for a in &scan.apps {
            if (scan.complete || a.path.is_some()) && set.insert(a.id.clone()) {
                out.known.push(a.id.clone());
                out.new_ids.push(a.id.clone());
            }
        }
        for v in [&mut out.known, &mut out.new_ids] {
            if v.len() > 8192 {
                v.drain(..v.len() - 8192);
            }
        }
        out
    }
}
#[cfg(not(windows))]
pub fn scan() -> Inventory {
    Inventory {
        supported: false,
        complete: false,
        apps: vec![],
    }
}
#[cfg(not(windows))]
fn local_regular(_: &str) -> bool {
    false
}
#[cfg(windows)]
mod native;
#[cfg(windows)]
use native::local_regular;
#[cfg(windows)]
pub use native::scan;
pub fn exact_path(path: &str) -> bool {
    canonical(path).as_deref() == Some(path) && safe_exe(path) && local_regular(path)
}
fn rule_with(ident: &str, row: &Value, verify: impl Fn(&str) -> bool) -> Result<String> {
    let o = row.as_object().ok_or(Error::Invalid)?;
    if o.len() != 2 {
        return Err(Error::Invalid);
    }
    let path = o
        .get("path")
        .and_then(Value::as_str)
        .ok_or(Error::Invalid)?;
    let choice = o
        .get("choice")
        .and_then(Value::as_str)
        .ok_or(Error::Invalid)?;
    if canonical(path).as_deref() != Some(path)
        || !safe_exe(path)
        || id("path", &path.to_lowercase()) != ident
        || !verify(path)
    {
        return Err(Error::Insecure);
    }
    let target = if state::known_group(choice) {
        format!("SR-{choice}")
    } else if choice == "DIRECT" {
        "DIRECT".into()
    } else {
        return Err(Error::Invalid);
    };
    Ok(format!("PROCESS-PATH,{path},{target}"))
}
pub fn rules(routes: &BTreeMap<String, Value>) -> Result<Vec<String>> {
    if routes.len() > 8192 {
        return Err(Error::Limit);
    }
    routes
        .iter()
        .map(|(id, row)| rule_with(id, row, exact_path))
        .collect()
}
pub fn assign(
    state: &mut state::State,
    app: &App,
    choice: &str,
    confirm_direct: bool,
) -> Result<()> {
    if !valid_id(&app.id) {
        return Err(Error::Invalid);
    }
    if choice == "inherit" {
        state.app_routes.remove(&app.id);
    } else {
        if choice == "DIRECT" && !confirm_direct {
            return Err(Error::Conflict);
        }
        let row = json!({"path":app.path,"choice":choice});
        rule_with(&app.id, &row, exact_path)?;
        state.app_routes.insert(app.id.clone(), row);
    }
    if let Some(k) = state.apps_inventory.as_mut() {
        k.new_ids.retain(|x| x != &app.id)
    }
    state.validate()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_windows_paths_only() {
        let path = r"C:\Program Files\Example\Example.exe";
        let row = json!({"path":path,"choice":"github"});
        assert_eq!(
            rule_with(&id("path", &path.to_lowercase()), &row, |_| true).unwrap(),
            format!("PROCESS-PATH,{path},SR-github")
        );
        for bad in [
            r"\\server\share\app.exe",
            r"C:\x\..\app.exe",
            r"C:\Windows\app.exe",
            r"C:\x\app.exe /silent",
            r"C:\x\setup.exe",
            r"C:\PROGRA~1\app.exe",
        ] {
            assert!(resolve(Some(bad), false, |_| true).is_err(), "{bad}");
        }
    }
    #[test]
    fn discovery_and_new_only_after_complete() {
        let r = Record {
            source: "uninstall".into(),
            hive: "HKCU".into(),
            key: "example".into(),
            name: "Example".into(),
            executable: Some(r#""C:\Program Files\Example\Example.exe",0"#.into()),
            hidden: false,
        };
        let (rows, complete) = discover(
            vec![r],
            |_| true,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        );
        assert!(complete);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].path.is_some());
        let initial = Known::default().merge(&Inventory {
            supported: true,
            complete: true,
            apps: rows.clone(),
        });
        assert!(initial.baseline && initial.new_ids.is_empty());
        let mut extra = rows[0].clone();
        extra.id = id("path", "other");
        let updated = initial.merge(&Inventory {
            supported: true,
            complete: true,
            apps: vec![extra.clone()],
        });
        assert_eq!(updated.new_ids, vec![extra.id]);
    }
}

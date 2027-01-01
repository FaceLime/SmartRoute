//! Native GUI-only update channel. GitHub HTTPS supplies release metadata and
//! SHA-256, never an optional byte mirror. No update may replace the owner,
//! the VPN cores, vault, service, or configuration. Staging never runs a file.
use crate::{
    safe_fs::{self, DirectoryLock},
    Error, Result,
};
use reqwest::{blocking::Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

pub const PROTOCOL: u32 = 1;
pub const OWNER_API: u32 = 1;
const REPO: &str = "FaceLime/SmartRoute";
const MAX_META: usize = 1_000_000;
const MAX_BINARY: usize = 100 * 1024 * 1024;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub struct Version(pub u32, pub u32, pub u32);
impl Version {
    pub fn parse(s: &str) -> Result<Self> {
        let mut parts = s.split('.');
        let mut read = || -> Result<u32> {
            let v = parts.next().ok_or(Error::Invalid)?;
            if v.is_empty()
                || v.len() > 8
                || !v.bytes().all(|c| c.is_ascii_digit())
                || v.len() > 1 && v.starts_with('0')
            {
                return Err(Error::Invalid);
            }
            v.parse().map_err(|_| Error::Invalid)
        };
        let version = Self(read()?, read()?, read()?);
        if parts.next().is_some() {
            return Err(Error::Invalid);
        }
        Ok(version)
    }
}
impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Offer {
    version: Version,
    size: u64,
    sha: String,
    url: String,
    notes: String,
    arch: String,
}
impl Offer {
    pub fn version(&self) -> Version {
        self.version
    }
    pub fn notes(&self) -> &str {
        &self.notes
    }
    pub fn size(&self) -> u64 {
        self.size
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    Official,
    Auto,
    Mirror,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mirror {
    GhProxyCom,
    GhProxyOrg,
}
impl Mirror {
    fn host(self) -> &'static str {
        match self {
            Self::GhProxyCom => "gh-proxy.com",
            Self::GhProxyOrg => "gh-proxy.org",
        }
    }
}
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Preference {
    pub source: Source,
    pub mirror: Mirror,
}
impl Default for Preference {
    fn default() -> Self {
        Self {
            source: Source::Official,
            mirror: Mirror::GhProxyCom,
        }
    }
}
fn architecture() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x64"),
        "aarch64" => Ok("arm64"),
        "x86" => Ok("x86"),
        _ => Err(Error::Platform),
    }
}
fn asset_name(v: Version, arch: &str) -> String {
    format!("SmartRoute-Rust-UI-v{v}-p{PROTOCOL}-o{OWNER_API}-windows-{arch}.exe")
}
fn canonical_url(v: Version, arch: &str) -> String {
    format!(
        "https://github.com/{REPO}/releases/download/v{v}/{}",
        asset_name(v, arch)
    )
}
fn hex_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn digest(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn bounded_read(r: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    r.take(max as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| Error::Io)?;
    if b.is_empty() || b.len() > max {
        return Err(Error::Limit);
    }
    Ok(b)
}
fn parse_release(raw: &[u8], current: Version, arch: &str) -> Result<Option<Offer>> {
    if raw.len() > MAX_META {
        return Err(Error::Limit);
    }
    let d: serde_json::Value = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
    if d.get("draft").and_then(|v| v.as_bool()) != Some(false)
        || d.get("prerelease").and_then(|v| v.as_bool()) != Some(false)
    {
        return Err(Error::Invalid);
    }
    let tag = d
        .get("tag_name")
        .and_then(|v| v.as_str())
        .and_then(|v| v.strip_prefix('v'))
        .ok_or(Error::Invalid)?;
    let v = Version::parse(tag)?;
    if v <= current {
        return Ok(None);
    }
    let name = asset_name(v, arch);
    let assets = d
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or(Error::Invalid)?;
    if assets.len() > 128 {
        return Err(Error::Limit);
    }
    let mut matching = assets
        .iter()
        .filter(|a| a.get("name").and_then(|v| v.as_str()) == Some(name.as_str()));
    // A Python release (or incompatible owner protocol) is not a native offer.
    let Some(a) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Err(Error::Invalid);
    }
    let expected = canonical_url(v, arch);
    if a.get("browser_download_url").and_then(|v| v.as_str()) != Some(&expected)
        || a.get("state").and_then(|v| v.as_str()) != Some("uploaded")
    {
        return Err(Error::Insecure);
    }
    let size = a
        .get("size")
        .and_then(|v| v.as_u64())
        .filter(|n| *n > 0 && *n <= MAX_BINARY as u64)
        .ok_or(Error::Limit)?;
    let sha = a
        .get("digest")
        .and_then(|v| v.as_str())
        .and_then(|v| v.strip_prefix("sha256:"))
        .filter(|v| hex_digest(v))
        .ok_or(Error::Insecure)?
        .to_owned();
    let notes = d
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .take(16000)
        .collect();
    Ok(Some(Offer {
        version: v,
        size,
        sha,
        url: expected,
        notes,
        arch: arch.into(),
    }))
}
fn client(mirror: Option<Mirror>, metadata: bool) -> Result<Client> {
    Client::builder()
        .user_agent("SmartRoute-native-updater/1")
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(90))
        .redirect(Policy::custom(move |a| {
            let u = a.url();
            let host = u.host_str().unwrap_or_default();
            let allowed = if metadata {
                false
            } else {
                matches!(
                    host,
                    "github.com"
                        | "release-assets.githubusercontent.com"
                        | "objects.githubusercontent.com"
                        | "github-releases.githubusercontent.com"
                ) || mirror.is_some_and(|m| host == m.host())
            };
            if a.previous().len() >= 5
                || !allowed
                || u.scheme() != "https"
                || !u.username().is_empty()
                || u.password().is_some()
                || u.port_or_known_default() != Some(443)
            {
                a.error("untrusted release redirect")
            } else {
                a.follow()
            }
        }))
        .build()
        .map_err(|_| Error::Io)
}
const MANIFEST: &str = "SmartRoute-Rust-update.json";
fn tag_location(s: &str) -> Result<Version> {
    let prefix = format!("https://github.com/{REPO}/releases/tag/v");
    let v = s.strip_prefix(&prefix).ok_or(Error::Insecure)?;
    Version::parse(v)
}
fn parse_manifest(raw: &[u8], version: Version, arch: &str) -> Result<Option<Offer>> {
    if raw.len() > MAX_META {
        return Err(Error::Limit);
    }
    let doc: serde_json::Value = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
    if doc.get("schema").and_then(|v| v.as_u64()) != Some(1)
        || doc.get("version").and_then(|v| v.as_str()) != Some(&version.to_string())
        || doc.get("protocol").and_then(|v| v.as_u64()) != Some(PROTOCOL as u64)
        || doc.get("owner_api").and_then(|v| v.as_u64()) != Some(OWNER_API as u64)
    {
        return Err(Error::Insecure);
    }
    let assets = doc
        .get("assets")
        .and_then(|v| v.as_object())
        .ok_or(Error::Invalid)?;
    let Some(a) = assets.get(arch) else {
        return Ok(None);
    };
    let name = asset_name(version, arch);
    if a.get("name").and_then(|v| v.as_str()) != Some(&name) {
        return Err(Error::Insecure);
    }
    let size = a
        .get("size")
        .and_then(|v| v.as_u64())
        .filter(|n| *n > 0 && *n <= MAX_BINARY as u64)
        .ok_or(Error::Limit)?;
    let sha = a
        .get("sha256")
        .and_then(|v| v.as_str())
        .filter(|s| hex_digest(s))
        .ok_or(Error::Insecure)?
        .into();
    Ok(Some(Offer {
        version,
        size,
        sha,
        url: canonical_url(version, arch),
        arch: arch.into(),
        notes: "Метаданные официального релиза GitHub (резервный канал)".into(),
    }))
}
fn fallback(current: Version, arch: &str) -> Result<Option<Offer>> {
    let c = Client::builder()
        .user_agent("SmartRoute-native-updater/1")
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .redirect(Policy::none())
        .build()
        .map_err(|_| Error::Io)?;
    let r = c
        .get(format!("https://github.com/{REPO}/releases/latest"))
        .send()
        .map_err(|_| Error::Io)?;
    if !matches!(r.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return Err(Error::Io);
    }
    let tag = tag_location(
        r.headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .ok_or(Error::Insecure)?,
    )?;
    if tag <= current {
        return Ok(None);
    }
    let url = format!("https://github.com/{REPO}/releases/download/v{tag}/{MANIFEST}");
    let m = client(None, false)?
        .get(url)
        .send()
        .map_err(|_| Error::Io)?;
    if m.status().as_u16() == 404 {
        return Ok(None);
    }
    if !m.status().is_success() {
        return Err(Error::Io);
    }
    parse_manifest(&bounded_read(m, MAX_META)?, tag, arch)
}
/// Reads solely official HTTPS release metadata. If GitHub's unauthenticated
/// REST endpoint rate-limits us, its official latest-tag redirect and a
/// version-bound release manifest provide a separate metadata path.
pub fn discover(current: Version) -> Result<Option<Offer>> {
    let arch = architecture()?;
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let response = client(None, true)?
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .send();
    match response {
        Ok(r) if r.status().is_success() => {
            parse_release(&bounded_read(r, MAX_META)?, current, arch)
        }
        Ok(r) if matches!(r.status().as_u16(), 403 | 429 | 502 | 503 | 504) => {
            fallback(current, arch)
        }
        Err(_) => fallback(current, arch),
        _ => Err(Error::Io),
    }
}
// Full portable Rust preview releases are NOT compatible UI updates.  Keep
// their discovery/type separate so the ZIP can never enter stage(), activate()
// or an owner handoff.  The notification exposes only a canonical release page
// and the digest from GitHub metadata; the ZIP is never downloaded here.
const PREVIEW_PAGE_SIZE: usize = 50;
const PREVIEW_MAX_PAGES: usize = 3;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewOffer {
    version: Version,
    size: u64,
    sha: String,
    release_page: String,
}
impl PreviewOffer {
    pub fn version(&self) -> Version {
        self.version
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sha256(&self) -> &str {
        &self.sha
    }
    pub fn release_page(&self) -> &str {
        &self.release_page
    }
}
fn preview_tag(version: Version) -> String {
    format!("v{version}-rust-preview")
}
fn preview_zip_name(version: Version, arch: &str) -> String {
    format!("SmartRoute-Rust-{version}-Preview-Windows-{arch}.zip")
}
fn merge_preview(best: &mut Option<PreviewOffer>, candidate: PreviewOffer) -> Result<()> {
    if let Some(old) = best.as_ref() {
        if old.version == candidate.version && old != &candidate {
            return Err(Error::Conflict);
        }
        if old.version >= candidate.version {
            return Ok(());
        }
    }
    *best = Some(candidate);
    Ok(())
}
fn parse_preview_page(raw: &[u8], arch: &str) -> Result<(usize, Option<PreviewOffer>)> {
    if raw.len() > MAX_META {
        return Err(Error::Limit);
    }
    let releases: Vec<serde_json::Value> =
        serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
    if releases.len() > PREVIEW_PAGE_SIZE {
        return Err(Error::Limit);
    }
    let count = releases.len();
    let mut best = None;
    for release in releases {
        let Some(tag) = release.get("tag_name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(number) = tag.strip_prefix('v').and_then(|x| x.strip_suffix("-rust-preview")) else {
            continue;
        };
        let Ok(version) = Version::parse(number) else {
            continue;
        };
        if tag != preview_tag(version)
            || release.get("draft").and_then(|v| v.as_bool()) != Some(false)
            || release.get("prerelease").and_then(|v| v.as_bool()) != Some(true)
        {
            continue;
        }
        let assets = release.get("assets").and_then(|v| v.as_array()).ok_or(Error::Invalid)?;
        if assets.len() > 128 {
            return Err(Error::Limit);
        }
        let name = preview_zip_name(version, arch);
        let mut matches = assets.iter().filter(|asset| {
            asset.get("name").and_then(|v| v.as_str()) == Some(name.as_str())
        });
        let Some(asset) = matches.next() else {
            // A preview without the exact package for our architecture is
            // not an available portable update for this machine.
            continue;
        };
        if matches.next().is_some() {
            return Err(Error::Invalid);
        }
        let expected_url = format!("https://github.com/{REPO}/releases/download/{tag}/{name}");
        let release_page = format!("https://github.com/{REPO}/releases/tag/{tag}");
        if asset.get("browser_download_url").and_then(|v| v.as_str()) != Some(expected_url.as_str())
            || release.get("html_url").and_then(|v| v.as_str()) != Some(release_page.as_str())
            || asset.get("state").and_then(|v| v.as_str()) != Some("uploaded")
        {
            return Err(Error::Insecure);
        }
        let size = asset.get("size").and_then(|v| v.as_u64())
            .filter(|n| *n > 0 && *n <= MAX_BINARY as u64).ok_or(Error::Limit)?;
        let sha = asset.get("digest").and_then(|v| v.as_str())
            .and_then(|v| v.strip_prefix("sha256:"))
            .filter(|v| hex_digest(v)).ok_or(Error::Insecure)?.to_owned();
        merge_preview(&mut best, PreviewOffer { version, size, sha, release_page })?;
    }
    Ok((count, best))
}
/// Official HTTPS metadata only, no redirect, no mirror and no installation.
/// Bound pages, bytes and time.  An incomplete list is an error, not "none".
pub fn discover_preview() -> Result<Option<PreviewOffer>> {
    let arch = architecture()?;
    let c = Client::builder()
        .user_agent("SmartRoute-native-updater/1")
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .redirect(Policy::none())
        .build().map_err(|_| Error::Io)?;
    let mut best = None;
    for page in 1..=PREVIEW_MAX_PAGES {
        let url = format!("https://api.github.com/repos/{REPO}/releases?per_page={PREVIEW_PAGE_SIZE}&page={page}");
        let r = c.get(url).header("Accept", "application/vnd.github+json").send()
            .map_err(|_| Error::Io)?;
        if !r.status().is_success() {
            return Err(Error::Io);
        }
        // Never follow URLs supplied by a Link header: construct the next
        // official API URL ourselves. Presence of rel=next only signals that
        // this metadata list has another page.
        let has_next = r.headers().get("link").and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("rel=\"next\""));
        let (count, offer) = parse_preview_page(&bounded_read(r, MAX_META)?, arch)?;
        if let Some(candidate) = offer {
            merge_preview(&mut best, candidate)?;
        }
        if count < PREVIEW_PAGE_SIZE && !has_next {
            return Ok(best);
        }
    }
    Err(Error::Limit)
}
#[cfg(test)]
mod preview_tests {
    use super::*;
    fn preview_fixture(version: Version, arch: &str) -> serde_json::Value {
        let tag = preview_tag(version);
        let name = preview_zip_name(version, arch);
        serde_json::json!({
            "draft": false, "prerelease": true,
            "tag_name": tag,
            "html_url": format!("https://github.com/{REPO}/releases/tag/{tag}"),
            "assets": [{
                "name": name, "state": "uploaded", "size": 1024,
                "digest": format!("sha256:{}", "a".repeat(64)),
                "browser_download_url": format!("https://github.com/{REPO}/releases/download/{tag}/{name}"),
            }]
        })
    }
    fn parse(rows: Vec<serde_json::Value>) -> Result<Option<PreviewOffer>> {
        parse_preview_page(&serde_json::to_vec(&rows).unwrap(), "x64").map(|(_, v)| v)
    }
    #[test]
    fn exact_preview_package_and_semver_order() {
        let stable = serde_json::json!({"tag_name":"v9.9.9","draft":false,"prerelease":false});
        let v = Version(0, 3, 10);
        let o = parse(vec![preview_fixture(Version(0,3,9),"x64"), stable, preview_fixture(v,"x64")]).unwrap().unwrap();
        assert_eq!(o.version(), v);
        assert_eq!(o.size(), 1024);
        assert_eq!(o.sha256(), "a".repeat(64));
        assert_eq!(o.release_page(), "https://github.com/FaceLime/SmartRoute/releases/tag/v0.3.10-rust-preview");
    }
    #[test]
    fn ignores_wrong_arch_draft_stable_and_noncanonical_version() {
        let mut draft = preview_fixture(Version(0,3,4),"x64");
        draft["draft"] = true.into();
        let mut stable = preview_fixture(Version(0,3,5),"x64");
        stable["prerelease"] = false.into();
        let mut malformed = preview_fixture(Version(0,3,6),"x64");
        malformed["tag_name"] = "v0.03.6-rust-preview".into();
        assert!(parse(vec![draft, stable, malformed, preview_fixture(Version(0,3,7),"arm64")]).unwrap().is_none());
    }
    #[test]
    fn rejects_untrusted_preview_metadata() {
        let fixture = preview_fixture(Version(0,3,4),"x64");
        for (field, bad) in [
            ("browser_download_url", serde_json::json!("https://mirror.invalid/evil.zip")),
            ("digest", serde_json::json!("")),
            ("state", serde_json::json!("new")),
            ("size", serde_json::json!(0)),
        ] {
            let mut d = fixture.clone();
            d["assets"][0][field] = bad;
            assert!(parse(vec![d]).is_err());
        }
        let mut evil = fixture.clone();
        evil["html_url"] = "https://mirror.invalid/evil".into();
        assert!(parse(vec![evil]).is_err());
        let mut duplicate = fixture.clone();
        duplicate["assets"].as_array_mut().unwrap().push(fixture["assets"][0].clone());
        assert!(parse(vec![duplicate]).is_err());
    }
}
fn validate_offer(offer: &Offer) -> Result<()> {
    if offer.arch != architecture()?
        || offer.url != canonical_url(offer.version, &offer.arch)
        || !hex_digest(&offer.sha)
        || offer.size == 0
        || offer.size > MAX_BINARY as u64
    {
        return Err(Error::Insecure);
    }
    Ok(())
}
fn pe_gui(bytes: &[u8], arch: &str) -> bool {
    // Reject non-PE, DLLs and console binaries even for a verified digest.
    if bytes.get(..2) != Some(b"MZ") {
        return false;
    }
    let Some(off) = bytes
        .get(0x3c..0x40)
        .and_then(|x| <[u8; 4]>::try_from(x).ok())
        .map(u32::from_le_bytes)
        .map(|x| x as usize)
    else {
        return false;
    };
    if off > bytes.len().saturating_sub(96) || bytes.get(off..off + 4) != Some(b"PE\0\0") {
        return false;
    }
    let u16at = |n| u16::from_le_bytes(bytes[n..n + 2].try_into().unwrap());
    let machine = match arch {
        "x64" => 0x8664,
        "arm64" => 0xaa64,
        "x86" => 0x014c,
        _ => return false,
    };
    let flags = u16at(off + 22);
    let opt = u16at(off + 20);
    u16at(off + 4) == machine
        && flags & 0x0002 != 0
        && flags & 0x2000 == 0
        && opt >= 70
        && matches!(u16at(off + 24), 0x10b | 0x20b)
        && u16at(off + 24 + 68) == 2
}
fn validate_bytes(offer: &Offer, b: &[u8]) -> Result<()> {
    validate_offer(offer)?;
    if b.len() as u64 != offer.size || digest(b) != offer.sha || !pe_gui(b, &offer.arch) {
        return Err(Error::Insecure);
    }
    Ok(())
}
fn download(offer: &Offer, mirror: Option<Mirror>) -> Result<Vec<u8>> {
    let url = if let Some(m) = mirror {
        format!("https://{}/{}", m.host(), offer.url)
    } else {
        offer.url.clone()
    };
    let r = client(mirror, false)?
        .get(url)
        .send()
        .map_err(|_| Error::Io)?;
    if !r.status().is_success() {
        return Err(Error::Io);
    }
    if r.content_length().is_some_and(|n| n != offer.size) {
        return Err(Error::Insecure);
    }
    let b = bounded_read(r, offer.size as usize)?;
    validate_bytes(offer, &b)?;
    Ok(b)
}
/// A locked path verified against trusted offer. Keeping this value alive
/// across CreateProcess prevents binary substitution on Windows.
pub struct VerifiedUi {
    offer: Offer,
    path: PathBuf,
    version: Version,
    _dir: DirectoryLock,
    _file: std::fs::File,
}
impl VerifiedUi {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn version(&self) -> Version {
        self.version
    }
}
fn cached(data: &Path, offer: &Offer) -> Result<VerifiedUi> {
    validate_offer(offer)?;
    let root = DirectoryLock::open(data)?.child("native-updates")?;
    let dir = root.child(&format!("v{}", offer.version))?;
    let path = dir.path.join("SmartRoute-UI.exe");
    let file = safe_fs::lock_file(&path)?;
    let bytes = bounded_read(&file, MAX_BINARY)?;
    validate_bytes(offer, &bytes)?;
    Ok(VerifiedUi {
        offer: offer.clone(),
        path,
        version: offer.version,
        _dir: dir,
        _file: file,
    })
}
/// Persist activation only after the new child completed its owner handshake.
pub fn activate(data: &Path, ui: &VerifiedUi) -> Result<()> {
    let dir = DirectoryLock::open(data)?.child("native-updates")?;
    let raw = serde_json::to_vec(&ui.offer).map_err(|_| Error::Invalid)?;
    let sealed = crate::vault::crypt_local(&raw, false)?;
    safe_fs::atomic_replace(&dir, "active.dpapi", &sealed)?;
    Ok(())
}
/// The receipt is bound to the local DPAPI user, with no arbitrary executable
/// path, and the binary is re-read and locked before every launch.
pub fn active(data: &Path, owner: Version) -> Result<VerifiedUi> {
    let dir = DirectoryLock::open(data)?.child("native-updates")?;
    let encrypted = bounded_read(
        safe_fs::lock_file(&dir.path.join("active.dpapi"))?,
        MAX_META,
    )?;
    let raw = crate::vault::crypt_local(&encrypted, true)?;
    let offer: Offer = serde_json::from_slice(&raw).map_err(|_| Error::Invalid)?;
    if offer.version <= owner {
        return Err(Error::Conflict);
    }
    cached(data, &offer)
}
/// The owner obtains an offer itself and never accepts a caller's URL or SHA.
/// No TUN, DNS, core, owner or active GUI is accessed during staging.
pub fn stage(
    data: &Path,
    current: Version,
    expected: Version,
    pref: Preference,
) -> Result<VerifiedUi> {
    let offer = discover(current)?
        .filter(|o| o.version == expected)
        .ok_or(Error::Conflict)?;
    match cached(data, &offer) {
        Ok(v) => return Ok(v),
        Err(Error::Missing | Error::Insecure) => (),
        Err(e) => return Err(e),
    }
    let bytes = match pref.source {
        Source::Official => download(&offer, None)?,
        Source::Mirror => download(&offer, Some(pref.mirror))?,
        Source::Auto => match download(&offer, None) {
            Ok(b) => b,
            Err(Error::Io) => download(&offer, Some(pref.mirror))?,
            Err(e) => return Err(e),
        },
    };
    // Publish only verified bytes, retain old GUI and owner. No install or
    // restart is implicit, and no existing running binary can be replaced.
    let root = DirectoryLock::open(data)?.child("native-updates")?;
    let dir = root.child(&format!("v{}", offer.version))?;
    safe_fs::atomic_replace(&dir, "SmartRoute-UI.exe", &bytes)?;
    cached(data, &offer)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut b = vec![0; 256];
        b[..2].copy_from_slice(b"MZ");
        b[60..64].copy_from_slice(&64u32.to_le_bytes());
        b[64..68].copy_from_slice(b"PE\0\0");
        let machine: u16 = match architecture().unwrap() {
            "x64" => 0x8664,
            "arm64" => 0xaa64,
            _ => 0x014c,
        };
        b[68..70].copy_from_slice(&machine.to_le_bytes());
        b[84..86].copy_from_slice(&96u16.to_le_bytes());
        b[86..88].copy_from_slice(&2u16.to_le_bytes());
        b[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        b[156..158].copy_from_slice(&2u16.to_le_bytes());
        b
    }
    fn metadata(b: &[u8]) -> serde_json::Value {
        let v = Version(0, 3, 0);
        let arch = architecture().unwrap();
        serde_json::json!({"draft":false,"prerelease":false,"tag_name":"v0.3.0","body":"notes","assets":[{"name":asset_name(v,arch),"state":"uploaded","size":b.len(),"digest":format!("sha256:{}",digest(b)),"browser_download_url":canonical_url(v,arch)}]})
    }
    fn parse(d: &serde_json::Value) -> Result<Option<Offer>> {
        parse_release(
            &serde_json::to_vec(d).unwrap(),
            Version(0, 2, 14),
            architecture().unwrap(),
        )
    }
    #[test]
    fn authentic_metadata_and_exact_bytes() {
        let b = fixture();
        let d = metadata(&b);
        let o = parse(&d).unwrap().unwrap();
        assert_eq!(o.version(), Version(0, 3, 0));
        assert!(validate_bytes(&o, &b).is_ok());
        let mut bad = b;
        bad[200] = 1;
        assert_eq!(validate_bytes(&o, &bad), Err(Error::Insecure));
    }
    #[test]
    fn metadata_rejects_mirror_digest_downgrade_and_prerelease() {
        let mut d = metadata(&fixture());
        d["assets"][0]["browser_download_url"] = "https://example.org/evil.exe".into();
        assert!(parse(&d).is_err());
        let mut d = metadata(&fixture());
        d["assets"][0]["digest"] = "".into();
        assert!(parse(&d).is_err());
        let mut d = metadata(&fixture());
        d["tag_name"] = "v0.2.14".into();
        assert!(parse(&d).unwrap().is_none());
        let mut d = metadata(&fixture());
        d["prerelease"] = true.into();
        assert!(parse(&d).is_err());
    }
    #[test]
    fn not_a_native_offer() {
        let mut d = metadata(&fixture());
        d["assets"][0]["name"] = "SmartRoute-Portable.zip".into();
        assert!(parse(&d).unwrap().is_none());
    }
    #[test]
    fn rejects_bad_executable_even_verified() {
        let mut b = fixture();
        b[156] = 3;
        let o = parse(&metadata(&b)).unwrap().unwrap();
        assert!(validate_bytes(&o, &b).is_err());
    }
    #[test]
    fn fallback_metadata_is_exact_official_version() {
        let v = Version(0, 3, 1);
        let arch = architecture().unwrap();
        assert_eq!(
            tag_location("https://github.com/FaceLime/SmartRoute/releases/tag/v0.3.1").unwrap(),
            v
        );
        assert!(
            tag_location("https://evil.example/FaceLime/SmartRoute/releases/tag/v0.3.1").is_err()
        );
        let b = fixture();
        let mut assets = serde_json::Map::new();
        assets.insert(
            arch.into(),
            serde_json::json!({"name":asset_name(v,arch),"size":b.len(),"sha256":digest(&b)}),
        );
        let m = serde_json::json!({"schema":1,"version":v.to_string(),"protocol":PROTOCOL,"owner_api":OWNER_API,"assets":assets});
        let raw = serde_json::to_vec(&m).unwrap();
        assert!(validate_bytes(&parse_manifest(&raw, v, arch).unwrap().unwrap(), &b).is_ok());
        assert!(parse_manifest(&raw, Version(0, 3, 2), arch).is_err());
    }
}

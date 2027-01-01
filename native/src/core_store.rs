//! Official pinned Windows archive installer. It accepts neither arbitrary
//! URLs nor a caller-provided digest in the production installer. No process
//! is started by installation. Archive-only verification precedes extraction.
use crate::{
    runtime::VerifiedCore,
    safe_fs::{self, DirectoryLock},
    Error, Result,
};
use reqwest::{blocking::Client, redirect::Policy};
use sha2::{Digest, Sha256};
use std::{
    io::{Cursor, Read},
    path::Path,
    time::Duration,
};
const ARCHIVE_MAX: usize = 60_000_000;
const EXE_MAX: usize = 150_000_000;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CoreKind {
    Mihomo,
    Xray,
}
#[derive(Clone, Copy)]
struct Asset {
    url: &'static str,
    sha: &'static str,
    archive: &'static str,
    exe: &'static str,
    kind: CoreKind,
}
fn asset(kind: CoreKind, arch: &str) -> Result<Asset> {
    let a=match (kind,arch){
(CoreKind::Mihomo,"x86_64")=>("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-amd64-v1-v1.19.36.zip","a8d1ed596cf647bcc6075a4b277c75b5a11335e4c8d894efc3d663c412f99da1","mihomo-windows-amd64-v1-v1.19.36.zip","mihomo.exe"),
(CoreKind::Mihomo,"aarch64")=>("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-arm64-v1.19.36.zip","814bfafc43d5d5ddc51b7cf9d8c97f8a083a84b8ba9aab1a002d6ca4a69a96ed","mihomo-windows-arm64-v1.19.36.zip","mihomo.exe"),
(CoreKind::Mihomo,"x86")=>("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-386-v1.19.36.zip","af2953bb43ee0eb8d64d0937c5d8caccf23718c80896e2d7e582c75348d7f9c5","mihomo-windows-386-v1.19.36.zip","mihomo.exe"),
(CoreKind::Xray,"x86_64")=>("https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip","911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d","Xray-windows-64.zip","xray.exe"),
(CoreKind::Xray,"aarch64")=>("https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-arm64-v8a.zip","7617ed02a0cbe8c1257d042b3adc0ce480df148fbd60dce72259341e606811db","Xray-windows-arm64-v8a.zip","xray.exe"),
(CoreKind::Xray,"x86")=>("https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-32.zip","032816b84bd5405bbab7035c40ad21f2e8668b83faf0d1a7adc35e5482c22adc","Xray-windows-32.zip","xray.exe"),_=>return Err(Error::Platform)};
    Ok(Asset {
        url: a.0,
        sha: a.1,
        archive: a.2,
        exe: a.3,
        kind,
    })
}
fn digest(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn bounded_read(reader: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    reader
        .take(max as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| Error::Io)?;
    if b.is_empty() || b.len() > max {
        return Err(Error::Limit);
    }
    Ok(b)
}
fn extract(blob: &[u8], asset: Asset) -> Result<Vec<u8>> {
    if blob.len() > ARCHIVE_MAX || digest(blob) != asset.sha {
        return Err(Error::Insecure);
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(blob)).map_err(|_| Error::Invalid)?;
    if zip.len() > 256 {
        return Err(Error::Limit);
    }
    let mut chosen = None;
    for i in 0..zip.len() {
        let f = zip.by_index(i).map_err(|_| Error::Invalid)?;
        let path = f.enclosed_name().ok_or(Error::Insecure)?;
        if f.name().contains('\\')
            || path
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err(Error::Insecure);
        }
        if f.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
            return Err(Error::Insecure);
        }
        let basename = path
            .file_name()
            .and_then(|x| x.to_str())
            .ok_or(Error::Invalid)?
            .to_ascii_lowercase();
        let matches = match asset.kind {
            CoreKind::Mihomo => basename.ends_with(".exe") && basename.starts_with("mihomo"),
            CoreKind::Xray => f.name() == "xray.exe",
        };
        if matches {
            if !f.is_file()
                || f.size() == 0
                || f.size() > EXE_MAX as u64
                || chosen.replace(i).is_some()
            {
                return Err(Error::Invalid);
            }
        }
    }
    let f = zip
        .by_index(chosen.ok_or(Error::Missing)?)
        .map_err(|_| Error::Invalid)?;
    let bytes = bounded_read(f, EXE_MAX)?;
    if bytes.get(..2) != Some(b"MZ") {
        return Err(Error::Invalid);
    }
    Ok(bytes)
}
fn fetch(asset: Asset) -> Result<Vec<u8>> {
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .redirect(Policy::custom(|attempt| {
            let u = attempt.url();
            if attempt.previous().len() >= 5
                || u.scheme() != "https"
                || !u.username().is_empty()
                || u.password().is_some()
                || u.port_or_known_default() != Some(443)
                || !matches!(
                    u.host_str(),
                    Some(
                        "github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                            | "github-releases.githubusercontent.com"
                    )
                )
            {
                attempt.error("untrusted asset redirect")
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|_| Error::Io)?;
    let r = client.get(asset.url).send().map_err(|_| Error::Io)?;
    if !r.status().is_success() {
        return Err(Error::Io);
    }
    if r.content_length().is_some_and(|n| n > ARCHIVE_MAX as u64) {
        return Err(Error::Limit);
    }
    let bytes = bounded_read(r, ARCHIVE_MAX)?;
    if digest(&bytes) != asset.sha {
        return Err(Error::Insecure);
    }
    Ok(bytes)
}
pub struct CoreStore {
    _root: DirectoryLock,
}
impl CoreStore {
    pub fn open(data: &Path) -> Result<Self> {
        let parent = DirectoryLock::open(data)?;
        let root = parent.child("core")?;
        Ok(Self { _root: root })
    }
    fn directory(&self, kind: CoreKind) -> Result<DirectoryLock> {
        self._root.child(match kind {
            CoreKind::Mihomo => "mihomo",
            CoreKind::Xray => "xray",
        })
    }
    /// Validate an existing pinned archive plus its extracted binary. No download.
    pub fn verified(&self, kind: CoreKind) -> Result<VerifiedCore> {
        if !cfg!(windows) {
            return Err(Error::Platform);
        }
        let a = asset(kind, std::env::consts::ARCH)?;
        let dir = self.directory(kind)?;
        let blob = bounded_read(safe_fs::lock_file(&dir.path.join(a.archive))?, ARCHIVE_MAX)?;
        let exe = extract(&blob, a)?;
        VerifiedCore::from_verified_digest(&dir.path.join(a.exe), &digest(&exe))
    }
    /// Explicit installation; verified cached archive can repair missing/corrupt
    /// extracted binary. A bad archive is replaced only after new verification.
    pub fn install(&self, kind: CoreKind) -> Result<VerifiedCore> {
        if !cfg!(windows) {
            return Err(Error::Platform);
        }
        let a = asset(kind, std::env::consts::ARCH)?;
        let dir = self.directory(kind)?;
        let ap = dir.path.join(a.archive);
        let cached = match safe_fs::lock_file(&ap) {
            Ok(f) => {
                let b = bounded_read(f, ARCHIVE_MAX)?;
                if digest(&b) == a.sha {
                    Some(b)
                } else {
                    None
                }
            }
            Err(Error::Missing) => None,
            Err(e) => return Err(e),
        };
        let (blob, downloaded) = match cached {
            Some(b) => (b, false),
            None => (fetch(a)?, true),
        };
        let exe = extract(&blob, a)?;
        if downloaded {
            safe_fs::atomic_replace(&dir, a.archive, &blob)?;
        }
        let expected = digest(&exe);
        let path = dir.path.join(a.exe);
        match VerifiedCore::from_verified_digest(&path, &expected) {
            Ok(core) => return Ok(core),
            Err(Error::Missing | Error::Insecure) => (),
            Err(e) => return Err(e),
        }
        safe_fs::atomic_replace(&dir, a.exe, &exe)?;
        VerifiedCore::from_verified_digest(&path, &expected)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    fn packed(names: &[&str]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(vec![]));
        for n in names {
            z.start_file(*n, zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(b"MZ fixture only").unwrap();
        }
        z.finish().unwrap().into_inner()
    }
    #[test]
    fn bounded_verified_extract() {
        let good = packed(&["mihomo-test.exe", "LICENSE"]);
        let sha = digest(&good);
        let sha = Box::leak(sha.into_boxed_str());
        let a = Asset {
            url: "",
            sha,
            archive: "test",
            exe: "mihomo.exe",
            kind: CoreKind::Mihomo,
        };
        assert_eq!(extract(&good, a).unwrap(), b"MZ fixture only");
        let corrupt = packed(&["other.exe"]);
        assert!(matches!(extract(&corrupt, a), Err(Error::Insecure)));
        let bad = packed(&["../mihomo.exe"]);
        let a = Asset {
            sha: Box::leak(digest(&bad).into_boxed_str()),
            ..a
        };
        assert!(extract(&bad, a).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn official_cached_install_and_repair() {
        let Some(root) = std::env::var_os("SMARTROUTE_TEST_ARCHIVES") else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        let data =
            std::env::temp_dir().join(format!("sr-install-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&data).unwrap();
        {
            let store = CoreStore::open(&data).unwrap();
            for kind in [CoreKind::Mihomo, CoreKind::Xray] {
                let a = asset(kind, std::env::consts::ARCH).unwrap();
                let dir = store.directory(kind).unwrap();
                std::fs::copy(root.join(a.archive), dir.path.join(a.archive)).unwrap();
                let v = store.install(kind).unwrap();
                assert!(store.verified(kind).is_ok());
                drop(v);
                std::fs::write(dir.path.join(a.exe), b"broken").unwrap();
                assert!(store.verified(kind).is_err());
                assert!(store.install(kind).is_ok());
            }
        }
        std::fs::remove_dir_all(data).unwrap();
    }
}

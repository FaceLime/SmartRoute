//! Fail-closed filesystem helpers for portable artifacts. On Windows hold real
//! directory-list/file-data handles (not metadata-only handles). Directories
//! share read/write (child publication is permitted) but not DELETE; files
//! share read only, blocking changes to verified bytes and renames.
use crate::{Error, Result};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    path::{Path, PathBuf},
};
fn plain(m: &Metadata) -> bool {
    if m.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    true
}
pub(crate) fn plain_file(p: &Path) -> Result<Metadata> {
    let m = fs::symlink_metadata(p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::Missing
        } else {
            Error::Access
        }
    })?;
    if !m.is_file() || !plain(&m) {
        return Err(Error::Insecure);
    }
    Ok(m)
}
pub(crate) struct DirectoryLock {
    pub(crate) path: PathBuf,
    #[cfg(windows)]
    _handles: Vec<File>,
}
impl DirectoryLock {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let path = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()
                .map_err(|_| Error::Access)?
                .join(path)
        };
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(Error::Insecure);
        }
        let mut parents: Vec<_> = path
            .ancestors()
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        parents.reverse();
        #[cfg(windows)]
        let mut handles = vec![];
        for p in parents {
            let m = fs::symlink_metadata(p).map_err(|_| Error::Access)?;
            if !m.is_dir() || !plain(&m) {
                return Err(Error::Insecure);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                let handle = OpenOptions::new()
                    .access_mode(0x1 | 0x80)
                    .share_mode(1 | 2)
                    .custom_flags(0x02000000 | 0x00200000)
                    .open(p)
                    .map_err(|_| Error::Access)?;
                let m = handle.metadata().map_err(|_| Error::Access)?;
                if !m.is_dir() || !plain(&m) {
                    return Err(Error::Insecure);
                }
                handles.push(handle);
            }
        }
        Ok(Self {
            path,
            #[cfg(windows)]
            _handles: handles,
        })
    }
    pub(crate) fn child(&self, name: &str) -> Result<Self> {
        if name.is_empty() || name.contains(['\\', '/', ':']) || matches!(name, "." | "..") {
            return Err(Error::Invalid);
        }
        let path = self.path.join(name);
        match fs::create_dir(&path) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err(Error::Access),
        }
        Self::open(&path)
    }
}
pub(crate) fn lock_file(path: &Path) -> Result<File> {
    plain_file(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.access_mode(0x1 | 0x80)
            .share_mode(1)
            .custom_flags(0x00200000);
    }
    let f = opts.open(path).map_err(|_| Error::Access)?;
    let m = f.metadata().map_err(|_| Error::Access)?;
    if !m.is_file() || !plain(&m) {
        return Err(Error::Insecure);
    }
    Ok(f)
}
/// Atomic publication of a new file within a locked directory; the previous
/// file is not truncated. On Windows temp file inherits the directory ACL.
pub(crate) fn atomic_replace(dir: &DirectoryLock, name: &str, data: &[u8]) -> Result<PathBuf> {
    use std::io::Write;
    if name.is_empty() || name.contains(['\\', '/', ':']) || matches!(name, "." | "..") {
        return Err(Error::Invalid);
    }
    let dst = dir.path.join(name);
    match plain_file(&dst) {
        Ok(_) | Err(Error::Missing) => (),
        Err(e) => return Err(e),
    }
    let tmp = dir
        .path
        .join(format!(".sr-{}.tmp", uuid::Uuid::new_v4().simple()));
    let result = (|| {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|_| Error::Access)?;
        f.write_all(data)
            .and_then(|_| f.sync_all())
            .map_err(|_| Error::Io)?;
        drop(f);
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
            }
            let a: Vec<_> = tmp.as_os_str().encode_wide().chain([0]).collect();
            let b: Vec<_> = dst.as_os_str().encode_wide().chain([0]).collect();
            if unsafe { MoveFileExW(a.as_ptr(), b.as_ptr(), 0x1 | 0x8) } == 0 {
                return Err(Error::Io);
            }
        }
        #[cfg(not(windows))]
        fs::rename(&tmp, &dst).map_err(|_| Error::Io)?;
        Ok(dst)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_replace() {
        let p = std::env::temp_dir().join(format!("sr-fs-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir(&p).unwrap();
        {
            let d = DirectoryLock::open(&p).unwrap();
            let f = atomic_replace(&d, "cache", b"one").unwrap();
            assert_eq!(fs::read(&f).unwrap(), b"one");
            let locked = lock_file(&f).unwrap();
            #[cfg(windows)]
            {
                assert!(fs::rename(&f, p.join("renamed")).is_err());
                assert!(OpenOptions::new().write(true).open(&f).is_err());
                assert!(fs::rename(&p, p.with_extension("renamed")).is_err());
            }
            drop(locked);
            atomic_replace(&d, "cache", b"two").unwrap();
            assert_eq!(fs::read(f).unwrap(), b"two");
        }
        fs::remove_dir_all(&p).unwrap();
    }
}

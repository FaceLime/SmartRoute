//! DPAPI compatibility with the Python vault format. New native state uses a distinct filename;
//! no automatic legacy discovery or writes to Python settings.dpapi. No plaintext on disk.
use crate::{
    state::{State, VAULT_LIMIT},
    Error, Result,
};
#[cfg(windows)]
use std::io::Write;
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
};
fn safe_metadata(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    true
}
fn check_dirs(path: &Path) -> Result<()> {
    for p in path.ancestors() {
        if p.as_os_str().is_empty() {
            continue;
        }
        let m = fs::symlink_metadata(p).map_err(|_| Error::Access)?;
        if !m.is_dir() || !safe_metadata(&m) {
            return Err(Error::Insecure);
        }
    }
    Ok(())
}
fn read_regular(path: &Path) -> Result<Vec<u8>> {
    check_dirs(path.parent().ok_or(Error::Invalid)?)?;
    let m = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::Missing
        } else {
            Error::Access
        }
    })?;
    if !safe_metadata(&m) || !m.is_file() {
        return Err(Error::Insecure);
    }
    if m.len() > VAULT_LIMIT as u64 {
        return Err(Error::Limit);
    }
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.custom_flags(0x00200000).share_mode(1);
    }
    let f = o.open(path).map_err(|_| Error::Access)?;
    let m = f.metadata().map_err(|_| Error::Access)?;
    if !safe_metadata(&m) || !m.is_file() {
        return Err(Error::Insecure);
    }
    let mut bytes = Vec::new();
    f.take(VAULT_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Access)?;
    if bytes.len() > VAULT_LIMIT {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
#[cfg(windows)]
mod windows {
    use super::*;
    use std::{ffi::c_void, ptr};
    #[repr(C)]
    struct Blob {
        len: u32,
        data: *mut u8,
    }
    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            input: *const Blob,
            description: *const u16,
            entropy: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
        fn CryptUnprotectData(
            input: *const Blob,
            description: *mut *mut u16,
            entropy: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(data: *mut c_void) -> *mut c_void;
        fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    }
    struct Output(Blob);
    impl Drop for Output {
        fn drop(&mut self) {
            if !self.0.data.is_null() {
                unsafe {
                    for i in 0..self.0.len as usize {
                        ptr::write_volatile(self.0.data.add(i), 0)
                    }
                    LocalFree(self.0.data.cast());
                }
            }
        }
    }
    pub fn crypt(data: &[u8], decrypt: bool) -> Result<Vec<u8>> {
        let n = u32::try_from(data.len()).map_err(|_| Error::Limit)?;
        let src = Blob {
            len: n,
            data: data.as_ptr() as *mut u8,
        };
        let mut dest = Output(Blob {
            len: 0,
            data: ptr::null_mut(),
        });
        let ok = unsafe {
            if decrypt {
                CryptUnprotectData(
                    &src,
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    &mut dest.0,
                )
            } else {
                CryptProtectData(
                    &src,
                    ptr::null(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    &mut dest.0,
                )
            }
        };
        if ok == 0 || dest.0.data.is_null() {
            return Err(Error::Access);
        }
        if dest.0.len as usize > VAULT_LIMIT {
            return Err(Error::Limit);
        }
        Ok(unsafe { std::slice::from_raw_parts(dest.0.data, dest.0.len as usize) }.to_vec())
    }
    pub fn replace(src: &Path, dst: &Path) -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        let src: Vec<u16> = src.as_os_str().encode_wide().chain([0]).collect();
        let dst: Vec<u16> = dst.as_os_str().encode_wide().chain([0]).collect();
        if unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), 0x1 | 0x8) } == 0 {
            Err(Error::Io)
        } else {
            Ok(())
        }
    }
}
#[cfg(windows)]
fn crypt(data: &[u8], decrypt: bool) -> Result<Vec<u8>> {
    windows::crypt(data, decrypt)
}
#[cfg(not(windows))]
fn crypt(_: &[u8], _: bool) -> Result<Vec<u8>> {
    Err(Error::Platform)
}
fn wipe(bytes: &mut [u8]) {
    for b in bytes {
        unsafe { std::ptr::write_volatile(b, 0) }
    }
}
/// Explicit read-only open of a legacy vault. Do not follow symlinks or print decrypted data.
pub fn inspect_legacy(path: &Path) -> Result<State> {
    let enc = read_regular(path)?;
    let mut raw = crypt(&enc, true)?;
    let result = State::from_json(&raw);
    wipe(&mut raw);
    result
}
/// Store owns a process-exclusive file handle on Windows. The lock is scoped to the new native data folder.
pub struct Vault {
    data: PathBuf,
    _lock: File,
}
impl Vault {
    pub fn open(data: &Path) -> Result<Self> {
        #[cfg(not(windows))]
        {
            let _ = data;
            return Err(Error::Platform);
        }
        #[cfg(windows)]
        {
            check_dirs(data.parent().ok_or(Error::Invalid)?)?;
            match fs::create_dir(data) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err(Error::Access),
            }
            check_dirs(data)?;
            // Refuse to write an existing Python installation; user imports from the old vault explicitly.
            if fs::symlink_metadata(data.join("settings.dpapi")).is_ok() {
                return Err(Error::Conflict);
            }
            let p = data.join("native.lock");
            let mut opts = OpenOptions::new();
            use std::os::windows::fs::OpenOptionsExt;
            opts.read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .custom_flags(0x00200000)
                .share_mode(0);
            let lock = opts.open(p).map_err(|_| Error::Conflict)?;
            let m = lock.metadata().map_err(|_| Error::Access)?;
            if !m.is_file() || !safe_metadata(&m) {
                return Err(Error::Insecure);
            }
            Ok(Self {
                data: data.to_owned(),
                _lock: lock,
            })
        }
    }
    pub fn load(&self) -> Result<State> {
        match inspect_legacy(&self.data.join("native-settings.dpapi")) {
            Ok(s) => Ok(s),
            Err(Error::Missing) => Ok(State::initial()),
            Err(e) => Err(e),
        }
    }
    pub fn save(&self, state: &State) -> Result<()> {
        #[cfg(not(windows))]
        {
            let _ = state;
            return Err(Error::Platform);
        }
        #[cfg(windows)]
        {
            check_dirs(&self.data)?;
            let dst = self.data.join("native-settings.dpapi");
            match fs::symlink_metadata(&dst) {
                Ok(m) if !m.is_file() || !safe_metadata(&m) => return Err(Error::Insecure),
                Ok(_) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err(Error::Access),
            }
            let mut raw = state.json()?;
            let result = crypt(&raw, false);
            wipe(&mut raw);
            let encrypted = result?;
            // A file directly in data inherits the intended user's folder DACL. No moved 0700 admin-only directory.
            let tmp = self
                .data
                .join(format!(".vault-{}.tmp", uuid::Uuid::new_v4().simple()));
            let result = (|| {
                let mut f = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&tmp)
                    .map_err(|_| Error::Access)?;
                f.write_all(&encrypted)
                    .and_then(|_| f.sync_all())
                    .map_err(|_| Error::Io)?;
                drop(f);
                windows::replace(&tmp, &dst)
            })();
            if result.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            result
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_plaintext_or_symlink() {
        let dir = std::env::temp_dir().join(format!("sr-native-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("raw"), b"not encrypted").unwrap();
        assert!(inspect_legacy(&dir.join("raw")).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("raw"), dir.join("link")).unwrap();
            assert!(matches!(
                read_regular(&dir.join("link")),
                Err(Error::Insecure)
            ));
        }
        fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn native_vault_roundtrips_with_python_dpapi() {
        let dir = std::env::temp_dir().join(format!("sr-native-{}", uuid::Uuid::new_v4()));
        {
            let v = Vault::open(&dir).unwrap();
            let s = State::initial();
            v.save(&s).unwrap();
            assert_eq!(v.load().unwrap().summary(), s.summary());
            assert!(Vault::open(&dir).is_err());
            assert!(
                read_regular(&dir.join("native-settings.dpapi"))
                    .unwrap()
                    .first()
                    != Some(&b'{')
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

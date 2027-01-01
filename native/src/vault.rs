//! DPAPI compatibility with the Python vault format. New native state uses a distinct filename;
//! no automatic legacy discovery or writes to Python settings.dpapi. No plaintext on disk.
use crate::{
    state::{State, VAULT_LIMIT},
    Error, Result,
};
#[cfg(any(windows, test))]
use std::fs;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
#[cfg(windows)]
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
#[cfg(windows)]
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
    let _guard = crate::safe_fs::DirectoryLock::open(path.parent().ok_or(Error::Invalid)?)?;
    let f = crate::safe_fs::lock_file(path)?;
    let m = f.metadata().map_err(|_| Error::Access)?;
    if m.len() > VAULT_LIMIT as u64 {
        return Err(Error::Limit);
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
}
#[cfg(windows)]
fn crypt(data: &[u8], decrypt: bool) -> Result<Vec<u8>> {
    windows::crypt(data, decrypt)
}
#[cfg(not(windows))]
fn crypt(_: &[u8], _: bool) -> Result<Vec<u8>> {
    Err(Error::Platform)
}
pub(crate) fn crypt_local(data: &[u8], decrypt: bool) -> Result<Vec<u8>> {
    crypt(data, decrypt)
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
    #[cfg(windows)]
    _dir: crate::safe_fs::DirectoryLock,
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
            let _parent =
                crate::safe_fs::DirectoryLock::open(data.parent().ok_or(Error::Invalid)?)?;
            crate::elevation::create_private(data)?;
            let dir = crate::safe_fs::DirectoryLock::open(data)?;
            // Refuse to write an existing Python installation; user imports from the old vault explicitly.
            if fs::symlink_metadata(data.join("settings.dpapi")).is_ok() {
                return Err(Error::Conflict);
            }
            let p = data.join("native.lock");
            let mut opts = std::fs::OpenOptions::new();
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
            let sid = crate::elevation::sid()?;
            let owner = dir.path.join("native-user.sid");
            match read_regular(&owner) {
                Ok(v) if v == sid.as_bytes() => (),
                Ok(_) => return Err(Error::Insecure),
                Err(Error::Missing) => {
                    // Existing native data must decrypt under the current identity before claiming it.
                    match inspect_legacy(&dir.path.join("native-settings.dpapi")) {
                        Ok(_) | Err(Error::Missing) => (),
                        Err(e) => return Err(e),
                    }
                    crate::safe_fs::atomic_replace(&dir, "native-user.sid", sid.as_bytes())?;
                }
                Err(e) => return Err(e),
            }
            Ok(Self {
                data: data.to_owned(),
                _lock: lock,
                _dir: dir,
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
            let mut raw = state.json()?;
            let result = crypt(&raw, false);
            wipe(&mut raw);
            let encrypted = result?;
            crate::safe_fs::atomic_replace(&self._dir, "native-settings.dpapi", &encrypted)
                .map(|_| ())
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
    #[cfg(windows)]
    #[test]
    fn same_user_without_administrator_group_can_reopen_vault() {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::{
            Foundation::{CloseHandle, LocalFree, HANDLE},
            Security::{
                Authorization::ConvertStringSidToSidW, CreateRestrictedToken,
                ImpersonateLoggedOnUser, RevertToSelf, DISABLE_MAX_PRIVILEGE, SID_AND_ATTRIBUTES,
                TOKEN_DUPLICATE, TOKEN_QUERY,
            },
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        let dir =
            std::env::temp_dir().join(format!("sr-native-restricted-{}", uuid::Uuid::new_v4()));
        {
            let vault = Vault::open(&dir).unwrap();
            vault.save(&State::initial()).unwrap();
        }
        unsafe {
            let mut original: HANDLE = null_mut();
            let mut restricted: HANDLE = null_mut();
            let mut admins = null_mut();
            let sid: Vec<u16> = "S-1-5-32-544".encode_utf16().chain([0]).collect();
            assert_ne!(
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_DUPLICATE | TOKEN_QUERY,
                    &mut original
                ),
                0
            );
            assert_ne!(ConvertStringSidToSidW(sid.as_ptr(), &mut admins), 0);
            let disabled = SID_AND_ATTRIBUTES {
                Sid: admins,
                Attributes: 0,
            };
            let created = CreateRestrictedToken(
                original,
                DISABLE_MAX_PRIVILEGE,
                1,
                &disabled,
                0,
                null(),
                0,
                null(),
                &mut restricted,
            );
            LocalFree(admins);
            CloseHandle(original);
            assert_ne!(created, 0);
            let ok = ImpersonateLoggedOnUser(restricted);
            CloseHandle(restricted);
            assert_ne!(ok, 0);
            struct Revert;
            impl Drop for Revert {
                fn drop(&mut self) {
                    unsafe {
                        RevertToSelf();
                    }
                }
            }
            let revert = Revert;
            let result = (|| {
                let vault = Vault::open(&dir)?;
                let mut state = vault.load()?;
                state.native_tun = Some(crate::state::TunPreferences {
                    quad9: true,
                    hybrid: false,
                    auto_recover: true,
                });
                vault.save(&state)?;
                Ok::<_, Error>(vault.load()?.native_tun.unwrap().quad9)
            })();
            drop(revert);
            assert_eq!(result, Ok(true));
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

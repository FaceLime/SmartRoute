//! Explicit same-user elevation and user-private directory creation. No ACL
//! broadening, inheritance removal on existing directories or automatic UAC.
use crate::{Error, Result};
use std::path::Path;
#[cfg(windows)]
mod native {
    use super::*;
    use std::{
        mem::{size_of, zeroed},
        os::windows::ffi::OsStrExt,
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1,
            },
            GetTokenInformation, TokenElevation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
            TOKEN_QUERY, TOKEN_USER,
        },
        Storage::FileSystem::CreateDirectoryW,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
        UI::Shell::ShellExecuteW,
    };
    struct H(HANDLE);
    impl Drop for H {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    struct Mem(*mut std::ffi::c_void);
    impl Drop for Mem {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    fn token() -> Result<H> {
        unsafe {
            let mut h = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) == 0 || h.is_null() {
                return Err(Error::Access);
            }
            Ok(H(h))
        }
    }
    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }
    fn ws(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }
    pub fn sid() -> Result<String> {
        let t = token()?;
        unsafe {
            let mut n = 0;
            if GetTokenInformation(t.0, TokenUser, ptr::null_mut(), 0, &mut n) != 0
                || n == 0
                || n > 65536
            {
                return Err(Error::Access);
            }
            let mut b = vec![0usize; (n as usize).div_ceil(size_of::<usize>())];
            if GetTokenInformation(t.0, TokenUser, b.as_mut_ptr().cast(), n, &mut n) == 0 {
                return Err(Error::Access);
            }
            let user = &*b.as_ptr().cast::<TOKEN_USER>();
            let mut out = ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut out) == 0 || out.is_null() {
                return Err(Error::Access);
            }
            let _mem = Mem(out.cast());
            let mut len = 0;
            while len < 256 && *out.add(len) != 0 {
                len += 1
            }
            if len == 256 {
                return Err(Error::Invalid);
            }
            let s = String::from_utf16(std::slice::from_raw_parts(out, len))
                .map_err(|_| Error::Invalid)?;
            if !s.starts_with("S-1-")
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
            {
                return Err(Error::Invalid);
            }
            Ok(s)
        }
    }
    pub fn elevated() -> Result<bool> {
        let t = token()?;
        unsafe {
            let mut e: TOKEN_ELEVATION = zeroed();
            let mut n = 0;
            if GetTokenInformation(
                t.0,
                TokenElevation,
                (&mut e as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut n,
            ) == 0
            {
                return Err(Error::Access);
            }
            Ok(e.TokenIsElevated != 0)
        }
    }
    /// Applies exact TokenUser and SYSTEM ACEs only to a newly created directory.
    /// Same SID is valid under the linked standard/elevated UAC tokens. Existing
    /// directories and their ACLs are never changed by this function.
    pub fn create_private(path: &Path) -> Result<bool> {
        let sid = sid()?;
        let sddl = ws(&format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"));
        unsafe {
            let mut sd = ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            ) == 0
                || sd.is_null()
            {
                return Err(Error::Access);
            }
            let _mem = Mem(sd.cast());
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.cast(),
                bInheritHandle: 0,
            };
            if CreateDirectoryW(wide(path.as_os_str()).as_ptr(), &sa) != 0 {
                return Ok(true);
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                return Ok(false);
            }
            Err(Error::Access)
        }
    }
    pub fn request_impl(connect: bool) -> Result<()> {
        if elevated()? {
            return Err(Error::Conflict);
        }
        let exe = std::env::current_exe().map_err(|_| Error::Access)?;
        let parent = exe.parent().ok_or(Error::Invalid)?;
        let _guard = crate::safe_fs::DirectoryLock::open(parent)?;
        let _file = crate::safe_fs::lock_file(&exe)?;
        let sid = sid()?;
        let args = ws(&format!(
            "--elevated-user {sid}{}",
            if connect { " --connect-tun" } else { "" }
        ));
        let result = unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                ws("runas").as_ptr(),
                wide(exe.as_os_str()).as_ptr(),
                args.as_ptr(),
                wide(parent.as_os_str()).as_ptr(),
                1,
            )
        };
        if result as usize <= 32 {
            return Err(Error::Access);
        }
        Ok(())
    }
}
#[cfg(windows)]
pub use native::{create_private, elevated, sid};
#[cfg(windows)]
pub fn request() -> Result<()> {
    native::request_impl(false)
}
#[cfg(windows)]
pub fn request_for_tun() -> Result<()> {
    native::request_impl(true)
}
#[cfg(not(windows))]
pub fn request_for_tun() -> Result<()> {
    Err(Error::Platform)
}
#[cfg(not(windows))]
pub fn sid() -> Result<String> {
    Err(Error::Platform)
}
#[cfg(not(windows))]
pub fn elevated() -> Result<bool> {
    Err(Error::Platform)
}
#[cfg(not(windows))]
pub fn request() -> Result<()> {
    Err(Error::Platform)
}
#[cfg(not(windows))]
pub fn create_private(path: &Path) -> Result<bool> {
    use std::os::unix::fs::DirBuilderExt;
    let mut b = std::fs::DirBuilder::new();
    b.mode(0o700);
    match b.create(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(_) => Err(Error::Access),
    }
}
pub fn verify_elevated_user(expected: &str) -> Result<()> {
    if !elevated()? || sid()? != expected {
        return Err(Error::Insecure);
    }
    Ok(())
}
#[cfg(windows)]
#[test]
fn private_directory_owner_sid() {
    let path = std::env::temp_dir().join(format!("sr-private-{}", uuid::Uuid::new_v4().simple()));
    assert!(create_private(&path).unwrap());
    assert!(!create_private(&path).unwrap());
    std::fs::write(path.join("one"), b"x").unwrap();
    assert_eq!(std::fs::read(path.join("one")).unwrap(), b"x");
    assert!(sid().unwrap().starts_with("S-1-"));
    std::fs::remove_dir_all(path).unwrap();
}

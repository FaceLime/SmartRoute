use super::*;
use std::{
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, HANDLE},
    Storage::FileSystem::{GetDriveTypeW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION},
    System::Registry::*,
};
struct Reg(HKEY);
impl Drop for Reg {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}
fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn open(root: HKEY, key: &str, flags: u32) -> std::result::Result<Option<Reg>, ()> {
    unsafe {
        let mut r = ptr::null_mut();
        match RegOpenKeyExW(root, w(key).as_ptr(), 0, KEY_READ | flags, &mut r) {
            0 if !r.is_null() => Ok(Some(Reg(r))),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            _ => Err(()),
        }
    }
}
fn value(key: &Reg, name: &str) -> Option<(u32, Vec<u8>)> {
    unsafe {
        let (mut kind, mut len) = (0u32, 0u32);
        let name = w(name);
        if RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            ptr::null_mut(),
            &mut len,
        ) != 0
            || len > 8192
        {
            return None;
        }
        let mut b = vec![0; len as usize];
        if RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            b.as_mut_ptr(),
            &mut len,
        ) != 0
            || len as usize > b.len()
        {
            return None;
        }
        b.truncate(len as usize);
        Some((kind, b))
    }
}
fn text(key: &Reg, name: &str) -> Option<String> {
    let (kind, b) = value(key, name)?;
    if !matches!(kind, REG_SZ | REG_EXPAND_SZ) || b.len() % 2 != 0 {
        return None;
    }
    let data = b
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect::<Vec<_>>();
    let end = data.iter().position(|v| *v == 0).unwrap_or(data.len());
    if data[end..].iter().any(|v| *v != 0) {
        return None;
    }
    String::from_utf16(&data[..end]).ok()
}
pub(super) fn local_regular(path: &str) -> bool {
    let drive: Vec<u16> = path[..3].encode_utf16().chain([0]).collect();
    if unsafe { GetDriveTypeW(drive.as_ptr()) } != 3 {
        return false;
    }
    let p = Path::new(path);
    let Some(parent) = p.parent() else {
        return false;
    };
    let Ok(_guard) = crate::safe_fs::DirectoryLock::open(parent) else {
        return false;
    };
    let Ok(file) = crate::safe_fs::lock_file(p) else {
        return false;
    };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    unsafe {
        GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) != 0
            && info.nNumberOfLinks == 1
    }
}
pub fn scan() -> Inventory {
    let start = Instant::now();
    let mut complete = true;
    let mut records = vec![];
    let mut opened = 0;
    let mut total = 0;
    for (hive, root) in [("HKCU", HKEY_CURRENT_USER), ("HKLM", HKEY_LOCAL_MACHINE)] {
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            for (source, branch) in [
                (
                    "uninstall",
                    r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                ),
                (
                    "app_path",
                    r"Software\Microsoft\Windows\CurrentVersion\App Paths",
                ),
            ] {
                if start.elapsed() > Duration::from_secs(5) || total >= 4096 {
                    complete = false;
                    break;
                }
                let key = match open(root, branch, view) {
                    Ok(Some(k)) => k,
                    Ok(None) => continue,
                    Err(()) => {
                        complete = false;
                        continue;
                    }
                };
                opened += 1;
                for index in 0..4096 {
                    if start.elapsed() > Duration::from_secs(5) || total >= 4096 {
                        complete = false;
                        break;
                    }
                    let mut buf = [0u16; 513];
                    let mut len = buf.len() as u32;
                    let code = unsafe {
                        RegEnumKeyExW(
                            key.0,
                            index,
                            buf.as_mut_ptr(),
                            &mut len,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                        )
                    };
                    if code == ERROR_NO_MORE_ITEMS {
                        break;
                    }
                    if code != 0 || len as usize > 512 {
                        complete = false;
                        continue;
                    }
                    total += 1;
                    let Ok(name) = String::from_utf16(&buf[..len as usize]) else {
                        continue;
                    };
                    if name.is_empty()
                        || name.contains('\\')
                        || name.chars().any(|c| c.is_control())
                    {
                        continue;
                    }
                    let sub = match open(key.0, &name, view) {
                        Ok(Some(k)) => k,
                        Ok(None) => continue,
                        Err(()) => {
                            complete = false;
                            continue;
                        }
                    };
                    let hidden = value(&sub, "SystemComponent")
                        .is_some_and(|(k, b)| k == REG_DWORD && b == [1, 0, 0, 0]);
                    records.push(Record {
                        source: source.into(),
                        hive: hive.into(),
                        key: name,
                        name: if source == "uninstall" {
                            text(&sub, "DisplayName").unwrap_or_default()
                        } else {
                            String::new()
                        },
                        executable: text(
                            &sub,
                            if source == "uninstall" {
                                "DisplayIcon"
                            } else {
                                ""
                            },
                        ),
                        hidden,
                    });
                }
            }
        }
    }
    let (apps, valid) = discover(
        records,
        local_regular,
        Instant::now() + Duration::from_secs(6),
    );
    Inventory {
        supported: true,
        complete: complete && valid && opened > 0,
        apps,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_scan_read_only() {
        let s = scan();
        assert!(s.supported);
        assert!(s.apps.len() <= 2048);
        for a in s.apps {
            assert!(valid_id(&a.id));
            if let Some(path) = a.path {
                assert!(canonical(&path).is_some());
            }
        }
    }
}

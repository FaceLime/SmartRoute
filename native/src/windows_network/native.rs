//! Windows IP Helper and registry read-only snapshot, no PowerShell or netsh.
use super::*;
use std::{
    mem::{size_of, zeroed},
    net::{Ipv4Addr, Ipv6Addr},
    ptr::{self, addr_of},
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{
            CloseHandle, GetLastError, GlobalFree, ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND,
            ERROR_NO_DATA, ERROR_NO_MORE_FILES, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
        },
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::{
            WinHttp::{
                WinHttpGetDefaultProxyConfiguration, WINHTTP_ACCESS_TYPE_NO_PROXY,
                WINHTTP_PROXY_INFO,
            },
            WinSock::*,
        },
        Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
        System::{
            Diagnostics::ToolHelp::*,
            Registry::*,
            Threading::{
                GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
                PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    },
};
const MAX_ROWS: usize = 65536;
struct Mib<T>(*mut T);
impl<T> Drop for Mib<T> {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) }
    }
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct Reg(HKEY);
impl Drop for Reg {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}
fn nul(s: &[u16]) -> String {
    String::from_utf16_lossy(&s[..s.iter().position(|c| *c == 0).unwrap_or(s.len())])
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn guid(g: GUID) -> String {
    let [a, b, c, d, e, f, h, i] = g.data4;
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1, g.data2, g.data3, a, b, c, d, e, f, h, i
    )
}
unsafe fn inet(a: &SOCKADDR_INET) -> Result<IpAddr> {
    unsafe {
        match a.si_family {
            AF_INET => {
                let b = a.Ipv4.sin_addr.S_un.S_un_b;
                Ok(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4).into())
            }
            AF_INET6 => Ok(Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte).into()),
            _ => Err(Error::Invalid),
        }
    }
}
struct Buffer {
    words: Vec<u64>,
}
impl Buffer {
    fn new(bytes: usize) -> Result<Self> {
        if bytes > 8 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        Ok(Self {
            words: vec![0; bytes.div_ceil(8)],
        })
    }
    fn contains<T>(&self, p: *const T) -> bool {
        let base = self.words.as_ptr() as usize;
        let end = base + self.words.len() * 8;
        let addr = p as usize;
        addr >= base && addr.checked_add(size_of::<T>()).is_some_and(|x| x <= end)
    }
    fn row<T: Copy>(&self, p: *const T) -> Result<T> {
        if !self.contains(p) {
            return Err(Error::Invalid);
        }
        Ok(unsafe { p.read_unaligned() })
    }
    fn socket(&self, a: SOCKET_ADDRESS) -> Result<IpAddr> {
        let p = a.lpSockaddr;
        if !self.contains(p) {
            return Err(Error::Invalid);
        }
        let family = unsafe { (*p).sa_family };
        match family {
            AF_INET if a.iSockaddrLength >= size_of::<SOCKADDR_IN>() as i32 => {
                let row = self.row(p.cast::<SOCKADDR_IN>())?;
                let b = unsafe { row.sin_addr.S_un.S_un_b };
                Ok(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4).into())
            }
            AF_INET6 if a.iSockaddrLength >= size_of::<SOCKADDR_IN6>() as i32 => {
                let row = self.row(p.cast::<SOCKADDR_IN6>())?;
                Ok(Ipv6Addr::from(unsafe { row.sin6_addr.u.Byte }).into())
            }
            _ => Err(Error::Invalid),
        }
    }
}
fn interfaces() -> Result<BTreeMap<u64, Adapter>> {
    unsafe {
        let mut p = ptr::null_mut();
        if GetIfTable2(&mut p) != 0 || p.is_null() {
            return Err(Error::Access);
        }
        let p = Mib(p);
        let n = (*p.0).NumEntries as usize;
        if n == 0 || n > MAX_ROWS {
            return Err(Error::Limit);
        }
        let a = addr_of!((*p.0).Table).cast::<MIB_IF_ROW2>();
        let mut map = BTreeMap::new();
        for i in 0..n {
            let row = a.add(i).read();
            let luid = row.InterfaceLuid.Value;
            let adapter = Adapter {
                luid,
                index: row.InterfaceIndex,
                guid: guid(row.InterfaceGuid),
                name: nul(&row.Alias),
                description: nul(&row.Description),
                hardware: row.InterfaceAndOperStatusFlags._bitfield & 1 != 0,
                up: row.OperStatus == IfOperStatusUp,
                loopback: row.Type == IF_TYPE_SOFTWARE_LOOPBACK,
                addresses: vec![],
                dns: vec![],
                families: vec![],
            };
            if map.insert(luid, adapter).is_some() {
                return Err(Error::Conflict);
            }
        }
        Ok(map)
    }
}
fn families(map: &mut BTreeMap<u64, Adapter>) -> Result<()> {
    unsafe {
        let mut p = ptr::null_mut();
        if GetIpInterfaceTable(AF_UNSPEC, &mut p) != 0 || p.is_null() {
            return Err(Error::Access);
        }
        let p = Mib(p);
        let n = (*p.0).NumEntries as usize;
        if n > MAX_ROWS {
            return Err(Error::Limit);
        }
        let a = addr_of!((*p.0).Table).cast::<MIB_IPINTERFACE_ROW>();
        for i in 0..n {
            let r = a.add(i).read();
            let version = match r.Family {
                AF_INET => 4,
                AF_INET6 => 6,
                _ => return Err(Error::Invalid),
            };
            let adapter = map.get_mut(&r.InterfaceLuid.Value).ok_or(Error::Conflict)?;
            if adapter.index != r.InterfaceIndex {
                return Err(Error::Conflict);
            }
            adapter.families.push(Family {
                version,
                connected: r.Connected,
                forwarding: r.ForwardingEnabled,
                weak_send: r.WeakHostSend,
                weak_receive: r.WeakHostReceive,
            });
        }
        Ok(())
    }
}
fn addresses(map: &mut BTreeMap<u64, Adapter>) -> Result<()> {
    let mut len = 15_360u32;
    for _ in 0..4 {
        let mut b = Buffer::new(len as usize)?;
        let mut p = b.words.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.into(),
                GAA_FLAG_INCLUDE_ALL_INTERFACES | GAA_FLAG_INCLUDE_PREFIX,
                ptr::null(),
                p,
                &mut len,
            )
        };
        if code == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if code != 0 {
            return Err(if code == ERROR_NO_DATA {
                Error::Missing
            } else {
                Error::Access
            });
        }
        let mut seen = BTreeSet::new();
        while !p.is_null() {
            let r = b.row(p)?;
            let l = unsafe { r.Luid.Value };
            if !seen.insert(l) || seen.len() > 4096 {
                return Err(Error::Conflict);
            }
            if unsafe { r.Anonymous1.Anonymous.Length }
                < size_of::<IP_ADAPTER_ADDRESSES_LH>() as u32
            {
                return Err(Error::Unsupported);
            }
            let adapter = map.get_mut(&l).ok_or(Error::Conflict)?;
            let mut u = r.FirstUnicastAddress;
            let mut pointers = BTreeSet::new();
            while !u.is_null() {
                if !pointers.insert(u as usize) || pointers.len() > 4096 {
                    return Err(Error::Limit);
                }
                let v = b.row(u)?;
                let ip = b.socket(v.Address)?;
                let prefix = v.OnLinkPrefixLength;
                if (ip.is_ipv4() && prefix > 32) || (ip.is_ipv6() && prefix > 128) {
                    return Err(Error::Invalid);
                }
                adapter.addresses.push(Address {
                    ip,
                    prefix,
                    preferred: v.DadState == IpDadStatePreferred,
                });
                u = v.Next;
            }
            let mut d = r.FirstDnsServerAddress;
            let mut pointers = BTreeSet::new();
            while !d.is_null() {
                if !pointers.insert(d as usize) || pointers.len() > 4096 {
                    return Err(Error::Limit);
                }
                let v = b.row(d)?;
                adapter.dns.push(b.socket(v.Address)?);
                d = v.Next;
            }
            p = r.Next;
        }
        return Ok(());
    }
    Err(Error::Conflict)
}
fn routes() -> Result<Vec<Route>> {
    unsafe {
        let mut p = ptr::null_mut();
        if GetIpForwardTable2(AF_UNSPEC, &mut p) != 0 || p.is_null() {
            return Err(Error::Access);
        }
        let p = Mib(p);
        let n = (*p.0).NumEntries as usize;
        if n == 0 || n > MAX_ROWS {
            return Err(Error::Limit);
        }
        let a = addr_of!((*p.0).Table).cast::<MIB_IPFORWARD_ROW2>();
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let r = a.add(i).read();
            let ip = inet(&r.DestinationPrefix.Prefix)?;
            let next_hop = inet(&r.NextHop)?;
            let prefix = IpNet::new(ip, r.DestinationPrefix.PrefixLength)
                .map_err(|_| Error::Invalid)?
                .trunc();
            out.push(Route {
                luid: r.InterfaceLuid.Value,
                prefix,
                next_hop,
                metric: r.Metric,
            });
        }
        Ok(out)
    }
}
fn elevated() -> Result<bool> {
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return Err(Error::Access);
        }
        let token = Handle(token);
        let mut e: TOKEN_ELEVATION = zeroed();
        let mut size = 0;
        if GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut e as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        ) == 0
        {
            return Err(Error::Access);
        }
        Ok(e.TokenIsElevated != 0)
    }
}
fn reg_open(root: HKEY, key: &str) -> Result<Option<Reg>> {
    unsafe {
        let mut out = ptr::null_mut();
        let code = RegOpenKeyExW(root, wide(key).as_ptr(), 0, KEY_READ, &mut out);
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if code != 0 || out.is_null() {
            return Err(Error::Access);
        }
        Ok(Some(Reg(out)))
    }
}
fn reg_value(key: &Reg, name: &str) -> Result<Option<(u32, Vec<u8>)>> {
    unsafe {
        let mut kind = 0;
        let mut len = 0;
        let name = wide(name);
        let code = RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            ptr::null_mut(),
            &mut len,
        );
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if code != 0 || len > 65536 {
            return Err(Error::Access);
        }
        let mut data = vec![0; len as usize];
        let code = RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            data.as_mut_ptr(),
            &mut len,
        );
        if code != 0 || len as usize > data.len() {
            return Err(Error::Access);
        }
        data.truncate(len as usize);
        Ok(Some((kind, data)))
    }
}
fn proxy() -> Result<bool> {
    let mut proxy = std::env::vars_os().any(|(k, v)| {
        matches!(
            k.to_string_lossy().to_ascii_lowercase().as_str(),
            "http_proxy" | "https_proxy" | "all_proxy"
        ) && !v.is_empty()
    });
    unsafe {
        let mut p: WINHTTP_PROXY_INFO = zeroed();
        if WinHttpGetDefaultProxyConfiguration(&mut p) == 0 {
            return Err(Error::Access);
        }
        proxy |= p.dwAccessType != WINHTTP_ACCESS_TYPE_NO_PROXY || !p.lpszProxy.is_null();
        for h in [p.lpszProxy, p.lpszProxyBypass] {
            if !h.is_null() {
                GlobalFree(h.cast());
            }
        }
    }
    let base = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        if let Some(key) = reg_open(root, base)? {
            if let Some((kind, v)) = reg_value(&key, "ProxyEnable")? {
                if kind != REG_DWORD || v.len() != 4 {
                    return Err(Error::Invalid);
                }
                proxy |= u32::from_le_bytes(v.try_into().unwrap()) != 0;
            }
            if let Some((kind, v)) = reg_value(&key, "AutoConfigURL")? {
                if !matches!(kind, REG_SZ | REG_EXPAND_SZ) || v.len() % 2 != 0 {
                    return Err(Error::Invalid);
                }
                proxy |= v.chunks_exact(2).any(|s| s != [0, 0]);
            }
        }
        if let Some(key) = reg_open(root, &format!(r"{base}\Connections"))? {
            for name in ["DefaultConnectionSettings", "SavedLegacySettings"] {
                if let Some((kind, v)) = reg_value(&key, name)? {
                    if kind != REG_BINARY || v.len() < 12 {
                        return Err(Error::Invalid);
                    }
                    proxy |= u32::from_le_bytes(v[8..12].try_into().unwrap()) & 6 != 0;
                }
            }
        }
    }
    Ok(proxy)
}
fn started(pid: u32) -> Option<u64> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let h = Handle(h);
        let (mut creation, mut exit, mut kernel, mut user): (
            FILETIME,
            FILETIME,
            FILETIME,
            FILETIME,
        ) = (zeroed(), zeroed(), zeroed(), zeroed());
        if GetProcessTimes(h.0, &mut creation, &mut exit, &mut kernel, &mut user) == 0 {
            return None;
        }
        Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
    }
}
fn processes(owned: &[u32]) -> Result<Vec<Process>> {
    static VPN: OnceLock<regex::Regex> = OnceLock::new();
    let regex=VPN.get_or_init(||regex::Regex::new(r"(?i)^(happ|clash.*|mihomo.*|xray.*|v2ray.*|sing-box.*|openvpn.*|wireguard.*|tailscale.*|zerotier.*|forticlient.*|globalprotect.*|vpnui|vpnagent|outline.*|nekoray.*|hiddify.*)$").unwrap());
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Err(Error::Access);
        }
        let snap = Handle(snap);
        let mut row: PROCESSENTRY32W = zeroed();
        row.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap.0, &mut row) == 0 {
            return Err(Error::Access);
        }
        let mut out = vec![];
        for _ in 0..MAX_ROWS {
            let name = nul(&row.szExeFile);
            let name = name
                .strip_suffix(".exe")
                .or_else(|| name.strip_suffix(".EXE"))
                .unwrap_or(&name);
            let pid = row.th32ProcessID;
            if pid > 0 && !owned.contains(&pid) && regex.is_match(name) {
                out.push(Process {
                    pid,
                    name: name.into(),
                    started: started(pid),
                });
            }
            if Process32NextW(snap.0, &mut row) == 0 {
                return if GetLastError() == ERROR_NO_MORE_FILES {
                    Ok(out)
                } else {
                    Err(Error::Access)
                };
            }
        }
        Err(Error::Limit)
    }
}
fn read_snapshot_once(owned: &[u32]) -> Result<Snapshot> {
    let mut map = interfaces()?;
    families(&mut map)?;
    addresses(&mut map)?;
    let routes = routes()?;
    let mut adapters: Vec<_> = map.into_values().collect();
    adapters.sort_by_key(|a| a.luid);
    for a in &mut adapters {
        a.addresses.sort_by_key(|v| (v.ip, v.prefix));
        a.dns.sort();
        a.families.sort_by_key(|f| f.version);
    }
    let mut routes = routes;
    routes.sort_by_key(|r| (r.luid, r.prefix, r.next_hop, r.metric));
    let mut processes = processes(owned)?;
    processes.sort_by_key(|p| p.pid);
    Ok(Snapshot {
        admin: elevated()?,
        proxy: proxy()?,
        adapters,
        routes,
        processes,
    })
}
// Windows API tables are read separately. A device arriving during the
// enumeration can temporarily produce mismatched LUID/index rows even when
// the eventual topology is harmless. Retry only the read-only inconsistent
// sample; a consistent snapshot with a real conflict is assessed immediately.
pub fn read_snapshot(owned: &[u32]) -> Result<Snapshot> {
    for attempt in 0..3 {
        match read_snapshot_once(owned) {
            Err(Error::Conflict) if attempt < 2 => std::thread::sleep(std::time::Duration::from_millis(50)),
            result => return result,
        }
    }
    unreachable!()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn read_only_real_windows_snapshot() {
        let s = read_snapshot(&[std::process::id()]).expect("read-only IP helper snapshot");
        assert!(!s.adapters.is_empty());
        assert!(!s.routes.is_empty());
        let r = assess(&s);
        let report = r.report();
        assert!(report["network"].is_boolean());
    }
}

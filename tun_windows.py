"""Read-only Windows preflight and observation for the explicitly enabled core TUN.

No command in this module modifies adapters, routes, DNS, registry or firewall.
Raw snapshots never leave process memory or enter diagnostics.
"""
from __future__ import annotations
import ctypes
import ipaddress
import json
import os
import re
from pathlib import Path
import subprocess
import time
import urllib.request
import uuid
from collections import Counter

from routing import UserError

VPN_RE=r"^(happ|clash.*|mihomo.*|xray.*|v2ray.*|sing-box.*|openvpn.*|wireguard.*|tailscale.*|zerotier.*|forticlient.*|globalprotect.*|vpnui|vpnagent|outline.*|nekoray.*|hiddify.*)$"
PS=r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new()
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$admin=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$a=@(Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceIndex,Status,HardwareInterface,InterfaceDescription,@{Name="InterfaceGuid";Expression={[string]$_.InterfaceGuid}})
$r=@(Get-NetRoute -PolicyStore ActiveStore | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric)
$d=@(Get-DnsClientServerAddress | Select-Object InterfaceIndex,AddressFamily,ServerAddresses)
$interfaces=@(Get-NetIPInterface | Select-Object InterfaceIndex,InterfaceAlias,@{Name="AddressFamily";Expression={$_.AddressFamily.ToString()}},@{Name="WeakHostSend";Expression={$_.WeakHostSend.ToString()}},@{Name="Forwarding";Expression={$_.Forwarding.ToString()}},@{Name="ConnectionState";Expression={$_.ConnectionState.ToString()}})
$addresses=@(Get-NetIPAddress | Select-Object InterfaceIndex,IPAddress,PrefixLength,@{Name="AddressState";Expression={$_.AddressState.ToString()}})
$f=@($interfaces | Where-Object {$_.Forwarding -eq 'Enabled' -and $_.ConnectionState -eq 'Connected'}).Count -gt 0
$boot=([DateTimeOffset](Get-CimInstance Win32_OperatingSystem).LastBootUpTime).ToUnixTimeSeconds()
$proxy=$false
foreach($path in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings','HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings')){
 if(Test-Path $path){
  $p=Get-ItemProperty $path
  if($p.ProxyEnable -eq 1 -or $p.AutoConfigURL){$proxy=$true}
  $cpath=Join-Path $path 'Connections'
  if(Test-Path $cpath){
   $connections=Get-ItemProperty $cpath
   foreach($key in @('DefaultConnectionSettings','SavedLegacySettings')){
    $bytes=$connections.$key
    if($bytes -and $bytes.Length -ge 12){
     $flags=[BitConverter]::ToUInt32($bytes,8)
     if(($flags -band 6) -ne 0){$proxy=$true}
    }
   }
  }
 }
}
$session=(Get-Process -Id $PID).SessionId
$ownerSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$processes=@(Get-Process | Where-Object { $_.Id -notin @(__OWN_PID__) -and $_.ProcessName -match '__VPN_RE__' } | ForEach-Object {
 $started=''; $canClose=$false
 try {
  $started=$_.StartTime.ToUniversalTime().Ticks.ToString()
  $target=Get-CimInstance Win32_Process -Filter ("ProcessId="+$_.Id)
  $sid=(Invoke-CimMethod -InputObject $target -MethodName GetOwnerSid).Sid
  $canClose=($sid -eq $ownerSid -and $_.SessionId -eq $session -and $_.SessionId -ne 0 -and $_.MainWindowHandle -ne 0)
 } catch {}
 @{name=$_.ProcessName;pid=$_.Id;started=$started;can_close=$canClose}
})
$v=$processes.Count -gt 0
@{admin=$admin; proxy=$proxy; vpn=$v; forwarding=$f; boot=$boot; adapters=$a; routes=$r; dns=$d; processes=$processes; interfaces=$interfaces; addresses=$addresses} | ConvertTo-Json -Compress -Depth 6
"""

def _winhttp_proxy():
    # WINHTTP_ACCESS_TYPE_NO_PROXY=1; do not infer from localized netsh text.
    class ProxyInfo(ctypes.Structure):
        _fields_=[("access",ctypes.c_ulong),("proxy",ctypes.c_void_p),("bypass",ctypes.c_void_p)]
    info=ProxyInfo()
    fn=ctypes.windll.winhttp.WinHttpGetDefaultProxyConfiguration
    fn.argtypes=[ctypes.POINTER(ProxyInfo)];fn.restype=ctypes.c_int
    if not fn(ctypes.byref(info)):raise OSError("WinHTTP proxy unavailable")
    try:return info.access!=1 or bool(info.proxy)
    finally:
        free=ctypes.windll.kernel32.GlobalFree;free.argtypes=[ctypes.c_void_p];free.restype=ctypes.c_void_p
        for p in (info.proxy,info.bypass):
            if p:free(p)

def read_snapshot(owned_pid=0):
    if os.name!="nt":raise UserError("TUN доступен только на Windows.")
    try:
        # Absolute Windows binary path: do not run a PowerShell found in user PATH.
        exe=Path(os.environ["SystemRoot"])/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
        result=subprocess.run([str(exe),"-NoProfile","-NonInteractive","-Command",PS.replace("__VPN_RE__",VPN_RE).replace("__OWN_PID__",",".join(str(int(pid or 0)) for pid in (owned_pid if isinstance(owned_pid,(list,tuple)) else [owned_pid])))],capture_output=True,timeout=12,creationflags=0x08000000)
        if result.returncode or len(result.stdout)>2_000_000:raise ValueError()
        doc=json.loads(result.stdout.decode("utf-8-sig"))
        if any(type(doc.get(k)) is not bool for k in ("admin","proxy","vpn","forwarding")) or type(doc.get("boot")) is not int or any(not isinstance(doc.get(k),list) for k in ("adapters","routes","dns","processes","interfaces","addresses")):raise ValueError()
        if not doc["adapters"] or not doc["routes"]:raise ValueError()
        # Explicit environment proxy and WinHTTP settings are conflicts too.
        doc["proxy"]=doc["proxy"] or _winhttp_proxy() or any(k.lower() in ("http_proxy","https_proxy","all_proxy") and bool(v) for k,v in os.environ.items())
        return doc
    except Exception:raise UserError("Не удалось надёжно проверить сетевое состояние Windows.") from None

def _adapter_row(a):
    return {"kind":"adapter","alias":str(a["Name"])[:200],"index":int(a["InterfaceIndex"]),"status":str(a["Status"])[:30],"description":str(a.get("InterfaceDescription",""))[:200],"guid":str(a.get("InterfaceGuid",""))[:80]}
def _private_or_local(prefix):
    # A host-only virtual adapter may expose private/link-local/multicast
    # subnets, but never trust a public/split/default route as soft.
    network=ipaddress.ip_network(prefix,strict=False)
    local=("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","127.0.0.0/8","224.0.0.0/4","255.255.255.255/32","fc00::/7","fe80::/10","ff00::/8","::1/128")
    return any(network.version==n.version and network.subnet_of(n) for n in map(ipaddress.ip_network,local))
def _disabled(value):return value=="Disabled" or type(value) is int and value==0
_VBOX_DESCRIPTION=re.compile(r"VirtualBox Host-Only (?:Ethernet|Network) Adapter(?: #\d+)?",re.I)
_HYPERV_DESCRIPTION=re.compile(r"Hyper-V Virtual Ethernet Adapter(?: #\d+)?",re.I)
_HYPERV_ALIAS=re.compile(r"vEthernet \(.+\)",re.I)
_LEGACY_DNS={ipaddress.ip_address(f"fec0:0:0:ffff::{n}") for n in (1,2,3)}
_CAPTURE_NETWORKS=tuple(map(ipaddress.ip_network,("198.18.0.0/30","fdfe:dcba:9876::/126")))
_CAPTURE_DNS={ipaddress.ip_address("198.18.0.2"),ipaddress.ip_address("fdfe:dcba:9876::2")}
def _capture_overlap(network):return any(network.version==n.version and network.overlaps(n) for n in _CAPTURE_NETWORKS)
def _capture_dns_present(rows):return any(ipaddress.ip_address(str(value).split("%",1)[0]) in _CAPTURE_DNS for row in rows for value in (row["ServerAddresses"] or []))
def _virtual_type(a):
    description=str(a.get("InterfaceDescription",""))
    if _VBOX_DESCRIPTION.fullmatch(description):return "vbox"
    if _HYPERV_DESCRIPTION.fullmatch(description) and _HYPERV_ALIAS.fullmatch(str(a.get("Name",""))):return "hyperv"
    return None

def _host_only_evidence(snap,a):
    """Prove local-only topology regardless of driver name; Hyper-V on-link DNS requires explicit review.

    The name/driver alone is NEVER an exemption. In particular a Hyper-V
    external switch can carry a default route and is not local-only.
    """
    try:
        kind=_virtual_type(a) or "local_candidate"
        if a["HardwareInterface"] is not False:return False,"identity"
        i=_index(a["InterfaceIndex"])
        guid=_normalized_guid(a["InterfaceGuid"])
        # Exact identity must be unique; a duplicate active interface index or
        # GUID is not evidence that these route rows belong to one adapter.
        if sum(int(r["InterfaceIndex"])==i for r in snap["adapters"])!=1 or sum(str(r.get("InterfaceGuid","")).strip("{}").lower()==guid for r in snap["adapters"])!=1:return False,"identity"
        rows=[r for r in snap["interfaces"] if int(r["InterfaceIndex"])==i]
        routes=[r for r in snap["routes"] if int(r["InterfaceIndex"])==i]
        addr_rows=[r for r in snap["addresses"] if int(r["InterfaceIndex"])==i]
        dns=[r for r in snap["dns"] if int(r["InterfaceIndex"])==i and r["ServerAddresses"]]
        families={str(r["AddressFamily"]) for r in rows}
        if any(not _disabled(r["Forwarding"]) for r in rows):return False,"forwarding"
        by_family={"IPv4":4,"2":4,"IPv6":6,"23":6}
        if kind=="local_candidate" and not routes and not addr_rows and not dns:
            # An adapter with no IP participation cannot yet change the host's
            # routes or DNS. Accept only complete absence of IP evidence, or
            # matching explicitly non-forwarding/non-weak-host IP rows. A
            # subsequent real route/DNS change is still checked.
            if len({by_family.get(str(r["AddressFamily"])) for r in rows})!=len(rows) or any(
                str(r["AddressFamily"]) not in by_family or r["InterfaceAlias"]!=a["Name"]
                or not _disabled(r["WeakHostSend"]) for r in rows):return False,"unknown"
            return True,"host_only"
        if not rows or not families.intersection({"IPv4","2"}):return False,"forwarding"
        if not routes or any(not _private_or_local(r["DestinationPrefix"]) or str(r["NextHop"]) not in ("0.0.0.0","::") for r in routes):return False,"route"
        addr=[ipaddress.ip_address(r["IPAddress"]) for r in addr_rows]
        if not addr or any(not _private_or_local(f"{ip}/{ip.max_prefixlen}") for ip in addr):return False,"address"
        networks=[ipaddress.ip_network(r["DestinationPrefix"],strict=False) for r in routes]
        if any(_capture_overlap(n) for n in networks) or any(_capture_overlap(ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}")) for ip in addr):return False,"route"
        if any(ipaddress.ip_address(r["NextHop"]).version!=n.version for r,n in zip(routes,networks)):return False,"route"
        connected=[]
        if kind in ("hyperv","local_candidate"):
            # Use explicit interface-family state and connected address
            # prefixes, not just "private IP". An arbitrary broad private
            # route or a remote DNS gateway is not a local VM subnet.
            by_family={"IPv4":4,"2":4,"IPv6":6,"23":6}
            if len({by_family.get(str(r["AddressFamily"])) for r in rows})!=len(rows) or any(
                str(r["AddressFamily"]) not in by_family or r["InterfaceAlias"]!=a["Name"]
                or not _disabled(r["WeakHostSend"]) for r in rows):return False,"unknown"
            connected=[ipaddress.ip_network(f'{r["IPAddress"]}/{r["PrefixLength"]}',strict=False)
                       for r in addr_rows if r.get("AddressState") in ("Preferred",4)]
            if not any(n.version==4 for n in connected):return False,"address"
            if any(not _private_or_local(str(n)) for n in connected):return False,"address"
            link_local=[ipaddress.ip_network(p) for p in ("169.254.0.0/16","224.0.0.0/4","255.255.255.255/32","fe80::/10","ff00::/8")]
            for n in networks:
                if not any(n.version==p.version and n.subnet_of(p) for p in connected+link_local):return False,"route"
            for ip in addr:
                if not any(by_family[str(r["AddressFamily"])]==ip.version and r.get("ConnectionState")=="Connected" for r in rows):return False,"unknown"
        local_dns=False
        for row in dns:
            # Microsoft documents these three legacy well-known IPv6 DNS
            # defaults. Ignore only the exact trio with no covering route.
            addresses={ipaddress.ip_address(str(v).split("%",1)[0]) for v in row["ServerAddresses"]}
            if str(row["AddressFamily"]) in ("IPv6","23") and addresses==_LEGACY_DNS and not any(ip.version==n.version and ip in n for ip in addresses for n in networks):continue
            if kind!="hyperv":return False,"dns"
            family={"IPv4":4,"2":4,"IPv6":6,"23":6}.get(str(row["AddressFamily"]))
            if not any(by_family[str(r["AddressFamily"])]==family and r.get("ConnectionState")=="Connected" for r in rows):return False,"dns"
            if not addresses or any(
                ip in _CAPTURE_DNS or ip.version!=family or ip.is_unspecified or ip.is_multicast or ip.is_loopback
                or not any(ip.version==n.version and ip in n for n in connected)
                or not any(ip.version==n.version and ip in n for n in networks)
                for ip in addresses):return False,"dns"
            # DNS may answer outside the VM even on a private subnet. The
            # existing per-session warning must be accepted, never silently
            # assume this DNS is captured or encrypted by SmartRoute.
            local_dns=True
        return True,"local_dns" if local_dns else "host_only"
    except (KeyError,ValueError,TypeError,AttributeError):return False,"unknown"

def ignored_adapters(snap):
    try:return [_adapter_row(a) for a in snap["adapters"] if a["Status"]=="Up" and _host_only_evidence(snap,a)==(True,"host_only")]
    except (KeyError,ValueError,TypeError):return []

def _verified_local_indices(snap):
    return {_index(a["InterfaceIndex"]) for a in snap["adapters"] if a["Status"]=="Up" and _host_only_evidence(snap,a)[0]}

def conflict_details(snap):
    """Fixed hard categories + local-only soft evidence. Unknown fails closed."""
    hard=[];soft=[];physical_alias=None;physical_index=None
    checks={"admin":False,"network":False,"proxy_clear":False,"conflicts_clear":False}
    reasons=[]
    try:
        checks["admin"]=snap["admin"] is True;checks["proxy_clear"]=snap["proxy"] is False
        active=[a for a in snap["adapters"] if a["Status"]=="Up"]
        physical={int(a["InterfaceIndex"]):a for a in active if a["HardwareInterface"] is True and _virtual_type(a) is None}
        defaults=[r for r in snap["routes"] if r["DestinationPrefix"] in ("0.0.0.0/0","::/0")]
        ipv4={int(r["InterfaceIndex"]) for r in defaults if r["DestinationPrefix"]=="0.0.0.0/0"}
        all_defaults={int(r["InterfaceIndex"]) for r in defaults}
        checks["network"]=len(ipv4)==1 and all_defaults==ipv4 and ipv4<=set(physical)
        if checks["network"]:
            physical_index=next(iter(ipv4));physical_alias=physical[physical_index]["Name"]
        else:hard.append({"kind":"default_route"})
        if not checks["admin"]:hard.append({"kind":"admin"})
        if not checks["proxy_clear"]:hard.append({"kind":"system_proxy"})
        if snap.get("forwarding") is not False:hard.append({"kind":"forwarding"})
        split={int(r["InterfaceIndex"]) for r in snap["routes"] if r["DestinationPrefix"] in ("0.0.0.0/1","128.0.0.0/1","::/1","8000::/1")}
        for i in sorted(split):hard.append({"kind":"split_route","index":i})
        for a in active:
            if a["HardwareInterface"] is True and _virtual_type(a) is None:continue
            i=int(a["InterfaceIndex"])
            routes=[r for r in snap["routes"] if int(r["InterfaceIndex"])==i]
            dns=any(int(r["InterfaceIndex"])==i and r["ServerAddresses"] for r in snap["dns"])
            benign,why=_host_only_evidence(snap,a)
            if benign:
                if why=="local_dns":soft.append({**_adapter_row(a),"reason":"local_dns"})
                continue
            # No public route, split, or DNS server allowed on a nonphysical
            # active adapter; those indicate actual interference.
            if i in all_defaults or i in split or dns or any(not _private_or_local(r["DestinationPrefix"]) for r in routes):
                cause="default_route" if i in all_defaults else "split_route" if i in split else "public_route" if any(not _private_or_local(r["DestinationPrefix"]) for r in routes) else why if _virtual_type(a) and why in ("identity","forwarding","unknown","route","address") else "dns"
                hard.append({**_adapter_row(a),"kind":"adapter_route","reason":cause})
            elif _virtual_type(a) and why in ("identity","forwarding","unknown","route","address"):
                hard.append({**_adapter_row(a),"kind":"adapter_route","reason":why})
            elif routes or not str(a.get("InterfaceDescription","")).casefold().startswith("wan miniport"):
                row=_adapter_row(a)
                if not re.fullmatch(r"\{?[0-9a-fA-F-]{36}\}?",row["guid"]):hard.append({**row,"kind":"adapter_unknown"})
                else:soft.append(row)
        # Existing fixture snapshots from 0.2.1 omit processes. A true VPN
        # without evidence must not be overridable.
        processes=snap.get("processes")
        if processes is None:
            if snap.get("vpn"):hard.append({"kind":"unknown_process"})
        else:
            if not isinstance(processes,list) or bool(processes)!=(snap.get("vpn") is True):raise ValueError()
            for p in processes:
                name=p["name"];pid=p["pid"];started=p["started"]
                if not isinstance(name,str) or not re.fullmatch(VPN_RE,name,re.I) or type(pid) is not int or pid<=0 or not isinstance(started,str):raise ValueError()
                if started=="" and p.get("can_close") is False:
                    # Get-Process enumerated this exact matched name/PID, but
                    # elevated/foreign process metadata can be access-limited.
                    # This is not a verified close target and never excuses
                    # actual routing, proxy, DNS or forwarding conflicts.
                    soft.append({"kind":"process","name":name[:100],"pid":pid,"started":"","can_close":False,"reason":"identity_unavailable"})
                elif not re.fullmatch(r"[0-9]{1,20}",started):
                    hard.append({"kind":"process_unknown","name":name[:100],"pid":pid})
                else:soft.append({"kind":"process","name":name[:100],"pid":pid,"started":started,"can_close":p["can_close"] is True})
        checks["conflicts_clear"]=not hard and not soft
    except (KeyError,ValueError,TypeError):
        hard.append({"kind":"unknown"});reasons.append("Сетевое состояние Windows не удалось подтвердить.")
    if not checks["admin"]:reasons.append("Запустите SmartRoute от имени администратора.")
    if not checks["proxy_clear"]:reasons.append("Обнаружен системный прокси или PAC. Отключите его самостоятельно перед TUN.")
    if not checks["network"]:reasons.append("Не подтверждён единственный физический маршрут по умолчанию.")
    if any(x["kind"] not in ("admin","system_proxy","default_route") for x in hard):reasons.append("Обнаружен конфликт маршрутов, DNS или пересылки пакетов; устраните его вручную.")
    if soft:reasons.append("Обнаружены запущенные VPN-клиенты или виртуальные интерфейсы без подтверждённого активного маршрута. Закройте их или явно примите предупреждение.")
    return checks,reasons,hard,soft,physical_alias,physical_index

def assess(snap):
    checks,reasons,_,_,_,_=conflict_details(snap)
    return checks,reasons

def soft_identity(soft):
    return tuple(sorted((x["kind"],str(x.get("pid",x.get("index"))),x.get("name",x.get("alias","")),x.get("started",""),x.get("description",""),x.get("guid",""),x.get("reason","")) for x in soft))

def _ipv6_local_only(snap):
    """Prove absence of any external IPv6 egress from the full host snapshot.

    Local IPv6 discovery, loopback and on-link multicast are not external.
    Unique-local prefixes are accepted only on verified host-only adapters.
    Unrecognized/missing route/address evidence fails closed.
    """
    try:
        if not isinstance(snap["routes"],list) or not isinstance(snap["addresses"],list):return False
        host_only=_verified_local_indices(snap)
        local=[ipaddress.ip_network(n) for n in ("::1/128","::/128","fe80::/10","ff00::/8")]
        ula=ipaddress.ip_network("fc00::/7")
        def permitted(network,index):
            return any(network.subnet_of(n) for n in local) or index in host_only and network.subnet_of(ula)
        for row in snap["routes"]:
            network=ipaddress.ip_network(row["DestinationPrefix"],strict=False)
            if network.version==6 and (ipaddress.ip_address(row["NextHop"])!=ipaddress.IPv6Address("::") or not permitted(network,int(row["InterfaceIndex"]))):return False
        for row in snap["addresses"]:
            ip=ipaddress.ip_address(row["IPAddress"])
            if ip.version==6 and not permitted(ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}",strict=False),int(row["InterfaceIndex"])):return False
        return True
    except (KeyError,ValueError,TypeError):return False

def physical_binding_details(snap):
    """One proven physical egress; IPv4-only requires no external IPv6."""
    checks,_,hard,_,alias,index=conflict_details(snap)
    if hard or not alias:return None,"network_conflict"
    if not isinstance(alias,str) or len(alias)>120 or any(ord(c)<32 or ord(c)==127 for c in alias):return None,"alias"
    try:
        entries=[r for r in snap["interfaces"] if int(r["InterfaceIndex"])==index]
        families={str(r["AddressFamily"]):r for r in entries}
        v4=families.get("IPv4") or families.get("2");v6=families.get("IPv6") or families.get("23")
        if not v4:return None,"ipv4_missing"
        dual=any(r["DestinationPrefix"]=="::/0" and int(r["InterfaceIndex"])==index for r in snap["routes"])
        if not v6 and (dual or not _ipv6_local_only(snap)):return None,"ipv6_missing"
        if not dual and not _ipv6_local_only(snap):return None,"ipv6_egress_unconfirmed"
        rows=[("ipv4",v4)]+([("ipv6",v6)] if v6 else [])
        if any(r["InterfaceAlias"]!=alias for _,r in rows):return None,"alias"
        for label,row in rows:
            if not _disabled(row.get("WeakHostSend")):return None,label+"_weak_host_send"
            if not _disabled(row.get("Forwarding")):return None,label+"_forwarding"
        adapter=next(a for a in snap["adapters"] if int(a["InterfaceIndex"])==index)
        guid=str(adapter["InterfaceGuid"])
        if not re.fullmatch(r"\{?[0-9a-fA-F-]{36}\}?",guid):return None,"adapter_identity"
        addresses=tuple(sorted((str(ipaddress.ip_address(a["IPAddress"])),int(a["PrefixLength"])) for a in snap["addresses"] if int(a["InterfaceIndex"])==index and a.get("AddressState") in ("Preferred",4)))
        if not any(":" not in addr for addr,_ in addresses):return None,"ipv4_address"
        return {"alias":alias,"index":index,"guid":guid,"addresses":addresses,"ipv6":dual},("ready" if dual else "ready_ipv4_only")
    except (KeyError,ValueError,TypeError,StopIteration):return None,"unknown"

def physical_binding(snap):return physical_binding_details(snap)[0]

def close_gui_conflict(pid,name,started,owned_pids=()):
    """Request WM_CLOSE only for a matching, revalidated interactive VPN GUI."""
    if os.name!="nt" or type(pid) is not int or pid<=0 or pid in owned_pids or not isinstance(name,str) or not re.fullmatch(VPN_RE,name,re.I) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",name) or not isinstance(started,str) or not re.fullmatch(r"[0-9]{1,20}",started):
        raise UserError("Некорректный процесс для закрытия.")
    snap=read_snapshot(owned_pids)
    if not any(p.get("pid")==pid and p.get("name")==name and p.get("started")==started and p.get("can_close") is True for p in snap["processes"]):
        raise UserError("Процесс изменился или не имеет доступного окна. Закройте его вручную.")
    # All interpolated values are strictly validated, never arbitrary commands.
    script=f"""$ErrorActionPreference='Stop'
$p=Get-Process -Id {pid}
$target=Get-CimInstance Win32_Process -Filter 'ProcessId={pid}'
$sid=(Invoke-CimMethod -InputObject $target -MethodName GetOwnerSid).Sid
if($sid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value){{exit 4}}
if($p.ProcessName -cne '{name}' -or $p.StartTime.ToUniversalTime().Ticks.ToString() -ne '{started}' -or $p.SessionId -eq 0 -or $p.SessionId -ne (Get-Process -Id $PID).SessionId -or $p.MainWindowHandle -eq 0){{exit 2}}
if(-not $p.CloseMainWindow()){{exit 3}}
"""
    try:
        exe=Path(os.environ["SystemRoot"])/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
        result=subprocess.run([str(exe),"-NoProfile","-NonInteractive","-Command",script],capture_output=True,timeout=8,creationflags=0x08000000)
        if result.returncode:raise ValueError()
    except Exception:raise UserError("Не удалось запросить закрытие окна. Закройте приложение вручную.") from None
    return True

def _route_set(snap):
    return {(int(r["InterfaceIndex"]),str(ipaddress.ip_network(r["DestinationPrefix"],strict=False)),str(r["NextHop"]),int(r["RouteMetric"])) for r in snap["routes"]}
def _dns_set(snap):
    return {(int(r["InterfaceIndex"]),str(r["AddressFamily"]),tuple(r["ServerAddresses"] or [])) for r in snap["dns"]}
def same_network(a,b):
    try:
        return all(a[k]==b[k] for k in ("admin","proxy","vpn","forwarding","boot")) and soft_identity(conflict_details(a)[3])==soft_identity(conflict_details(b)[3]) and _route_set(a)==_route_set(b) and _dns_set(a)==_dns_set(b) and {(x["Name"],x["InterfaceIndex"],x["Status"],x["HardwareInterface"],str(x.get("InterfaceGuid",""))) for x in a["adapters"]}=={(x["Name"],x["InterfaceIndex"],x["Status"],x["HardwareInterface"],str(x.get("InterfaceGuid",""))) for x in b["adapters"]}
    except (KeyError,ValueError,TypeError):return False

_HARD_KINDS={"admin","system_proxy","default_route","forwarding","split_route","adapter_route","adapter_unknown","unknown_process","process_unknown","unknown",
             "adapter_identity_invalid","forwarding_evidence_invalid","own_ipv6_forwarding"}
_HARD_REASONS={"identity","forwarding","unknown","route","address","dns","default_route","split_route","public_route"}

def _normalized_guid(value):
    if not isinstance(value,str):raise ValueError()
    parsed=uuid.UUID(value)
    if not parsed.int:raise ValueError()
    return str(parsed)

def _index(value):
    if type(value) is not int or value<=0:raise ValueError()
    return value

def _forwarding_rows(snap):
    """Match the exact PowerShell aggregate from complete, explicit IP rows.

    The same $interfaces array is used by read_snapshot to compute $f.
    Unknown/missing/duplicate evidence or an inconsistent aggregate is not
    eligible for the narrowly scoped own-IPv4 forwarding exemption.
    """
    if type(snap.get("forwarding")) is not bool or not isinstance(snap.get("interfaces"),list) or not snap["interfaces"]:raise ValueError()
    rows={}
    for row in snap["interfaces"]:
        index=_index(row["InterfaceIndex"]);family=row["AddressFamily"]
        flag=row["Forwarding"];connection=row.get("ConnectionState")
        if family not in ("IPv4","IPv6") or flag not in ("Enabled","Disabled") or flag=="Enabled" and connection not in ("Connected","Disconnected"):raise ValueError()
        if not isinstance(row["InterfaceAlias"],str) or not row["InterfaceAlias"]:raise ValueError()
        key=(index,family)
        if key in rows:raise ValueError()
        rows[key]=row
    def enabled(row):return row["Forwarding"]=="Enabled" and row.get("ConnectionState")=="Connected"
    forwarding={key for key,row in rows.items() if enabled(row)}
    if bool(forwarding)!=snap["forwarding"]:raise ValueError()
    return rows,forwarding

def _require_active_ip_evidence(snap,rows,own_index=None):
    """Relevant IP families need corresponding explicit interface rows.

    Ignore genuinely local-only IPv6 artifacts on IPv4-only Windows only
    when the entire external snapshot proves that no IPv6 egress exists.
    Unreachable legacy DNS defaults on a separately verified host-only adapter
    are not real DNS capture. No requirement for L2-only/dormant adapters.
    """
    active={_index(a["InterfaceIndex"]):a["Name"] for a in snap["adapters"] if a["Status"]=="Up" and _index(a["InterfaceIndex"])!=own_index}
    filtered={**snap,**{key:[r for r in snap[key] if _index(r["InterfaceIndex"])!=own_index] for key in ("adapters","routes","dns","interfaces","addresses")}}
    local_only=_ipv6_local_only(filtered)
    local_v6=[ipaddress.ip_network(n) for n in ("::1/128","::/128","fe80::/10","ff00::/8")]
    def local(network):return network.version==6 and any(network.subnet_of(n) for n in local_v6)
    def require(index,family,connected=False):
        if index not in active:return
        row=rows.get((index,family))
        if row is None or row["InterfaceAlias"]!=active[index] or connected and row.get("ConnectionState")!="Connected":raise ValueError()
    for route in filtered["routes"]:
        index=_index(route["InterfaceIndex"])
        if index not in active:continue
        network=ipaddress.ip_network(route["DestinationPrefix"],strict=False)
        if local_only and local(network) and ipaddress.ip_address(route["NextHop"])==ipaddress.IPv6Address("::"):continue
        require(index,"IPv4" if network.version==4 else "IPv6",network.prefixlen==0 or not _private_or_local(str(network)))
    for address in filtered["addresses"]:
        index=_index(address["InterfaceIndex"])
        if index not in active:continue
        ip=ipaddress.ip_address(address["IPAddress"])
        if local_only and local(ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}",strict=False)):continue
        require(index,"IPv4" if ip.version==4 else "IPv6")
    host_only=_verified_local_indices(filtered)
    for dns in filtered["dns"]:
        index=_index(dns["InterfaceIndex"])
        if index not in active or not dns["ServerAddresses"]:continue
        addresses={ipaddress.ip_address(str(v).split("%",1)[0]) for v in dns["ServerAddresses"]}
        if addresses==_LEGACY_DNS and str(dns["AddressFamily"]) in ("IPv6","23"):
            if index in host_only:continue
            # The documented legacy IPv6 DNS trio is also possible on an
            # IPv4-only physical adapter. Only the exact unreachable trio is
            # inert; a real DNS address, partial trio, or covering route is
            # still actual family evidence.
            if local_only and not any(ip in network for ip in addresses for network in
                                     (ipaddress.ip_network(r["DestinationPrefix"],strict=False) for r in filtered["routes"])
                                     if network.version==6):continue
        for ip in addresses:require(index,"IPv4" if ip.version==4 else "IPv6")

def _external_forwarding_complete(snap,before,rows,before_rows,own_index=None):
    """Missing external IP-family rows cannot prove forwarding is disabled.

    Preserve known IP-family evidence for still-active prior adapters; require
    a connected matching row for every external default route. Dormant/hidden
    adapters without IP rows need not be invented to prove the aggregate.
    """
    _require_active_ip_evidence(before,before_rows)
    _require_active_ip_evidence(snap,rows,own_index)
    active={}
    for adapter in snap["adapters"]:
        if adapter["Status"]!="Up":continue
        i=_index(adapter["InterfaceIndex"])
        if i==own_index:continue
        if i in active:raise ValueError()
        active[i]=adapter["Name"]
    before_active={_index(a["InterfaceIndex"]) for a in before["adapters"] if a["Status"]=="Up"}
    for (index,family),row in rows.items():
        if index in active and row["InterfaceAlias"]!=active[index]:raise ValueError()
    for (index,family),previous in before_rows.items():
        if index in active and index in before_active:
            row=rows.get((index,family))
            if row is None or row["InterfaceAlias"]!=active[index] or row["InterfaceAlias"]!=previous["InterfaceAlias"]:raise ValueError()
    for route in snap["routes"]:
        index=_index(route["InterfaceIndex"]);prefix=route["DestinationPrefix"]
        if index==own_index or prefix not in ("0.0.0.0/0","::/0"):continue
        family="IPv4" if prefix=="0.0.0.0/0" else "IPv6"
        row=rows.get((index,family))
        if index not in active or row is None or row["InterfaceAlias"]!=active[index] or row.get("ConnectionState")!="Connected":raise ValueError()

_DORMANT_STATUS={"disconnected","disabled","not present","notpresent","lower layer down","lowerlayerdown","dormant","down"}

def _own_adapter_identity(snap,before,device,require_up=True):
    """Prove a newly created virtual interface, never omit a preexisting one."""
    if not isinstance(device,str) or not re.fullmatch(r"SmartRoute-[0-9a-f]{8}",device):raise ValueError()
    if not isinstance(snap["adapters"],list) or not isinstance(before["adapters"],list):raise ValueError()
    same=[a for a in snap["adapters"] if str(a["Name"]).casefold()==device.casefold()]
    if len(same)!=1:return None
    own=same[0];index=_index(own["InterfaceIndex"]);guid=_normalized_guid(own["InterfaceGuid"])
    if own["Name"]!=device or own["HardwareInterface"] is not False or (own["Status"]!="Up" if require_up else str(own["Status"]).casefold() not in _DORMANT_STATUS):raise ValueError()
    # Windows GUID/name/index are all independent evidence. Reject duplicates
    # or any preflight record with the requested identity (even down).
    def identity(a):
        if not isinstance(a["Name"],str) or not a["Name"]:raise ValueError()
        name=a["Name"].casefold();i=_index(a["InterfaceIndex"])
        try:g=_normalized_guid(a.get("InterfaceGuid"))
        except (ValueError,TypeError,AttributeError):
            # Unrelated dormant hidden adapters can lack a GUID. They may
            # never match the own name/index and are not omitted from any
            # external interface/route/forwarding checks.
            if str(a.get("Status","")).casefold() not in _DORMANT_STATUS or name==device.casefold() or i==index:raise ValueError()
            g=None
        return name,i,g
    current=[identity(a) for a in snap["adapters"]]
    if sum(name==device.casefold() or i==index or g==guid for name,i,g in current)!=1:raise ValueError()
    if any(name==device.casefold() or i==index or g==guid for name,i,g in map(identity,before["adapters"])):raise ValueError()
    # An index reused from preflight IP/route/DNS data is not proven fresh.
    for key in ("interfaces","addresses","routes","dns"):
        if not isinstance(before[key],list) or any(_index(row["InterfaceIndex"])==index for row in before[key]):raise ValueError()
    return index

def _hard_counts(hard):
    kinds=Counter();reasons=Counter()
    for row in hard:
        kind=row.get("kind");kinds[kind if isinstance(kind,str) and kind in _HARD_KINDS else "unknown"]+=1
        reason=row.get("reason")
        if reason is not None:reasons[reason if isinstance(reason,str) and reason in _HARD_REASONS else "unknown"]+=1
    return dict(sorted(kinds.items())),dict(sorted(reasons.items()))

def observation_report(snap,before,device,binding=None,allow_local_adapter_changes=False):
    """Fixed local network facts only; never return route/IP/adapter identities."""
    report={"ok":False,"reason":"snapshot_invalid","adapter_up":False,"ipv4_split_routes":False,"ipv6_split_routes":False,
            "ipv4_dns":False,"ipv6_dns":False,"ipv6_required":False,"foreign_split_clear":False,"new_virtual_clear":False,
            "hard_conflicts_clear":False,"soft_conflicts_unchanged":False,"physical_defaults_unchanged":False,
            "binding_unchanged":None,"binding_reason":None,"external_ipv6_absent":None,"own_identity_confirmed":False,
            "forwarding_evidence_valid":False,"own_forwarding":None,"outside_forwarding":None,"own_ipv6_forwarding":None,
            "hard_conflict_counts":{},"hard_conflict_reason_counts":{},"local_adapter_warning_count":0,"local_adapter_changes_reviewed":False,"new_virtual_kind_counts":{},"new_virtual_evidence_counts":{},"new_soft_kind_counts":{}}
    def failed(reason,kind=None):
        report["reason"]=reason
        if kind:report["hard_conflict_counts"]={kind:1}
        return report
    try:
        adapters=[a for a in snap["adapters"] if a["Name"]==device and a["Status"]=="Up"]
        if len(adapters)!=1:return failed("adapter_not_observed")
        report["adapter_up"]=True
        try:index=_own_adapter_identity(snap,before,device)
        except (KeyError,ValueError,TypeError,AttributeError):return failed("adapter_identity_invalid","adapter_identity_invalid")
        if index is None:return failed("adapter_identity_invalid","adapter_identity_invalid")
        routes={prefix for i,prefix,_,_ in _route_set(snap) if i==index}
        v4={"0.0.0.0/1","128.0.0.0/1"}<=routes
        old_v6=any(r["DestinationPrefix"]=="::/0" for r in before["routes"]) or any(r["DestinationPrefix"]=="::/0" and int(r["InterfaceIndex"])!=index for r in snap["routes"])
        v6={"::/1","8000::/1"}<=routes
        dns_servers={s for r in snap["dns"] if int(r["InterfaceIndex"])==index for s in r["ServerAddresses"] or []}
        report.update(ipv4_split_routes=v4,ipv6_split_routes=v6,ipv4_dns="198.18.0.2" in dns_servers,ipv6_dns="fdfe:dcba:9876::2" in dns_servers,ipv6_required=old_v6)
        # Exact identity plus actual generated capture and DNS is required
        # before ANY row is omitted from conflict checking.
        for okay,reason in ((v4,"ipv4_capture_missing"),(not old_v6 or v6,"ipv6_capture_missing"),
                           (report["ipv4_dns"],"ipv4_dns_missing"),(not old_v6 or report["ipv6_dns"],"ipv6_dns_missing")):
            if not okay:return failed(reason)
        report["own_identity_confirmed"]=True
        try:
            rows,forwarding=_forwarding_rows(snap)
            before_rows,before_forwarding=_forwarding_rows(before)
            if before_forwarding:raise ValueError()
            _external_forwarding_complete(snap,before,rows,before_rows,index)
            own_rows={family:row for (i,family),row in rows.items() if i==index}
            if "IPv4" not in own_rows or any(row["InterfaceAlias"]!=device for row in own_rows.values()):raise ValueError()
            if own_rows["IPv4"].get("ConnectionState")!="Connected":raise ValueError()
            if (v6 or report["ipv6_dns"]) and ("IPv6" not in own_rows or own_rows["IPv6"].get("ConnectionState")!="Connected"):raise ValueError()
        except (KeyError,ValueError,TypeError,AttributeError):return failed("forwarding_evidence_invalid","forwarding_evidence_invalid")
        report["forwarding_evidence_valid"]=True
        outside_forwarding=any(i!=index for i,_ in forwarding)
        own_v4=(index,"IPv4") in forwarding;own_v6=(index,"IPv6") in forwarding
        report.update(own_forwarding=own_v4,outside_forwarding=outside_forwarding,own_ipv6_forwarding=own_v6)
        foreign_split=any(int(r["InterfaceIndex"])!=index and r["DestinationPrefix"] in ("0.0.0.0/1","128.0.0.0/1","::/1","8000::/1") for r in snap["routes"])
        def defaults(x,omit=None):return {(int(r["InterfaceIndex"]),r["DestinationPrefix"],r["NextHop"]) for r in x["routes"] if r["DestinationPrefix"] in ("0.0.0.0/0","::/0") and int(r["InterfaceIndex"])!=omit}
        other_virtual=[a for a in snap["adapters"] if a["Status"]=="Up" and (a["HardwareInterface"] is not True or _virtual_type(a) is not None) and int(a["InterfaceIndex"])!=index and not any(int(b["InterfaceIndex"])==int(a["InterfaceIndex"]) and b["Status"]=="Up" for b in before["adapters"]) and _host_only_evidence(snap,a)!=(True,"host_only") and not (allow_local_adapter_changes is True and _host_only_evidence(snap,a)==(True,"local_dns"))]
        report["new_virtual_kind_counts"]=dict(Counter(_virtual_type(a) or "other" for a in other_virtual))
        report["new_virtual_evidence_counts"]=dict(Counter(_host_only_evidence(snap,a)[1] for a in other_virtual))
        # Pinned sing-tun v0.4.30 tun_windows.go enables forwarding on its
        # own IPv4 IP interface. That is not external IP forwarding.
        # Project ALL owned rows out, recompute the aggregate, and keep an
        # unexpected connected own IPv6 forwarding setting a hard blocker.
        outside={**snap,"forwarding":outside_forwarding,
                 **{key:[r for r in snap[key] if int(r["InterfaceIndex"])!=index] for key in ("adapters","routes","dns","interfaces","addresses")}}
        _,_,hard,soft,_,_=conflict_details(outside)
        if own_v6:hard.append({"kind":"own_ipv6_forwarding"})
        counts,reason_counts=_hard_counts(hard)
        before_soft=set(soft_identity(conflict_details(before)[3]))
        new_soft=[row for row in soft if soft_identity([row])[0] not in before_soft]
        local_warnings=[row for row in new_soft if row.get("kind")=="adapter" and row.get("reason")=="local_dns"]
        report["new_soft_kind_counts"]=dict(Counter("process" if row.get("kind")=="process" else "local_dns" if row.get("reason")=="local_dns" else "other_adapter" for row in new_soft))
        reviewed=allow_local_adapter_changes is True and bool(local_warnings) and len(local_warnings)==len(new_soft)
        report.update(local_adapter_warning_count=sum(row.get("kind")=="adapter" and row.get("reason")=="local_dns" for row in soft),local_adapter_changes_reviewed=reviewed)
        report.update(foreign_split_clear=not foreign_split,new_virtual_clear=not other_virtual,hard_conflicts_clear=not hard,
                      soft_conflicts_unchanged=set(soft_identity(soft))<=set(before_soft),physical_defaults_unchanged=defaults(snap,index)==defaults(before),
                      hard_conflict_counts=counts,hard_conflict_reason_counts=reason_counts)
        for okay,reason in ((report["foreign_split_clear"],"foreign_split_route"),(report["new_virtual_clear"],"new_virtual_adapter"),
                           (not own_v6,"own_ipv6_forwarding"),(report["hard_conflicts_clear"],"network_conflict"),
                           (report["soft_conflicts_unchanged"] or reviewed,"new_soft_conflict"),(report["physical_defaults_unchanged"],"physical_default_changed")):
            if not okay:return failed(reason)
        if binding is not None:
            fresh,failure=physical_binding_details(outside)
            report["binding_reason"]=failure;report["binding_unchanged"]=fresh==binding
            report["external_ipv6_absent"]=_ipv6_local_only(outside)
            if not report["binding_unchanged"]:return failed("binding_changed")
            if not (v6 and report["ipv6_dns"]) and not (binding.get("ipv6") is False and report["external_ipv6_absent"]):return failed("ipv6_capture_missing")
        report.update(ok=True,reason="ok");return report
    except (KeyError,ValueError,TypeError,StopIteration,AttributeError):return report

def reboot_recovery_safe(snap):
    """Independent hard-network evidence; soft warnings remain reviewable."""
    try:
        checks,_,hard,_,_,_=conflict_details(snap)
        if hard or not all(checks.get(k) is True for k in ("admin","network","proxy_clear")):return False
        rows,forwarding=_forwarding_rows(snap)
        _require_active_ip_evidence(snap,rows)
        if forwarding:return False
        # Any live SmartRoute device is residual evidence; a dormant adapter
        # is harmless only with no route and no populated DNS attachment.
        own=[a for a in snap["adapters"] if re.fullmatch(r"SmartRoute-[0-9a-f]{8}",str(a.get("Name","")),re.I)]
        ids={_index(a["InterfaceIndex"]) for a in own}
        if any(str(a.get("Status","")).casefold() not in _DORMANT_STATUS for a in own):return False
        if any(_index(r["InterfaceIndex"]) in ids for r in snap["routes"]):return False
        if any(_index(r["InterfaceIndex"]) in ids and r["ServerAddresses"] for r in snap["dns"]):return False
        if _capture_dns_present(snap["dns"]):return False
        return True
    except (KeyError,ValueError,TypeError,AttributeError):return False

def observed_active(snap,before,device):
    return observation_report(snap,before,device)["ok"]

def observed_restored(snap,before,device):
    try:
        own=[a for a in snap["adapters"] if str(a["Name"]).casefold()==device.casefold()]
        if any(a["Status"]=="Up" for a in own):return False
        own_ids=set()
        if own:
            index=_own_adapter_identity(snap,before,device,require_up=False)
            if index is None:return False
            own_ids.add(index)
        if any(int(r["InterfaceIndex"]) in own_ids for r in snap["routes"]):return False
        if _capture_dns_present(snap["dns"]):return False
        # A local VM topology can independently appear/disappear while our
        # capture exists. Ignore only rows independently proven host-only on
        # each side, never a competing route, external DNS or unverified adapter.
        def independently_local(x):
            return {_index(a["InterfaceIndex"]) for a in x["adapters"] if a["Status"]=="Up" and _virtual_type(a)!="vbox" and _host_only_evidence(x,a)[0]}
        local_now=independently_local(snap);local_before=independently_local(before)
        if own_ids & local_now:return False
        # No exemption for a reused/missing local index with external evidence.
        dns={r for r in _dns_set(snap) if not(r[0] in own_ids and not r[2]) and r[0] not in local_now}
        old_dns={r for r in _dns_set(before) if r[0] not in local_before}
        routes={r for r in _route_set(snap) if r[0] not in local_now}
        old_routes={r for r in _route_set(before) if r[0] not in local_before}
        # No connected forwarding may remain after cleanup. The same full
        # interface evidence must agree with the raw aggregate on both sides.
        rows,forwarding=_forwarding_rows(snap);before_rows,old_forwarding=_forwarding_rows(before)
        _external_forwarding_complete(snap,before,rows,before_rows,next(iter(own_ids),None))
        return not forwarding and not old_forwarding and routes==old_routes and dns==old_dns and snap["proxy"]==before["proxy"]
    except (KeyError,ValueError,TypeError,AttributeError):return False

def wait_observation(predicate,owned_pid=0,attempts=4):
    for i in range(attempts):
        try:
            if predicate(read_snapshot(owned_pid)):return True
        except UserError:pass
        if i+1<attempts:time.sleep(.4)
    return False

def observed_ipv6_capture(snap,device):
    try:
        index=next(int(a["InterfaceIndex"]) for a in snap["adapters"] if a["Name"]==device and a["Status"]=="Up")
        routes={prefix for i,prefix,_,_ in _route_set(snap) if i==index}
        dns_servers={s for r in snap["dns"] if int(r["InterfaceIndex"])==index for s in r["ServerAddresses"] or []}
        return {"::/1","8000::/1"}<=routes and "fdfe:dcba:9876::2" in dns_servers
    except (KeyError,ValueError,TypeError,StopIteration):return False

def observed_hybrid(snap,before,device,binding):
    if not isinstance(binding,dict):return False
    return observation_report(snap,before,device,binding)["ok"]

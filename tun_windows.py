"""Read-only Windows preflight and observation for the explicitly enabled core TUN.

No command in this module modifies adapters, routes, DNS, registry or firewall.
Raw snapshots never leave process memory or enter diagnostics.
"""
from __future__ import annotations
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import time
import urllib.request

from routing import UserError

PS=r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new()
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$admin=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$a=@(Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceIndex,Status,HardwareInterface,InterfaceDescription)
$r=@(Get-NetRoute -PolicyStore ActiveStore | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric)
$d=@(Get-DnsClientServerAddress | Select-Object InterfaceIndex,AddressFamily,ServerAddresses)
$f=@(Get-NetIPInterface | Where-Object {$_.Forwarding -eq 'Enabled' -and $_.ConnectionState -eq 'Connected'}).Count -gt 0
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
$v=@(Get-Process | Where-Object { $_.Id -notin @(__OWN_PID__) -and $_.ProcessName -match '^(happ|clash.*|mihomo.*|xray.*|v2ray.*|sing-box.*|openvpn.*|wireguard.*|tailscale.*|zerotier.*|forticlient.*|globalprotect.*|vpnui|vpnagent|outline.*|nekoray.*|hiddify.*)$' }).Count -gt 0
@{admin=$admin; proxy=$proxy; vpn=$v; forwarding=$f; boot=$boot; adapters=$a; routes=$r; dns=$d} | ConvertTo-Json -Compress -Depth 6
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
        result=subprocess.run([str(exe),"-NoProfile","-NonInteractive","-Command",PS.replace("__OWN_PID__",",".join(str(int(pid or 0)) for pid in (owned_pid if isinstance(owned_pid,(list,tuple)) else [owned_pid])))],capture_output=True,timeout=12,creationflags=0x08000000)
        if result.returncode or len(result.stdout)>2_000_000:raise ValueError()
        doc=json.loads(result.stdout.decode("utf-8-sig"))
        if any(type(doc.get(k)) is not bool for k in ("admin","proxy","vpn","forwarding")) or type(doc.get("boot")) is not int or any(not isinstance(doc.get(k),list) for k in ("adapters","routes","dns")):raise ValueError()
        if not doc["adapters"] or not doc["routes"]:raise ValueError()
        # Explicit environment proxy and WinHTTP settings are conflicts too.
        doc["proxy"]=doc["proxy"] or _winhttp_proxy() or any(k.lower() in ("http_proxy","https_proxy","all_proxy") and bool(v) for k,v in os.environ.items())
        return doc
    except Exception:raise UserError("Не удалось надёжно проверить сетевое состояние Windows.") from None

def assess(snap):
    """Conservative: only one active physical egress and no VPN/proxy."""
    checks={"admin":False,"network":False,"proxy_clear":False,"conflicts_clear":False}
    reasons=[]
    try:
        checks["admin"]=snap["admin"] is True
        checks["proxy_clear"]=snap["proxy"] is False
        active=[a for a in snap["adapters"] if a["Status"]=="Up"]
        physical={int(a["InterfaceIndex"]) for a in active if a["HardwareInterface"] is True}
        # Hidden Windows WAN Miniports can report Up even when no connection
        # exists. Only exempt the known OS miniport when it has no active route
        # or DNS binding; a connected VPN still has routes / process evidence.
        routed={int(r["InterfaceIndex"]) for r in snap["routes"]}
        dns_index={int(r["InterfaceIndex"]) for r in snap["dns"] if r["ServerAddresses"]}
        virtual=[a for a in active if a["HardwareInterface"] is not True and not (
            str(a.get("InterfaceDescription","")).casefold().startswith("wan miniport") and
            int(a["InterfaceIndex"]) not in routed|dns_index)]
        defaults=[r for r in snap["routes"] if r["DestinationPrefix"] in ("0.0.0.0/0","::/0")]
        ipv4={int(r["InterfaceIndex"]) for r in defaults if r["DestinationPrefix"]=="0.0.0.0/0"}
        all_defaults={int(r["InterfaceIndex"]) for r in defaults}
        # Split-default routes are often an existing tunnel; no guessing.
        split=any(r["DestinationPrefix"] in ("0.0.0.0/1","128.0.0.0/1","::/1","8000::/1") for r in snap["routes"])
        checks["network"]=len(ipv4)==1 and all_defaults==ipv4 and ipv4<=physical
        checks["conflicts_clear"]=snap["vpn"] is False and snap.get("forwarding") is False and not virtual and not split
    except (KeyError,ValueError,TypeError):
        reasons.append("Сетевое состояние Windows не удалось подтвердить.")
    if not checks["admin"]:reasons.append("Запустите SmartRoute от имени администратора.")
    if not checks["proxy_clear"]:reasons.append("Обнаружен системный прокси или PAC. Отключите его самостоятельно перед TUN.")
    if not checks["network"]:reasons.append("Не подтверждён единственный физический маршрут по умолчанию.")
    if not checks["conflicts_clear"]:reasons.append("Обнаружен другой VPN, виртуальный интерфейс или конфликт маршрутов. Закройте его самостоятельно.")
    return checks,reasons

def _route_set(snap):
    return {(int(r["InterfaceIndex"]),str(ipaddress.ip_network(r["DestinationPrefix"],strict=False)),str(r["NextHop"]),int(r["RouteMetric"])) for r in snap["routes"]}
def _dns_set(snap):
    return {(int(r["InterfaceIndex"]),str(r["AddressFamily"]),tuple(r["ServerAddresses"] or [])) for r in snap["dns"]}
def same_network(a,b):
    try:
        return all(a[k]==b[k] for k in ("admin","proxy","vpn","forwarding","boot")) and _route_set(a)==_route_set(b) and _dns_set(a)==_dns_set(b) and {(x["Name"],x["InterfaceIndex"],x["Status"],x["HardwareInterface"]) for x in a["adapters"]}=={(x["Name"],x["InterfaceIndex"],x["Status"],x["HardwareInterface"]) for x in b["adapters"]}
    except (KeyError,ValueError,TypeError):return False

def observed_active(snap,before,device):
    try:
        adapters=[a for a in snap["adapters"] if a["Name"]==device and a["Status"]=="Up"]
        if len(adapters)!=1:return False
        index=int(adapters[0]["InterfaceIndex"])
        routes={prefix for i,prefix,_,_ in _route_set(snap) if i==index}
        # Full IPv4 route captured (split /1s or a default). If host has
        # IPv6 default, require equivalent IPv6 capture instead of a v4-only leak.
        v4={"0.0.0.0/1","128.0.0.0/1"}<=routes
        old_v6=any(r["DestinationPrefix"]=="::/0" for r in before["routes"]) or any(r["DestinationPrefix"]=="::/0" and int(r["InterfaceIndex"])!=index for r in snap["routes"])
        v6={"::/1","8000::/1"}<=routes
        # Observe a TUN DNS binding, not merely an API enable flag.
        dns_servers={s for r in snap["dns"] if int(r["InterfaceIndex"])==index for s in r["ServerAddresses"] or []}
        dns_bound="198.18.0.2" in dns_servers and (not old_v6 or "fdfe:dcba:9876::2" in dns_servers)
        # Refuse evidence of another capture interface or changed physical
        # default; an interface/network change should require a fresh session.
        foreign_split=any(int(r["InterfaceIndex"])!=index and r["DestinationPrefix"] in ("0.0.0.0/1","128.0.0.0/1","::/1","8000::/1") for r in snap["routes"])
        def defaults(x,omit=None):return {(int(r["InterfaceIndex"]),r["DestinationPrefix"],r["NextHop"]) for r in x["routes"] if r["DestinationPrefix"] in ("0.0.0.0/0","::/0") and int(r["InterfaceIndex"])!=omit}
        other_virtual=[a for a in snap["adapters"] if a["Status"]=="Up" and a["HardwareInterface"] is not True and int(a["InterfaceIndex"])!=index and not any(int(b["InterfaceIndex"])==int(a["InterfaceIndex"]) and b["Status"]=="Up" for b in before["adapters"])]
        return v4 and (not old_v6 or v6) and dns_bound and not foreign_split and not other_virtual and defaults(snap,index)==defaults(before)
    except (KeyError,ValueError,TypeError):return False

def observed_restored(snap,before,device):
    try:
        own=[a for a in snap["adapters"] if a["Name"]==device]
        if any(a["Status"]=="Up" for a in own):return False
        own_ids={int(a["InterfaceIndex"]) for a in own}
        if any(int(r["InterfaceIndex"]) in own_ids for r in snap["routes"]):return False
        # Strict comparison: no claim of cleanup if network changed concurrently.
        # Windows may retain a down adapter's empty DNS row; ignore only that row.
        dns={r for r in _dns_set(snap) if not(r[0] in own_ids and not r[2])}
        return _route_set(snap)==_route_set(before) and dns==_dns_set(before) and snap["proxy"]==before["proxy"]
    except (KeyError,ValueError,TypeError):return False

def wait_observation(predicate,owned_pid=0,attempts=4):
    for i in range(attempts):
        try:
            if predicate(read_snapshot(owned_pid)):return True
        except UserError:pass
        if i+1<attempts:time.sleep(.4)
    return False

"""Private per-session endpoint pinning for optional hybrid TUN.

No system networking changes; DoH is sent only to a selected fixed HTTPS
IP resolver before TUN is enabled. No system DNS, redirects, proxy or TLS bypass.
"""
from __future__ import annotations
import copy
import http.client
import ipaddress
import re
import secrets
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor
from routing import UserError,TUN_DNS
from xray_convert import validate_xray_node

def public_ip(value):
    try:
        ip=ipaddress.ip_address(value)
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback or getattr(ip,"ipv4_mapped",None):return None
        if ip.version==6 and (ip.is_site_local or ip.scope_id or ip.sixtofour or ip.teredo or any(ip in ipaddress.ip_network(n) for n in ("64:ff9b::/96","64:ff9b:1::/48"))):return None
        return str(ip)
    except (ValueError,TypeError):return None

def eligible(node):
    """Only transport schemas whose endpoint/host equivalence is proven."""
    try:
        out=validate_xray_node(node);s=out["streamSettings"];sec=s["security"]
        t=s["tlsSettings" if sec=="tls" else "realitySettings"]
        if sec not in ("tls","reality") or not t.get("serverName") or t.get("echConfigList"):return False
        # Pinned gRPC REALITY default authority can derive from destination;
        # only explicitly supplied authority or literal endpoint is safe.
        address=out["settings"]["address"];literal=public_ip(address)
        if s["network"]=="grpc" and sec=="reality" and not literal and not s["grpcSettings"].get("authority"):return False
        if s["network"] not in ("raw","ws","httpupgrade","grpc","xhttp","hysteria"):return False
        # A nonpublic literal is never sent through a bound physical socket.
        try:
            ipaddress.ip_address(address)
            if not literal:return False
        except ValueError:
            host=address.rstrip(".").lower()
            if "." not in host or host.endswith((".local",".lan",".home",".internal",".arpa",".localhost")):return False
        return True
    except Exception:return False

def _qname(host):
    host=host.rstrip(".").lower()
    labels=host.split(".")
    if len(host)>253 or not labels or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label) for label in labels):raise ValueError()
    return host,b"".join(bytes((len(label),))+label.encode("ascii") for label in labels)+b"\x00"

def _read_name(data,offset):
    labels=[];seen=set();end=None
    for _ in range(128):
        if offset>=len(data) or offset in seen:raise ValueError()
        seen.add(offset);n=data[offset]
        if n&0xc0==0xc0:
            if offset+1>=len(data):raise ValueError()
            target=((n&0x3f)<<8)|data[offset+1]
            if target>=offset:raise ValueError()
            if end is None:end=offset+2
            offset=target;continue
        if n&0xc0 or n>63:raise ValueError()
        offset+=1
        if n==0:
            name=".".join(labels).lower()
            if len(name)>253:raise ValueError()
            return name,end if end is not None else offset
        if offset+n>len(data):raise ValueError()
        labels.append(data[offset:offset+n].decode("ascii"));offset+=n
    raise ValueError()

def parse_dns_response(data,ident,hostname,qtype):
    if len(data)<12 or len(data)>65535:raise ValueError()
    mid,flags,qd,an,ns,ar=struct.unpack_from("!6H",data)
    if mid!=ident or not flags&0x8000 or flags&0x0200 or flags&0x7800 or flags&0x000f or qd!=1 or an>64 or ns+ar>128:raise ValueError()
    name,offset=_read_name(data,12)
    if name!=hostname or offset+4>len(data) or struct.unpack_from("!HH",data,offset)!=(qtype,1):raise ValueError()
    offset+=4;answers={};aliases={}
    for _ in range(an):
        name,offset=_read_name(data,offset)
        if offset+10>len(data):raise ValueError()
        typ,cls,ttl,length=struct.unpack_from("!HHIH",data,offset);offset+=10
        end=offset+length
        if end>len(data):raise ValueError()
        if cls==1:
            if typ==5:
                cname,cursor=_read_name(data,offset)
                if cursor!=end or (name in aliases and aliases[name]!=cname):raise ValueError()
                aliases[name]=cname
            elif typ==qtype and length==(4 if qtype==1 else 16):
                ip=public_ip(str(ipaddress.ip_address(data[offset:end])))
                if ip:answers.setdefault(name,[]).append(ip)
        offset=end
    seen=set();current=hostname
    while current not in seen and len(seen)<16:
        seen.add(current)
        if current in aliases:current=aliases[current];continue
        return answers.get(current,[])
    raise ValueError()

def doh_resolve(host,dns,qtype):
    """Chosen public DoH preset, direct TLS-to-IP, no redirects."""
    hostname,name=_qname(host);ident=secrets.randbelow(65536)
    query=struct.pack("!6H",ident,0x0100,1,0,0,0)+name+struct.pack("!HH",qtype,1)
    import urllib.parse
    for endpoint in TUN_DNS[dns]:
        u=urllib.parse.urlsplit(endpoint)
        conn=http.client.HTTPSConnection(u.hostname,443,timeout=4,context=ssl.create_default_context())
        try:
            conn.request("POST",u.path,body=query,headers={"Content-Type":"application/dns-message","Accept":"application/dns-message","Connection":"close"})
            response=conn.getresponse()
            if response.status!=200 or response.getheader("Content-Type","").split(";")[0].strip().lower()!="application/dns-message":continue
            data=response.read(65536)
            result=parse_dns_response(data,ident,hostname,qtype)
            if result:return result[0]
        except (OSError,ValueError,http.client.HTTPException,UnicodeError):pass
        finally:conn.close()
    return None

def eligible_for_binding(node,binding):
    if not eligible(node) or type(binding.get("ipv6")) is not bool:return False
    ip=public_ip(node["outbound"]["settings"]["address"])
    return not ip or ":" not in ip or binding["ipv6"]

def resolve_nodes(nodes,binding,dns,cancel):
    """Return only provably public endpoint IPs; failed nodes stay excluded."""
    if type(binding.get("ipv6")) is not bool:raise UserError("Не подтверждён режим физического интерфейса Xray.")
    byhost={};out={}
    for ident,node in nodes.items():
        if node.get("excluded") or node.get("backend")!="xray" or not eligible(node):continue
        host=node["outbound"]["settings"]["address"];ip=public_ip(host)
        if ip:
            if ":" not in ip or binding["ipv6"]:out[ident]=ip
        else:byhost.setdefault(host,[]).append(ident)
    # Bounded parallel lookup; no endless DNS retries, one cache per session.
    def run(host):
        if cancel.is_set():return host,None
        ip=doh_resolve(host,dns,1)
        if not ip and binding["ipv6"] and not cancel.is_set():ip=doh_resolve(host,dns,28)
        ip=public_ip(ip)
        if ip and (":" not in ip or binding["ipv6"]):return host,ip
        return host,None
    with ThreadPoolExecutor(max_workers=8) as pool:
        for host,ip in pool.map(run,list(byhost)[:64]):
            if ip:
                for ident in byhost[host]:out[ident]=ip
    return out

def bound_bridge(config,plan):
    """Create runtime-only bound bridge from separately validated originals."""
    if not isinstance(plan,dict) or set(plan)!={"alias","path","ips","ipv6"} or type(plan.get("ipv6")) is not bool:raise UserError("Некорректный план Xray TUN.")
    alias=plan["alias"];path=plan["path"];ips=plan["ips"]
    if not isinstance(alias,str) or not alias or len(alias)>120 or any(ord(c)<32 or ord(c)==127 for c in alias) or not isinstance(path,str) or not isinstance(ips,dict):raise UserError("Некорректный план Xray TUN.")
    result=copy.deepcopy(config);ids={o["tag"] for o in result["outbounds"][1:]}
    if set(ips)!=ids:raise UserError("Не подтверждены адреса Xray TUN.")
    for outbound in result["outbounds"][1:]:
        ident=outbound["tag"];node={"id":ident,"backend":"xray","protocol":"vless" if outbound["protocol"]=="vless" else "hysteria2","outbound":outbound}
        if not eligible(node):raise UserError("Неподдерживаемый профиль Xray TUN.")
        ip=public_ip(ips[ident]);old=public_ip(outbound["settings"]["address"])
        if not ip or ":" in ip and not plan["ipv6"] or old and old!=ip:raise UserError("Некорректный закреплённый адрес Xray TUN.")
        outbound["settings"]["address"]=ip
        outbound["streamSettings"]["sockopt"]={"interface":alias}
    return result

def guard_rules(plan):
    if not isinstance(plan,dict) or set(plan)!={"alias","path","ips","ipv6"} or type(plan.get("ipv6")) is not bool or not isinstance(plan["ips"],dict):raise UserError("Некорректный план Xray TUN.")
    path=plan["path"]
    if not isinstance(path,str) or not path or len(path)>1024 or any(c in path for c in ",\r\n\x00"):raise UserError("Путь собственного Xray не поддерживает точное правило TUN.")
    rules=["PROCESS-PATH,"+path+",REJECT"]
    for ip in sorted(set(plan["ips"].values())):
        ip=public_ip(ip)
        if not ip or ":" in ip and not plan["ipv6"]:raise UserError("Некорректный адрес Xray TUN.")
        rules.append(("IP-CIDR6,"+ip+"/128" if ":" in ip else "IP-CIDR,"+ip+"/32")+",REJECT,no-resolve")
    return rules

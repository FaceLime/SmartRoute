"""Private per-session endpoint pinning for optional hybrid TUN.

No system networking changes; DoH is sent only to a selected fixed HTTPS
IP resolver before TUN is enabled. No system DNS, redirects, proxy or TLS bypass.
"""
from __future__ import annotations
import copy
import socket
import time
import ipaddress
import re
import secrets
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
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

def parse_dns_response_detail(data,ident,hostname,qtype):
    if len(data)<12 or len(data)>65535:raise ValueError()
    mid,flags,qd,an,ns,ar=struct.unpack_from("!6H",data)
    if mid!=ident or not flags&0x8000 or flags&0x0200 or flags&0x7800 or qd!=1 or an>64 or ns+ar>128:raise ValueError()
    name,offset=_read_name(data,12)
    if name!=hostname or offset+4>len(data) or struct.unpack_from("!HH",data,offset)!=(qtype,1):raise ValueError()
    rcode=flags&0x000f
    if rcode:return [],{2:"dns_servfail",3:"dns_nxdomain",5:"dns_refused"}.get(rcode,"dns_error")
    offset+=4;answers={};aliases={};nonpublic=set()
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
            elif typ==qtype:
                if length!=(4 if qtype==1 else 16):raise ValueError()
                ip=public_ip(str(ipaddress.ip_address(data[offset:end])))
                if ip:answers.setdefault(name,[]).append(ip)
                else:nonpublic.add(name)
        offset=end
    seen=set();current=hostname
    while current not in seen and len(seen)<16:
        seen.add(current)
        if current in aliases:current=aliases[current];continue
        values=answers.get(current,[])
        return values,"ok" if values else "dns_nonpublic" if current in nonpublic else "dns_no_address"
    raise ValueError()

def parse_dns_response(data,ident,hostname,qtype):
    return parse_dns_response_detail(data,ident,hostname,qtype)[0]

DNS_IDENTITIES={"cloudflare":"cloudflare-dns.com","quad9":"dns.quad9.net"}
ADDRESS_FAILURES={"http2_unavailable","http2_negotiation","http2_protocol","tls_certificate","tls_error","timeout","connection_failed","http_status","http_content_type","dns_malformed","dns_nxdomain","dns_servfail","dns_refused","dns_error","dns_no_address","dns_nonpublic","invalid_hostname","host_limit","cancelled","internal_error"}
class DohFailure(Exception):
    def __init__(self,reason):self.reason=reason;super().__init__(reason)

def _h2_exchange(conn,identity,query,deadline):
    """Use audited hyper-h2 for framing/HPACK; one bounded POST, no redirects."""
    try:
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.settings import SettingCodes
        from h2.events import ResponseReceived,DataReceived,StreamEnded,StreamReset,ConnectionTerminated,PushedStreamReceived,TrailersReceived
        from h2.exceptions import H2Error
    except ImportError:raise DohFailure("http2_unavailable") from None
    h=H2Connection(config=H2Configuration(client_side=True,header_encoding="ascii"))
    h.initiate_connection()
    h.update_settings({SettingCodes.ENABLE_PUSH:0,SettingCodes.MAX_HEADER_LIST_SIZE:8192,SettingCodes.MAX_CONCURRENT_STREAMS:1})
    stream=h.get_next_available_stream_id()
    h.send_headers(stream,[(":method","POST"),(":scheme","https"),(":authority",identity),(":path","/dns-query"),
                           ("accept","application/dns-message"),("content-type","application/dns-message"),("content-length",str(len(query)))])
    h.send_data(stream,query,end_stream=True)
    def remaining():
        seconds=deadline-time.monotonic()
        if seconds<=0:raise DohFailure("timeout")
        conn.settimeout(seconds)
    def flush():
        data=h.data_to_send()
        if data:remaining();conn.sendall(data)
    flush();body=bytearray();received=0;response=None;ended=False
    while not ended:
        remaining();chunk=conn.recv(16384)
        if not chunk:raise DohFailure("http2_protocol")
        received+=len(chunk)
        if received>262144:raise DohFailure("http2_protocol")
        try:events=h.receive_data(chunk)
        except (H2Error,UnicodeError,ValueError):raise DohFailure("http2_protocol") from None
        for event in events:
            if isinstance(event,(StreamReset,ConnectionTerminated,PushedStreamReceived,TrailersReceived)):raise DohFailure("http2_protocol")
            if isinstance(event,ResponseReceived):
                if response is not None or event.stream_id!=stream:raise DohFailure("http2_protocol")
                status=[v for k,v in event.headers if k==":status"]
                media=[v for k,v in event.headers if k=="content-type"]
                if status!=["200"]:raise DohFailure("http_status")
                if len(media)!=1 or media[0].split(";",1)[0].strip().lower()!="application/dns-message":raise DohFailure("http_content_type")
                response=True
            elif isinstance(event,DataReceived):
                if event.stream_id!=stream or response is not True:raise DohFailure("http2_protocol")
                body.extend(event.data)
                if len(body)>65535:raise DohFailure("http2_protocol")
                h.acknowledge_received_data(event.flow_controlled_length,stream)
            elif isinstance(event,StreamEnded):
                if event.stream_id!=stream:raise DohFailure("http2_protocol")
                ended=True
        if not ended:flush()
    if response is not True or not body:raise DohFailure("http2_protocol")
    return bytes(body)

def _doh_post(ip,identity,query,timeout=5):
    """Connect to a fixed public IPv4 resolver IP; authenticate documented TLS name."""
    deadline=time.monotonic()+timeout
    address=ipaddress.ip_address(ip)
    if address.version!=4 or identity not in DNS_IDENTITIES.values():raise DohFailure("internal_error")
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["h2"])
    # AF_INET socket with a numeric address cannot perform system DNS lookup
    # or consult HTTP_PROXY. TLS uses the selected resolver's official name.
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as raw:
            raw.settimeout(max(.01,deadline-time.monotonic()));raw.connect((str(address),443))
            raw.settimeout(max(.01,deadline-time.monotonic()))
            with context.wrap_socket(raw,server_hostname=identity) as conn:
                if conn.selected_alpn_protocol()!="h2":raise DohFailure("http2_negotiation")
                return _h2_exchange(conn,identity,query,deadline)
    except DohFailure:raise
    except ssl.SSLCertVerificationError:raise DohFailure("tls_certificate") from None
    except ssl.SSLError:raise DohFailure("tls_error") from None
    except TimeoutError:raise DohFailure("timeout") from None
    except OSError:raise DohFailure("connection_failed") from None

def doh_resolve_detail(host,dns,qtype):
    """Selected authenticated DoH preset only; never use plaintext/other DNS."""
    try:hostname,name=_qname(host)
    except (ValueError,TypeError,UnicodeError):return None,"invalid_hostname"
    if dns not in DNS_IDENTITIES or qtype not in (1,28):return None,"internal_error"
    ident=secrets.randbelow(65536)
    query=struct.pack("!6H",ident,0x0100,1,0,0,0)+name+struct.pack("!HH",qtype,1)
    import urllib.parse
    failure="connection_failed"
    for endpoint in TUN_DNS[dns]:
        u=urllib.parse.urlsplit(endpoint)
        try:
            raw=_doh_post(u.hostname,DNS_IDENTITIES[dns],query)
            values,reason=parse_dns_response_detail(raw,ident,hostname,qtype)
            if values:return values[0],"ok"
            failure=reason
            if reason in ("dns_nxdomain","dns_no_address","dns_nonpublic","dns_refused"):break
        except DohFailure as e:
            failure=e.reason
            if failure=="http2_unavailable":break
        except (ValueError,UnicodeError):failure="dns_malformed"
        except Exception:failure="internal_error"
    return None,failure if failure in ADDRESS_FAILURES else "internal_error"

def doh_resolve(host,dns,qtype):
    return doh_resolve_detail(host,dns,qtype)[0]

def eligible_for_binding(node,binding):
    if not eligible(node) or type(binding.get("ipv6")) is not bool:return False
    ip=public_ip(node["outbound"]["settings"]["address"])
    return not ip or ":" not in ip or binding["ipv6"]

def resolve_nodes_report(nodes,binding,dns,cancel,resolver=None):
    """Return private endpoint pins plus bounded aggregate failure reasons."""
    if type(binding.get("ipv6")) is not bool:raise UserError("Не подтверждён режим физического интерфейса Xray.")
    resolver=resolver or doh_resolve_detail
    byhost={};out={};failures=Counter();deadline=time.monotonic()+45
    for ident,node in nodes.items():
        if node.get("excluded") or node.get("backend")!="xray" or not eligible_for_binding(node,binding):continue
        host=node["outbound"]["settings"]["address"];ip=public_ip(host)
        if ip:out[ident]=ip
        else:byhost.setdefault(host,[]).append(ident)
    def lookup(host,qtype):
        try:
            ip,reason=resolver(host,dns,qtype)
            ip=public_ip(ip)
            if ip and ipaddress.ip_address(ip).version==(4 if qtype==1 else 6):return ip,"ok"
            return None,reason if reason in ADDRESS_FAILURES else "dns_no_address"
        except Exception:return None,"internal_error"
    def run(host):
        if cancel.is_set():return host,None,"cancelled"
        if time.monotonic()>=deadline:return host,None,"timeout"
        ip,reason=lookup(host,1)
        if not ip and binding["ipv6"] and not cancel.is_set() and time.monotonic()<deadline:
            ip,secondary=lookup(host,28)
            if ip:reason="ok"
            elif reason=="dns_no_address":reason=secondary
        return host,ip,reason
    hosts=list(byhost)
    for host in hosts[64:]:failures["host_limit"]+=len(byhost[host])
    with ThreadPoolExecutor(max_workers=8) as pool:
        for host,ip,reason in pool.map(run,hosts[:64]):
            if ip:
                for ident in byhost[host]:out[ident]=ip
            else:failures[reason if reason in ADDRESS_FAILURES else "internal_error"]+=len(byhost[host])
    return out,dict(sorted(failures.items()))

def resolve_nodes(nodes,binding,dns,cancel):
    # Compatibility helper for existing pure-function callers/tests.
    return resolve_nodes_report(nodes,binding,dns,cancel,lambda h,d,q:(doh_resolve(h,d,q),"dns_no_address"))[0]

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

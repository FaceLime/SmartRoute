"""Pure allowlisted Xray v26.12.22 URI converter (no network or subprocess).

Only VLESS and Hysteria2 share links are accepted. Generated objects are
private configuration: never export or log them. This is intentionally not an
arbitrary Xray JSON pass-through; unsafe or semantically unknown options fail.
"""
from __future__ import annotations
import base64
import hashlib
import json
import re
import urllib.parse
import uuid

from routing import ImportProblem, safe_label, host_value

XRAY_VERSION="v26.12.22"
XRAY_ASSETS={
 "AMD64":("Xray-windows-64.zip","911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d"),
 "ARM64":("Xray-windows-arm64-v8a.zip","7617ed02a0cbe8c1257d042b3adc0ce480df148fbd60dce72259341e606811db"),
 "x86":("Xray-windows-32.zip","032816b84bd5405bbab7035c40ad21f2e8668b83faf0d1a7adc35e5482c22adc"),
}
LINUX_TEST_SHA256="70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e"
FP={"chrome","firefox","safari","ios","android","edge","360","qq","random","randomized"}
MAX_URI=65536
MAX_JSON=16384

def reject(message,kind="unsupported"):
    raise ImportProblem(message,kind)
def invalid(message="Некорректный URI Xray"):
    reject(message,"invalid")
def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError("duplicate key")
        out[k]=v
    return out
def nonfinite(value):
    raise ValueError("nonfinite")
def bounded_json(text):
    if not isinstance(text,str) or len(text.encode("utf-8",errors="replace"))>MAX_JSON:invalid("Слишком большой JSON Xray")
    try:
        doc=json.loads(text,object_pairs_hook=unique,parse_constant=nonfinite)
    except (ValueError,TypeError,RecursionError):invalid("Некорректный JSON Xray")
    # Limit depth/cardinality even for rejected payloads.
    def walk(v,depth=0):
        if depth>8:invalid("Слишком глубокий JSON Xray")
        if isinstance(v,(dict,list)):
            if len(v)>32 and not (isinstance(v,list) and len(v)<=1024 and all(type(n) is int for n in v)):invalid("Слишком много полей JSON Xray")
            for item in (v.values() if isinstance(v,dict) else v):walk(item,depth+1)
        elif isinstance(v,str) and len(v)>4096:invalid("Слишком длинное значение JSON Xray")
    walk(doc)
    if not isinstance(doc,dict):invalid("Некорректный объект JSON Xray")
    return doc
def keys(obj,allowed,reason="Неподдерживаемые параметры Xray"):
    if not isinstance(obj,dict):invalid("Некорректный объект Xray")
    if set(obj)-set(allowed):reject(reason)
def string(v,limit=4096,empty=False):
    if not isinstance(v,str) or len(v)>limit or (not empty and not v) or any(ord(c)<32 or ord(c)==127 or 0xD800<=ord(c)<=0xDFFF for c in v):
        invalid("Некорректная строка Xray")
    return v
def integer(v,lo,hi):
    if isinstance(v,str) and re.fullmatch(r"0|[1-9][0-9]{0,9}",v):v=int(v)
    if type(v) is not int or not lo<=v<=hi:invalid("Некорректное число Xray")
    return v
def strict_bool(v):
    if v in ("0","false",False):return False
    if v in ("1","true",True):return True
    invalid("Некорректный логический параметр Xray")
def json_bool(v):
    if type(v) is not bool:invalid("Некорректный логический JSON Xray")
    return v
def range_value(v,lo,hi):
    # Xray Int32Range accepts a numeric value or a numeric range string.
    if type(v) is int:a=b=integer(v,lo,hi)
    elif isinstance(v,str) and re.fullmatch(r"(?:0|[1-9][0-9]{0,9})(?:-(?:0|[1-9][0-9]{0,9}))?",v):
        parts=v.split("-");a=integer(parts[0],lo,hi);b=integer(parts[-1],lo,hi)
        if a>b:invalid("Некорректный диапазон Xray")
    else:invalid("Некорректный диапазон Xray")
    return v
def alias(q,names,default=""):
    values=[q.pop(k) for k in names if k in q]
    if not values:return default
    if len(set(values))!=1:invalid("Конфликт параметров URI Xray")
    return values[0]
def uri_fields(query):
    if re.search(r"%(?![0-9a-fA-F]{2})",query):invalid()
    try:items=urllib.parse.parse_qsl(query,keep_blank_values=True,errors="strict",max_num_fields=100)
    except (ValueError,UnicodeError):invalid()
    result={}
    for k,v in items:
        if k in result:invalid("Повтор параметра URI Xray")
        result[k]=v
    return result
def no_insecure(q):
    for k in ("allowInsecure","allow_insecure","insecure","skip-cert-verify","skipCertVerify","insecureSkipVerify"):
        if k in q and strict_bool(q.pop(k)):reject("Отключена проверка TLS","insecure")
def checked_path(v):
    v=string(v,2048)
    if not v.startswith("/") or v.startswith("//") or "\\" in v or "#" in v:invalid("Некорректный путь транспорта Xray")
    return v
def fp(v):
    if v not in FP:reject("Неподдерживаемый TLS fingerprint Xray")
    return v
def alpn_values(v):
    vals=v.split(",")
    if not 1<=len(vals)<=4 or len(set(vals))!=len(vals) or any(x not in ("h2","http/1.1","h3") for x in vals):reject("Неподдерживаемый ALPN Xray")
    return vals
def raw_b64_key(v,n):
    if not re.fullmatch(r"[A-Za-z0-9_-]+",v):invalid("Некорректный ключ REALITY")
    try:raw=base64.b64decode(v+"="*((-len(v))%4),altchars=b"-_",validate=True)
    except ValueError:invalid("Некорректный ключ REALITY")
    if len(raw)!=n:invalid("Некорректный ключ REALITY")
    return v
def tls_config(q,host,security):
    sni=alias(q,("sni","servername","peer"),host)
    sni=host_value(sni)
    fingerprint=alias(q,("fp","client-fingerprint"),"chrome")
    alpn=q.pop("alpn","")
    pcs=alias(q,("pcs","pinSHA256","fingerprint"),"")
    # The Xray TLS pin/name options may alter ordinary CA verification and
    # differ from native Hysteria leaf pinning. Never discard or silently map.
    if pcs:reject("Закрепление сертификата URI Xray требует отдельной проверки")
    vcn=q.pop("vcn","")
    if vcn and vcn!=sni:reject("Отдельное имя проверки TLS Xray не поддержано")
    ech=q.pop("ech","")
    public=alias(q,("pbk","publicKey"),"");sid=q.pop("sid","")
    spider=alias(q,("spx","spiderX"),"");pqv=alias(q,("pqv","mldsa65Verify"),"")
    if security=="reality":
        if ech or alpn or vcn:reject("Дополнительные параметры REALITY не поддержаны")
        if not public:invalid("Отсутствует ключ REALITY")
        if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}",sid):invalid("Некорректный short ID REALITY")
        out={"fingerprint":fp(fingerprint),"serverName":sni,"password":raw_b64_key(public,32),"shortId":sid}
        if spider:out["spiderX"]=checked_path(spider)
        if pqv:out["mldsa65Verify"]=raw_b64_key(pqv,1952)
        return "realitySettings",out
    if public or sid or spider or pqv:reject("Параметры REALITY без REALITY")
    out={"serverName":sni,"fingerprint":fp(fingerprint)}
    if alpn:out["alpn"]=alpn_values(alpn)
    if vcn:out["verifyPeerCertByName"]=vcn
    if ech:
        # Only inline Base64 ECHConfigList. No resolver spec, URI or external key.
        if len(ech)>4096 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}",ech):reject("Неподдерживаемый ECH Xray")
        try:base64.b64decode(ech,validate=True)
        except ValueError:invalid("Некорректный ECH Xray")
        out["echConfigList"]=ech
    return "tlsSettings",out
def header_map(v):
    if not isinstance(v,dict) or len(v)>16:invalid("Некорректные HTTP заголовки Xray")
    out={};seen=set()
    for k,val in v.items():
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}",k) or k.lower() in seen or k.lower() in {"host","proxy-authorization","transfer-encoding","connection","content-length"}:reject("Неподдерживаемый HTTP заголовок Xray")
        seen.add(k.lower());out[k]=string(val,1024,empty=True)
    return out
def xhttp_extra(doc):
    ranges={"xPaddingBytes":(1,4096),"sessionIDLength":(1,256),"uplinkChunkSize":(1,8_388_608),"scMaxEachPostBytes":(1,8_388_608),"scMinPostsIntervalMs":(0,10000),"scStreamUpServerSecs":(0,600)}
    enums={"xPaddingPlacement":{"header","cookie","query","queryInHeader"},"xPaddingMethod":{"repeat-x","tokenish"},"uplinkHTTPMethod":{"POST","PUT","PATCH"},"sessionIDPlacement":{"path","header","cookie","query"},"seqPlacement":{"path","header","cookie","query"},"uplinkDataPlacement":{"auto","body","header","cookie"}}
    texts={"xPaddingKey","xPaddingHeader","sessionIDKey","sessionIDTable","seqKey","uplinkDataKey"}
    bools={"noGRPCHeader","noSSEHeader","xPaddingObfsMode"}
    keys(doc,set(ranges)|set(enums)|texts|bools|{"headers","xmux","scMaxBufferedPosts","serverMaxHeaderBytes"},"Неподдерживаемый XHTTP extra")
    out={}
    for k,v in doc.items():
        if k in ranges:out[k]=range_value(v,*ranges[k])
        elif k in enums:
            if not isinstance(v,str) or v not in enums[k]:reject("Неподдерживаемый режим XHTTP extra")
            out[k]=v
        elif k in texts:out[k]=string(v,256,empty=True)
        elif k in bools:out[k]=json_bool(v)
        elif k=="headers":out[k]=header_map(v)
        elif k=="scMaxBufferedPosts":out[k]=integer(v,0,1000)
        elif k=="serverMaxHeaderBytes":out[k]=integer(v,0,65536)
        elif k=="xmux":
            opts={"maxConcurrency":(0,128),"maxConnections":(0,32),"cMaxReuseTimes":(0,100000),"hMaxRequestTimes":(0,100000),"hMaxReusableSecs":(0,86400)}
            keys(v,set(opts)|{"hKeepAlivePeriod"},"Неподдерживаемый XHTTP XMUX")
            out[k]={kk:range_value(vv,*opts[kk]) if kk in opts else integer(vv,-1,600) for kk,vv in v.items()}
    if out.get("xmux",{}).get("maxConcurrency",0) not in (0,"0") and out.get("xmux",{}).get("maxConnections",0) not in (0,"0"):
        reject("Конфликт настроек XHTTP XMUX")
    return out
def fragment_settings(doc):
    keys(doc,{"packets","length","delay","lengths","delays","maxSplit"},"Неподдерживаемая TCP маска fragment")
    out={}
    if "packets" in doc:
        val=string(doc["packets"],32,empty=True)
        if val not in ("","tlshello"):range_value(val,1,1024)
        out["packets"]=val
    if ("length" in doc)==("lengths" in doc):invalid("Некорректные размеры fragment")
    if "length" in doc:out["length"]=range_value(doc["length"],1,65536)
    else:
        vals=doc["lengths"]
        if not isinstance(vals,list) or not 1<=len(vals)<=16:invalid("Некорректные размеры fragment")
        out["lengths"]=[range_value(v,1 if i==len(vals)-1 else 0,65536) for i,v in enumerate(vals)]
    if "delay" in doc and "delays" in doc:invalid("Конфликт задержек fragment")
    if "delay" in doc:out["delay"]=range_value(doc["delay"],0,1000)
    if "delays" in doc:
        vals=doc["delays"]
        if not isinstance(vals,list) or not 1<=len(vals)<=16:invalid("Некорректные задержки fragment")
        out["delays"]=[range_value(v,0,1000) for v in vals]
    if "maxSplit" in doc:out["maxSplit"]=range_value(doc["maxSplit"],0,1024)
    return out
def salamander_settings(doc):
    keys(doc,{"password","packetSize"},"Неподдерживаемая UDP маска salamander")
    out={"password":string(doc.get("password"),1024)}
    if "packetSize" in doc:out["packetSize"]=range_value(doc["packetSize"],1,2048)
    return out
def bandwidth(v):
    # The documented zero means unset; represent it as Xray's empty Bandwidth
    # string rather than a JSON number that the pinned Go struct rejects.
    if v=="" or type(v) is int and v==0:return ""
    if not isinstance(v,str) or len(v)>24:invalid("Некорректная скорость QUIC")
    m=re.fullmatch(r"([0-9]{1,10}(?:\.[0-9]{1,3})?)\s*(bps|kbps|mbps|gbps)",v.lower())
    if not m:invalid("Некорректная скорость QUIC")
    bit=float(m[1])*{"bps":1,"kbps":1000,"mbps":1000000,"gbps":1000000000}[m[2]]
    if not 524288<=bit<=10_000_000_000:invalid("Скорость QUIC вне допустимого диапазона")
    return v
def quic_params(doc):
    ranges={"maxIdleTimeout":(4,120),"keepAlivePeriod":(2,60),"maxIncomingStreams":(8,1024),"initStreamReceiveWindow":(16384,67_108_864),"maxStreamReceiveWindow":(16384,67_108_864),"initConnectionReceiveWindow":(16384,134_217_728),"maxConnectionReceiveWindow":(16384,134_217_728)}
    bools={"brutalDisableLossCompensation","disablePathMTUDiscovery","disableChromeParrot","disableGSO","disableStatelessReset"}
    keys(doc,set(ranges)|bools|{"congestion","bbrProfile","brutalUp","brutalDown","debug"},"Неподдерживаемые параметры QUIC FinalMask")
    out={}
    for k,v in doc.items():
        if k in ranges:out[k]=0 if type(v) is int and v==0 else integer(v,*ranges[k])
        elif k in bools:out[k]=json_bool(v)
        elif k=="debug":
            if v is not False:reject("Отладка QUIC не разрешена")
            out[k]=False
        elif k=="congestion":
            if v not in ("","reno","bbr","brutal","force-brutal"):reject("Неподдерживаемый режим QUIC")
            out[k]=v
        elif k=="bbrProfile":
            if v not in ("","standard","conservative","aggressive"):reject("Неподдерживаемый профиль QUIC")
            out[k]=v
        else:out[k]=bandwidth(v)
    if out.get("congestion")=="force-brutal" and not out.get("brutalUp"):invalid("Отсутствует скорость force-brutal")
    return out

def header_custom_tcp(doc):
    # Only declarative static bytes or bounded random padding. Xray also
    # supports capture/reuse/transform (Lua expressions); never permit them.
    keys(doc,{"clients","servers","errors"},"Неподдерживаемая TCP маска header-custom")
    out={}
    for key,seqs in doc.items():
        if not isinstance(seqs,list) or len(seqs)>8:invalid("Некорректная последовательность header-custom")
        result=[]
        for seq in seqs:
            if not isinstance(seq,list) or not 1<=len(seq)<=8:invalid("Некорректная последовательность header-custom")
            items=[]
            for item in seq:
                keys(item,{"delay","rand","randRange","type","packet"},"Неподдерживаемый элемент header-custom")
                val={}
                if "delay" in item:val["delay"]=range_value(item["delay"],0,1000)
                rand=integer(item.get("rand",0),0,1024)
                if "rand" in item:val["rand"]=rand
                if "randRange" in item:val["randRange"]=range_value(item["randRange"],0,255)
                if "packet" in item:
                    if rand:invalid("Конфликт пакета и случайного заполнения header-custom")
                    fmt=item.get("type","array");packet=item["packet"]
                    if fmt in ("","array"):
                        if not isinstance(packet,list) or len(packet)>1024:invalid("Некорректный пакет header-custom")
                        packet=[integer(n,0,255) for n in packet]
                    elif fmt=="str":
                        if not isinstance(packet,str) or len(packet.encode("utf-8",errors="strict"))>1024:invalid("Некорректный пакет header-custom")
                    elif fmt=="hex":
                        if not isinstance(packet,str) or len(packet)>2048 or not re.fullmatch(r"(?:[0-9a-fA-F]{2})*",packet):invalid("Некорректный пакет header-custom")
                    elif fmt=="base64":
                        if not isinstance(packet,str) or len(packet)>1368:invalid("Некорректный пакет header-custom")
                        try:decoded=base64.b64decode(packet,validate=True)
                        except ValueError:invalid("Некорректный пакет header-custom")
                        if len(decoded)>1024:invalid("Слишком большой пакет header-custom")
                    else:reject("Неподдерживаемый формат пакета header-custom")
                    val["packet"]=packet
                    if "type" in item:val["type"]=fmt
                elif "type" in item:invalid("Формат без пакета header-custom")
                items.append(val)
            result.append(items)
        out[key]=result
    if not out.get("clients"):reject("TCP-маска header-custom без клиентской последовательности")
    return out

def sudoku_settings(doc):
    keys(doc,{"password","ascii","customTable","customTables","paddingMin","paddingMax","custom_table","custom_tables","padding_min","padding_max"},"Неподдерживаемая маска sudoku")
    out={}
    if "password" in doc:out["password"]=string(doc["password"],1024,empty=True)
    if "ascii" in doc:
        val=doc["ascii"]
        if val not in ("","prefer_entropy","prefer_ascii","up_ascii_down_entropy","up_entropy_down_ascii"):reject("Неподдерживаемый режим sudoku")
        out["ascii"]=val
    for modern,legacy in (("customTable","custom_table"),("customTables","custom_tables"),("paddingMin","padding_min"),("paddingMax","padding_max")):
        if modern in doc and legacy in doc:invalid("Конфликт параметров sudoku")
        if modern not in doc and legacy not in doc:continue
        value=doc.get(modern,doc.get(legacy))
        def table(s):
            if not isinstance(s,str) or (s!="" and (len(s)!=8 or s.count("x")!=2 or s.count("p")!=2 or s.count("v")!=4)):invalid("Некорректная таблица sudoku")
            return s
        if modern=="customTable":out[modern]=table(value)
        elif modern=="customTables":
            if not isinstance(value,list) or len(value)>8:invalid("Некорректные таблицы sudoku")
            out[modern]=[table(v) for v in value]
        else:out[modern]=integer(value,0,100)
    if out.get("paddingMin",0)>out.get("paddingMax",0):invalid("Некорректный диапазон sudoku")
    return out

def ports_value(value):
    if not isinstance(value,str) or len(value)>256:invalid("Некорректные порты QUIC")
    entries=value.split(",")
    if len(entries)>16:invalid("Слишком много диапазонов портов QUIC")
    for entry in entries:range_value(entry,1,65535)
    return value

def udphop_settings(doc):
    keys(doc,{"mode","interval","remotePorts"},"Неподдерживаемый UDP hop")
    mode=doc.get("mode")
    if mode not in ("intervallocal","intervalremote","intervallocal,intervalremote","perconnremote"):reject("Неподдерживаемый режим UDP hop")
    out={"mode":mode}
    if "interval" in doc:out["interval"]=range_value(doc["interval"],5,600)
    if "remotePorts" in doc:out["remotePorts"]=ports_value(doc["remotePorts"])
    return out

def finalmask(doc,quic):
    keys(doc,{"tcp","udp","quicParams"},"Неподдерживаемая структура FinalMask")
    out={}
    for family,allowed in (("tcp",{"fragment":fragment_settings,"header-custom":header_custom_tcp,"sudoku":sudoku_settings}),("udp",{"salamander":salamander_settings,"sudoku":sudoku_settings,"udphop":udphop_settings})):
        if family not in doc:continue
        masks=doc[family]
        if not isinstance(masks,list) or len(masks)>4:invalid("Некорректный список FinalMask")
        if family=="tcp" and quic and masks:reject("TCP-маска не соответствует QUIC")
        if family=="udp" and not quic and masks:reject("UDP-маска требует QUIC")
        result=[]
        for mask in masks:
            keys(mask,{"type","settings"},"Неподдерживаемая структура маски FinalMask")
            name=mask.get("type")
            if not isinstance(name,str) or name not in allowed:reject("Неподдерживаемый тип маски FinalMask")
            result.append({"type":name,"settings":allowed[name](mask.get("settings"))})
        if result:out[family]=result
    if "quicParams" in doc:
        if not quic:reject("Параметры QUIC не соответствуют транспорту")
        params=doc["quicParams"]
        if not isinstance(params,dict):invalid("Некорректные параметры QUIC")
        params=dict(params)
        if "udpHop" in params:
            # Old Xray share format migrated to a dedicated FinalMask UDP
            # udphop layer in 26.9.9. Same host only, explicit ports+interval.
            old=params.pop("udpHop")
            keys(old,{"ports","interval"},"Неподдерживаемый старый UDP hop")
            if "ports" not in old:invalid("Отсутствуют порты UDP hop")
            if len(out.get("udp",[]))>=4:invalid("Слишком много UDP-масок")
            if any(m["type"]=="udphop" for m in out.get("udp",[])):invalid("Конфликт UDP hop")
            hop={"mode":"intervallocal,intervalremote","remotePorts":ports_value(old["ports"])}
            if "interval" in old:hop["interval"]=range_value(old["interval"],5,600)
            out.setdefault("udp",[]).append({"type":"udphop","settings":hop})
        out["quicParams"]=quic_params(params)
    return out
def transport(q,security):
    typ=q.pop("type","tcp").lower()
    typ={"tcp":"raw","splithttp":"xhttp"}.get(typ,typ)
    if typ not in ("raw","ws","httpupgrade","grpc","xhttp"):reject("Неподдерживаемый транспорт VLESS Xray")
    header=q.pop("headerType","")
    if header not in ("","none"):reject("Неподдерживаемый заголовок VLESS Xray")
    host=q.pop("host","");path=q.pop("path","")
    if host:host_value(host)
    out={"network":typ}
    if typ=="raw":
        if host or path not in ("","/"):reject("Неподдерживаемый параметр RAW")
    elif typ in ("ws","httpupgrade"):
        if security=="reality":reject("REALITY не поддерживает данный транспорт")
        cfg={"path":checked_path(path or "/")}
        if host:cfg["host"]=host
        if typ=="ws":
            if "heartbeatPeriod" in q:cfg["heartbeatPeriod"]=integer(q.pop("heartbeatPeriod"),0,3600)
            ed=q.pop("ed","");eh=q.pop("eh","")
            if eh and eh!="Sec-WebSocket-Protocol":reject("Неподдерживаемый заголовок ранних данных")
            if ed:
                integer(ed,0,65535)
                parts=urllib.parse.urlsplit(cfg["path"])
                inner=uri_fields(parts.query)
                if "ed" in inner and inner["ed"]!=ed:invalid("Конфликт ранних данных")
                if "ed" not in inner:cfg["path"]+=("&" if parts.query else "?")+"ed="+ed
            # Existing inline ed is interpreted by Xray: validate its range.
            inner=uri_fields(urllib.parse.urlsplit(cfg["path"]).query)
            if "ed" in inner:integer(inner["ed"],0,65535)
        out["wsSettings" if typ=="ws" else "httpupgradeSettings"]=cfg
    elif typ=="grpc":
        if host or path:reject("Неподдерживаемый параметр gRPC")
        cfg={"serviceName":string(alias(q,("serviceName","service-name"),""),256,empty=True)}
        if "authority" in q:cfg["authority"]=string(q.pop("authority"),256,empty=True)
        mode=q.pop("mode","")
        if mode not in ("","gun","multi"):reject("Неподдерживаемый режим gRPC")
        if mode=="multi":cfg["multiMode"]=True
        if "multiMode" in q:
            val=strict_bool(q.pop("multiMode"))
            if mode and val!=(mode=="multi"):invalid("Конфликт режима gRPC")
            cfg["multiMode"]=val
        out["grpcSettings"]=cfg
    else:
        mode=q.pop("mode","auto")
        if mode not in ("","auto","packet-up","stream-up","stream-one"):reject("Неподдерживаемый режим XHTTP")
        cfg={"host":host,"path":checked_path(path or "/"),"mode":mode or "auto"}
        extra=q.pop("extra","")
        if extra:cfg.update(xhttp_extra(bounded_json(extra)))
        if cfg.get("uplinkDataPlacement") in ("cookie","header") and cfg["mode"]!="packet-up":reject("XHTTP размещение данных требует packet-up")
        out["xhttpSettings"]=cfg
    return out
def _convert_uri(uri):
    """Return private normalized node object or raise static ImportProblem.

    Only generated outbound fields can be passed to an eventual Xray runtime.
    No imported listeners, routing, DNS, paths, files or proxy/dialer chains.
    """
    if not isinstance(uri,str) or len(uri.encode("utf-8",errors="replace"))>MAX_URI:invalid("Слишком длинный URI Xray")
    if any(ord(c)<32 or ord(c)==127 for c in uri):invalid()
    if re.search(r"%(?![0-9a-fA-F]{2})",uri):invalid()
    try:u=urllib.parse.urlsplit(uri.strip());port=u.port
    except (ValueError,UnicodeError):invalid()
    proto={"hy2":"hysteria2"}.get(u.scheme,u.scheme)
    if proto not in ("vless","hysteria2"):reject("Протокол Xray не поддержан")
    if u.path not in ("","/"):reject("Неподдерживаемый путь URI Xray")
    host=host_value(u.hostname);port=integer(port if port is not None else (443 if proto=="hysteria2" else None),1,65535)
    q=uri_fields(u.query);no_insecure(q)
    security=q.pop("security","tls" if proto=="hysteria2" else "none").lower()
    if security not in ("tls","reality") or proto=="hysteria2" and security!="tls":reject("Xray требует защищённый транспорт")
    tls_key,tls=tls_config(q,host,security)
    fm=q.pop("fm",None)
    if proto=="vless":
        if u.password is not None:invalid("Неожиданный пароль VLESS")
        try:ident=str(uuid.UUID(urllib.parse.unquote(u.username or "",errors="strict")))
        except (ValueError,UnicodeError):invalid("Некорректный UUID VLESS")
        encryption=q.pop("encryption","none")
        if encryption!="none":reject("Дополнительное шифрование VLESS пока не поддержано")
        flow=q.pop("flow","")
        if flow not in ("","xtls-rprx-vision"):reject("Неподдерживаемый flow VLESS")
        stream=transport(q,security)
        if flow and stream["network"]!="raw":reject("Flow VLESS не соответствует транспорту")
        quic=stream["network"]=="xhttp" and tls.get("alpn")==["h3"]
        outbound={"protocol":"vless","settings":{"address":host,"port":port,"id":ident,"encryption":encryption,"flow":flow},"streamSettings":stream}
    else:
        auth=urllib.parse.unquote(u.username or "",errors="strict")
        if u.password is not None:auth+=":"+urllib.parse.unquote(u.password,errors="strict")
        string(auth,1024)
        if q.pop("type","tcp") not in ("","tcp","hysteria"):reject("Неподдерживаемый транспорт Hysteria2")
        stream={"network":"hysteria","hysteriaSettings":{"version":2,"auth":auth}}
        if "alpn" in tls and tls["alpn"]!=["h3"]:reject("Неподдерживаемый ALPN Hysteria2")
        quic=True
        outbound={"protocol":"hysteria","settings":{"address":host,"port":port,"version":2},"streamSettings":stream}
    stream.update(security=security,**{tls_key:tls})
    mask=finalmask(bounded_json(fm),quic) if fm is not None else {}
    if proto=="hysteria2":
        obfs=q.pop("obfs","");password=q.pop("obfs-password","")
        if obfs or password:
            if obfs!="salamander" or not password:reject("Неподдерживаемая маскировка Hysteria2")
            native={"type":"salamander","settings":salamander_settings({"password":password})}
            if "udp" in mask:
                if mask["udp"]!=[native]:reject("Конфликт маскировки Hysteria2 и FinalMask")
            else:mask["udp"]=[native]
        # Native bandwidth is not silently discarded; only explicit, identical
        # quicParams settings or a proven native mapping would be permissible.
        if "up" in q or "down" in q:reject("Параметры скорости Hysteria2 требуют отдельной проверки")
    if stream["network"]=="xhttp" and mask.get("quicParams",{}).get("congestion")=="brutal":reject("XHTTP не поддерживает QUIC brutal")
    if mask:stream["finalmask"]=mask
    if q:reject("Неподдерживаемые параметры URI Xray")
    canonical=json.dumps(outbound,sort_keys=True,ensure_ascii=False,allow_nan=False)
    ident="N-"+hashlib.sha256(("xray:"+canonical).encode()).hexdigest()[:20]
    outbound["tag"]=ident
    return {"id":ident,"label":safe_label(urllib.parse.unquote(u.fragment),ident),"backend":"xray","protocol":proto,"outbound":outbound}

def convert_uri(uri):
    try:return _convert_uri(uri)
    except ImportProblem:raise
    except (ValueError,TypeError,KeyError,AttributeError,UnicodeError,RecursionError,OverflowError):
        invalid("Некорректный URI Xray")

def validate_xray_node(node):
    """Rebuild and compare a stored outbound before passing it to a process.

    Never trust arbitrary stored JSON or an opaque node hash by itself. A URI
    is reconstructed from the finite generated schema in memory and converted
    through the same parser. Unknown keys fail the exact outbound comparison.
    Returns a newly generated outbound only (safe to compose into runtime).
    """
    try:
        if node.get("backend")!="xray":invalid("Некорректный тип узла Xray")
        ob=node["outbound"]
        raw=json.dumps(ob,ensure_ascii=False,allow_nan=False)
        if len(raw.encode("utf-8"))>MAX_URI:invalid("Слишком большой узел Xray")
        settings=ob["settings"];stream=ob["streamSettings"]
        proto=node["protocol"]
        if proto not in ("vless","hysteria2"):invalid("Некорректный протокол Xray")
        host=host_value(settings["address"])
        if ":" in host:host="["+host+"]"
        port=integer(settings["port"],1,65535)
        q={"security":stream["security"]}
        sec=stream["security"]
        t=stream["realitySettings" if sec=="reality" else "tlsSettings"]
        q["sni"]=t["serverName"];q["fp"]=t["fingerprint"]
        if "alpn" in t:q["alpn"]=",".join(t["alpn"])
        for src,dst in (("verifyPeerCertByName","vcn"),("echConfigList","ech"),("password","pbk"),("shortId","sid"),("spiderX","spx"),("mldsa65Verify","pqv")):
            if src in t:q[dst]=t[src]
        if proto=="vless":
            auth=settings["id"];q["flow"]=settings["flow"];q["encryption"]=settings["encryption"]
            network=stream["network"];q["type"]=network
            if network in ("ws","httpupgrade"):
                v=stream["wsSettings" if network=="ws" else "httpupgradeSettings"]
                q["path"]=v["path"]
                if "host" in v:q["host"]=v["host"]
                if "heartbeatPeriod" in v:q["heartbeatPeriod"]=v["heartbeatPeriod"]
            elif network=="grpc":
                v=stream["grpcSettings"]
                q["serviceName"]=v["serviceName"]
                if "authority" in v:q["authority"]=v["authority"]
                if "multiMode" in v:q["multiMode"]="1" if v["multiMode"] is True else "0"
            elif network=="xhttp":
                v=stream["xhttpSettings"]
                for k in ("host","path","mode"):q[k]=v[k]
                extra={k:value for k,value in v.items() if k not in ("host","path","mode")}
                if extra:q["extra"]=json.dumps(extra,ensure_ascii=False,allow_nan=False)
            elif network!="raw":reject("Неподдерживаемый транспорт Xray")
        else:auth=stream["hysteriaSettings"]["auth"]
        if "finalmask" in stream:q["fm"]=json.dumps(stream["finalmask"],ensure_ascii=False,allow_nan=False)
        # Encode userinfo, including Hysteria username:password, as one field.
        uri=proto+"://"+urllib.parse.quote(auth,safe="")+"@"+host+":"+str(port)+"?"+urllib.parse.urlencode(q)
        rebuilt=convert_uri(uri)
        if rebuilt["id"]!=node.get("id") or rebuilt["outbound"]!=ob:
            invalid("Сохранённая конфигурация Xray не соответствует проверенной схеме")
        return rebuilt["outbound"]
    except ImportProblem:raise
    except (ValueError,TypeError,KeyError,AttributeError,UnicodeError,RecursionError,OverflowError):
        invalid("Некорректная сохранённая конфигурация Xray")

MASK_TYPE_CLASSES=frozenset({"tcp_fragment","tcp_header_custom","tcp_sudoku","tcp_proxy_protocol","tcp_filter","tcp_xmc","tcp_other","udp_salamander","udp_header_custom","udp_sudoku","udp_udphop","udp_noise","udp_xdns","udp_xicmp","udp_mkcp_legacy","udp_filter","udp_realm","udp_turn","udp_other","quic_params","fm_malformed"})
def mask_type_classes(uri):
    """Fixed labels only, no raw keys/values or URI fragments in diagnostics."""
    try:
        if not isinstance(uri,str) or len(uri)>MAX_URI:return []
        q=uri_fields(urllib.parse.urlsplit(uri).query)
        if "fm" not in q:return []
        doc=bounded_json(q["fm"]);out=set()
        for family in ("tcp","udp"):
            if family not in doc:continue
            entries=doc[family]
            if not isinstance(entries,list):out.add(family+"_other");continue
            for item in entries[:16]:
                name=item.get("type") if isinstance(item,dict) else None
                label=family+"_"+name.replace("-","_") if isinstance(name,str) else ""
                out.add(label if label in MASK_TYPE_CLASSES else family+"_other")
        if "quicParams" in doc:out.add("quic_params")
        return sorted(out)
    except Exception:
        return ["fm_malformed"] if isinstance(uri,str) and re.search(r"(?:[?&])fm(?:=|&|$)",uri) else []

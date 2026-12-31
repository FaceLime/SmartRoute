"""Pure parser, compiler and route policy functions. No networking or OS writes."""
import base64, hashlib, ipaddress, json, re, urllib.parse, uuid
from copy import deepcopy

class UserError(Exception): pass
# group id, title, probe URL, acceptable response, initial policy, domain suffixes
PRESETS = [
("ru","Россия","https://ya.ru/","200-399","direct",["ru","рф","su","yandex.com","vk.com"]),
("4pda","4PDA","https://4pda.to/","200-399","vpn",["4pda.to","4pda.ru"]),
("store","Steam · магазин","https://store.steampowered.com/","200-399","direct_first",["store.steampowered.com","steamgames.com"]),
("community","Steam · сообщество","https://steamcommunity.com/","200-399","direct_first",["steamcommunity.com"]),
("downloads","Steam · загрузки","https://cdn.cloudflare.steamstatic.com/","200-399/404","direct_first",["steamcontent.com","steamstatic.com","steamserver.net","steamusercontent.com"]),
("steam_auth","Steam · авторизация","https://login.steampowered.com/","200-399/404","direct_first",["login.steampowered.com","steam-api.com","api.steampowered.com"]),
("steam_chat","Steam · чат","https://steamcommunity.com/chat/","200-399","direct_first",["steam-chat.com"]),
("steam","Steam · прочее","https://store.steampowered.com/","200-399","direct_first",["steampowered.com","valvesoftware.com"]),
("discord_media","Discord · медиа","https://cdn.discordapp.com/embed/avatars/0.png","200","vpn",["cdn.discordapp.com","media.discordapp.net","discordcdn.com"]),
("discord_voice","Discord · голос/видео","https://discord.com/api/v10/gateway","200-299","stable",["discord.media"]),
("discord","Discord · текст и обновления","https://discord.com/api/v10/gateway","200-299","vpn",["discord.com","discord.gg","discordapp.com","discordapp.net","discordstatus.com"]),
("youtube","YouTube","https://www.youtube.com/generate_204","200-299","latency",["youtube.com","youtu.be","googlevideo.com","ytimg.com","youtube-nocookie.com"]),
("opencode","OpenCode","https://opencode.ai/","200-399","stable",["opencode.ai"]),
("openai","OpenAI API","https://api.openai.com/v1/models","401","stable",["api.openai.com","openai.com"]),
("chatgpt","ChatGPT","https://chatgpt.com/","200-399","stable",["chatgpt.com","oaistatic.com","oaiusercontent.com"]),
("anthropic","Anthropic · Claude Web","https://claude.ai/","200-299","stable",["anthropic.com","claude.ai"]),
("gemini","Gemini","https://gemini.google.com/","200-399","stable",["gemini.google.com","generativelanguage.googleapis.com","aistudio.google.com"]),
("github","GitHub","https://github.com/","200-399","stable",["github.com","githubusercontent.com","githubassets.com"]),
("other_ai","Другие AI","https://openrouter.ai/","200-399","stable",["openrouter.ai","deepseek.com","kimi.com","groq.com"]),
("default","Остальные ресурсы","https://www.gstatic.com/generate_204","204","vpn",[])]
META={row[0]:row for row in PRESETS}
# Old results from the CDN root/Steam chat root do not measure the corrected
# public media object/web-chat endpoint. Preserve old SQLite rows, but never
# use them as current health evidence. Unchanged probes retain revision zero.
PROBE_REVISIONS={"steam_chat":1,"discord_media":1,"anthropic":1}
# Revision zero is still the separate unauthenticated API endpoint evidence.
CLAUDE_API_PROBE=("https://api.anthropic.com/v1/models","401/400",0)
SENSITIVE={"opencode","openai","chatgpt","anthropic","gemini","github","other_ai"}
MODES={"direct","vpn","direct_first","vpn_first","latency","stable","fixed","region","auto","block"}
LAN=["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve","IP-CIDR,10.0.0.0/8,DIRECT,no-resolve","IP-CIDR,172.16.0.0/12,DIRECT,no-resolve","IP-CIDR,192.168.0.0/16,DIRECT,no-resolve","IP-CIDR,169.254.0.0/16,DIRECT,no-resolve","IP-CIDR6,::1/128,DIRECT,no-resolve","IP-CIDR6,fc00::/7,DIRECT,no-resolve","IP-CIDR6,fe80::/10,DIRECT,no-resolve","DOMAIN,localhost,DIRECT",*[f"DOMAIN-SUFFIX,{s},DIRECT" for s in ("local","lan","home","home.arpa")]]
TYPES={"DOMAIN","DOMAIN-SUFFIX","IP-CIDR","IP-CIDR6","GEOIP","GEOSITE","PROCESS-NAME","PROCESS-PATH","NETWORK","DST-PORT"}
ALLOWED_TYPES={"vless","vmess","trojan","ss","hysteria2","tuic","socks5","http","anytls"}
# Only explicit Mihomo options; never forward a provider's arbitrary configuration.
# TLS certificate/key file paths and dialer-proxy are deliberately unavailable.
FIELDS={"type","server","port","uuid","password","cipher","alterId","tls","servername","sni","network","flow","udp","client-fingerprint","fingerprint","alpn","reality-opts","ws-opts","grpc-opts","h2-opts","http-opts","xhttp-opts","obfs","obfs-password","up","down","congestion-controller","udp-relay-mode","reduce-rtt","heartbeat-interval","disable-sni","ip-version","packet-encoding","global-padding","authenticated-length","username","skip-cert-verify","name-cert-verify","encryption","packet-addr","xudp","ports","hop-interval","plugin","plugin-opts","udp-over-tcp","udp-over-tcp-version","token","request-timeout","max-udp-relay-packet-size","fast-open","max-open-streams"}
XHTTP_STRINGS={"path","host","mode","x-padding-bytes","x-padding-key","x-padding-header","x-padding-placement","x-padding-method","uplink-http-method","session-placement","session-key","session-table","session-length","seq-placement","seq-key","uplink-data-placement","uplink-data-key","uplink-chunk-size","sc-max-each-post-bytes","sc-min-posts-interval-ms"}
XHTTP_REUSE={"max-concurrency","max-connections","c-max-reuse-times","h-max-request-times","h-max-reusable-secs","h-keep-alive-period"}
NESTED={"reality-opts":{"public-key","short-id","support-x25519mlkem768"},
        "ws-opts":{"path","headers","max-early-data","early-data-header-name","v2ray-http-upgrade","v2ray-http-upgrade-fast-open"},
        "grpc-opts":{"grpc-service-name","grpc-user-agent","ping-interval","max-connections","min-streams","max-streams"},
        "h2-opts":{"path","host"},"http-opts":{"path","headers","method"},
        "xhttp-opts":XHTTP_STRINGS|{"headers","no-grpc-header","x-padding-obfs-mode","max-receive-buffer-per-stream","reuse-settings","download-settings"}}
class ImportProblem(UserError):
    """Stable secret-free error for counting rejected individual records."""
    def __init__(self,reason,kind="invalid",field_names=(),hidden_fields=0):
        super().__init__(reason)
        self.kind=kind
        self.field_names=tuple(field_names)
        self.hidden_fields=int(hidden_fields)
def unsupported(reason="неподдерживаемые параметры"):
    raise ImportProblem(reason,"unsupported")
def safe_unknown_field(value):
    """Allow short, conventional protocol option *names*, never option values."""
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,24}",value):
        return None
    if re.search(r"(?i)^(?:ghp_|github_pat_|eyJ)|\d{5,}|[0-9a-f]{12,}|secret|pass(?:word|wd)|token|credential|private[-_]?key|api[-_]?key|authorization|bearer",value):
        return None
    # Long opaque alphanumerics are not useful names and can be identifiers.
    if len(value)>16 and not re.search(r"[-_]|[a-z][A-Z]",value):
        return None
    return value
def invalid(reason="некорректный узел"):
    raise ImportProblem(reason,"invalid")
def insecure():
    raise ImportProblem("отключена проверка TLS","insecure")

def initial():
    return {"subs":[],"groups":{g:{"mode":p,"pin":"","region":"","allow_direct":False,"selected":"","paused":False} for g,_,_,_,p,_ in PRESETS},"rules":[],"app_routes":{},"settings":{"active":60,"reserve":300,"inactive":900,"recover":120,"timeout":5,"errors":3,"successes":3,"cooldown":300,"parallel":4,"candidates":3,"geo":False,"auto":False},"last_good":None}
def safe_label(value, fallback):
    s=str(value or "").strip()[:100]
    if not s or re.search(r"https?://|\w+://|[0-9a-f]{8}-[0-9a-f]{4}-|[A-Za-z0-9_=-]{32,}",s,re.I):return fallback
    return "".join(c for c in s if c.isprintable()) or fallback
def unpack64(s):
    if not isinstance(s,str):invalid("некорректный Base64")
    s="".join(s.split())
    if not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}",s):
        invalid("некорректный Base64")
    try:
        # Strictly reject bytes outside standard/URL-safe Base64 alphabets.
        return base64.b64decode(s.rstrip("=")+"="*((-len(s.rstrip("=")))%4),altchars=b"-_",validate=True).decode("utf-8-sig")
    except (ValueError,UnicodeError):invalid("некорректный Base64")
def text_value(v,reason="некорректные данные",empty=False):
    if not isinstance(v,str) or (not empty and not v) or any(ord(c)<32 or ord(c)==127 for c in v):
        invalid(reason)
    return v
def boolean(v):
    if v is True or v in ("1","true","True","TRUE",1):return True
    if v is False or v in ("","0","false","False","FALSE",0,None):return False
    invalid("некорректное логическое значение")
def uint(v,lo=0,hi=2**31-1):
    if isinstance(v,bool) or not re.fullmatch(r"[0-9]+",str(v)):invalid("некорректное числовое значение")
    i=int(v)
    if not lo<=i<=hi:invalid("число вне допустимого диапазона")
    return i
def host_value(v):
    v=text_value(v,"некорректный адрес сервера")
    if v.startswith("[") and v.endswith("]"):v=v[1:-1]
    try:
        ipaddress.ip_address(v); return v
    except ValueError:pass
    try:v=v.encode("idna").decode("ascii")
    except UnicodeError:invalid("некорректный адрес сервера")
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+",v) or len(v)>253:invalid("некорректный адрес сервера")
    return v
def verify_keys(obj,keys,reason):
    if not isinstance(obj,dict):invalid("некорректные параметры транспорта")
    if set(obj)-keys:unsupported(reason)
def headers_value(obj,multi=False):
    if not isinstance(obj,dict):invalid("некорректные HTTP заголовки")
    for k,v in obj.items():
        if not isinstance(k,str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",k):
            invalid("некорректные HTTP заголовки")
        if multi:
            if not isinstance(v,list):invalid("некорректные HTTP заголовки")
            for z in v:text_value(z,"некорректные HTTP заголовки",empty=True)
        else:text_value(v,"некорректные HTTP заголовки",empty=True)
def range_ports(v):
    if not isinstance(v,str):invalid("некорректные диапазоны портов")
    for part in v.split(","):
        a=part.split("-")
        if len(a)>2:invalid("некорректные диапазоны портов")
        start=uint(a[0],1,65535)
        if len(a)==2 and uint(a[1],1,65535)<start:invalid("некорректные диапазоны портов")
    return v
def verify_reality(r):
    verify_keys(r,NESTED["reality-opts"],"неподдерживаемые параметры REALITY")
    text_value(r.get("public-key"),"отсутствует ключ REALITY")
    sid=r.get("short-id","")
    if not isinstance(sid,str) or not re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}",sid):invalid("некорректный short-id REALITY")
    if "support-x25519mlkem768" in r:r["support-x25519mlkem768"]=boolean(r["support-x25519mlkem768"])
def verify_xhttp(r):
    verify_keys(r,NESTED["xhttp-opts"],"неподдерживаемые параметры XHTTP")
    for k in XHTTP_STRINGS & set(r):text_value(r[k],"некорректные параметры XHTTP",empty=True)
    if r.get("mode","auto") not in {"auto","stream-one","stream-up","packet-up",""}:unsupported("режим XHTTP не поддержан")
    if "headers" in r:headers_value(r["headers"])
    for k in ("no-grpc-header","x-padding-obfs-mode"):
        if k in r:r[k]=boolean(r[k])
    if "max-receive-buffer-per-stream" in r:r["max-receive-buffer-per-stream"]=uint(r["max-receive-buffer-per-stream"])
    if "reuse-settings" in r:
        reuse=r["reuse-settings"]
        verify_keys(reuse,XHTTP_REUSE,"неподдерживаемые параметры XMUX")
        for k in XHTTP_REUSE & set(reuse):
            if k=="h-keep-alive-period":reuse[k]=uint(reuse[k])
            else:reuse[k]=text_value(str(reuse[k]),"некорректные параметры XMUX",empty=True)
    if "download-settings" in r:
        d=r["download-settings"]
        verify_keys(d,{"server","port","tls","alpn","servername","client-fingerprint","fingerprint","reality-opts","skip-cert-verify","name-cert-verify","path","host","headers","reuse-settings","max-receive-buffer-per-stream"},"неподдерживаемые параметры XHTTP download")
        if boolean(d.get("skip-cert-verify")):insecure()
        d.pop("skip-cert-verify",None)
        if "server" in d:d["server"]=host_value(d["server"])
        if "port" in d:d["port"]=uint(d["port"],1,65535)
        if "tls" in d:d["tls"]=boolean(d["tls"])
        if d.get("tls") is False and "reality-opts" in d:invalid("REALITY требует TLS")
        if "reality-opts" in d:verify_reality(d["reality-opts"])
        nested={k:d[k] for k in ("path","host","headers","reuse-settings","max-receive-buffer-per-stream") if k in d}
        verify_xhttp(nested)
        d.update(nested)
def normalize(raw):
    if not isinstance(raw,dict):invalid("не объект")
    x=deepcopy(raw)
    label=x.pop("name","")
    typ=x.get("type")
    if not isinstance(typ,str):invalid("нет типа протокола")
    if typ not in ALLOWED_TYPES:unsupported("протокол не поддержан")
    if set(x)-FIELDS:unsupported("неподдерживаемые параметры конфигурации")
    if boolean(x.get("skip-cert-verify")):insecure()
    x.pop("skip-cert-verify",None)
    if "tls" in x:x["tls"]=boolean(x["tls"])
    if typ in {"trojan","hysteria2","tuic","anytls"} and x.get("tls") is False:unsupported("обязательный TLS отсутствует")
    if typ=="ss" and x.get("tls"):unsupported("TLS для Shadowsocks задаётся через совместимый плагин")
    if typ in {"hysteria2","tuic"} and x.get("client-fingerprint"):unsupported("client-fingerprint не поддержан протоколом")
    for k,keys in NESTED.items():
        if k in x:verify_keys(x[k],keys,"неподдерживаемые параметры транспорта")
    if "reality-opts" in x:
        verify_reality(x["reality-opts"])
        if typ not in {"vless","vmess","trojan"}:unsupported("REALITY не поддержан протоколом")
        if not boolean(x.get("tls",typ=="trojan")):invalid("REALITY требует TLS")
    for n in ("ws-opts","http-opts"):
        if n in x and "headers" in x[n]:headers_value(x[n]["headers"],n=="http-opts")
    if "xhttp-opts" in x:
        verify_xhttp(x["xhttp-opts"])
        if x.get("tls") and x["xhttp-opts"].get("download-settings",{}).get("tls") is False:unsupported("XHTTP download без TLS не поддержан")
    net=x.get("network","tcp")
    if net not in {"tcp","ws","grpc","http","h2","xhttp"}:unsupported("транспорт не поддержан")
    if net=="xhttp" and typ!="vless":unsupported("XHTTP доступен только для VLESS")
    if net!="tcp" and typ not in {"vless","vmess","trojan"}:unsupported("транспорт не поддержан протоколом")
    if net in {"http","h2"} and typ not in {"vless","vmess"}:unsupported("транспорт не поддержан протоколом")
    for opt,transport in (("xhttp-opts","xhttp"),("ws-opts","ws"),("grpc-opts","grpc"),("h2-opts","h2"),("http-opts","http")):
        if opt in x and net!=transport:invalid("параметры не соответствуют транспорту")
    x["server"]=host_value(x.get("server"))
    if typ=="hysteria2" and x.get("port") in (None,"") and "ports" in x:x["port"]=re.split("[-,]",range_ports(x["ports"]))[0]
    x["port"]=uint(x.get("port"),1,65535)
    if typ in {"vless","vmess"} or typ=="tuic" and "token" not in x:
        try:x["uuid"]=str(uuid.UUID(x["uuid"]))
        except (KeyError,ValueError,TypeError,AttributeError):invalid("некорректный UUID")
    if typ=="tuic" and "token" in x:
        if {"uuid","password"} & set(x):invalid("смешаны TUIC v4 и v5")
        text_value(x["token"],"нет токена TUIC")
    if typ in {"trojan","ss","hysteria2","anytls"} or typ=="tuic" and "token" not in x:
        text_value(x.get("password"),"нет пароля")
    if typ=="ss":text_value(x.get("cipher"),"нет шифра Shadowsocks")
    if typ=="vless":
        if x.get("flow","") not in ("","xtls-rprx-vision"):unsupported("режим VLESS flow не поддержан")
        if x.get("encryption")=="none":x.pop("encryption")
        if "encryption" in x:text_value(x["encryption"],"некорректное шифрование VLESS",empty=True)
    if "ports" in x:range_ports(x["ports"])
    if "plugin" in x:
        if typ!="ss":unsupported("плагин не поддержан протоколом")
        plugin=x["plugin"];opts=x.get("plugin-opts",{})
        if plugin=="obfs":
            verify_keys(opts,{"mode","host"},"неподдерживаемые параметры SS obfs")
            if opts.get("mode") not in ("http","tls"):unsupported("режим SS obfs не поддержан")
        elif plugin=="v2ray-plugin":
            verify_keys(opts,{"mode","host","path","tls","headers","mux","skip-cert-verify","fingerprint"},"неподдерживаемые параметры SS v2ray-plugin")
            if boolean(opts.get("skip-cert-verify")):insecure()
            opts.pop("skip-cert-verify",None)
            if opts.get("mode","websocket")!="websocket":unsupported("режим SS v2ray-plugin не поддержан")
            if "headers" in opts:headers_value(opts["headers"])
        else:unsupported("плагин Shadowsocks не поддержан")
        x["plugin-opts"]=opts
    elif "plugin-opts" in x:invalid("нет типа плагина Shadowsocks")
    # JSON serialization also rejects recursive YAML aliases; non-standard data is refused.
    try:canonical=json.dumps(x,sort_keys=True,allow_nan=False,ensure_ascii=False)
    except (ValueError,TypeError,RecursionError):invalid("некорректные данные")
    if len(canonical)>65536:invalid("слишком большой узел")
    ident="N-"+hashlib.sha256(canonical.encode()).hexdigest()[:20]
    return {"id":ident,"label":safe_label(label,ident),"config":{"name":ident,**x}}

def xray_nodes(doc):
    """Conservative one-outbound conversion. Reject anything that would lose transport/security parameters."""
    if not isinstance(doc.get("outbounds"),list):
        yield ImportProblem("некорректный список Xray outbounds");return
    for ob in doc["outbounds"]:
        if not isinstance(ob,dict):
            yield ImportProblem("некорректный Xray outbound");continue
        if ob.get("protocol") in {"freedom","blackhole","dns"}:continue
        try:
            if set(ob)-{"protocol","settings","streamSettings","tag"}:raise UserError("Xray: дополнительные параметры")
            p=ob["protocol"]; settings=ob["settings"]
            label=ob.get("tag") or doc.get("remarks")
            if p in ("vless","vmess"):
                if set(settings)!={"vnext"} or len(settings["vnext"])!=1:raise UserError("Xray: сложный outbound")
                v=settings["vnext"][0]
                if set(v)!={"address","port","users"} or len(v["users"])!=1:raise UserError("Xray: сложные пользователи")
                u=v["users"][0]
                if set(u)-{"id","encryption","flow","security","alterId","level","email"} or u.get("level",0)!=0:raise UserError("Xray: параметры пользователя")
                x={"name":label,"type":p,"server":v["address"],"port":v["port"],"uuid":u["id"],"udp":True}
                if p=="vmess":x.update(cipher=u.get("security","auto"),alterId=u.get("alterId",0))
                elif u.get("flow"):x["flow"]=u["flow"]
                if p=="vless" and u.get("encryption","none") not in ("","none"):x["encryption"]=u["encryption"]
            elif p in ("trojan","shadowsocks"):
                if set(settings)!={"servers"} or len(settings["servers"])!=1:raise UserError("Xray: сложный outbound")
                v=settings["servers"][0]
                if set(v)-{"address","port","password","method","email","level"} or v.get("level",0)!=0:raise UserError("Xray: параметры сервера")
                x={"name":label,"type":"ss" if p=="shadowsocks" else p,"server":v["address"],"port":v["port"],"password":v["password"],"udp":True}
                if p=="shadowsocks":x["cipher"]=v["method"]
            else:raise UserError("Xray: протокол требует адаптер")
            s=ob.get("streamSettings",{})
            if set(s)-{"network","security","tlsSettings","realitySettings","wsSettings","grpcSettings","tcpSettings","rawSettings","xhttpSettings","splithttpSettings"}:raise UserError("Xray: нестандартный транспорт")
            net=s.get("network","tcp")
            if net=="raw":net="tcp"
            if net=="splithttp":net="xhttp"
            sec=s.get("security","none")
            if net not in {"tcp","ws","grpc","xhttp"} or sec not in {"none","tls","reality"}:raise UserError("Xray: транспорт требует адаптер")
            x["network"]=net
            if any(s.get(k) not in (None,{},{"header":{"type":"none"}}) for k in ("tcpSettings","rawSettings")):raise UserError("Xray: заголовок TCP")
            if sec in ("tls","reality"):
                if p=="shadowsocks":unsupported("TLS для Shadowsocks задаётся через совместимый плагин")
                x["tls"]=True
                tls=s.get("tlsSettings" if sec=="tls" else "realitySettings",{})
                x.update(xray_security(sec,tls,p))
            elif p=="trojan":unsupported("обязательный TLS отсутствует")
            if net=="ws":
                w=s.get("wsSettings",{})
                if set(w)-{"path","headers","host"}:raise UserError("Xray: расширенный WS")
                h=w.get("headers",{}) or ({"Host":w["host"]} if w.get("host") else {})
                x["ws-opts"]={"path":w.get("path","/"),**({"headers":h} if h else {})}
            if net=="grpc":
                g=s.get("grpcSettings",{})
                if set(g)-{"serviceName","multiMode"} or g.get("multiMode"):raise UserError("Xray: расширенный gRPC")
                x["grpc-opts"]={"grpc-service-name":g.get("serviceName","")}
            if net=="xhttp":
                if p!="vless":unsupported("XHTTP доступен только для VLESS")
                h=s.get("xhttpSettings",s.get("splithttpSettings",{}))
                verify_keys(h,{"host","path","mode","extra","downloadSettings"}|set(XHTTP_EXTRA)|{"xmux","noSSEHeader","scMaxBufferedPosts","scStreamUpServerSecs","serverMaxHeaderBytes"},"неподдерживаемые параметры XHTTP JSON")
                extra=h.get("extra",{})
                if isinstance(extra,str):
                    try:extra=json.loads(extra) if extra else {}
                    except ValueError:invalid("некорректный JSON XHTTP extra")
                if not isinstance(extra,dict):invalid("некорректный JSON XHTTP extra")
                extra=dict(extra)
                for k,v in h.items():
                    if k not in {"host","path","mode","extra"}:merge_once(extra,k,v)
                x["xhttp-opts"]=xhttp_opts(h.get("host",""),h.get("path",""),h.get("mode",""),extra,x)
            yield x
        except ImportProblem as e:yield e
        except UserError as e:yield ImportProblem(str(e),"unsupported")
        except (KeyError,TypeError,ValueError,AttributeError):yield ImportProblem("некорректный Xray outbound")
# The share-link mappings below match the corresponding Mihomo v1.19.36
# outbound options. Unknown nonempty fields are deliberately not discarded.
# Fixed public diagnostic vocabulary: one category per recognized field per
# URI record, even on rejected records. Never include a field value, nested
# key, credential, URI, hostname or user-provided label in the report.
SEMANTIC_CLASSES=frozenset({
    "fm_empty","fm_tcp_mask","fm_udp_mask","fm_tcp_udp_mask","fm_quic",
    "fm_other","fm_malformed","fm_oversize","fm_duplicate","fm_wrong_protocol",
    "heartbeat_zero","heartbeat_nonzero","heartbeat_invalid","heartbeat_duplicate",
    "heartbeat_wrong_transport",
})
FM_PROTOCOLS=frozenset({"vless","hysteria2"})
def _fm_object(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError("duplicate key")
        result[k]=v
    return result
def _reject_json_constant(value):
    raise ValueError("nonfinite JSON value")
def fm_class(value,protocol):
    # Xray FinalMask is percent-encoded JSON, not ignorable metadata.
    # Xray's StreamConfig.Build appends TCP/UDP masks only from those arrays
    # and builds QuicParams when nonnil; only known empty arrays/{} are a no-op.
    # Mihomo v1.19.36 has no generic FinalMask support.
    if protocol not in FM_PROTOCOLS:return "fm_wrong_protocol"
    if not isinstance(value,str):return "fm_malformed"
    if len(value.encode("utf-8",errors="replace"))>16384:return "fm_oversize"
    try:
        doc=json.loads(value,object_pairs_hook=_fm_object,parse_constant=_reject_json_constant)
    except (ValueError,TypeError,RecursionError):return "fm_malformed"
    if not isinstance(doc,dict):return "fm_other"
    if set(doc)-{"tcp","udp","quicParams"}:return "fm_other"
    if "quicParams" in doc:return "fm_quic"
    if any(not isinstance(doc[k],list) for k in doc):return "fm_other"
    tcp=bool(doc.get("tcp"));udp=bool(doc.get("udp"))
    return "fm_tcp_udp_mask" if tcp and udp else "fm_tcp_mask" if tcp else "fm_udp_mask" if udp else "fm_empty"
def heartbeat_class(value,protocol,transport):
    # Xray websocket/connection.go only starts the periodic Ping task when
    # uint32 HeartbeatPeriod is nonzero. No equivalent option exists in
    # Mihomo's WSOptions; gRPC PingInterval is not a WebSocket equivalent.
    if protocol!="vless" or transport.lower()!="ws":
        return "heartbeat_wrong_transport"
    if value=="0":return "heartbeat_zero"
    if isinstance(value,str) and re.fullmatch(r"[1-9][0-9]{0,9}",value) and int(value)<=4294967295:
        return "heartbeat_nonzero"
    return "heartbeat_invalid"
def query_dict(value,semantic_counts=None,protocol=None):
    try:pairs=urllib.parse.parse_qsl(value,keep_blank_values=True,errors="strict",max_num_fields=100)
    except (ValueError,UnicodeError):invalid("некорректные параметры URI")
    if protocol is not None:
        transport=next((v for k,v in pairs if k=="type"),"tcp")
        for key in ("fm","heartbeatPeriod"):
            values=[v for k,v in pairs if k==key]
            if not values:continue
            category=("fm_duplicate" if key=="fm" else "heartbeat_duplicate") if len(values)>1 else (
                fm_class(values[0],protocol) if key=="fm" else heartbeat_class(values[0],protocol,transport))
            if semantic_counts is not None:semantic_counts[category]=semantic_counts.get(category,0)+1
        if any(sum(k==key for k,_ in pairs)>1 for key in ("fm","heartbeatPeriod")):
            invalid("повтор параметра fm/heartbeatPeriod")
    q={}
    for k,v in pairs:
        if k in q and q[k]!=v:invalid("повтор параметра URI с разными значениями")
        q[k]=v
    return q
def pop_alias(q,names,default=""):
    found=[q.pop(k) for k in names if k in q]
    if not found:return default
    chosen=next((v for v in found if v not in ("",None)),found[0])
    if any(v not in ("",None,chosen) for v in found):invalid("конфликт параметров URI")
    return chosen
def check_insecure(q):
    for k in ("allowInsecure","allow_insecure","insecure","skip-cert-verify","skipCertVerify","insecureSkipVerify"):
        if k in q and boolean(q.pop(k)):insecure()
def unknown(q,reason):
    # Reject even blank unknown fields: an unknown option may mean a default
    # specific to the provider. Only explicitly understood metadata is ignored.
    if q:
        names=[];hidden=0
        for key in q:
            sanitized=safe_unknown_field(key)
            if sanitized is None or len(names)>=16:hidden+=1
            elif sanitized not in names:names.append(sanitized)
        raise ImportProblem(reason,"unsupported",names,hidden)
def range_string(v):
    if isinstance(v,int) and not isinstance(v,bool):return str(uint(v))
    if not isinstance(v,str) or not re.fullmatch(r"[0-9]+(?:-[0-9]+)?",v):invalid("некорректный диапазон XHTTP")
    a=v.split("-")
    if len(a)==2 and uint(a[0])>uint(a[1]):invalid("некорректный диапазон XHTTP")
    return v
XHTTP_EXTRA={
    "xPaddingBytes":"x-padding-bytes","xPaddingKey":"x-padding-key","xPaddingHeader":"x-padding-header","xPaddingPlacement":"x-padding-placement","xPaddingMethod":"x-padding-method",
    "uplinkHTTPMethod":"uplink-http-method","sessionIDPlacement":"session-placement","sessionPlacement":"session-placement","sessionIDKey":"session-key","sessionKey":"session-key","sessionIDTable":"session-table",
    "sessionIDLength":"session-length","seqPlacement":"seq-placement","seqKey":"seq-key","uplinkDataPlacement":"uplink-data-placement","uplinkDataKey":"uplink-data-key","uplinkChunkSize":"uplink-chunk-size","scMaxEachPostBytes":"sc-max-each-post-bytes","scMinPostsIntervalMs":"sc-min-posts-interval-ms",
    "noGRPCHeader":"no-grpc-header","xPaddingObfsMode":"x-padding-obfs-mode","maxReceiveBufferPerStream":"max-receive-buffer-per-stream","headers":"headers"}
XHTTP_RANGES={"xPaddingBytes","sessionIDLength","uplinkChunkSize","scMaxEachPostBytes","scMinPostsIntervalMs"}
XHTTP_XMUX={"maxConcurrency":"max-concurrency","maxConnections":"max-connections","cMaxReuseTimes":"c-max-reuse-times","hMaxRequestTimes":"h-max-request-times","hMaxReusableSecs":"h-max-reusable-secs","hKeepAlivePeriod":"h-keep-alive-period"}
def merge_once(target,k,v):
    if k in target and target[k]!=v:invalid("конфликт параметров XHTTP")
    target[k]=v
def xhttp_reuse(d):
    verify_keys(d,set(XHTTP_XMUX),"неподдерживаемые параметры XMUX")
    return {dst:uint(d[src]) if src=="hKeepAlivePeriod" else range_string(d[src]) for src,dst in XHTTP_XMUX.items() if src in d and d[src] not in ("",None)}
def xhttp_download(d,orig):
    verify_keys(d,{"address","port","network","security","tlsSettings","realitySettings","xhttpSettings"},"неподдерживаемые параметры XHTTP download")
    if d.get("network","xhttp") not in {"xhttp","splithttp"}:unsupported("транспорт XHTTP download не поддержан")
    x={}
    if "address" in d:x["server"]=host_value(d["address"])
    if "port" in d:x["port"]=uint(d["port"],1,65535)
    sec=d.get("security")
    if sec is not None:
        if sec not in ("tls","reality"):
            # Never weaken an already protected XHTTP connection.
            unsupported("XHTTP download без TLS не поддержан")
        x["tls"]=True
        t=d.get("tlsSettings",{}) if sec=="tls" else d.get("realitySettings",{})
        x.update(xray_security(sec,t,"vless"))
        if sec=="tls" and orig.get("reality-opts"):
            # Mihomo inherits Reality settings when omitted; cannot express
            # switching from REALITY to ordinary TLS losslessly.
            unsupported("смешанный TLS/REALITY XHTTP download не поддержан")
    elif d.get("tlsSettings") or d.get("realitySettings"):unsupported("неясный TLS для XHTTP download")
    transport=d.get("xhttpSettings",{})
    verify_keys(transport,{"path","host","headers","extra"},"неподдерживаемые параметры XHTTP download")
    for k in ("path","host","headers"):
        if k in transport:x[k]=transport[k]
    extra=transport.get("extra",{})
    if isinstance(extra,str):
        try:extra=json.loads(extra)
        except (ValueError,TypeError):invalid("некорректный JSON XHTTP download")
    verify_keys(extra,{"xmux","maxReceiveBufferPerStream"},"неподдерживаемые параметры XHTTP download")
    if "xmux" in extra:x["reuse-settings"]=xhttp_reuse(extra["xmux"])
    if "maxReceiveBufferPerStream" in extra:x["max-receive-buffer-per-stream"]=uint(extra["maxReceiveBufferPerStream"])
    return x
def xhttp_opts(host,path,mode,extra,orig):
    opts={}
    if host:opts["host"]=text_value(host,"некорректный XHTTP host")
    if path:opts["path"]=text_value(path,"некорректный XHTTP path")
    if mode:opts["mode"]=mode
    if isinstance(extra,str):
        try:extra=json.loads(extra) if extra else {}
        except (ValueError,TypeError):invalid("некорректный JSON XHTTP extra")
    server_only={"noSSEHeader","scMaxBufferedPosts","scStreamUpServerSecs","serverMaxHeaderBytes"}
    verify_keys(extra,set(XHTTP_EXTRA)|{"xmux","downloadSettings"}|server_only,"неподдерживаемые параметры XHTTP extra")
    # These documented server-only knobs have no meaning in an outbound.
    # Do not silently drop any other unknown transport option.
    for src,dst in XHTTP_EXTRA.items():
        if src not in extra:continue
        v=extra[src]
        if src in XHTTP_RANGES:v=range_string(v)
        elif src in ("noGRPCHeader","xPaddingObfsMode"):v=boolean(v)
        elif src=="maxReceiveBufferPerStream":v=uint(v)
        elif src!="headers":v=text_value(v,"некорректный параметр XHTTP",empty=True)
        merge_once(opts,dst,v)
    if "xmux" in extra:opts["reuse-settings"]=xhttp_reuse(extra["xmux"])
    if "downloadSettings" in extra:opts["download-settings"]=xhttp_download(extra["downloadSettings"],orig)
    verify_xhttp(opts)
    return opts
def xray_security(sec,t,typ):
    if not isinstance(t,dict):invalid("некорректные параметры TLS")
    t=dict(t);check_insecure(t)
    x={}
    if sec not in ("tls","reality"):unsupported("TLS/REALITY не поддержан")
    servername=t.pop("serverName","")
    if servername:x["servername" if typ in ("vless","vmess") else "sni"]=servername
    fp=t.pop("fingerprint","")
    if fp:x["client-fingerprint"]=fp
    if "alpn" in t:
        a=t.pop("alpn")
        if not isinstance(a,list) or any(not isinstance(v,str) or not v for v in a):invalid("некорректный ALPN")
        if a:x["alpn"]=a
    if sec=="reality":
        key=pop_alias(t,("publicKey","password"))
        if not key:invalid("отсутствует ключ REALITY")
        x["reality-opts"]={"public-key":key,"short-id":t.pop("shortId","")}
        if "supportX25519MLKEM768" in t:x["reality-opts"]["support-x25519mlkem768"]=boolean(t.pop("supportX25519MLKEM768"))
        # Xray's optional failed-auth crawler path does not participate in
        # establishing the authenticated proxy tunnel (Mihomo has no crawler).
        t.pop("spiderX",None);t.pop("show",None)
        if "mldsa65Verify" in t and not t["mldsa65Verify"]:t.pop("mldsa65Verify")
        x.setdefault("client-fingerprint","chrome")
    unknown(t,"неподдерживаемые параметры TLS/REALITY")
    return x
def uri_tls(q,x,sec):
    typ=x["type"]
    if sec not in {"none","tls","reality"}:unsupported("режим TLS не поддержан")
    if typ in {"trojan","hysteria2","tuic","anytls"} and sec=="none":unsupported("обязательный TLS отсутствует")
    if typ in {"vless","vmess","trojan","hysteria2","tuic"}:x["tls"]=sec!="none"
    elif sec=="reality":unsupported("REALITY не поддержан протоколом")
    sni=pop_alias(q,("sni","servername","peer"))
    fp=pop_alias(q,("fp","client-fingerprint"))
    pin=pop_alias(q,("pcs","pinSHA256","fingerprint"))
    alpn=q.pop("alpn","")
    if sec=="none" and any((sni,fp,pin,alpn)):invalid("TLS-параметры без TLS")
    if sni:x["servername" if typ in ("vless","vmess") else "sni"]=sni
    if fp:x["client-fingerprint"]=fp
    if pin:x["fingerprint"]=pin
    if alpn:x["alpn"]=[text_value(a.strip(),"некорректный ALPN") for a in alpn.split(",")]
    key=pop_alias(q,("pbk","publicKey"));sid=q.pop("sid","")
    if sec=="reality":
        if typ not in ("vless","vmess","trojan"):unsupported("REALITY не поддержан протоколом")
        if not key:invalid("отсутствует ключ REALITY")
        x["reality-opts"]={"public-key":key,"short-id":sid}
        if "support-x25519mlkem768" in q:x["reality-opts"]["support-x25519mlkem768"]=boolean(q.pop("support-x25519mlkem768"))
        # See xray_security(): crawler behavior after failed authentication,
        # not an authentication/connection parameter.
        pop_alias(q,("spx","spiderX"))
        x.setdefault("client-fingerprint","chrome")
        # A nonempty additional PQ signature verifier cannot be safely dropped.
        if "pqv" in q and not q["pqv"]:q.pop("pqv")
        if "mldsa65Verify" in q and not q["mldsa65Verify"]:q.pop("mldsa65Verify")
    elif key or sid:invalid("ключ REALITY вне режима REALITY")
    if sec!="reality" and any(k in q for k in ("spx","spiderX")):
        if pop_alias(q,("spx","spiderX")):invalid("параметр REALITY вне режима REALITY")
def uri_transport(q,x,net):
    typ=x["type"];net=net.lower() or "tcp"
    if net=="raw":net="tcp"
    header=q.pop("headerType","").lower()
    if net=="tcp" and header=="http":net="http"
    elif net=="http" and header in ("","none"):net="h2"
    elif header not in ("","none"):unsupported("заголовок транспорта не поддержан")
    if net=="splithttp":net="xhttp"
    if net not in {"tcp","http","h2","ws","httpupgrade","grpc","xhttp"}:unsupported("транспорт URI не поддержан")
    if net=="xhttp" and typ!="vless":unsupported("XHTTP доступен только для VLESS")
    if net in ("http","h2") and typ not in ("vless","vmess"):unsupported("HTTP transport не поддержан протоколом")
    x["network"]="ws" if net=="httpupgrade" else net
    host=q.pop("host","");path=q.pop("path","")
    if net in ("ws","httpupgrade"):
        opts={"path":path or "/"}
        if host:opts["headers"]={"Host":host}
        # Xray commonly encodes early-data options as ...?ed=2048
        # inside the WS path, or as separate URI fields.
        parts=urllib.parse.urlsplit(opts["path"])
        inner=query_dict(parts.query)
        if "ed" in inner:
            v=inner.pop("ed")
            merge_once(q,"ed",v)
        if "eh" in inner:
            merge_once(q,"eh",inner.pop("eh"))
        if len(inner)!=len(query_dict(parts.query)):
            # Strip only the ED/EH parameters, preserve all other path query
            # components byte-for-byte; AEAD signatures may cover them.
            remain=[p for p in parts.query.split("&") if urllib.parse.unquote_plus(p.split("=",1)[0]) not in {"ed","eh"}]
            opts["path"]=urllib.parse.urlunsplit((parts.scheme,parts.netloc,parts.path,"&".join(remain),parts.fragment))
        if net=="httpupgrade":opts["v2ray-http-upgrade"]=True
        ed=q.pop("ed","");eh=q.pop("eh","")
        if ed:
            n=uint(ed,0,65535)
            if net=="httpupgrade":opts["v2ray-http-upgrade-fast-open"]=bool(n)
            else:
                opts["max-early-data"]=n
                opts["early-data-header-name"]=eh or "Sec-WebSocket-Protocol"
        elif eh:opts["early-data-header-name"]=eh
        x["ws-opts"]=opts
    elif net=="grpc":
        service=pop_alias(q,("serviceName","service-name"),path)
        if path and service!=path:invalid("конфликт параметров gRPC")
        # Xray's authority and multi mode do not map to Mihomo service name.
        # A host identical to explicit TLS SNI/address does not change it.
        authority=pop_alias(q,("authority",),host)
        if authority and authority not in (x.get("servername"),x.get("sni"),x.get("server")):unsupported("нестандартный authority gRPC")
        mode=q.pop("mode","")
        if mode not in ("","gun","single"):unsupported("режим gRPC не поддержан")
        if boolean(q.pop("multiMode",False)):unsupported("режим gRPC не поддержан")
        x["grpc-opts"]={"grpc-service-name":service}
    elif net=="xhttp":
        mode=q.pop("mode","");extra=q.pop("extra","")
        x["xhttp-opts"]=xhttp_opts(host,path,mode,extra,x)
        if "downloadSettings" in q:
            try:download=json.loads(q.pop("downloadSettings"))
            except (TypeError,ValueError):invalid("некорректный JSON XHTTP download")
            merge_once(x["xhttp-opts"],"download-settings",xhttp_download(download,x))
    elif net=="h2":
        x["h2-opts"]={"path":path or "/",**({"host":host.split(",")} if host else {})}
    elif net=="http":
        x["http-opts"]={"path":[path or "/"],**({"headers":{"Host":[host]}} if host else {})}
        if "method" in q:x["http-opts"]["method"]=q.pop("method")
    elif host or path:
        # Some Xray export tools append empty/default RAW path; only harmless
        # '/' and identical explicit server names are metadata.
        if path not in ("","/") or host not in ("",x.get("servername"),x.get("server")):unsupported("нестандартные параметры TCP")
def parse_vmess_json(encoded):
    try:d=json.loads(unpack64(encoded))
    except (ValueError,TypeError):invalid("некорректный JSON VMess")
    if not isinstance(d,dict):invalid("некорректный JSON VMess")
    d=dict(d);check_insecure(d)
    x={"type":"vmess","name":d.pop("ps",""),"server":d.pop("add",None),"port":d.pop("port",None),"uuid":d.pop("id",None),"alterId":uint(d.pop("aid",0),0,65535),"cipher":d.pop("scy","auto") or "auto","udp":True}
    d.pop("v",None)
    q={}
    for a,b in (("type","headerType"),("host","host"),("path","path"),("sni","sni"),("fp","fp"),("alpn","alpn"),("ed","ed"),("eh","eh"),("mode","mode"),("serviceName","serviceName")):
        if a in d:q[b]=d.pop(a)
    for k in list(q):
        if q[k] is None:q[k]=""
        elif not isinstance(q[k],str):q[k]=str(q[k]) if isinstance(q[k],int) else invalid("некорректные параметры VMess")
    sec=str(d.pop("tls","") or "none").lower()
    uri_tls(q,x,sec)
    uri_transport(q,x,str(d.pop("net","tcp")))
    unknown(d,"неподдерживаемые параметры VMess")
    unknown(q,"неподдерживаемые параметры VMess")
    return x
def ss_plugin(value):
    parts=value.split(";");kind=parts[0];q={}
    for part in parts[1:]:
        if not part:continue
        k,sep,v=part.partition("=");v=v if sep else "true"
        merge_once(q,k,v)
    check_insecure(q)
    if kind in {"simple-obfs","obfs-local","obfs"}:
        mode=pop_alias(q,("obfs","mode"));host=pop_alias(q,("obfs-host","host"))
        unknown(q,"неподдерживаемые параметры SS obfs")
        return {"plugin":"obfs","plugin-opts":{"mode":mode,**({"host":host} if host else {})}}
    if kind=="v2ray-plugin":
        mode=pop_alias(q,("mode","obfs"),"websocket")
        opts={"mode":mode}
        if "tls" in q:opts["tls"]=boolean(q.pop("tls"))
        if "mux" in q:opts["mux"]=boolean(q.pop("mux"))
        host=pop_alias(q,("host","obfs-host"))
        if host:opts["host"]=host
        if "path" in q:opts["path"]=q.pop("path")
        unknown(q,"неподдерживаемые параметры SS v2ray-plugin")
        return {"plugin":"v2ray-plugin","plugin-opts":opts}
    unsupported("плагин Shadowsocks не поддержан")
def parse_uri(line,semantic_counts=None):
    if not isinstance(line,str) or len(line)>65536:invalid("слишком длинный URI")
    line=line.strip().lstrip("\ufeff")
    # URI scheme is case-insensitive; preserve base64/userinfo case.
    prefix,sep,body=line.partition("://")
    if not sep or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]*",prefix):invalid("некорректный URI")
    typ=prefix.lower()
    if typ=="vmess" and "@" not in body.split("#",1)[0]:
        return parse_vmess_json(body.split("#",1)[0])
    typ={"hy2":"hysteria2","socks":"socks5","socks5h":"socks5","https":"http"}.get(typ,typ)
    if typ not in ALLOWED_TYPES:unsupported("протокол URI не поддержан")
    line=typ+"://"+body
    # Legacy Shadowsocks uses base64(method:pass@server:port) as the whole body.
    if typ=="ss" and "@" not in body.split("#",1)[0].split("?",1)[0]:
        encoded,sep,fragment=body.partition("#")
        encoded,sep2,query=encoded.partition("?")
        decoded=unpack64(urllib.parse.unquote(encoded.rstrip("/")))
        auth,sep3,dest=decoded.rpartition("@")
        if not sep3:invalid("некорректный URI Shadowsocks")
        # quote decoded auth, preserving the method/password separator
        method,sep4,password=auth.partition(":")
        if not sep4:invalid("некорректный URI Shadowsocks")
        line="ss://"+urllib.parse.quote(method,safe="")+":"+urllib.parse.quote(password,safe="")+"@"+dest+("?"+query if sep2 else "")+("#"+fragment if sep else "")
    ports=""
    if typ=="hysteria2":
        m=re.match(r"^(hysteria2://[^/?#]*?@(?:\[[^]]+\]|[^:/?#]+):)([0-9,-]+)(.*)$",line)
        if m and any(c in m.group(2) for c in ",-"):
            ports=range_ports(m.group(2));line=m.group(1)+re.split("[-,]",ports)[0]+m.group(3)
    try:u=urllib.parse.urlsplit(line);q=query_dict(u.query,semantic_counts,typ);port=u.port
    except (ValueError,UnicodeError):invalid("некорректный URI")
    if u.path not in ("","/"):unsupported("нестандартный путь URI")
    x={"type":typ,"name":urllib.parse.unquote(u.fragment),"server":u.hostname,"port":port if port is not None else (443 if typ=="hysteria2" else None),"udp":True}
    check_insecure(q)
    if "fm" in q and fm_class(q["fm"],typ)=="fm_empty":q.pop("fm")
    if "heartbeatPeriod" in q and heartbeat_class(q["heartbeatPeriod"],typ,q.get("type","tcp"))=="heartbeat_zero":q.pop("heartbeatPeriod")
    if typ=="ss":
        auth=urllib.parse.unquote(u.username or "")
        if u.password is not None:auth+=":"+urllib.parse.unquote(u.password)
        else:auth=unpack64(auth)
        cipher,sep,password=auth.partition(":")
        if not sep:invalid("некорректные данные Shadowsocks")
        x.update(cipher=cipher,password=password)
        if "plugin" in q and q["plugin"]:x.update(ss_plugin(q.pop("plugin")))
        elif "plugin" in q:q.pop("plugin")
        uot=pop_alias(q,("uot","udp-over-tcp"))
        if uot:x["udp-over-tcp"]=boolean(uot)
        if "udp-over-tcp-version" in q:x["udp-over-tcp-version"]=uint(q.pop("udp-over-tcp-version"),1,2)
        unknown(q,"неподдерживаемые параметры URI Shadowsocks")
        return x
    if typ in ("http","socks5"):
        if u.username is not None:x["username"]=urllib.parse.unquote(u.username)
        if u.password is not None:x["password"]=urllib.parse.unquote(u.password)
        sec=q.pop("security","tls" if prefix.lower()=="https" else "none")
        if sec not in ("none","tls"):unsupported("режим TLS не поддержан")
        if prefix.lower()=="https" and sec!="tls":unsupported("HTTPS без TLS не поддержан")
        x["tls"]=sec=="tls"
        uri_tls(q,x,sec);unknown(q,"неподдерживаемые параметры HTTP/SOCKS5")
        return x
    if typ in ("vless","vmess"):
        if u.password is not None:invalid("неожиданный пароль VLESS/VMess")
        x["uuid"]=urllib.parse.unquote(u.username or "")
    elif typ=="tuic":
        if u.password is None:x["token"]=urllib.parse.unquote(u.username or "")
        else:x.update(uuid=urllib.parse.unquote(u.username or ""),password=urllib.parse.unquote(u.password))
    else:
        # Hysteria2 userinfo can be raw 'user:pass' or percent-encoded.
        auth=urllib.parse.unquote(u.username or "")
        if u.password is not None:auth+=":"+urllib.parse.unquote(u.password)
        x["password"]=auth
    sec=q.pop("security","none" if typ in ("vless","vmess") else "tls").lower()
    uri_tls(q,x,sec)
    if typ in ("vless","vmess"):
        enc=q.pop("encryption","none" if typ=="vless" else "auto")
        if typ=="vless":
            if enc not in ("","none"):x["encryption"]=enc
            flow=q.pop("flow","")
            if flow:x["flow"]=flow
        else:x.update(cipher=enc or "auto",alterId=uint(q.pop("alterId",0),0,65535))
        packet=pop_alias(q,("packetEncoding","packet-encoding"))
        if packet:
            if packet not in ("none","packet","packetaddr","xudp"):unsupported("тип пакетного кодирования не поддержан")
            if packet=="none":x["xudp"]=False
            else:x["packet-encoding"]="packetaddr" if packet=="packet" else packet
    if typ in ("vless","vmess","trojan"):uri_transport(q,x,q.pop("type","tcp"))
    elif q.pop("type","tcp") not in ("","tcp"):unsupported("транспорт URI не поддержан")
    if typ=="hysteria2":
        if ports:x["ports"]=ports
        if "mport" in q:merge_once(x,"ports",range_ports(q.pop("mport")))
        if "ports" in q:merge_once(x,"ports",range_ports(q.pop("ports")))
        if "hop-interval" in q:x["hop-interval"]=range_string(q.pop("hop-interval"))
        for k in ("obfs","obfs-password","up","down"):
            if k in q:x[k]=q.pop(k)
    if typ=="tuic":
        for names,dst,convert in [(("congestion_control","congestion-controller"),"congestion-controller",lambda v:v),(("udp_relay_mode","udp-relay-mode"),"udp-relay-mode",lambda v:v),(("disable_sni","disable-sni"),"disable-sni",boolean),(("reduce_rtt","reduce-rtt"),"reduce-rtt",boolean),(("heartbeat_interval","heartbeat-interval"),"heartbeat-interval",uint),(("request_timeout","request-timeout"),"request-timeout",uint)]:
            v=pop_alias(q,names)
            if v!="":x[dst]=convert(v)
    unknown(q,"неподдерживаемые параметры URI "+{"vless":"VLESS","vmess":"VMess","trojan":"Trojan","hysteria2":"Hysteria2","tuic":"TUIC","anytls":"AnyTLS"}[typ])
    return x
def parse(text):
    if not isinstance(text,str) or len(text.encode("utf-8",errors="replace"))>4_000_000:raise UserError("Файл больше 4 МБ")
    text=text.strip().lstrip("\ufeff")
    if not text:raise UserError("Пустая подписка")
    fmt="URI";records=[]
    # Wrapped/padded standard and URL-safe Base64. Decode once; no network I/O.
    if "://" not in text and re.fullmatch(r"[A-Za-z0-9+/_=\-\s]+",text):
        try:
            decoded=unpack64(text)
            if "://" in decoded:text=decoded;fmt="Base64 URI"
        except ImportProblem:pass
    lines=[line.strip().lstrip("\ufeff") for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    is_uri=not text.lstrip().startswith(("{","[")) and any(re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://",z) for z in lines) and not any(re.match(r"^proxies\s*:",z) for z in lines)
    if is_uri:
        for line in lines:records.append(line)
    else:
        try:doc=json.loads(text);fmt="JSON"
        except Exception:
            try:
                import yaml
                if any(isinstance(t,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken)) for t in yaml.scan(text)):raise UserError("YAML с anchors/aliases не поддерживается")
                doc=yaml.safe_load(text);fmt="Clash/YAML"
            except ImportError:raise UserError("YAML требует необязательный модуль PyYAML. Запустите Setup.cmd вручную для установки совместимого колеса; если для вашей версии Python его нет, импортируйте JSON, URI или Base64 вместо YAML.")
            except Exception:raise UserError("Не удалось распознать формат")
        docs=doc if isinstance(doc,list) else [doc]
        for d in docs:
            if isinstance(d,dict) and isinstance(d.get("proxies"),list):records.extend(d["proxies"])
            elif isinstance(d,dict) and "outbounds" in d:
                fmt="Xray JSON";records.extend(xray_nodes(d))
            elif isinstance(d,dict) and "type" in d:records.append(d)
            elif isinstance(d,str):records.append(d)
            else:records.append(ImportProblem("неизвестный формат записи","invalid"))
    nodes={};reasons={};counts={"unsupported":0,"invalid":0,"insecure":0};dupes=0;unsupported_fields={};hidden_fields=0;semantic_counts={};mask_types={}
    from xray_convert import convert_uri,mask_type_classes
    def reject(e):
        nonlocal hidden_fields
        # Reasons must be static strings produced in this module.
        kind=e.kind if isinstance(e,ImportProblem) else "unsupported"
        reason=str(e) if isinstance(e,(ImportProblem,UserError)) else "некорректный узел"
        counts[kind]+=1
        reasons[reason]=reasons.get(reason,0)+1
        if isinstance(e,ImportProblem):
            hidden_fields+=e.hidden_fields
            for key in e.field_names:
                # Cap report cardinality and never access values in a URI.
                clean=safe_unknown_field(key)
                if clean is None or (clean not in unsupported_fields and len(unsupported_fields)>=64):
                    hidden_fields+=1
                else:unsupported_fields[clean]=unsupported_fields.get(clean,0)+1
    for raw in records[:500]:
        try:
            if isinstance(raw,ImportProblem):raise raw
            if isinstance(raw,str):
                for label in mask_type_classes(raw):mask_types[label]=mask_types.get(label,0)+1
                try:n=normalize(parse_uri(raw,semantic_counts))
                except ImportProblem as original:
                    # Only the scoped advanced URI features can fall back to
                    # Xray. Never retry malformed or explicitly insecure records.
                    if original.kind!="unsupported":raise
                    try:
                        parsed=urllib.parse.urlsplit(raw)
                        proto={"hy2":"hysteria2"}.get(parsed.scheme,parsed.scheme)
                        params=query_dict(parsed.query)
                        advanced=("fm" in params and fm_class(params["fm"],proto) not in ("fm_empty","fm_malformed","fm_oversize","fm_duplicate","fm_wrong_protocol")) or ("heartbeatPeriod" in params and heartbeat_class(params["heartbeatPeriod"],proto,params.get("type","tcp"))=="heartbeat_nonzero")
                        if proto not in ("vless","hysteria2") or not advanced:raise original
                        n=convert_uri(raw)
                        # UI metadata only. The compiler builds an authenticated
                        # local SOCKS shim using the validated private outbound.
                        n["config"]={"name":n["id"],"type":n["protocol"],"udp":True}
                    except ImportProblem as conversion:
                        if conversion.kind=="insecure":raise
                        raise original
            else:n=normalize(raw)
            if n["id"] in nodes:dupes+=1
            else:nodes[n["id"]]=n
        except (ImportProblem,UserError) as e:reject(e)
        except Exception:reject(ImportProblem("некорректный узел"))
    excess=max(0,len(records)-500)
    if excess:
        counts["unsupported"]+=excess;reasons["лимит 500 записей"]=excess
    protocols={}
    for n in nodes.values():
        k=n["config"]["type"];protocols[k]=protocols.get(k,0)+1
    return list(nodes.values()),{"format":fmt,"total":len(records),"accepted":len(nodes),"rejected":sum(counts.values()),"duplicates":dupes,"reasons":reasons,"protocols":protocols,"unsupported_fields":dict(sorted(unsupported_fields.items())),"hidden_fields":hidden_fields,"semantic_counts":dict(sorted(semantic_counts.items())),"mask_types":dict(sorted(mask_types.items())),"backends":{"xray":sum(n.get("backend")=="xray" for n in nodes.values()),"mihomo":sum(n.get("backend")!="xray" for n in nodes.values())},**counts}

def all_nodes(state):
    n={}
    for s in state["subs"]:
        for node in s["nodes"]:n.setdefault(node["id"],node)
    return n
def group_name(g):return "SR-"+g
def allowed(group, nodes, g):
    mode=group["mode"]
    if mode=="block":return ["REJECT"]
    if mode=="direct":return ["DIRECT"]
    candidates=[k for k,n in nodes.items() if not n.get("excluded")]
    if mode=="region":candidates=[k for k in candidates if group.get("region","").casefold() in nodes[k]["label"].casefold()] if group.get("region") else []
    direct=mode in {"direct_first","vpn_first"} and (g not in SENSITIVE or group.get("allow_direct"))
    if mode=="fixed":
        pin=group.get("pin")
        return [pin,"REJECT"] if pin in candidates else (["DIRECT"] if pin=="DIRECT" and direct else ["REJECT"])
    return ((["DIRECT"]+candidates) if mode=="direct_first" and direct else candidates+(["DIRECT"] if direct else []))+["REJECT"]
def validate_rule(r):
    typ=r.get("type");value=str(r.get("value","")).strip();target=r.get("group")
    if typ not in TYPES or target not in {*META,"DIRECT","REJECT"} or not value or len(value)>512 or any(c in value for c in "\r\n,\x00"):raise UserError("Некорректное правило")
    if typ in {"IP-CIDR","IP-CIDR6"}:
        try:
            ip=ipaddress.ip_network(value,strict=False)
            if ip.version!=(6 if typ=="IP-CIDR6" else 4):raise ValueError()
            value=str(ip)
        except ValueError:raise UserError("Некорректная подсеть")
    if typ in {"DOMAIN","DOMAIN-SUFFIX"}:
        try:value=value.lstrip(".").encode("idna").decode().lower()
        except UnicodeError:raise UserError("Некорректный домен")
        if not re.fullmatch(r"[a-z0-9.-]+",value):raise UserError("Некорректный домен")
    if typ=="NETWORK" and value.lower() not in ("tcp","udp"):raise UserError("TCP или UDP")
    if typ=="DST-PORT" and (not value.isdigit() or not 1<=int(value)<=65535):raise UserError("Один порт от 1 до 65535")
    if typ in {"GEOIP","GEOSITE"} and not re.fullmatch(r"[A-Za-z0-9_@-]+",value):raise UserError("Некорректная GEO категория")
    try:priority=max(-9999,min(9999,int(r.get("priority",100))))
    except Exception:raise UserError("Приоритет должен быть числом")
    return {"id":str(r.get("id") or uuid.uuid4().hex),"type":typ,"value":value,"group":target,"priority":priority,"enabled":bool(r.get("enabled",True))}
# Fixed public DNS-over-HTTPS endpoints. No plaintext fallback, arbitrary
# provider URL, certificate bypass, fake-IP persistence or OS DNS setter.
TUN_DNS={
    "cloudflare":["https://1.1.1.1/dns-query","https://1.0.0.1/dns-query"],
    "quad9":["https://9.9.9.9/dns-query","https://149.112.112.112/dns-query"],
}
def encrypted_node(node,hybrid_ids=None):
    """Conservative explicit transport allowlist for system capture."""
    if not isinstance(node,dict):return False
    if node.get("backend")=="xray":
        if hybrid_ids is None or node.get("id") not in hybrid_ids:return False
        from hybrid_tun import eligible
        return eligible(node)
    c=node.get("config",{});typ=c.get("type")
    if c.get("skip-cert-verify") not in (None,False):return False
    if c.get("xhttp-opts",{}).get("download-settings",{}).get("skip-cert-verify") not in (None,False):return False
    if typ in ("vless","vmess","http","socks5"):
        return c.get("tls") is True and c.get("xhttp-opts",{}).get("download-settings",{}).get("tls") is not False
    if typ in ("trojan","hysteria2","tuic","anytls"):
        return c.get("tls") is not False
    if typ=="ss":
        return c.get("cipher") in {"aes-128-gcm","aes-192-gcm","aes-256-gcm","chacha20-ietf-poly1305","xchacha20-ietf-poly1305","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305"} and not c.get("plugin-opts",{}).get("skip-cert-verify")
    return False

def tun_snapshot(snapshot,routes,healthy,hybrid_ids=None,allow_unverified=False):
    """Filter unsafe nodes. A reviewed session may retain unverified encrypted
    selections, but never substitutes DIRECT or another unverified node."""
    snap=deepcopy(snapshot)
    for sub in snap["subs"]:
        for node in sub["nodes"]:
            if not encrypted_node(node,hybrid_ids):node["excluded"]=True
    nodes=all_nodes(snap)
    blocked=[];degraded=[]
    for g,group in snap["groups"].items():
        opts=allowed(group,nodes,g);cur=routes.get(g,"REJECT")
        critical=g in SENSITIVE|{"default"}
        unsafe_direct=critical and group["mode"] in ("direct","direct_first","vpn_first") and not group.get("allow_direct")
        direct_ok=cur=="DIRECT" and "DIRECT" in opts and group["mode"] in ("direct","direct_first","vpn_first") and not unsafe_direct
        eligible=cur in nodes and cur in opts and encrypted_node(nodes[cur],hybrid_ids) and not nodes[cur].get("excluded")
        verified=eligible and healthy(g,cur)
        if group["mode"]=="block":selected="REJECT"
        elif not unsafe_direct and direct_ok:selected="DIRECT"
        elif not unsafe_direct and verified:selected=cur
        else:
            if critical:blocked.append(g)
            else:degraded.append(g)
            selected=cur if allow_unverified and eligible and group["mode"]!="direct" else "REJECT"
            if allow_unverified:
                # The user's override applies to route readiness, not DIRECT.
                # Session-only modes exclude fallback for every affected group.
                if group["mode"] in ("direct_first","vpn_first"):group.update(mode="vpn",allow_direct=False)
                elif group["mode"]=="direct":group.update(mode="block",allow_direct=False)
        if selected=="REJECT" and group.get("pin") and group["mode"]!="fixed":group["pin"]=""
        if selected!="REJECT" and group.get("pin") and group["pin"]!=selected:group["pin"]=""
        group["selected"]=selected
    return snap,blocked,degraded


def effective_app_routes(routes):
    """Only exact, current local executable paths; never registry commands."""
    import installed_apps as inventory
    if not isinstance(routes,dict) or len(routes)>inventory.MAX_KNOWN:
        raise UserError("Некорректные правила приложений.")
    result={}
    for ident,row in routes.items():
        if not isinstance(row,dict) or set(row)!={"path","choice"} or not isinstance(row["choice"],str) or row["choice"] not in ({"DIRECT"}|set(META)):
            raise UserError("Некорректное правило приложения.")
        path=row["path"]
        if not isinstance(path,str) or inventory._path_parts(path)!=path or inventory._id("path",path.casefold())!=ident:
            raise UserError("Некорректный путь приложения.")
        if inventory.safe_executable_path(path)!=path:
            raise UserError("Исполняемый файл сохранённого правила недоступен. Выберите наследование или обновите правило приложения.")
        result[ident]=dict(row)
    return result

def app_route_rule(row):
    return "PROCESS-PATH,"+row["path"]+","+(group_name(row["choice"]) if row["choice"] in META else "DIRECT")

def compile_config(state,mixed,controller,secret,probe_ports=None,*,tun_dns=None,tun_device=None,bridge_ports=None,hybrid_plan=None):
    if tun_dns is not None and (tun_dns not in TUN_DNS or not isinstance(tun_device,str) or not re.fullmatch(r"SmartRoute-[0-9a-f]{8}",tun_device)):
        raise UserError("Некорректный профиль TUN.")
    if hybrid_plan is not None and tun_dns is None:raise UserError("Гибридный профиль требует явный запуск TUN.")
    hybrid_ids=hybrid_plan["ips"] if hybrid_plan is not None else None
    nodes={k:n for k,n in all_nodes(state).items() if not n.get("excluded") and (tun_dns is None or encrypted_node(n,hybrid_ids))}; rules=list(LAN); policies=[]
    if hybrid_plan is not None:
        from hybrid_tun import guard_rules
        if set(hybrid_ids)!={k for k,n in nodes.items() if n.get("backend")=="xray"}:raise UserError("Не совпадают подготовленные маршруты Xray TUN.")
        rules=guard_rules(hybrid_plan)+rules
    rules.extend(app_route_rule(row) for row in effective_app_routes(state.get("app_routes",{})).values())
    for r in sorted(state["rules"],key=lambda x:x["priority"]):
        if not r["enabled"]:continue
        if r["type"] in ("GEOIP","GEOSITE") and not state["settings"]["geo"]:continue
        target=group_name(r["group"]) if r["group"] in META else r["group"]
        rules.append(",".join([r["type"],r["value"],target]))
    # Specific exceptions before Russian TLDs; process fallbacks last.
    for g,_,_,_,_,domains in [row for row in PRESETS if row[0]!="ru"]+[PRESETS[0]]:
        for domain in domains:
            rules.append(f"DOMAIN-SUFFIX,{domain.encode('idna').decode()},{group_name(g)}")
    if state["settings"]["geo"]:rules+=["GEOSITE,category-ru,SR-ru","GEOIP,RU,SR-ru"]
    for g,processes in {"opencode":["opencode-cli.exe","opencode-desktop.exe","opencode-pty.exe"],"discord":["Discord.exe","DiscordCanary.exe","DiscordPTB.exe"],"steam":["steam.exe","steamwebhelper.exe","steamservice.exe"]}.items():
        rules.extend(f"PROCESS-NAME,{p},{group_name(g)}" for p in processes)
    rules.append("MATCH,SR-default")
    for g in META:
        group=state["groups"][g]; opts=allowed(group,nodes,g)
        if tun_dns is not None and g in SENSITIVE|{"default"} and not group.get("allow_direct"):
            opts=[n for n in opts if n!="DIRECT"] or ["REJECT"]
        selected=(group.get("selected") if tun_dns is not None else group.get("pin") or group.get("selected"))
        # No untested VPN when starting: reject until verified or manually selected.
        default=selected if selected in opts else ("DIRECT" if opts[0]=="DIRECT" and tun_dns is None else "REJECT")
        if tun_dns is not None and default=="REJECT" and "REJECT" not in opts:opts.append("REJECT")
        # The selector capability and the application's *allowed* policy are
        # separate in TUN. Only the authenticated service can change the
        # production selector. Preload encrypted candidates for a hot change;
        # reserve critical DIRECT for explicitly authorized initial policy.
        if tun_dns is not None:
            opts=list(nodes)+["REJECT"]+(["DIRECT"] if g not in SENSITIVE|{"default"} or group.get("allow_direct") is True else [])
        policies.append({"name":group_name(g),"type":"select","proxies":opts,"default-selected":default})
    probe_ports=probe_ports or [controller+101+i for i in range(4)]
    listeners=[]
    for i,port in enumerate(probe_ports):
        group=f"SR-probe-{i}"
        policies.append({"name":group,"type":"select","proxies":["REJECT","DIRECT"]+list(nodes),"default-selected":"REJECT"})
        listeners.append({"name":group,"type":"mixed","port":port,"listen":"127.0.0.1","udp":False,"proxy":group,"users":[{"username":"smartroute","password":secret}]})
    # Xray outbounds never enter Mihomo as arbitrary data. All bridge
    # listeners are generated locally, authenticated and tied to exactly one
    # validated outbound. Blackhole is the default fail-closed destination.
    proxies=[];x_in=[];x_out=[{"tag":"reject","protocol":"blackhole","settings":{}}];x_rules=[];bridge_ports=bridge_ports or {}
    from xray_convert import validate_xray_node
    used={mixed,controller,*probe_ports}
    for node in nodes.values():
        if node.get("backend")!="xray":
            proxies.append(node["config"]);continue
        ident=node["id"];port=bridge_ports.get(ident)
        if type(port) is not int or not 1024<=port<=65535 or port in used:raise UserError("Не назначен безопасный локальный порт Xray.")
        used.add(port)
        outbound=validate_xray_node(node)
        tag="in-"+ident
        proxies.append({"name":ident,"type":"socks5","server":"127.0.0.1","port":port,"username":"smartroute","password":secret,"udp":True})
        x_in.append({"tag":tag,"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"smartroute","pass":secret}],"udp":True}})
        x_out.append(outbound)
        x_rules.append({"type":"field","inboundTag":[tag],"outboundTag":ident})
    cfg={"listeners":listeners,"mixed-port":mixed,"bind-address":"127.0.0.1","allow-lan":False,"mode":"rule","log-level":"silent","external-controller":f"127.0.0.1:{controller}","secret":secret,"tun":{"enable":False},"dns":{"enable":False},"profile":{"store-selected":False,"store-fake-ip":False},"find-process-mode":"strict","geodata-mode":True,"proxies":proxies,"proxy-groups":policies,"rules":rules}
    if hybrid_plan is not None:cfg["_hybrid"]=deepcopy(hybrid_plan)
    if x_in:cfg["_xray"]={"log":{"loglevel":"none"},"inbounds":x_in,"outbounds":x_out,"routing":{"domainStrategy":"AsIs","rules":x_rules}}
    if tun_dns is not None:
        doh=TUN_DNS[tun_dns]
        cfg.update(ipv6=True,tun={"enable":True,"device":tun_device,"stack":"mixed",
            "auto-route":True,"auto-detect-interface":True,"strict-route":True,
            "dns-mode":"hijack","dns-hijack":["any:53","tcp://any:53"],
            "inet6-address":["fdfe:dcba:9876::1/126"],
            "route-address":["0.0.0.0/1","128.0.0.0/1","::/1","8000::/1"]},
            dns={"enable":True,"ipv6":True,"enhanced-mode":"redir-host","respect-rules":False,
                "use-hosts":True,"use-system-hosts":True,"prefer-h3":False,
                "default-nameserver":list(doh),"nameserver":list(doh),"proxy-server-nameserver":list(doh)},
            sniffer={"enable":True,"force-dns-mapping":True,"parse-pure-ip":True,
                "override-destination":False,"sniff":{"HTTP":{"ports":[80,"8080-8880"]},"TLS":{"ports":[443,"8443"]},"QUIC":{"ports":[443,8443]}}})
    return cfg
# An HTTP status from the origin after a verified HTTPS tunnel is evidence
# of a response, not proof the requested page/content is usable. CONNECT
# failures, TLS errors and local proxy auth never count as origin response.
HTTP_RESTRICTED_CODES={401,403,405,429,451}
TRANSPORT_FAILURE_REASONS={"tls_certificate","tls_handshake","network_timeout","proxy_connect_failed","connection_reset","network_error","invalid_http_response"}
def probe_evidence(row):
    row=row if isinstance(row,dict) else {}
    status,reason,code=row.get("status"),row.get("reason"),row.get("http_code")
    http=type(code) is int and 100<=code<=599 and code!=407
    if http and status=="ok" and reason=="expected_http_status" and code<500 and code not in (403,429,451):return {"reachability":"responded","service_status":"expected_response"}
    if http and status=="uncertain" and reason=="http_region_denied" and code==403:return {"reachability":"responded","service_status":"regional_restriction"}
    if http and code==451 and status in ("uncertain","fail") and reason in ("http_legal_restriction","http_access_or_rate_limit","unexpected_http_status"):return {"reachability":"responded","service_status":"legal_restriction"}
    if http and status=="uncertain" and reason=="http_access_or_rate_limit" and code in HTTP_RESTRICTED_CODES:
        return {"reachability":"responded","service_status":"restricted"}
    if http and status=="fail" and reason=="unexpected_http_status":
        return {"reachability":"responded","service_status":"restricted" if code in HTTP_RESTRICTED_CODES else "service_error" if code>=500 else "unexpected_response"}
    if status=="fail" and reason in TRANSPORT_FAILURE_REASONS:return {"reachability":"transport_failed","service_status":"unknown"}
    return {"reachability":"unknown","service_status":"unknown"}
def transport_probe_failed(row):return probe_evidence(row)["reachability"]=="transport_failed"
def regional_probe_denied(row):return probe_evidence(row)["service_status"]=="regional_restriction"
def probe_backoff(row):
    evidence=probe_evidence(row)
    if evidence["service_status"] in ("regional_restriction","legal_restriction"):return 900
    if evidence["service_status"]=="restricted":return 900 if row.get("http_code")==429 else 600
    return 0

def score(history,mode):
    known=[h for h in history if h["status"]=="ok" or h["status"]=="fail" and probe_evidence(h)["reachability"]!="responded"]
    if not known or known[0]["status"]!="ok":return -1
    ratio=sum(h["status"]=="ok" for h in known)/len(known)
    lag=sum(h["delay"] for h in known if h["status"]=="ok")/sum(h["status"]=="ok" for h in known)
    stability_weight=0.85 if mode=="stable" else 0.4 if mode=="latency" else 0.65
    return round(100*(stability_weight*ratio+(1-stability_weight)*max(0,1-lag/1000)),1)
def streak(history,status,n):
    return len(history)>=n and all(h["status"]==status for h in history[:n])
def choose(g,group,current,opts,hist,settings,last_change,now):
    if group.get("paused") or group.get("pin") or group["mode"] in ("fixed","direct","block"):return None
    if now-last_change < settings["cooldown"]:return None
    failures=settings["errors"]; successes=settings["successes"]
    if group["mode"]=="direct_first" and current!="DIRECT" and "DIRECT" in opts and streak(hist.get("DIRECT",[]),"ok",successes):return "DIRECT"
    if group["mode"]=="vpn_first" and current=="DIRECT":
        recovered=[n for n in opts if n not in ("DIRECT","REJECT") and streak(hist.get(n,[]),"ok",successes)]
        if recovered:return max(recovered,key=lambda n:score(hist[n],group["mode"]))
    if current not in ("REJECT",""):
        recent=hist.get(current,[])[:failures]
        # Preserve explicitly configured preference branches above, but an
        # origin response can never establish a transport outage streak.
        if len(recent)<failures or any(h["status"]!="fail" or probe_evidence(h)["reachability"]=="responded" for h in recent):return None
    available=[n for n in opts if n not in ("REJECT","DIRECT") and score(hist.get(n,[]),group["mode"])>=0]
    if available:return max(available,key=lambda n:score(hist[n],group["mode"]))
    if current!="DIRECT" and "DIRECT" in opts and streak(hist.get("DIRECT",[]),"ok",successes):return "DIRECT"
    # Fail closed rather than taking an unverified route.
    return None

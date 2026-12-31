"""SmartRoute local UI and service. Run using Start.cmd."""
import argparse, atexit, hashlib, concurrent.futures, copy, datetime, http.server, json, os, re, secrets, sqlite3, subprocess, threading, time, urllib.parse, urllib.request, uuid, webbrowser
from pathlib import Path
from routing import *
from engine import *
from updater import Updater, UpdateError, current_launcher, open_launcher, is_reparse, LIVE_SESSION_PROTOCOL, LIVE_OWNER_API
from xray_convert import MASK_TYPE_CLASSES
import tun_windows
import hybrid_tun
import installed_apps as inventory
from portable import legacy_root, resolve_data_root, prepare_data_root, migration_message, validate_data_root, check_data_access, legacy_available, load_legacy_settings, PortableError
ROOT=Path(getattr(__import__("sys"),"_MEIPASS",Path(__file__).resolve().parent))
APP_VERSION="0.2.13"
LIMITS={"active":(15,3600),"reserve":(60,86400),"inactive":(120,86400),"recover":(30,3600),"timeout":(2,20),"errors":(2,10),"successes":(2,10),"cooldown":(60,3600),"parallel":(1,4),"candidates":(1,8)}
class Store:
    def __init__(self,path,dev=False):
        self.path=Path(path);self.path.mkdir(parents=True,exist_ok=True)
        self.vault=Vault(self.path/"settings.dpapi",dev)
        self.state=self.vault.load() if self.vault.path.exists() else initial()
        self.lock=threading.RLock()
        self.db=sqlite3.connect(self.path/"history.sqlite3",check_same_thread=False)
        self.db.executescript("CREATE TABLE IF NOT EXISTS probes(t REAL,g TEXT,n TEXT,status TEXT,delay INTEGER);CREATE INDEX IF NOT EXISTS pg ON probes(g,n,t);CREATE TABLE IF NOT EXISTS events(t REAL,msg TEXT)")
        # Idempotent schema migration from 0.1.0; preserve every existing probe.
        columns={row[1] for row in self.db.execute("PRAGMA table_info(probes)")}
        if "reason" not in columns:self.db.execute("ALTER TABLE probes ADD COLUMN reason TEXT")
        if "http_code" not in columns:self.db.execute("ALTER TABLE probes ADD COLUMN http_code INTEGER")
        if "probe_revision" not in columns:self.db.execute("ALTER TABLE probes ADD COLUMN probe_revision INTEGER NOT NULL DEFAULT 0")
        self.db.execute("CREATE TABLE IF NOT EXISTS diagnostics(t REAL,action TEXT,outcome TEXT,payload TEXT)")
        self.db.commit()
    def save(self):self.vault.save(self.state)
    def event(self,msg):
        with self.lock:
            self.db.execute("INSERT INTO events VALUES(?,?)",(time.time(),msg));self.db.execute("DELETE FROM events WHERE rowid NOT IN (SELECT rowid FROM events ORDER BY t DESC LIMIT 1000)");self.db.commit()
    def record(self,g,n,status,delay,reason=None,http_code=None,revision=None):
        with self.lock:
            self.db.execute("INSERT INTO probes(t,g,n,status,delay,reason,http_code,probe_revision) VALUES(?,?,?,?,?,?,?,?)",(time.time(),g,n,status,delay,reason,http_code,PROBE_REVISIONS.get(g,0) if revision is None else revision))
            self.db.execute("DELETE FROM probes WHERE t < ?",(time.time()-7*86400,));self.db.commit()
    def hist(self,g,n,revision=None):
        with self.lock:
            return [dict(t=t,status=s,delay=d,reason=r,http_code=c,**probe_evidence({"status":s,"reason":r,"http_code":c})) for t,s,d,r,c in self.db.execute("SELECT t,status,delay,reason,http_code FROM probes WHERE g=? AND n=? AND probe_revision=? ORDER BY t DESC LIMIT 12",(g,n,PROBE_REVISIONS.get(g,0) if revision is None else revision))]
    def diagnostic(self,action,outcome,**payload):
        # Only program-generated categories/IDs enter this table. Never arbitrary
        # exception messages, user labels, addresses, subscription URLs or config.
        assert re.fullmatch(r"[a-z_]+",action) and re.fullmatch(r"[a-z_]+",outcome)
        with self.lock:
            self.db.execute("INSERT INTO diagnostics VALUES(?,?,?,?)",(time.time(),action,outcome,json.dumps(payload,ensure_ascii=False,allow_nan=False)))
            self.db.execute("DELETE FROM diagnostics WHERE rowid NOT IN (SELECT rowid FROM diagnostics ORDER BY rowid DESC LIMIT 1000)")
            self.db.commit()
    def diagnostic_rows(self,limit=250):
        with self.lock:
            return [dict(timestamp=datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(),action=a,outcome=o,**json.loads(p)) for t,a,o,p in self.db.execute("SELECT t,action,outcome,payload FROM diagnostics ORDER BY rowid DESC LIMIT ?",(limit,))]
def safe_count_report(report):
    """Parser reports contain static categories only. Exclude all unknown legacy fields."""
    result={}
    if not isinstance(report,dict):return result
    for key in ("total","accepted","rejected","duplicates","unsupported","invalid","insecure","hidden_fields"):
        value=report.get(key)
        if isinstance(value,int) and 0<=value<=100000:result[key]=value
    fmt=report.get("format")
    if fmt in ("Base64 URI","URI","JSON","Xray JSON","Clash YAML","YAML","Clash","Clash/YAML"):result["format"]=fmt
    reasons={}
    for key,value in (report.get("reasons") or {}).items() if isinstance(report.get("reasons"),dict) else []:
        # The parser emits static Russian / ASCII feature labels. Reject any
        # accidental identifier/URL/IP/credential even on legacy vaults.
        if isinstance(key,str) and len(key)<=100 and re.search(r"[А-Яа-яЁё]",key) and re.fullmatch(r"[А-Яа-яЁёA-Za-z0-9 ():_+/-]+",key) and not re.search(r"://|[A-Za-z0-9_-]{25,}",key) and isinstance(value,int) and 0<=value<=100000:
            reasons[key]=value
        elif isinstance(value,int) and 0<=value<=100000:reasons["other"] = reasons.get("other",0)+value
    result["reasons"]=reasons
    if isinstance(report.get("protocols"),dict):
        result["protocols"]={k:v for k,v in report["protocols"].items() if k in ALLOWED_TYPES and isinstance(v,int) and 0<=v<=100000}
    if isinstance(report.get("unsupported_fields"),dict):
        fields={}
        hidden=result.get("hidden_fields",0)
        for k,v in report["unsupported_fields"].items():
            if not isinstance(v,int) or not 0<=v<=100000:continue
            if safe_unknown_field(k)==k and len(fields)<64:fields[k]=v
            else:hidden+=v
        result["unsupported_fields"]=fields
        result["hidden_fields"]=hidden
    if isinstance(report.get("semantic_counts"),dict):
        result["semantic_counts"]={k:v for k,v in report["semantic_counts"].items() if k in SEMANTIC_CLASSES and type(v) is int and 0<=v<=500}
    if isinstance(report.get("mask_types"),dict):
        result["mask_types"]={k:v for k,v in report["mask_types"].items() if k in MASK_TYPE_CLASSES and type(v) is int and 0<=v<=500}
    if isinstance(report.get("backends"),dict):
        result["backends"]={k:v for k,v in report["backends"].items() if k in ("mihomo","xray") and type(v) is int and 0<=v<=500}
    return result
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None
def fetch_subscription(url):
    u=urllib.parse.urlsplit(url)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.fragment:raise UserError("Используйте HTTPS URL подписки без логина в адресе")
    # Explicit URL supplied locally by the user. No redirect to another origin.
    opener=urllib.request.build_opener(NoRedirect())
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"SmartRoute/0.1 (Mihomo)"})
        with opener.open(req,timeout=20) as r:
            raw=r.read(4_000_001); info=r.headers.get("subscription-userinfo","")
        if len(raw)>4_000_000:raise UserError("Подписка больше 4 МБ")
        expiry=re.search(r"(?:^|;\s*)expire=(\d+)",info)
        return raw.decode("utf-8-sig"),int(expiry.group(1)) if expiry else None
    except UserError:raise
    except Exception:raise UserError("Не удалось получить подписку. Проверьте URL и доступ через действующий VPN-клиент. Перенаправления не выполняются.")
def diagnose():
    if os.name!="nt":return {"platform":"Не Windows (тестовая среда)","ports":[],"processes":[],"proxy":"не проверен","dns":"не проверен","routes":"не проверены"}
    script=r"""$ErrorActionPreference='SilentlyContinue'
$p=@(Get-Process | Where-Object {$_.ProcessName -match 'happ|opencode|steam|discord|mihomo|xray'} | Select-Object ProcessName,Id)
$tcp=@(Get-NetTCPConnection -State Listen | Where-Object {$_.LocalPort -eq 8766 -or ($_.LocalPort -ge 18900 -and $_.LocalPort -le 19199) -or $_.OwningProcess -in $p.Id} | Select-Object LocalAddress,LocalPort,OwningProcess)
$proxy=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$dns=@(Get-DnsClientServerAddress | Where-Object {$_.ServerAddresses.Count -gt 0} | Select-Object InterfaceAlias,AddressFamily,ServerAddresses)
$proxyState=if($proxy.ProxyEnable -eq 1){'Включён'}else{'Выключен'}
$routes=@(Get-NetRoute | Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0')} | Select-Object InterfaceAlias,DestinationPrefix,RouteMetric)
@{platform='Windows';processes=$p;ports=$tcp;proxy=$proxyState;dns=$dns;routes=$routes} | ConvertTo-Json -Compress -Depth 5"""
    try:
        code=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command","[Console]::OutputEncoding=[Text.UTF8Encoding]::new();"+script],capture_output=True,timeout=25,creationflags=0x08000000)
        return json.loads(code.stdout.decode("utf-8-sig"))
    except Exception:raise UserError("Диагностика Windows не завершилась; настройки не менялись")
class Service:
    def __init__(self,path,dev=False,exe=None,xray_exe=None):
        self.dev=dev;self.migration=None;self.legacy_path=None if dev else legacy_root();self.entry_path=Path(getattr(__import__("sys"),"executable",__file__) if getattr(__import__("sys"),"frozen",False) else __file__).resolve();self.store=Store(path,dev);self.core=Core(self.store.path/"core",exe,xray_exe);self.guard=threading.RLock()
        self.active=None;self.matrix_job=False;self.task="";self.result="";self.shutdown=threading.Event();self.last_change={};self.rotate={}; self.last_update={}
        self.diag=None;self.result_status="";self.core_error=None;self.apply_status="none";self.apply_reason="";self.progress=None;self.cancel_check=threading.Event();self.worker=None;self.stop_requested=threading.Event();self.stop_gate=threading.Lock();self.stop_worker=None
        self.tun={"supported":os.name=="nt" and not dev and exe is None,"active":False,"status":"idle","reasons":[],"checks":{},"blocked_groups":[],"degraded_groups":[],"dns":None,"cleanup":"not_run","soft_conflicts":[],"hard_conflicts":[],"can_override":False,"hybrid_requested":False,"hybrid_active":False,"hybrid_ready":False,"binding_reason":"not_checked","binding_family":"not_checked","ipv6_capture":None,"ignored_adapters":[],"xray_schema_count":0,"xray_eligible_count":0,"xray_excluded_count":0,"xray_address_status":"not_checked","xray_address_dns":None,"xray_resolved_count":None,"xray_address_failures":{},"xray_address_blocked_groups":[],"start_phase":"not_started","start_error":None,"route_override_available":False,"conflict_override_available":False,"unverified_groups":[],"rejected_groups":[],"policy_guarded_groups":[],"route_override_active":False,"connect_phase":"idle","connect_attempt":0,"connect_warning":False,"connect_cold_review":False,"connect_dns":None,"connect_hybrid":None,"connect_allow_local_adapter_changes":False,"local_adapter_changes_allowed":False,"local_adapter_warning":False,"local_adapter_warning_count":0,"connect_routes":{"total":0,"done":0,"ok":0,"failed":0,"skipped":0}}
        self.elevation={"available":False,"admin":False,"status":"idle","reason":""};self.elevation_request=None
        self._tun_review=None;self._tun_review_dns=None;self._tun_route_review=None;self._tun_base_scope=None;self._tun_final_scope=None;self._connect_pins=None;self._connect_cold=None;self._connect_probe_thread=None;self._connect_probe_cancel=threading.Event();self._connect_timing={};self.selected_route_check=self._selected_check_state("idle")
        self._tun_preferences=self._load_tun_preferences()
        self._tun_before=None;self._tun_device=None;self._tun_original=None;self._tun_binding=None;self._tun_last_observation=0;self._tun_monitor=None;self._hot_session=None;self._hot_review=None
        self._tun_marker=self.store.path/"tun-recovery.json"
        if self._tun_marker.exists() or is_reparse(self._tun_marker):
            self.tun.update(status="uncertain",cleanup="uncertain",reasons=["Предыдущий сеанс TUN не подтверждён. Перезагрузите Windows и выполните проверку снова."])
        self.updater=Updater(self.store.path,APP_VERSION,shutdown=self.shutdown)
        self.live_update_request=None;self.live_update_pending=False;self.live_ui_status="idle";self.ui_version=APP_VERSION
        self.core.bridge_exit_callback=self._bridge_exited
        self.core.startup_cancelled=lambda:self.shutdown.is_set() or self.stop_requested.is_set()
        self.scheduler=threading.Thread(target=self.loop,daemon=True);self.scheduler.start()
        self._inventory_wake=threading.Event();self._inventory_lock=threading.Lock();self._inventory_thread=None
        self._inventory={"supported":os.name=="nt" and not dev,"status":"idle" if os.name=="nt" and not dev else "unavailable","apps":[],"new_ids":[],"last_scan":None}
        if os.name=="nt" and not dev:self._start_inventory()
    def _start_inventory(self):
        with self._inventory_lock:
            if self.shutdown.is_set():return
            if self._inventory_thread and self._inventory_thread.is_alive():self._inventory_wake.set();return
            self._inventory_wake.clear()
            self._inventory_thread=threading.Thread(target=self._inventory_loop,name="SmartRoute app inventory",daemon=True);self._inventory_thread.start()
    def _inventory_loop(self):
        while not self.shutdown.is_set():
            self._scan_apps_once()
            if self.dev or os.name!="nt":return
            self._inventory_wake.wait(60);self._inventory_wake.clear()
    def _scan_apps_once(self):
        if self.shutdown.is_set() or self.live_update_pending:return
        self._inventory={**self._inventory,"status":"scanning"}
        try:scan=inventory.scan_installed_apps(cancel=self.shutdown)
        except Exception:scan={"supported":os.name=="nt","status":"unavailable","apps":[]}
        # Do not hold the service operation lock across Windows registry access.
        if not self.guard.acquire(blocking=False):
            self._inventory={**self._inventory,"status":"idle"};return
        try:
            with self.store.lock:
                if self.shutdown.is_set() or self.live_update_pending:
                    self._inventory={**self._inventory,"status":"idle"};return
                old=self.st.get("apps_inventory")
                merged=inventory.merge_inventory(old,scan)
                saved={k:merged[k] for k in ("baseline","known","new_ids")}
                if saved!=old and merged["status"] in ("ok","partial"):
                    self.st["apps_inventory"]=saved
                    try:self.store.save()
                    except Exception:
                        if old is None:self.st.pop("apps_inventory",None)
                        else:self.st["apps_inventory"]=old
                        self._inventory={**self._inventory,"status":"unavailable"};return
                self._inventory={**merged,"last_scan":time.time()}
        finally:self.guard.release()
    def _inventory_state(self,st,active,running):
        current=copy.deepcopy(self._inventory);saved=st.get("app_routes",{});applied=(active or {}).get("app_routes",{}) if running else {}
        new=set((st.get("apps_inventory") or {}).get("new_ids",[]));rows=[]
        for row in current.get("apps",[]):
            ident=row["id"];choice=saved.get(ident,{}).get("choice","inherit");actual=applied.get(ident,{}).get("choice","inherit") if running else None
            rows.append({**row,"new":ident in new,"routable":bool(row.get("path")),"choice":choice,"applied_choice":actual,"pending":running and choice!=actual})
        seen={r["id"] for r in rows}
        for ident,row in {**applied,**saved}.items():
            if ident in seen:continue
            actual=applied.get(ident,{}).get("choice","inherit") if running else None
            rows.append({"id":ident,"name":"Недоступное приложение","source":"uninstall","path":None,"reason":"missing_executable","new":False,"routable":False,"choice":saved.get(ident,{}).get("choice","inherit"),"applied_choice":actual,"pending":running and saved.get(ident,{}).get("choice","inherit")!=actual})
        return {"supported":current["supported"],"status":current["status"],"last_scan":current.get("last_scan"),"apps":rows,"new_ids":[r["id"] for r in rows if r["new"]]}
    def _app_choice(self,a,d):
        if set(d)-({"action","id","choice","confirm"} if a=="app_route" else {"action","id"}):raise UserError("Некорректная команда приложения.")
        ident=d.get("id")
        if not isinstance(ident,str) or not re.fullmatch(r"app-[0-9a-f]{24}",ident):raise UserError("Приложение не найдено.")
        choice=d.get("choice")
        if a=="app_route" and (not isinstance(choice,str) or choice not in ({"inherit","DIRECT"}|set(META)) or (choice=="DIRECT" and d.get("confirm") is not True)):
            raise UserError("Выберите маршрут; для DIRECT требуется явное подтверждение.")
        if not self.guard.acquire(blocking=False):raise UserError("Дождитесь окончания операции.")
        try:
            with self.store.lock:
                if self.shutdown.is_set() or self.live_update_pending or self.task or self.matrix_job or self.stop_requested.is_set():raise UserError("Дождитесь окончания операции.")
                row=next((x for x in self._inventory.get("apps",[]) if x["id"]==ident),None)
                routes=copy.deepcopy(self.st.get("app_routes",{}));known=copy.deepcopy(self.st.get("apps_inventory",{}))
                if row is None and not (a=="app_route" and choice=="inherit" and ident in routes):raise UserError("Приложение не найдено. Обновите список.")
                if a=="app_route":
                    if choice=="inherit":routes.pop(ident,None)
                    else:
                        path=row.get("path") if row else None
                        if not path or inventory.safe_executable_path(path)!=path:raise UserError("Исполняемый файл недоступен. Правило не изменено.")
                        routes[ident]={"path":path,"choice":choice};effective_app_routes({ident:routes[ident]})
                known["new_ids"]=[n for n in known.get("new_ids",[]) if n!=ident]
                old={k:self.st.get(k) for k in ("app_routes","apps_inventory")}
                self.st.update(app_routes=routes,apps_inventory=known)
                try:self.store.save()
                except Exception:
                    for k,v in old.items():
                        if v is None:self.st.pop(k,None)
                        else:self.st[k]=v
                    raise
                if a=="app_route":self.apply_status="draft";self.apply_reason=""
        finally:self.guard.release()
        self.store.diagnostic("app_inventory","ok",kind="route_saved" if a=="app_route" else "acknowledged")
    @property
    def st(self):return self.store.state
    def event(self,s):self.store.event(s)
    def schedule(self,task,fn,action="operation",on_accept=None):
        def run():
            try:
                ans=fn();self.result=ans or "Готово"
                if not self.result_status:self.result_status="ok"
                self.store.diagnostic(action,"completed")
            except UserError as e:
                if action in ("core_apply","core_restore"):self.apply_status="failed";self.apply_reason=str(e)
                self.result=str(e);self.result_status="error";self.event("Операция завершилась без применения изменений")
                self.store.diagnostic(action,"rejected")
            except Exception:
                if action in ("core_apply","core_restore"):self.apply_status="failed";self.apply_reason="Не удалось применить конфигурацию. Проверьте диагностику."
                self.result="Операция не выполнена. Проверьте диагностику и попробуйте ещё раз.";self.result_status="error";self.event("Ошибка операции (секреты исключены)")
                self.store.diagnostic(action,"error",reason="internal_error")
            finally:
                with self.guard:self.task=""
        with self.guard:
            if self.shutdown.is_set():raise UserError("Приложение завершает работу")
            if self.stop_requested.is_set() or self.task or self.matrix_job:raise UserError("Дождитесь завершения текущей операции")
            if self._connect_probe_thread and self._connect_probe_thread.is_alive():
                self._connect_probe_cancel.set()
                if action in ("core_apply","core_restore","tun_connect","tun_start"):raise UserError("Фоновые проверки завершаются. Повторите запуск.")
            if on_accept is not None:on_accept()
            self.task=task;self.result="";self.result_status=""
            if action in ("core_apply","core_restore"):self.apply_status="applying";self.apply_reason=""
            self.store.diagnostic(action,"started")
            self.worker=threading.Thread(target=run,daemon=True)
            self.worker.start()
    def import_sub(self,d,old=None,refresh=False):
        url=(old or {}).get("url","") if refresh else str(d.get("url","")).strip()
        text,expiry=fetch_subscription(url) if url else (str(d.get("text","")),None)
        nodes,report=parse(text)
        share=safe_count_report(report)
        self.store.diagnostic("subscription_parse","ok" if nodes else "rejected",report=share)
        if not nodes:
            reasons="; ".join(f"{r}: {n}" for r,n in share.get("reasons",{}).items())
            raise UserError("Нет совместимых узлов. Отклонено: "+str(report["rejected"])+(". "+reasons if reasons else "")+". Старая подписка сохранена.")
        ident=(old or {}).get("id") or uuid.uuid4().hex
        excluded={n["id"] for n in all_nodes(self.st).values() if n.get("excluded")}
        for n in nodes:
            if n["id"] in excluded:n["excluded"]=True
        current={"id":ident,"name":safe_label((old or {}).get("name") if refresh else d.get("name"),"Подписка "+ident[:5]),"url":url,"nodes":nodes,"report":report,"expiry":expiry,"updated":time.time(),"auto":bool((old or {}).get("auto") if refresh else d.get("auto"))}
        with self.store.lock:
            if self.shutdown.is_set():raise UserError("Приложение завершает работу")
            backup=copy.deepcopy(self.st["subs"])
            try:
                self.st["subs"]=[s for s in self.st["subs"] if s["id"]!=ident]+[current];self.store.save()
            except Exception:self.st["subs"]=backup;raise
        self.apply_status="draft";self.apply_reason=""
        self.event("Подписка обновлена; совместимых узлов: "+str(len(nodes)))
        return "Импортировано "+str(len(nodes))+", отклонено "+str(report["rejected"])+". Изменения ядра — только после применения."
    def validate_snapshot(self,snapshot,*,tun_dns=None,tun_device=None,hybrid_plan=None):
        mixed=self.core.mixed if self.core.running else free_port(19000)
        controller=self.core.controller if self.core.running else free_port(19100)
        secret=self.core.secret if self.core.running else secrets.token_urlsafe(32)
        ports=[l["port"] for l in self.core.config.get("listeners",[])] if self.core.running else []
        if not ports:
            p=19200
            for i in range(4):
                port=free_port(p);ports.append(port);p=port+1
        bridge_ports={}
        if tun_dns is None or hybrid_plan is not None:
            p=22000
            for ident,node in all_nodes(snapshot).items():
                if node.get("backend")=="xray" and not node.get("excluded") and (hybrid_plan is None or ident in hybrid_plan["ips"]):
                    port=free_port(p)
                    if port>65535:raise UserError("Нет свободных портов для Xray.")
                    bridge_ports[ident]=port;p=port+1
        return compile_config(snapshot,mixed,controller,secret,ports,tun_dns=tun_dns,tun_device=tun_device,bridge_ports=bridge_ports,hybrid_plan=hybrid_plan)
    def _healthy_tun(self,group,node):
        h=self.store.hist(group,node)
        return bool(h and h[0]["status"]=="ok" and 0<=time.time()-h[0]["t"]<=900)
    def _owned_pids(self):
        own=[getattr(self.core.proc,"pid",0)]
        bridge=getattr(self.core,"bridge",None)
        if isinstance(bridge,XrayBridge) and bridge.running:own.append(bridge.proc.pid)
        return own
    def _route_scope(self,routes,strict,relaxed,blocked,degraded,source=None):
        # Private, one-use snapshot identity. No credentials or endpoint IDs
        # leave the process in the review, UI, or diagnostic export.
        digest=hashlib.sha256(json.dumps(self.active if source is None else source,sort_keys=True,ensure_ascii=False,allow_nan=False).encode()).hexdigest()
        rows=tuple(sorted((g,routes[g],strict["groups"][g]["selected"],relaxed["groups"][g]["selected"],
                            relaxed["groups"][g]["mode"],bool(relaxed["groups"][g].get("allow_direct"))) for g in META))
        return (digest,rows,tuple(sorted(blocked)),tuple(sorted(degraded)))
    def _connect_selections(self,routes,hybrid_ids=None,source=None):
        """Only fill REJECT when existing policy authorizes a protected node.
        Explicit routes, fixed pins, direct and block policies remain untouched.
        """
        source=self.active if source is None else source
        nodes=all_nodes(source);selected=dict(routes)
        last=(self.st.get("last_good") or {}).get("groups",{})
        for g in META:
            group=source["groups"][g];saved=group.get("selected");pin=group.get("pin")
            if group["mode"] in ("block","direct"):continue
            if routes[g]=="DIRECT" and saved!="DIRECT" and pin!="DIRECT":
                selected[g]="REJECT" # isolated default is not explicit DIRECT consent
            if selected[g]!="REJECT" or saved=="REJECT":continue
            options=[n for n in allowed(group,nodes,g) if n in nodes and encrypted_node(nodes[n],hybrid_ids)]
            if pin:
                if pin in options:selected[g]=pin
                continue
            if not options:continue
            preferred=[saved,last.get(g,{}).get("selected")]
            selected[g]=next((n for n in preferred if n in options),None) or next((n for n in sorted(options) if self._healthy_tun(g,n)),None) or sorted(options)[0]
        return selected
    def _route_candidates(self,routes,hybrid_ids=None,fast=False,source=None):
        snap=self.active if source is None else source
        selected_routes=self._connect_selections(routes,hybrid_ids,source) if fast else routes
        health={}
        def healthy(g,n):
            key=(g,n)
            if key not in health:health[key]=(not fast or source is not None or selected_routes[g]==routes[g]) and self._healthy_tun(g,n)
            return health[key]
        strict,blocked,degraded=tun_snapshot(snap,selected_routes,healthy,hybrid_ids)
        relaxed,_,_=tun_snapshot(snap,selected_routes,healthy,hybrid_ids,allow_unverified=True)
        affected=set(blocked)|set(degraded)
        kept={g for g in affected if relaxed["groups"][g]["selected"] not in ("DIRECT","REJECT")}
        guarded=sorted(g for g in kept if healthy(g,relaxed["groups"][g]["selected"]))
        unverified=sorted(kept-set(guarded))
        rejected=sorted(g for g in affected if relaxed["groups"][g]["selected"]=="REJECT")
        scope=self._route_scope(routes,strict,relaxed,blocked,degraded,source)+(tuple(unverified),tuple(rejected),tuple(guarded))
        return strict,relaxed,blocked,degraded,scope,unverified,rejected,guarded
    def _cold_saved_snapshot(self):
        with self.store.lock:
            snap={k:copy.deepcopy(self.st[k]) for k in ("subs","groups","rules","settings")}
            snap["app_routes"]=copy.deepcopy(self.st.get("app_routes",{}))
        # Validate saved exact process policies before any process starts.
        snap["app_routes"]=effective_app_routes(snap["app_routes"])
        return snap
    def _cold_connect_plan(self):
        snap=self._cold_saved_snapshot();nodes=all_nodes(snap);routes={}
        for g,group in snap["groups"].items():
            opts=allowed(group,nodes,g)
            if group["mode"]=="block":routes[g]="REJECT";continue
            if group["mode"]=="direct":routes[g]="DIRECT";continue
            # Match explicit persisted selector intent, not the isolated
            # core's implicit default DIRECT for direct-first groups.
            selected=group.get("pin") or group.get("selected")
            routes[g]=selected if selected in opts else "REJECT"
        return {"attempt":self.tun["connect_attempt"],"source":snap,"routes":routes}
    def _cold_still_current(self,cold):
        return bool(cold and cold["attempt"]==self.tun["connect_attempt"] and not self.core.running and not self.core.bridge.running and self.active is None and self.core.installed and self._cold_saved_snapshot()==cold["source"])
    def _tun_preflight(self,hybrid=False,allow_conflicts=False,review=None,allow_unverified=False,route_review=None,fast=False,cold=None):
        if not self.tun["supported"]:raise UserError("TUN доступен только на Windows с официальным ядром.")
        if self.tun["active"] or self._tun_before is not None:raise UserError("Сначала отключите TUN.")
        self.tun.update(status="checking",reasons=[],checks={},blocked_groups=[],degraded_groups=[],soft_conflicts=[],hard_conflicts=[],can_override=False,hybrid_requested=hybrid,binding_reason="not_checked",binding_family="not_checked",ipv6_capture=None,ignored_adapters=[],xray_address_status="not_checked",xray_address_dns=None,xray_resolved_count=None,xray_address_failures={},xray_address_blocked_groups=[],route_override_available=False,conflict_override_available=False,unverified_groups=[],rejected_groups=[],policy_guarded_groups=[],route_override_active=False)
        self._tun_base_scope=None;self._tun_final_scope=None
        try:
            snapshot_started=time.monotonic()
            before=tun_windows.read_snapshot(self._owned_pids())
            if fast:
                self._connect_timing["snapshot_count"]+=1
                self._connect_timing["snapshot_ms"]=self._connect_timing.get("snapshot_ms",0)+round((time.monotonic()-snapshot_started)*1000)
            checks,reasons,hard,soft,_,_=tun_windows.conflict_details(before)
            identity=tun_windows.soft_identity(soft)
            self.tun.update(soft_conflicts=soft,hard_conflicts=hard,ignored_adapters=tun_windows.ignored_adapters(before))
            if soft and not hard:
                # The last reason is the fixed soft warning text; never erase
                # hard reasons or bypass after a changed review.
                if allow_conflicts and review==(hybrid,identity):
                    checks["conflicts_clear"]=True
                    reasons=reasons[:-1]
                elif allow_conflicts:
                    reasons.append("Список предупреждений изменился. Выполните проверку снова.")
        except UserError as error:
            self.tun.update(status="blocked",reasons=[str(error)])
            raise
        if self.tun["cleanup"]=="uncertain" and not self._tun_marker.exists() and not is_reparse(self._tun_marker):
            reasons.append("Восстановление предыдущего сеанса TUN не подтверждено. Перезапустите Windows и выполните проверку снова.")
        if self._tun_marker.exists() or is_reparse(self._tun_marker):
            try:
                if is_reparse(self._tun_marker) or self._tun_marker.stat().st_size>200:raise ValueError()
                marker=json.loads(self._tun_marker.read_text(encoding="utf-8"))
                if type(marker.get("boot")) is not int or type(before.get("boot")) is not int or marker["boot"]>=before["boot"]:raise ValueError()
                # A verified reboot and otherwise clear preflight can permit
                # another explicit attempt. It never automatically enables TUN.
                if tun_windows.reboot_recovery_safe(before):self._tun_marker.unlink();self.tun["cleanup"]="not_run"
                else:raise ValueError()
            except Exception:
                reasons.append("Предыдущий сеанс TUN не подтверждён. Перезагрузите Windows и выполните проверку снова.")
        candidate=None;blocked=[];degraded=[];hybrid_ids=set()
        xnodes={k:n for k,n in all_nodes(cold["source"] if cold is not None else self.active or self.st).items() if n.get("backend")=="xray" and not n.get("excluded")}
        schema_ids={ident for ident,node in xnodes.items() if hybrid_tun.eligible(node)} if hybrid else set()
        self.tun["xray_schema_count"]=len(schema_ids)
        if hybrid:
            binding,binding_reason=tun_windows.physical_binding_details(before)
            self.tun["binding_reason"]=binding_reason
            self.tun["binding_family"]=("dual_stack" if binding["ipv6"] else "ipv4_only") if binding is not None else "not_checked"
            if binding is None:
                hard.append({"kind":"strong_host","reason":binding_reason});checks["conflicts_clear"]=False
                reasons.append("Не подтверждён единственный физический интерфейс с отключёнными WeakHostSend/Forwarding для IPv4 и IPv6.")
            elif not self.core.bridge.installed:
                reasons.append("Сначала установите проверенное ядро Xray.")
            else:hybrid_ids={ident for ident in schema_ids if hybrid_tun.eligible_for_binding(xnodes[ident],binding)}
            if binding is not None and not hybrid_ids:reasons.append("Нет Xray-узлов с подтверждённой схемой гибридного TUN.")
        self.tun.update(hybrid_ready=False,xray_eligible_count=len(hybrid_ids),xray_excluded_count=len(xnodes)-len(hybrid_ids),hard_conflicts=hard)
        route_problem=False;scope=None;unverified=[];rejected=[];guarded=[]
        if cold is not None and not self._cold_still_current(cold):
            reasons.append("Сохранённая конфигурация или состояние ядра изменились. Повторите подключение TUN.")
        elif cold is None and (not self.core.running or not self.active):
            reasons.append("Сначала запустите изолированное ядро и проверьте маршруты.")
        elif cold is None and self._configuration_changed(self.st,self.active):
            reasons.append("Сначала примените сохранённые изменения в изолированном ядре.")
        else:
            routes=cold["routes"] if cold is not None else self.routes()
            if set(routes)!=set(META):
                reasons.append("Ядро не подтвердило все действующие маршруты.")
            else:
                strict,relaxed,blocked,degraded,scope,unverified,rejected,guarded=self._route_candidates(routes,hybrid_ids if hybrid else None,fast=fast,**({"source":cold["source"]} if cold is not None else {}))
                candidate=strict
                selected=not hybrid or any(g["selected"] in hybrid_ids for g in strict["groups"].values())
                relaxed_selected=not hybrid or any(g["selected"] in hybrid_ids for g in relaxed["groups"].values())
                if hybrid and not relaxed_selected:
                    reasons.append("Сначала выберите хотя бы один совместимый Xray-маршрут или отключите гибридный режим.")
                route_problem=bool(blocked or not selected or (fast and unverified))
                self._tun_base_scope=scope;self._tun_final_scope=scope
        # Only the single known soft conflict warning is overridable here.
        # All other network/cleanup/core/config conditions are hard.
        soft_pending=bool(soft and not hard and not allow_conflicts and len(reasons)==1 and not checks["conflicts_clear"])
        hard_block=bool(hard or reasons and not soft_pending or candidate is None)
        approved=False
        if allow_unverified:
            approved=bool(not hard_block and route_review and route_review.get("base")==scope)
            if not approved:
                hard_block=True;reasons.append("Список маршрутов изменился или не был подтверждён. Повторите проверку TUN.")
            else:candidate=relaxed
        if route_problem and not approved:
            reasons.append("Для обязательных групп есть неподтверждённые маршруты. Можно явно принять предупреждение: безопасные выбранные узлы останутся, недоступные группы будут REJECT.")
        checks["routes_ready"]=candidate is not None and not route_problem
        checks["addresses_ready"]=None
        can_override=bool(soft_pending and not hard_block)
        route_available=bool(route_problem and not hard_block and not approved)
        status="blocked" if hard_block else "warning" if can_override or route_available else "ready"
        self.tun.update(status=status,reasons=reasons,checks=checks,blocked_groups=sorted(blocked),degraded_groups=sorted(degraded),
                        can_override=can_override,conflict_override_available=can_override,route_override_available=route_available,
                        unverified_groups=unverified,rejected_groups=rejected,policy_guarded_groups=guarded)
        soft_counts={}
        for row in soft:
            kind="process" if row.get("kind")=="process" else "local_dns" if row.get("kind")=="adapter" and row.get("reason")=="local_dns" else "other_adapter" if row.get("kind")=="adapter" else "unknown"
            soft_counts[kind]=soft_counts.get(kind,0)+1
        self.store.diagnostic("tun_preflight","ok" if status=="ready" else "warning" if status=="warning" else "blocked",
                              checks=checks,blocked_groups=sorted(blocked),degraded_groups=sorted(degraded),soft_count=len(soft),hard_count=len(hard),soft_conflict_kind_counts=soft_counts,route_override=approved)
        return before,candidate
    def _resolve_hybrid_candidate(self,before,base_candidate,dns,allow_unverified=False,route_review=None,fast=False,cold=None):
        """Actual selected DNS pinning; schema admission is not address readiness."""
        binding=tun_windows.physical_binding(before)
        if binding is None:raise UserError("Физический интерфейс Xray не подтверждён.")
        prior_status=self.tun["status"]
        self.tun.update(status="checking",xray_address_status="checking",xray_address_dns=dns,xray_resolved_count=None,xray_address_failures={},xray_address_blocked_groups=[])
        class Cancel:
            def is_set(inner):return self.shutdown.is_set() or self.stop_requested.is_set() or (fast and self.cancel_check.is_set())
        try:
            # One-click DNS results are private, single-attempt, and reusable
            # only with a fresh identical network, binding, selection scope and DNS.
            cached=self._connect_pins if fast else None
            self._connect_pins=None
            if (cached and cached["attempt"]==self.tun["connect_attempt"] and
                time.monotonic()-cached["time"]<=30 and cached["dns"]==dns and
                cached["base"]==self._tun_base_scope and cached["binding"]==binding and
                tun_windows.same_network(cached["before"],before) and not Cancel().is_set()):
                resolved,failures=cached["resolved"],cached["failures"]
                self._connect_timing["dns_reuse_count"]+=1
            else:
                dns_started=time.monotonic()
                resolved,failures=hybrid_tun.resolve_nodes_report(all_nodes(cold["source"] if cold is not None else self.active),binding,dns,Cancel())
                if fast:
                    self._connect_timing["dns_resolve_count"]+=1
                    self._connect_timing["dns_ms"]=self._connect_timing.get("dns_ms",0)+round((time.monotonic()-dns_started)*1000)
            if fast and not Cancel().is_set():
                self._connect_pins={"attempt":self.tun["connect_attempt"],"time":time.monotonic(),"dns":dns,"base":self._tun_base_scope,
                                    "binding":copy.deepcopy(binding),"before":copy.deepcopy(before),"resolved":copy.deepcopy(resolved),"failures":copy.deepcopy(failures)}
        except Exception:
            self.tun.update(status="blocked",hybrid_ready=False,xray_address_status="failed",xray_resolved_count=0,xray_address_failures={"internal_error":self.tun["xray_eligible_count"]},reasons=["Не удалось проверить защищённые адреса Xray. Повторите проверку DNS."],can_override=False,conflict_override_available=False,route_override_available=False)
            self.tun["checks"].update(addresses_ready=False,routes_ready=False)
            self.store.diagnostic("hybrid_address_resolution","error",dns=dns,reason="internal_error")
            raise UserError("Не удалось проверить защищённые адреса Xray.") from None
        failures={k:int(v) for k,v in failures.items() if k in hybrid_tun.ADDRESS_FAILURES and type(v) is int and v>0}
        routes=cold["routes"] if cold is not None else self.routes()
        if set(routes)!=set(META):
            self.tun.update(status="blocked",hybrid_ready=False,route_override_available=False,can_override=False,conflict_override_available=False,
                            xray_address_status=("ready" if len(resolved)==self.tun["xray_eligible_count"] else "partial") if resolved else "failed",xray_resolved_count=len(resolved),xray_address_failures=failures,reasons=["Ядро не подтвердило все действующие маршруты."])
            self.tun["checks"].update(addresses_ready=False,routes_ready=False)
            raise UserError("Не удалось подтвердить действующие маршруты.")
        strict,relaxed,blocked,degraded,scope,unverified,rejected,guarded=self._route_candidates(routes,set(resolved),fast=fast,**({"source":cold["source"]} if cold is not None else {}))
        self._tun_final_scope=scope
        approved=bool(allow_unverified and route_review and route_review.get("final")==scope)
        candidate=relaxed if approved else strict
        available={k for k,n in all_nodes(candidate).items() if n.get("backend")=="xray" and not n.get("excluded")}
        selected=any(g.get("selected") in available for g in candidate["groups"].values())
        potential_selected=any(g.get("selected") in available for g in relaxed["groups"].values())
        strict_selected=any(g.get("selected") in available for g in strict["groups"].values())
        admitted=self.tun["xray_eligible_count"];unresolved=max(0,admitted-len(resolved))
        if unresolved>sum(failures.values()):failures["internal_error"]=failures.get("internal_error",0)+unresolved-sum(failures.values())
        address_status="failed" if not resolved else "partial" if unresolved else "ready"
        previous_nodes=all_nodes(cold["source"] if cold is not None else self.active)
        address_blocked=sorted(g for g,node in routes.items() if previous_nodes.get(node,{}).get("backend")=="xray" and hybrid_tun.eligible_for_binding(previous_nodes[node],binding) and node not in resolved)
        pins_ready=bool(potential_selected and not Cancel().is_set())
        routes_ready=bool(not blocked and strict_selected and not (fast and unverified) and not Cancel().is_set())
        route_problem=not routes_ready
        soft_pending=bool(self.tun["can_override"])
        hard_block=bool(not pins_ready or allow_unverified and not approved)
        route_available=bool(route_problem and not approved and not hard_block)
        usable=bool(pins_ready and selected and (routes_ready or approved) and not hard_block and not soft_pending)
        self.tun.update(xray_address_status=address_status,xray_resolved_count=len(resolved),xray_address_failures=failures,xray_address_blocked_groups=address_blocked,
                        blocked_groups=sorted(blocked),degraded_groups=sorted(degraded),hybrid_ready=usable,
                        route_override_available=route_available,unverified_groups=unverified,rejected_groups=rejected,policy_guarded_groups=guarded)
        self.tun["checks"].update(addresses_ready=pins_ready,routes_ready=routes_ready)
        reasons=[]
        if soft_pending:reasons.append("Обнаружены запущенные VPN-клиенты или виртуальные интерфейсы без подтверждённого активного маршрута. Закройте их или явно примите предупреждение.")
        if Cancel().is_set():reasons.append("Подготовка адресов отменена.")
        elif not pins_ready:
            reasons.append("Ни один выбранный маршрут Xray не получил безопасный публичный адрес. Проверьте DNS или отключите гибридный режим.")
        elif allow_unverified and not approved:reasons.append("Список маршрутов после подготовки адресов изменился. Повторите проверку TUN.")
        elif route_available:reasons.append("После подготовки адресов часть маршрутов не подтверждена; можно явно принять предупреждение с REJECT для недоступных групп.")
        if hard_block:self.tun.update(status="blocked",reasons=reasons,can_override=False,conflict_override_available=False,route_override_available=False)
        elif soft_pending or route_available:self.tun.update(status="warning",reasons=reasons)
        else:self.tun.update(status="ready",reasons=[])
        self.store.diagnostic("hybrid_address_resolution","ok" if usable else "warning" if self.tun["status"]=="warning" else "blocked",dns=dns,admitted=admitted,resolved=len(resolved),failures=failures,address_blocked_groups=address_blocked,blocked_groups=sorted(blocked),degraded_groups=sorted(degraded))
        return candidate,{k:resolved[k] for k in available},binding,usable
    def _tun_preflight_result(self,hybrid=False,dns="cloudflare",prepared=None,fast=False,cold=None):
        self._tun_review=None;self._tun_review_dns=None;self._tun_route_review=None
        self.tun.update(start_phase="not_started",start_error=None)
        before,candidate=prepared if prepared is not None else self._tun_preflight(hybrid,fast=fast,**({"cold":cold} if cold is not None else {}))
        if hybrid and self.tun["status"] in ("ready","warning"):
            self._resolve_hybrid_candidate(before,candidate,dns,fast=fast,**({"cold":cold} if cold is not None else {}))
        if self.tun["status"] in ("ready","warning"):
            self._tun_review=(hybrid,tun_windows.soft_identity(self.tun["soft_conflicts"]))
            self._tun_review_dns=dns if hybrid else None
            if self.tun["route_override_available"]:
                self._tun_route_review={"hybrid":hybrid,"dns":dns,"base":self._tun_base_scope,"final":self._tun_final_scope}
        self.result_status="ok" if self.tun["status"]=="ready" else "warning"
        return "Проверка TUN завершена. "+("Можно включить TUN вручную." if self.tun["status"]=="ready" else "Есть предупреждения, требующие явного подтверждения." if self.tun["status"]=="warning" else "Есть блокирующие условия.")
    def _close_conflict(self,pid,name,started):
        tun_windows.close_gui_conflict(pid,name,started,self._owned_pids())
        self._invalidate_connect_warning()
        self._tun_preflight(self.tun.get("hybrid_requested",False))
        self.store.diagnostic("tun_conflict_close","requested")
        return "Запрошено обычное закрытие окна. Если приложение осталось в трее, завершите его вручную и повторите проверку."
    def _stop_owned(self):
        """Guard held. Never manipulate OS routes or another process ourselves."""
        before=self._tun_before;device=self._tun_device
        if before is not None:
            self.tun["status"]="stopping"
        try:ack=self.core.stop()
        except Exception:
            if before is None:raise
            ack=False
        live=bool(self.core.running or getattr(getattr(self.core,"bridge",None),"running",False) is True)
        if not live:
            self.active=None
            if self.tun["connect_phase"]=="active":self.tun["connect_phase"]="idle"
        if before is None:return not live
        verified=not live and ack is not False and tun_windows.wait_observation(lambda s:tun_windows.observed_restored(s,before,device),attempts=3)
        if verified:
            try:self._tun_marker.unlink(missing_ok=True)
            except OSError:verified=False
        if not live:self._tun_before=None;self._tun_device=None;self._tun_original=None;self._tun_binding=None;self._hot_session=None;self._hot_review=None;self.tun.update(local_adapter_changes_allowed=False,local_adapter_warning=False,local_adapter_warning_count=0)
        self.tun.update(active=live,hybrid_active=live and self.tun["hybrid_active"],route_override_active=live and self.tun["route_override_active"],ipv6_capture=self.tun["ipv6_capture"] if live else None,status="stopped" if verified else "uncertain",cleanup="verified" if verified else "uncertain",reasons=[] if verified else ["Не удалось подтвердить восстановление маршрутов/DNS. "+("Повторите остановку собственного ядра. " if live else "")+"Не включайте другой VPN или TUN до проверки Windows; при необходимости перезагрузите ПК."])
        self.store.diagnostic("tun_cleanup","ok" if verified else "uncertain",controller_ack=bool(ack),observed=verified)
        self.event("TUN отключён; маршруты и DNS сверены." if verified else "TUN завершён, но восстановление сетевого состояния не подтверждено.")
        return verified
    @staticmethod
    def _validated_tun_preferences(value):
        if isinstance(value,dict) and isinstance(value.get("dns"),str) and value["dns"] in TUN_DNS and type(value.get("hybrid")) is bool:
            return {"dns":value["dns"],"hybrid":value["hybrid"]}
        return None
    def _load_tun_preferences(self):
        default={"dns":"cloudflare","hybrid":False}
        with self.store.lock:
            if "tun_preferences" in self.st:return self._validated_tun_preferences(self.st["tun_preferences"]) or default
            # 0.2.7 already recorded successful starts. Use only its latest
            # validated mode/DNS as a default; never infer consent/autostart.
            try:
                rows=self.store.db.execute("SELECT payload FROM diagnostics WHERE action='tun_start' AND outcome='ok' ORDER BY rowid DESC LIMIT 1")
                for (raw,) in rows:
                    try:value=self._validated_tun_preferences(json.loads(raw))
                    except (ValueError,TypeError):continue
                    if value is not None:return value
            except Exception:pass
        return default
    def _remember_tun_preferences(self,dns,hybrid):
        value=self._validated_tun_preferences({"dns":dns,"hybrid":hybrid})
        if value is None:return False
        with self.store.lock:
            if self.st.get("tun_preferences")==value:
                self._tun_preferences=value;return True
            had="tun_preferences" in self.st;previous=self.st.get("tun_preferences")
            self.st["tun_preferences"]=value
            try:self.store.save()
            except Exception:
                if had:self.st["tun_preferences"]=previous
                else:self.st.pop("tun_preferences",None)
                return False
            self._tun_preferences=value
        return True
    def _invalidate_connect_warning(self):
        self._connect_pins=None;self._connect_cold=None
        pending=self.tun["connect_warning"]
        self.tun["connect_warning"]=False;self.tun["connect_cold_review"]=False
        if self.tun["connect_phase"]=="warning":self.tun["connect_phase"]="idle"
        if pending and not self.tun["active"]:
            self.tun.update(status="idle",can_override=False,conflict_override_available=False,route_override_available=False,
                            reasons=["Подключение отменено; повторите проверку TUN."])
        self._tun_review=None;self._tun_review_dns=None;self._tun_route_review=None
    def _accept_connect(self,dns,hybrid,allow_local_adapter_changes=False):
        if self.tun["active"] or self._tun_before is not None:raise UserError("Сначала отключите действующий TUN.")
        self._invalidate_connect_warning()
        self.cancel_check.clear()
        self._connect_timing={"began":time.monotonic(),"snapshot_count":0,"dns_resolve_count":0,"dns_reuse_count":0}
        self.tun.update(connect_attempt=self.tun["connect_attempt"]+1,connect_phase="preflight",connect_warning=False,
                        connect_dns=dns,connect_hybrid=hybrid,connect_allow_local_adapter_changes=allow_local_adapter_changes,connect_routes={"total":0,"done":0,"ok":0,"failed":0,"skipped":0},start_phase="not_started",start_error=None)
    def _connect_cancelled(self):
        return self.shutdown.is_set() or self.stop_requested.is_set() or self.cancel_check.is_set()
    def _refresh_connect_routes(self,actual,hybrid):
        """Background checks and bounded protected route repair.
        No exclusive matrix reservation; a failed individual service never
        stops a confirmed system TUN or silently falls back to DIRECT.
        """
        nodes=all_nodes(self.active)
        jobs=[]
        for g,n in actual.items():
            if n not in nodes or nodes[n].get("excluded"):continue
            hist=self.store.hist(g,n);last=hist[0] if hist else {}
            # Respect a recent origin restriction rather than hammering the
            # same service after reconnect; Xray post-capture route check is
            # still required by the existing hybrid readiness policy.
            if nodes[n].get("backend")!="xray" and last and 0<=time.time()-last["t"]<probe_backoff(last):continue
            if nodes[n].get("backend")=="xray" or not self._healthy_tun(g,n):jobs.append((g,n))
        jobs=jobs[:20]
        if not jobs:return
        session=self._hot_session;attempt=self.tun["connect_attempt"]
        self.tun["connect_routes"]={"total":len(jobs),"done":0,"ok":0,"failed":0,"limited":0,"regional":0,"legal":0,"service_error":0,"skipped":0}
        self._connect_probe_cancel.clear()
        conf=self.active["settings"];parallel=max(1,min(4,int(conf["parallel"])));timeout=max(2,min(8,int(conf["timeout"])));deadline=time.monotonic()+35
        failed=[]
        def current():
            return self._hot_session==session and self.tun["active"] and self.tun["connect_attempt"]==attempt and self.core.running and not self._connect_cancelled() and not self._connect_probe_cancel.is_set()
        def probe(job,repair=False):
            g,node=job
            with self.guard:
                if not current() or time.monotonic()>=deadline:
                    if self.tun["connect_attempt"]==attempt:self.tun["connect_routes"]["skipped"]+=1
                    return False
            _,_,url,expect,_,_=META[g]
            try:
                detail=self.core.probe_detail(node,url,expect,timeout)
                known={"xray_not_running","probe_slot_unavailable","probe_selector_failed","invalid_target","expected_http_status","http_access_or_rate_limit","http_region_denied","http_legal_restriction","local_proxy_auth","unexpected_http_status","tls_certificate","tls_handshake","network_timeout","local_listener_unavailable","proxy_connect_failed","connection_reset","network_error","invalid_http_response","probe_internal_error"}
                if detail["status"] not in ("ok","fail","uncertain","error") or detail["reason"] not in known:raise ValueError()
            except Exception:detail={"status":"error","delay":None,"reason":"probe_internal_error","http_code":None}
            with self.guard:
                if not current():
                    if self.tun["connect_attempt"]==attempt:self.tun["connect_routes"]["skipped"]+=1
                    return False
                ok=detail["status"]=="ok"
                self.store.record(g,node,detail["status"],detail["delay"],detail["reason"],detail["http_code"])
                self.store.diagnostic("tun_connect_repair_probe" if repair else "tun_connect_probe",detail["status"],group=g,node=node,reason=detail["reason"],http_code=detail["http_code"])
                evidence=probe_evidence(detail)
                progress=self.tun["connect_routes"];progress["done"]+=1
                bucket="ok" if ok else "limited" if evidence["service_status"]=="restricted" else "regional" if evidence["service_status"]=="regional_restriction" else "legal" if evidence["service_status"]=="legal_restriction" else "service_error" if evidence["reachability"]=="responded" else "failed"
                progress[bucket]+=1
                # Never auto-repair solely because an origin restricted the
                # probe or returned a service HTTP error. Transport failures
                # may still trigger the existing guarded protected repair.
                if not repair and (transport_probe_failed(detail) or regional_probe_denied(detail)):failed.append((g,node,"regional_restriction" if regional_probe_denied(detail) else "transport_failure"))
                return ok
        def alternatives(g,old):
            # Fixed/manual pins, explicit DIRECT/block, and any edited draft
            # retain the user's choice. Only an unpinned adaptive policy can
            # select another protected node after a fresh successful check.
            # A one-click background repair never changes the control-plane
            # ChatGPT/OpenAI routes or the catch-all route. That preserves the
            # live control connection; the user can still explicitly choose
            # a different route through normal manual controls.
            if g in {"chatgpt","openai","default"} or not self._tun_original:return []
            original=self._tun_original["groups"][g];applied=self.active["groups"][g];draft=self.st["groups"][g]
            policy_keys=("mode","region","pin","allow_direct","paused")
            if original.get("paused") or applied.get("paused") or original.get("pin") or applied.get("pin") or original["mode"] not in ("vpn","vpn_first","direct_first","latency","stable","region","auto"):return []
            if any(original.get(k)!=draft.get(k) for k in policy_keys):return []
            allowed_nodes=allowed(applied,all_nodes(self.active),g);pool=self._hot_pool(g)
            choices=[n for n in allowed_nodes if n not in ("DIRECT","REJECT",old) and n in pool]
            return sorted(choices,key=lambda n:(-score(self.store.hist(g,n),applied["mode"]),n))[:max(0,min(2,int(conf["candidates"])))]
        def repair(job):
            g,old,trigger=job
            with self.guard:
                if not current() or time.monotonic()>=deadline:return
                if self.routes().get(g)!=old:return
                history=self.store.hist(g,old)
                if not history or not (regional_probe_denied(history[0]) if trigger=="regional_restriction" else transport_probe_failed(history[0])):return
                if trigger=="regional_restriction" and time.time()-self.last_change.get(g,0)<conf["cooldown"]:return
                choices=alternatives(g,old)
            for candidate in choices:
                with self.guard:
                    if not current() or time.monotonic()>=deadline or self.routes().get(g)!=old:return
                    self.tun["connect_routes"]["total"]+=1
                if not probe((g,candidate),True):continue
                with self.guard:
                    if not current() or self.routes().get(g)!=old or candidate not in alternatives(g,old) or not self._healthy_tun(g,candidate):return
                    history=self.store.hist(g,old)
                    if not history or not (regional_probe_denied(history[0]) if trigger=="regional_restriction" else transport_probe_failed(history[0])):return
                    if trigger=="regional_restriction" and time.time()-self.last_change.get(g,0)<conf["cooldown"]:return
                    try:self.core.select(g,candidate)
                    except Exception:
                        # Both old and candidate are protected eligible nodes;
                        # classify exact controller readback, never silently
                        # assume a successful switch or use unreviewed DIRECT.
                        if self.routes().get(g)!=candidate:
                            self.store.diagnostic("tun_connect_repair","error",group=g,reason="selection_failed",trigger=trigger);return
                    self.active["groups"][g]["selected"]=candidate
                    self.last_change[g]=time.time()
                    if self._hot_review and self._hot_review["group"]==g:self._hot_review=None
                    self.store.diagnostic("tun_connect_repair","ok",group=g,node=candidate,trigger=trigger)
                    self.event(META[g][1]+": найден доступный защищённый маршрут без перезапуска TUN.")
                    return
            with self.guard:
                if current() and choices:self.store.diagnostic("tun_connect_repair","unavailable",group=g,reason="no_confirmed_alternative",trigger=trigger)
        def run():
            with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:list(pool.map(probe,jobs))
            # At most five groups/two additional probes each. Results update
            # their selected routes locally for this session, not the vault.
            with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:list(pool.map(repair,failed[:5]))
            with self.guard:
                if not self.shutdown.is_set() and self.tun["connect_attempt"]==attempt:
                    self.store.diagnostic("tun_connect_background","completed",**self.tun["connect_routes"])
        self._connect_probe_thread=threading.Thread(target=run,name="SmartRoute selected route verification",daemon=True)
        try:self._connect_probe_thread.start()
        except Exception:
            self.tun["connect_routes"]["skipped"]=len(jobs)
    def _connect_blocked(self,message=None):
        self._connect_pins=None;self._connect_cold=None
        self.tun.update(connect_phase="blocked",connect_warning=False,connect_cold_review=False)
        if message:
            self.tun.update(status="blocked",reasons=[message],can_override=False,conflict_override_available=False,route_override_available=False)
        self.result_status="warning"
        return message or "Подключение TUN остановлено: есть блокирующие условия."
    def _tun_connect(self,dns,hybrid=False,allow_local_adapter_changes=False):
        """A single explicit ordinary connection; never accept warnings."""
        try:
            if self._connect_cancelled():raise UserError("Подключение отменено.")
            if not self.tun["supported"]:return self._connect_blocked("TUN доступен только на Windows с официальным ядром.")
            # Cold preparation never launches or pretends to own an isolated
            # process. A saved selector plan goes directly to validated TUN.
            self.tun["connect_phase"]="preflight"
            cold=None
            if not self.core.running:
                if self.core.bridge.running:return self._connect_blocked("Сначала остановите оставшееся собственное ядро Xray.")
                cold=self._cold_connect_plan();self._connect_cold=cold
                self._connect_timing["cold_direct"]=True
            before,candidate=self._tun_preflight(hybrid,fast=True,**({"cold":cold} if cold is not None else {}))
            checks=self.tun["checks"]
            if self.tun["hard_conflicts"] or not all(checks.get(k) is True for k in ("admin","network","proxy_clear")) or self.tun["cleanup"]=="uncertain":return self._connect_blocked()
            if self._connect_cancelled():raise UserError("Подключение отменено.")
            if cold is not None:
                if not self.core.installed:return self._connect_blocked("Сначала скачайте проверенное ядро Mihomo в разделе Настройки → Ядра и запуск.")
                if hybrid and not self.core.bridge.installed:return self._connect_blocked("Сначала скачайте проверенное ядро Xray в разделе Настройки → Ядра и запуск.")
                if hybrid and not self.tun["xray_eligible_count"]:return self._connect_blocked("Нет совместимых Xray-узлов; выберите другой режим или проверьте подписку.")
            elif not self.active or self._configuration_changed(self.st,self.active):
                return self._connect_blocked("Сначала примените сохранённые изменения в изолированном ядре.")
            if self.tun["status"] not in ("ready","warning"):return self._connect_blocked()
            self.tun["connect_phase"]="preflight"
            result=self._tun_preflight_result(hybrid,dns,prepared=(before,candidate),fast=True,**({"cold":cold} if cold is not None else {}))
            if self._connect_cancelled():raise UserError("Подключение отменено.")
            if self.tun["status"]=="warning":
                self.tun.update(connect_phase="warning",connect_warning=True,connect_cold_review=cold is not None)
                self.result_status="warning"
                return "Проверка завершена. Подтвердите показанные предупреждения перед включением TUN."
            if self.tun["status"]!="ready":return self._connect_blocked()
            self.tun["connect_phase"]="starting_tun"
            result=self._start_tun(dns,hybrid,False,False,fast=True,**({"cold":cold,"prepared":(before,candidate)} if cold is not None else {}),**({"allow_local_adapter_changes":True} if allow_local_adapter_changes else {}))
            self._connect_cold=None
            if self._connect_cancelled():raise UserError("Подключение отменено.")
            self.tun.update(connect_phase="active",connect_warning=False)
            return result
        except Exception:
            cancelled=self._connect_cancelled()
            phase=self.tun["connect_phase"]
            self._invalidate_connect_warning()
            self.tun["connect_phase"]="cancelled" if cancelled else "blocked" if phase=="preflight" and self.tun["status"]=="blocked" else "failed"
            if cancelled:raise UserError("Подключение отменено.") from None
            raise
    def _accept_tun_start(self,d):
        attempt=d.get("connect_attempt")
        if "connect_attempt" in d or self.tun["connect_warning"]:
            if type(attempt) is not int or attempt!=self.tun["connect_attempt"] or not self.tun["connect_warning"] or d["dns"]!=self.tun["connect_dns"] or d.get("hybrid",False)!=self.tun["connect_hybrid"] or d.get("allow_local_adapter_changes",False)!=self.tun["connect_allow_local_adapter_changes"]:
                raise UserError("Предупреждение относится к другой проверке. Повторите подключение TUN.")
            self.cancel_check.clear()
            self.tun.update(connect_warning=False,connect_cold_review=False,connect_phase="starting_tun")
    def _start_reviewed_tun(self,d):
        continuing="connect_attempt" in d
        try:
            cold=self._connect_cold if continuing else None
            result=self._start_tun(d["dns"],d.get("hybrid",False),d.get("allow_conflicts",False),d.get("allow_unverified_routes",False),**({"fast":True} if continuing else {}),**({"cold":cold} if cold is not None else {}),**({"allow_local_adapter_changes":True} if d.get("allow_local_adapter_changes") is True else {}))
            if continuing:
                if self._connect_cancelled():raise UserError("Подключение отменено.")
                self.tun["connect_phase"]="active"
            return result
        except Exception:
            if continuing:self.tun["connect_phase"]="cancelled" if self._connect_cancelled() else "failed"
            raise
        finally:
            if continuing:self._connect_cold=None
    def _tun_error_details(self,phase,reason,observation=None,route_mismatch_count=None,post_probe_failed=None):
        data={"phase":phase,"reason":reason}
        # Only known core categories are safe to share; never exception text,
        # command output, raw configs, executable paths, or endpoint data.
        if phase in ("config_validation","core_start","stop_isolated"):
            core_error=getattr(self.core,"last_error",None)
            allowed={"xray_missing","xray_validation_failed","validation_timeout","validation_failed","core_unavailable",
                     "invalid_configuration","reality_parameters","unsupported_parameters","geodata_unavailable","encryption_parameters",
                     "invalid_format","uuid_format","proxy_configuration","job_object_failed","tun_not_confirmed","core_exited",
                     "local_listener_unavailable","launch_failed","start_cancelled","xray_startup_failed","mihomo_spawn_failed",
                     "mihomo_bootstrap_failed","tun_patch_failed","tun_status_failed","xray_health_failed","xray_start_failed","xray_stop_failed"}
            if isinstance(core_error,dict) and core_error.get("reason") in allowed:data["core_reason"]=core_error["reason"]
            bridge_error=getattr(getattr(self.core,"bridge",None),"last_error",None)
            if isinstance(bridge_error,str) and bridge_error in allowed:data["bridge_reason"]=bridge_error
        if observation is not None:data["observation"]=copy.deepcopy(observation)
        if type(route_mismatch_count) is int:data["route_mismatch_count"]=route_mismatch_count
        if type(post_probe_failed) is int:data["post_probe_failed"]=post_probe_failed
        return data
    def _start_tun(self,dns,hybrid=False,allow_conflicts=False,allow_unverified=False,fast=False,allow_local_adapter_changes=False,cold=None,prepared=None):
        self.tun.update(start_phase="preflight",start_error=None)
        try:return self._start_tun_impl(dns,hybrid,allow_conflicts,allow_unverified,**({"fast":True} if fast else {}),**({"allow_local_adapter_changes":True} if allow_local_adapter_changes is True else {}),**({"cold":cold,"prepared":prepared} if cold is not None else {}))
        except Exception:
            if self.tun["start_error"] is None:
                phase=self.tun["start_phase"]
                reason={"preflight":"preflight_blocked","address_resolution":"address_preparation_failed","config_validation":"config_validation_failed","recheck":"network_changed","stop_isolated":"owned_stop_failed"}.get(phase,"start_failed")
                if self.shutdown.is_set() or self.stop_requested.is_set():reason="cancelled"
                details=self._tun_error_details(phase,reason)
                self.tun.update(start_error=details,start_phase="failed")
                if self.tun["status"] not in ("uncertain","active"):
                    self.tun.update(status="blocked",route_override_available=False,conflict_override_available=False,can_override=False)
                    if not self.tun["reasons"]:self.tun["reasons"]=["Запуск TUN не подтверждён: "+reason+"."]
                self.store.diagnostic("tun_start","error",cleanup=self.tun["cleanup"],**details)
            raise
    def _start_tun_impl(self,dns,hybrid=False,allow_conflicts=False,allow_unverified=False,fast=False,allow_local_adapter_changes=False,cold=None,prepared=None):
        if self.shutdown.is_set() or self.stop_requested.is_set():raise UserError("Запуск отменён: запрошена остановка.")
        review=self._tun_review if not hybrid or self._tun_review_dns==dns else None;self._tun_review=None;self._tun_review_dns=None
        route_review=self._tun_route_review;self._tun_route_review=None
        if route_review and (route_review["hybrid"]!=hybrid or route_review["dns"]!=dns):route_review=None
        if cold is not None and not self._cold_still_current(cold):raise UserError("Сохранённая конфигурация или состояние ядра изменились. Повторите подключение TUN.")
        before,candidate=prepared if cold is not None and prepared is not None else self._tun_preflight(hybrid,allow_conflicts,review,allow_unverified,route_review,fast=fast,**({"cold":cold} if cold is not None else {}))
        if self.tun["status"]!="ready":raise UserError("TUN не запущен. Устраните блокирующие условия проверки.")
        device="SmartRoute-"+secrets.token_hex(4);plan=None;binding=None;base_candidate=candidate
        address_state=None
        if hybrid:
            self.tun["start_phase"]="address_resolution"
            candidate,pins,binding,usable=self._resolve_hybrid_candidate(before,base_candidate,dns,allow_unverified,route_review,fast=fast,**({"cold":cold} if cold is not None else {}))
            self._connect_pins=None
            if not usable:raise UserError("TUN не запущен; выбранные адреса или маршруты Xray не подтверждены.")
            address_state={k:copy.deepcopy(self.tun[k]) for k in ("xray_address_status","xray_address_dns","xray_resolved_count","xray_address_failures","xray_address_blocked_groups","blocked_groups","degraded_groups","hybrid_ready","unverified_groups","rejected_groups","policy_guarded_groups","route_override_available")}
            address_checks=copy.deepcopy(self.tun["checks"])
            plan={"alias":binding["alias"],"path":str(self.core.bridge.executable().resolve()),"ipv6":binding["ipv6"],"ips":pins}
        self.tun["start_phase"]="config_validation"
        self.core.last_error=None
        if hasattr(self.core,"bridge"):self.core.bridge.last_error=None
        cfg=self.validate_snapshot(candidate,tun_dns=dns,tun_device=device,hybrid_plan=plan)
        started=time.monotonic();self.core.validate(cfg)
        if fast:self._connect_timing["validation_ms"]=round((time.monotonic()-started)*1000)
        self.tun["start_phase"]="recheck"
        # Re-read after validation to reduce time-of-check/time-of-use gap.
        fresh,candidate2=self._tun_preflight(hybrid,allow_conflicts,review,allow_unverified,route_review,fast=fast,**({"cold":cold} if cold is not None else {}))
        if self.tun["status"]!="ready" or candidate2!=base_candidate or not tun_windows.same_network(fresh,before) or hybrid and tun_windows.physical_binding(fresh)!=binding:
            self.tun.update(status="blocked",reasons=["Состояние сети или маршрутов изменилось. Повторите проверку TUN."])
            raise UserError("Состояние изменилось; TUN не запущен.")
        if address_state:
            self.tun.update(address_state)
            self.tun["checks"].update(addresses_ready=address_checks["addresses_ready"],routes_ready=address_checks["routes_ready"])
        with self.guard:
            if self.shutdown.is_set() or self.stop_requested.is_set():raise UserError("Запуск отменён: запрошена остановка.")
            if cold is not None and not self._cold_still_current(cold):raise UserError("Сохранённая конфигурация или состояние ядра изменились. Повторите подключение TUN.")
            original=copy.deepcopy(cold["source"] if cold is not None else self.active);previous=None if cold is not None else copy.deepcopy(self.core.config)
            if is_reparse(self._tun_marker):raise UserError("Небезопасный путь состояния TUN.")
            # Crash marker never stores raw snapshot and can never enable TUN.
            atom(self._tun_marker,json.dumps({"boot":fresh["boot"]}).encode())
            self._tun_before=fresh;self._tun_device=device;self._tun_original=original;self._tun_binding=binding
            self.tun.update(status="starting",dns=dns,cleanup="not_run",hybrid_active=bool(plan),ipv6_capture=None,route_override_active=bool(allow_unverified),local_adapter_changes_allowed=allow_local_adapter_changes is True,local_adapter_warning=False,local_adapter_warning_count=0)
            observation=None;route_mismatch_count=None;post_probe_failed=None
            try:
                if cold is None:
                    self.tun["start_phase"]="stop_isolated"
                    started=time.monotonic();self.core.stop()
                    if fast:self._connect_timing["isolated_stop_ms"]=round((time.monotonic()-started)*1000)
                if self.stop_requested.is_set() or self.shutdown.is_set():raise UserError("Запуск отменён.")
                self.tun["start_phase"]="core_start"
                started=time.monotonic();self.core.start_tun(cfg)
                if fast:self._connect_timing["core_start_ms"]=round((time.monotonic()-started)*1000)
                if self.stop_requested.is_set() or self.shutdown.is_set():raise UserError("Запуск отменён.")
                self.tun["start_phase"]="adapter_observation"
                def confirm_observation(observed):
                    nonlocal observation
                    observation=tun_windows.observation_report(observed,fresh,device,binding if plan else None,**({"allow_local_adapter_changes":True} if allow_local_adapter_changes is True else {}))
                    if observation["ok"]:
                        self.tun["ipv6_capture"]=observation["ipv6_split_routes"] and observation["ipv6_dns"]
                        self.tun.update(local_adapter_warning=bool(observation.get("local_adapter_warning_count",0)),local_adapter_warning_count=observation.get("local_adapter_warning_count",0))
                    return observation["ok"]
                started=time.monotonic()
                if not tun_windows.wait_observation(confirm_observation,self._owned_pids()):
                    raise UserError("Windows не подтвердил ожидаемые маршруты и DNS TUN.")
                if fast:self._connect_timing["observation_ms"]=round((time.monotonic()-started)*1000)
                self.tun["start_phase"]="route_selection"
                actual=self.routes()
                expected={p["name"][3:]:p["default-selected"] for p in cfg["proxy-groups"] if p["name"][3:] in META}
                if actual!=expected:
                    route_mismatch_count=sum(actual.get(g)!=expected.get(g) for g in set(actual)|set(expected))
                    raise UserError("Ядро не подтвердило подготовленные маршруты TUN.")
                if plan and fast and not self.core.bridge.running:raise UserError("Xray не подтвердил работу после включения TUN.")
                if plan and not fast:
                    self.tun["start_phase"]="xray_post_probe"
                    # Prove each actually selected Xray route works after system
                    # capture; any failed or ambiguous result rolls back.
                    selected=[(g,n) for g,n in actual.items() if n in plan["ips"]]
                    if not selected:raise UserError("Нет выбранных Xray-маршрутов для проверки после включения TUN.")
                    def post_check(pair):
                        g,n=pair;_,_,url,expect,_,_=META[g]
                        if self.shutdown.is_set() or self.stop_requested.is_set():return False
                        try:
                            detail=self.core.probe_detail(n,url,expect,candidate["settings"]["timeout"])
                            self.store.record(g,n,detail["status"],detail["delay"],detail["reason"],detail["http_code"])
                            self.store.diagnostic("tun_xray_probe",detail["status"],group=g,node=n,reason=detail["reason"])
                            return detail["status"]=="ok"
                        except Exception:
                            self.store.diagnostic("tun_xray_probe","error",group=g,node=n,reason="probe_internal_error")
                            return False
                    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                        verified_routes=list(pool.map(post_check,selected))
                    post_probe_failed=sum(not okay for okay in verified_routes)
                    if post_probe_failed or not self.core.bridge.running:raise UserError("Выбранные Xray-маршруты не подтверждены после включения TUN.")
                    # Verify physical interface/route observation again after traffic.
                    self.tun["start_phase"]="post_probe_observation";observation=None
                    if not tun_windows.wait_observation(confirm_observation,self._owned_pids(),attempts=2):
                        raise UserError("Физический интерфейс изменился во время проверки Xray.")
                if self.stop_requested.is_set() or self.shutdown.is_set():raise UserError("Запуск отменён.")
                self.active=candidate
                if cold is not None:self.apply_status="none";self.apply_reason=""
                self._hot_session=secrets.token_urlsafe(24);self._hot_review=None
                self.tun.update(active=True,status="active",reasons=[],start_phase="active",start_error=None)
                self._tun_last_observation=time.monotonic()
                if plan and binding and not binding["ipv6"]:
                    # Keep IPv4-only change detection independent from a long
                    # automatic probe batch or updater tick.
                    def watch_ipv4():
                        while not self.shutdown.wait(5):
                            with self.guard:
                                if self._tun_before is not fresh or not self.tun["active"] or self.tun["status"]=="uncertain":return
                            self._observe_tun_once()
                    self._tun_monitor=threading.Thread(target=watch_ipv4,name="SmartRoute IPv4-only TUN monitor",daemon=True)
                    self._tun_monitor.start()
                self.store.diagnostic("tun_start","ok",dns=dns,hybrid=bool(plan),blocked_groups=self.tun["degraded_groups"],route_override=bool(allow_unverified),unverified_groups=self.tun["unverified_groups"],rejected_groups=self.tun["rejected_groups"],policy_guarded_groups=self.tun["policy_guarded_groups"],local_adapter_changes_allowed=bool(allow_local_adapter_changes),local_adapter_warning_count=self.tun.get("local_adapter_warning_count",0))
                self.event("TUN запущен для системного трафика. Прямые правила и LAN остаются прямыми.")
                if fast:
                    self.tun["connect_phase"]="active"
                    self._refresh_connect_routes(actual,hybrid)
                    timing={k:v for k,v in self._connect_timing.items() if k!="began"}
                    timing["elapsed_ms"]=round((time.monotonic()-self._connect_timing["began"])*1000)
                    timing["background_probe_count"]=self.tun["connect_routes"]["total"]
                    try:self.store.diagnostic("tun_connect_timing","ok",**timing)
                    except Exception:pass
            except Exception:
                phase=self.tun["start_phase"]
                reason={"stop_isolated":"owned_stop_failed","core_start":"core_start_failed","route_selection":"route_selection_mismatch","xray_post_probe":"xray_post_probe_failed"}.get(phase,"start_failed")
                if phase in ("adapter_observation","post_probe_observation"):reason=observation["reason"] if observation else "windows_snapshot_unavailable"
                if self.stop_requested.is_set() or self.shutdown.is_set():reason="cancelled"
                details=self._tun_error_details(phase,reason,observation,route_mismatch_count,post_probe_failed)
                # Record the failed phase before stopping/rollback overwrites
                # core.last_error or removes its live configuration.
                self.tun["start_phase"]="rollback"
                try:verified=self._stop_owned()
                except Exception:
                    verified=False
                    self.tun.update(status="uncertain",cleanup="uncertain",reasons=["Остановка или восстановление сети не подтверждены."])
                restored=False
                if verified and previous and not self.shutdown.is_set() and not self.stop_requested.is_set():
                    try:
                        self.core.start(previous);self.active=original;restored=bool(self.core.running)
                    except Exception:pass
                details["isolated_restored"]=restored
                self.tun["start_error"]=details;self.tun["start_phase"]="failed"
                self.tun["reasons"].append("Запуск TUN не подтверждён: "+reason+".")
                self.store.diagnostic("tun_start","error",cleanup=self.tun["cleanup"],**details)
                raise UserError("TUN не запущен ("+reason+"). "+("Предыдущий изолированный контур восстановлен." if restored else "Сеть восстановлена; изолированный контур не запущен." if verified else "Восстановление сети не подтверждено; проверьте Windows перед повторным запуском.")) from None
        saved=self._remember_tun_preferences(dns,hybrid)
        if not saved:
            self.result_status="warning"
            try:self.store.diagnostic("tun_preferences","error",reason="save_failed")
            except Exception:pass
        return "TUN запущен. Избранные правила могут направлять трафик напрямую; это не kill switch."+("" if saved else " Не удалось сохранить режим следующего подключения.")
    def apply(self,rollback=False,start_allowed=True):
        try:return self._apply(rollback,start_allowed)
        except UserError as e:
            self.apply_status="failed";self.apply_reason=str(e)
            raise
        except Exception:
            self.apply_status="failed";self.apply_reason="Не удалось применить конфигурацию. Проверьте диагностику."
            raise
    def _apply(self,rollback=False,start_allowed=True):
        if self.tun["active"] or self._tun_before is not None or self.tun["cleanup"]=="uncertain":raise UserError("Сначала отключите TUN и подтвердите восстановление сети.")
        self.apply_status="applying";self.apply_reason=""
        if self.stop_requested.is_set():raise UserError("Применение отменено: запрошена остановка.")
        with self.store.lock:
            if rollback:
                if not self.st.get("last_good"):raise UserError("Нет сохранённой рабочей конфигурации")
                snap=copy.deepcopy(self.st["last_good"])
            else:snap={k:copy.deepcopy(self.st[k]) for k in ("subs","groups","rules","settings")}
            snap["app_routes"]=copy.deepcopy(snap.get("app_routes",self.st.get("app_routes",{}) if not rollback else {}))
        # Save/restore is separate from launch. In particular an apply command
        # queued while the core has stopped must never create a new process.
        if not start_allowed and not self.core.running:
            effective_app_routes(snap["app_routes"])
            if rollback:
                with self.store.lock:
                    for k in ("subs","groups","rules","settings","app_routes"):self.st[k]=copy.deepcopy(snap[k])
                    self.store.save()
            self.active=None
            self.store.diagnostic("core_apply","saved",running=False)
            self.apply_status="saved_stopped";self.apply_reason=""
            return "Настройки сохранены. Тестовое ядро остановлено; запустите его в разделе Настройки → Ядра и запуск."
        snap["app_routes"]=effective_app_routes(snap["app_routes"])
        cfg=self.validate_snapshot(snap)
        snap["app_routes"]={k:v for k,v in snap["app_routes"].items() if app_route_rule(v) in cfg["rules"]}
        self.core_error=None
        try:self.core.validate(cfg)
        except Exception:
            self.core_error=getattr(self.core,"last_error",None) or {"stage":"validation","reason":"validation_failed"}
            self.store.diagnostic("core_validation","rejected",error=self.core_error)
            self.apply_status="failed"
            self.apply_reason="Скачайте проверенное ядро Xray перед применением этих узлов." if self.core_error.get("reason")=="xray_missing" else "Конфигурация отклонена. Проверьте причину в журнале."
            raise
        self.store.diagnostic("core_validation","ok",node_count=len(cfg.get("proxies",[])))
        # Reconfigure only our own isolated process. Validate before stopping; restore prior snapshot on error.
        with self.guard:
            if self.shutdown.is_set() or self.stop_requested.is_set():raise UserError("Применение отменено: запрошена остановка.")
            if not start_allowed and not self.core.running:
                self.active=None;self.apply_status="saved_stopped";self.apply_reason=""
                return "Тестовое ядро остановлено. Настройки сохранены."
            previous=None
            if self.core.running:
                # A stale saved application path must not prevent explicitly
                # removing its rule. Preserve the actual running config for
                # rollback rather than compiling a now-unavailable old path.
                try:previous=self.validate_snapshot(self.active) if self.active else self.core.config
                except UserError:
                    if not (self.active or {}).get("app_routes"):raise
                    previous=copy.deepcopy(self.core.config)
            if self.core.running:self.core.stop()
            try:
                if self.stop_requested.is_set() or self.shutdown.is_set():raise UserError("Применение отменено.")
                self.core.start(cfg)
                if self.stop_requested.is_set() or self.shutdown.is_set():
                    self.core.stop();raise UserError("Применение отменено.")
            except Exception:
                self.core_error=getattr(self.core,"last_error",None) or {"stage":"startup","reason":"startup_failed"}
                self.store.diagnostic("core_start","error",error=self.core_error)
                if previous and not self.stop_requested.is_set() and not self.shutdown.is_set():
                    try:
                        self.core.start(previous);self.event("Ядро не приняло изменения. Предыдущая конфигурация восстановлена.")
                        self.store.diagnostic("core_rollback","ok")
                    except Exception:
                        self.active=None;self.event("Откат тестового ядра не удался. Настройки Windows не менялись.")
                        self.store.diagnostic("core_rollback","error",reason="rollback_failed")
                self.apply_status="failed";self.apply_reason="Новую конфигурацию запустить не удалось. См. журнал ядра."
                raise UserError("Новую конфигурацию запустить не удалось; системная сеть не изменялась. См. журнал изолированного ядра.")
            self.active=snap
            with self.store.lock:
                self.st["last_good"]=copy.deepcopy(snap)
                if rollback:
                    for k in ("subs","groups","rules","settings","app_routes"):self.st[k]=copy.deepcopy(snap[k])
                self.store.save()
            self.last_change={g:0 for g in META}
        self.apply_status="none";self.apply_reason=""
        self.store.diagnostic("core_start","ok",node_count=len(cfg.get("proxies",[])),listener_count=len(cfg.get("listeners",[])),tun=False)
        self.event("Отдельное ядро запущено: TUN отключён, прокси только 127.0.0.1")
        return "Тестовое ядро работает. Не меняйте системный прокси; используйте отдельное приложение для проверки."
    def routes(self):
        if not self.core.running:return {}
        try:
            proxies=self.core.api("/proxies",timeout=1.5).get("proxies",{})
            return {g:p.get("now","") for g in META if (p:=proxies.get(group_name(g)))}
        except Exception:return {}
    def _hot_pool(self,g,active=None,draft=None):
        active=self.active if active is None else active
        if not active or not self.tun["active"] or not self._hot_session:return []
        cfg=self.core.config or {};nodes=all_nodes(active);draft_nodes=all_nodes(self.st if draft is None else draft)
        compiled=next((x.get("proxies",[]) for x in cfg.get("proxy-groups",[]) if x.get("name")==group_name(g)),[])
        # Filter from the exact running config, not the draft. Every node was
        # encrypted/pinned by TUN compilation; independently enforce again.
        hybrid_ids=(self._tun_binding and {n for n,x in nodes.items() if x.get("backend")=="xray" and not x.get("excluded")}) or None
        return [n for n in compiled if n in ("REJECT","DIRECT") or n in nodes and not nodes[n].get("excluded") and n in draft_nodes and not draft_nodes[n].get("excluded") and encrypted_node(nodes[n],hybrid_ids) and (nodes[n].get("backend")!="xray" or self.core.bridge.running)]
    def _hot_context(self,g,session):
        if not self.tun["active"] or self.tun["cleanup"]=="uncertain" or not self.core.running or not self.active or not self._tun_original or not self._hot_session or session!=self._hot_session:
            raise UserError("Горячее переключение доступно только в текущем подтверждённом сеансе TUN.")
        if self.shutdown.is_set() or self.stop_requested.is_set() or self.live_update_pending:raise UserError("Запрошена остановка или обновление интерфейса.")
        pool=self._hot_pool(g)
        if "REJECT" not in pool:raise UserError("Селектор текущего сеанса не поддерживает горячее переключение. Требуется переподключение.")
        return pool
    def _hot_action(self,a,d):
        g=d.get("group");session=d.get("session")
        base={"action","group","session","confirm","confirm_direct","confirm_unverified","review"}
        allowed_keys=base|({"node"} if a=="hot_route" else {"mode","region","fixed","allow_direct"})
        if not isinstance(g,str) or g not in META or not isinstance(session,str) or d.get("confirm") is not True or set(d)-allowed_keys or any(k in d and type(d[k]) is not bool for k in ("confirm_direct","confirm_unverified")):
            raise UserError("Явно подтвердите изменение одного маршрута текущего TUN.")
        if a=="hot_route":
            target=d.get("node")
            if not isinstance(target,str) or not re.fullmatch(r"(?:DIRECT|REJECT|N-[0-9a-f]{20})",target):raise UserError("Неизвестный маршрут.")
            mode="direct" if target=="DIRECT" else "block" if target=="REJECT" else "fixed"
            policy={"mode":mode,"region":"","allow_direct":target=="DIRECT","pin":target if mode=="fixed" else ""}
        else:
            mode=d.get("mode");region=d.get("region","");fixed=d.get("fixed","");direct=d.get("allow_direct")
            if not isinstance(mode,str) or mode not in MODES or type(direct) is not bool or not isinstance(region,str) or len(region)>80 or not isinstance(fixed,str) or (mode=="fixed" and not re.fullmatch(r"N-[0-9a-f]{20}",fixed)):
                raise UserError("Некорректная политика группы.")
            policy={"mode":mode,"region":region,"allow_direct":direct,"pin":fixed if mode=="fixed" else ""}
            target="DIRECT" if mode=="direct" else "REJECT" if mode=="block" else fixed if mode=="fixed" else None
        direct_policy=policy["mode"]=="direct" or policy["allow_direct"] or policy["mode"] in ("direct_first","vpn_first") and g not in SENSITIVE|{"default"}
        if direct_policy and d.get("confirm_direct") is not True:raise UserError("Отдельно подтвердите прямой маршрут DIRECT.")
        with self.guard:
            pool=self._hot_context(g,session)
            if direct_policy and "DIRECT" not in pool:raise UserError("DIRECT не был разрешён для обязательной группы при подключении. Измените политику и переподключите TUN.")
            if g in SENSITIVE|{"default"} and policy["mode"]=="direct" and not policy["allow_direct"]:raise UserError("DIRECT не разрешён для обязательной группы.")
            if target is not None and target not in pool:raise UserError("Маршрут не загружен в текущий TUN. Требуется переподключение.")
            override=d.get("confirm_unverified") is True
            if override:
                review=self._hot_review
                if not review or time.monotonic()>review["expires"] or review["session"]!=session or review["group"]!=g or review["node"]!=target or review["policy"]!=policy or d.get("review")!=review["token"] or self.routes().get(g)!=review["previous"] or self.st["groups"][g]!=review["draft_group"]:
                    raise UserError("Предупреждение для этого маршрута устарело. Повторите проверку.")
            elif "review" in d:raise UserError("Некорректное подтверждение маршрута.")
            self.schedule("Переключение маршрута",lambda:self._hot_switch(g,session,policy,target,override),"hot_switch",lambda:setattr(self,"_hot_review",None))
    def _hot_switch(self,g,session,policy,target,unverified):
        with self.guard:
            pool=self._hot_context(g,session);owned=self.core.proc
            old=self.routes().get(g)
            actual_members=next((x.get("proxies",[]) for x in (self.core.config or {}).get("proxy-groups",[]) if x.get("name")==group_name(g)),[])
            if old not in actual_members:raise UserError("Не удалось подтвердить текущий маршрут группы.")
            nodes=all_nodes(self.active);candidate={**self.active["groups"][g],**policy}
            options=allowed(candidate,nodes,g)
            if g in SENSITIVE|{"default"} and not candidate.get("allow_direct"):options=[n for n in options if n!="DIRECT"]
            if target is None:
                verified=[n for n in options if n in pool and n not in ("DIRECT","REJECT") and self._healthy_tun(g,n)]
                if policy["mode"]=="direct_first" and "DIRECT" in options and "DIRECT" in pool:target="DIRECT"
                elif old in verified:target=old
                elif verified:target=max(verified,key=lambda n:score(self.store.hist(g,n),policy["mode"]))
                elif old=="DIRECT" and old in options and old in pool:target=old
                else:target="REJECT"
            if target not in pool or target!="REJECT" and target not in options:raise UserError("Выбранный маршрут не разрешён политикой группы.")
            if target=="DIRECT" and g in SENSITIVE|{"default"} and not candidate.get("allow_direct"):raise UserError("DIRECT не разрешён для обязательной группы.")
            timeout=self.active["settings"]["timeout"]
        if target not in ("DIRECT","REJECT") and not self._healthy_tun(g,target):
            _,_,url,expect,_,_=META[g]
            try:detail=self.core.probe_detail(target,url,expect,timeout)
            except Exception:detail={"status":"error","delay":None,"reason":"probe_internal_error","http_code":None}
            self.store.record(g,target,detail["status"],detail["delay"],detail["reason"],detail["http_code"])
            self.store.diagnostic("hot_probe",detail["status"],group=g,node=target,reason=detail["reason"])
            if detail["status"]!="ok" and not unverified:
                with self.guard:
                    self._hot_context(g,session)
                    if self.core.proc is owned and self.routes().get(g)==old:
                        self._hot_review={"token":secrets.token_urlsafe(24),"session":session,"group":g,"node":target,"policy":copy.deepcopy(policy),"reason":"probe_not_confirmed","previous":old,"draft_group":copy.deepcopy(self.st["groups"][g]),"expires":time.monotonic()+120}
                raise UserError("Выбранный защищённый маршрут не подтверждён. Проверьте узел или явно подтвердите риск для именно этой группы.")
        with self.guard:
            pool=self._hot_context(g,session)
            if self.core.proc is not owned or target not in pool or self.routes().get(g)!=old:raise UserError("Состояние сеанса или маршрут изменились. Повторите выбор.")
            if target not in ("DIRECT","REJECT") and not self._healthy_tun(g,target) and not unverified:raise UserError("Маршрут не подтверждён.")
            if self.stop_requested.is_set():raise UserError("Запрошена остановка.")
            with self.store.lock:
                old_active=copy.deepcopy(self.active["groups"][g]);old_original=copy.deepcopy(self._tun_original["groups"][g]);old_draft=copy.deepcopy(self.st["groups"][g]);last=self.st.get("last_good");old_last=copy.deepcopy(last["groups"][g]) if last else None
                try:
                    if target!=old:self.core.select(g,target)
                    if self.stop_requested.is_set() or self.shutdown.is_set():raise UserError("Запрошена остановка.")
                    candidate.update(selected=target)
                    self.active["groups"][g]=copy.deepcopy(candidate)
                    self._tun_original["groups"][g].update(policy,selected=target)
                    self.st["groups"][g].update(policy,selected=target)
                    if last:last["groups"][g].update(policy,selected=target)
                    self.store.save()
                except Exception:
                    self.active["groups"][g]=old_active;self._tun_original["groups"][g]=old_original;self.st["groups"][g]=old_draft
                    if last:last["groups"][g]=old_last
                    if target!=old:
                        try:self.core.select(g,old)
                        except Exception:
                            # Unconfirmed selector state is not safe to keep.
                            self._stop_owned()
                            raise UserError("Маршрут и откат не подтверждены. Выполнена остановка собственного TUN; проверьте восстановление сети.") from None
                    raise UserError("Не удалось подтвердить или сохранить изменение; предыдущий маршрут сохранён.") from None
            self.last_change[g]=time.time()
            # Update only this group's session readiness. No persisted warning
            # consent, and no global change to other degraded groups.
            for k in ("unverified_groups","rejected_groups","policy_guarded_groups","blocked_groups","degraded_groups"):
                self.tun[k]=[x for x in self.tun[k] if x!=g]
            if target=="REJECT" and policy["mode"]!="block":self.tun["rejected_groups"].append(g);self.tun["degraded_groups"].append(g)
            if target not in ("DIRECT","REJECT") and not self._healthy_tun(g,target):self.tun["unverified_groups"].append(g);self.tun["degraded_groups"].append(g)
            self.store.diagnostic("hot_switch","ok",group=g,node=target,unverified=target not in ("DIRECT","REJECT") and not self._healthy_tun(g,target))
            self.event(META[g][1]+": маршрут изменён без перезапуска TUN.")
        return "Маршрут группы изменён без перезапуска TUN. Новые соединения используют выбранный маршрут."
    def set_route(self,g,node,manual=False):
        with self.guard:
            if self.shutdown.is_set() or self.stop_requested.is_set():raise UserError("Запрошена остановка ядра.")
            if self.tun["cleanup"]=="uncertain":raise UserError("Сначала подтвердите восстановление сети.")
            if not self.active or not self.core.running:raise UserError("Запустите тестовое ядро")
            opts=allowed(self.active["groups"][g],all_nodes(self.active),g)
            if node not in opts or self.tun["active"] and self._hot_session and node not in self._hot_pool(g):raise UserError("Этот маршрут не разрешён политикой группы или исключён из подготовленного сеанса.")
            if all_nodes(self.active).get(node,{}).get("backend")=="xray" and not self._xray_state()["running"]:
                raise UserError("Собственное ядро Xray не работает.")
            if self.tun["active"] and node=="DIRECT" and not manual and not (self.active["groups"][g].get("allow_direct") is True and self.active["groups"][g]["mode"] in ("direct_first","vpn_first")):
                raise UserError("DIRECT требует явного выбора или заранее разрешённой политики переключения.")
            if self.tun["active"] and node=="DIRECT" and g in SENSITIVE|{"default"} and not self.active["groups"][g].get("allow_direct"):
                raise UserError("DIRECT не разрешён для обязательной группы.")
            if self.tun["active"] and node not in ("DIRECT","REJECT") and not self._healthy_tun(g,node):
                raise UserError("Сначала проверьте этот защищённый маршрут.")
            try:self.core.select(g,node)
            except Exception:
                self.store.diagnostic("route_select","error",group=g,node=node,reason="selection_failed")
                raise UserError("Ядро не подтвердило выбор маршрута. Проверьте тестовое ядро и диагностику.")
            self.last_change[g]=time.time()
            if self._hot_review and self._hot_review["group"]==g:self._hot_review=None
            with self.store.lock:
                applied=self.active["groups"][g];draft=self.st["groups"][g]
                same_policy=all(applied.get(k)==draft.get(k) for k in ("mode","allow_direct","region"))
                draft_allowed=node in allowed(draft,all_nodes(self.st),g)
                applied["selected"]=node
                if manual:applied["pin"]=node
                if not self.tun["route_override_active"]:
                    if same_policy and draft_allowed:
                        draft["selected"]=node
                        if manual:draft["pin"]=node
                    if self.st.get("last_good"):
                        self.st["last_good"]["groups"][g]["selected"]=node
                        if manual:self.st["last_good"]["groups"][g]["pin"]=node
                    self.store.save()
            self.store.diagnostic("route_select","ok",group=g,node=node,manual=bool(manual))
            self.event(META[g][1]+": маршрут изменён ("+("DIRECT" if node=="DIRECT" else "REJECT" if node=="REJECT" else node)+")")
    def _regional_alternatives(self,g,current,measured):
        if g in {"chatgpt","openai","default"} or not self.tun["active"] or not self._tun_original or not self.active:return []
        original=self._tun_original["groups"][g];applied=self.active["groups"][g];draft=self.st["groups"][g]
        if original.get("pin") or original.get("paused") or applied.get("pin") or applied.get("paused") or original["mode"] not in ("vpn","vpn_first","direct_first","latency","stable","region","auto"):return []
        if any(original.get(k)!=draft.get(k) for k in ("mode","region","pin","allow_direct","paused")):return []
        if time.time()-self.last_change.get(g,0)<self.active["settings"]["cooldown"]:return []
        pool=self._hot_pool(g);opts=allowed(applied,all_nodes(self.active),g)
        return [n for n in measured if n not in (current,"DIRECT","REJECT") and n in pool and n in opts and self._healthy_tun(g,n)]
    @staticmethod
    def _selected_check_state(phase,group=None):
        return {"phase":phase,"group":group,"total":0,"done":0,"skipped":0,"ok":0,"limited":0,"regional":0,"legal":0,"service_error":0,"transport_failed":0,"other_errors":0}
    def _selected_check_ready(self):
        if not self.tun["active"] or self.tun["cleanup"]=="uncertain" or not self.core.running or not self.active or not self._hot_session:raise UserError("Проверка выбранных маршрутов доступна при подтверждённом TUN.")
        if self.shutdown.is_set() or self.stop_requested.is_set() or self.live_update_pending:raise UserError("Запрошена остановка или обновление интерфейса.")
    def _accept_selected_check(self,group):
        self._selected_check_ready();self.cancel_check.clear()
        # Stop any previous background probe repair before this explicitly
        # read-only batch. Never stop cores or mutate production selectors.
        self._connect_probe_cancel.set()
        self.selected_route_check=self._selected_check_state("running",group)
    def _check_selected_routes(self,group=None):
        try:
            with self.guard:
                self._selected_check_ready();session=self._hot_session;owned=self.core.proc;actual=self.routes()
                if set(actual)!=set(META):raise UserError("Не подтверждены действующие маршруты.")
                groups=[group] if group else list(META);self.selected_route_check["total"]=len(groups)
                jobs=[];timeout=max(2,min(8,int(self.active["settings"]["timeout"])));parallel=max(1,min(4,int(self.active["settings"]["parallel"])))
                for g in groups:
                    node=actual[g];policy=self.active["groups"][g]
                    if node=="DIRECT":
                        direct=policy["mode"]=="direct" and (g not in SENSITIVE|{"default"} or policy.get("allow_direct") is True) or policy["mode"] in ("direct_first","vpn_first") and policy.get("allow_direct") is True
                        eligible=direct and node in allowed(policy,all_nodes(self.active),g)
                    else:eligible=node not in ("REJECT","") and node in self._hot_pool(g) and node in allowed(policy,all_nodes(self.active),g)
                    if eligible:jobs.append((g,node))
                    else:self.selected_route_check["skipped"]+=1
            def current(g,node):
                return (not self._connect_cancelled() and self.tun["active"] and self.tun["cleanup"]!="uncertain" and self._hot_session==session and self.core.running and self.core.proc is owned and self.routes().get(g)==node)
            def detail_for(node,url,expect):
                try:
                    detail=self.core.probe_detail(node,url,expect,timeout)
                    known={"xray_not_running","probe_slot_unavailable","probe_selector_failed","invalid_target","expected_http_status","http_access_or_rate_limit","http_region_denied","http_legal_restriction","local_proxy_auth","unexpected_http_status","tls_certificate","tls_handshake","network_timeout","local_listener_unavailable","proxy_connect_failed","connection_reset","network_error","invalid_http_response","probe_internal_error"}
                    if detail.get("status") not in ("ok","fail","uncertain","error") or detail.get("reason") not in known or detail.get("http_code") is not None and (type(detail["http_code"]) is not int or not 100<=detail["http_code"]<=599) or detail.get("delay") is not None and (type(detail["delay"]) is not int or not 0<=detail["delay"]<=100000):raise ValueError()
                    if detail["status"]=="ok" and probe_evidence(detail)["service_status"]!="expected_response":raise ValueError()
                    return detail
                except Exception:return {"status":"error","delay":None,"reason":"probe_internal_error","http_code":None}
            def record(g,node,d,revision=None):
                self.store.record(g,node,d["status"],d["delay"],d["reason"],d["http_code"],revision=revision)
                self.store.diagnostic("selected_route_probe",d["status"],group=g,node=node,reason=d["reason"],http_code=d["http_code"],scope="api" if revision==CLAUDE_API_PROBE[2] else "primary",**probe_evidence(d))
            def probe(job):
                g,node=job
                with self.guard:
                    if not current(g,node):self.selected_route_check["skipped"]+=1;return
                _,_,url,expect,_,_=META[g];detail=detail_for(node,url,expect)
                with self.guard:
                    if not current(g,node):self.selected_route_check["skipped"]+=1;return
                    record(g,node,detail)
                if g=="anthropic":
                    with self.guard:
                        if not current(g,node):self.selected_route_check["skipped"]+=1;return
                    api=detail_for(node,*CLAUDE_API_PROBE[:2])
                    with self.guard:
                        if not current(g,node):self.selected_route_check["skipped"]+=1;return
                        record(g,node,api,CLAUDE_API_PROBE[2])
                with self.guard:
                    evidence=probe_evidence(detail);service=evidence["service_status"]
                    bucket="ok" if detail["status"]=="ok" else {"restricted":"limited","regional_restriction":"regional","legal_restriction":"legal","service_error":"service_error","unexpected_response":"service_error"}.get(service,"transport_failed" if transport_probe_failed(detail) else "other_errors")
                    self.selected_route_check["done"]+=1;self.selected_route_check[bucket]+=1
            with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:list(pool.map(probe,jobs))
            with self.guard:
                cancelled=self._connect_cancelled() or self._hot_session!=session or not self.tun["active"]
                self.selected_route_check["phase"]="cancelled" if cancelled else "done"
                summary=copy.deepcopy(self.selected_route_check)
                self.store.diagnostic("selected_route_check","cancelled" if cancelled else "completed",**summary)
                self.result_status="warning" if cancelled or summary["done"]!=summary["ok"] else "ok"
            return f'Проверено выбранных маршрутов: {summary["done"]} из {summary["total"]}; пропущено {summary["skipped"]}. Маршруты не изменены.'
        except Exception:
            self.selected_route_check["phase"]="cancelled" if self._connect_cancelled() else "failed"
            raise
    def check(self,only=None,force=False,activate=False,node=None,all_candidates=False):
        with self.guard:
            if self.shutdown.is_set() or self.stop_requested.is_set():raise UserError("Запрошена остановка ядра.")
            if self.tun["cleanup"]=="uncertain":raise UserError("Сначала подтвердите восстановление сети.")
            if not self.active or not self.core.running:raise UserError("Сначала запустите ядро и примените подписку")
            if self.matrix_job:raise UserError("Проверка уже выполняется")
            self.matrix_job=True
            if not force:self.cancel_check.clear()
            snap=copy.deepcopy(self.active)
            self.progress={"status":"running","done":0,"total":0,"ok":0,"fail":0,"uncertain":0,"error":0,"limited":0,"regional":0,"legal":0,"service_error":0,"responded":0,"transport_failed":0,"other_errors":0,"ambiguous":0,"selected":0,"group":only}
        try:
            groups=[only] if only else list(META);nodes=all_nodes(snap);cfg=snap["settings"];routes=self.routes();now=time.time();jobs=[]
            if not routes:raise UserError("Не удалось получить активные маршруты от ядра")
            if node is not None and node not in (*nodes,"DIRECT"):raise UserError("Узел не применён в тестовом ядре")
            if all_candidates and not only:raise UserError("Для полной проверки выберите одну группу")
            for g in groups:
                group=snap["groups"][g];opts=allowed(group,nodes,g);cur=routes.get(g,"REJECT")
                if group["mode"]=="block":continue
                current_hist=self.store.hist(g,cur)
                if not force and current_hist and 0<=now-current_hist[0]["t"]<probe_backoff(current_hist[0]):continue
                vpn=[n for n in opts if n not in ("DIRECT","REJECT","") and n!=cur]
                vpn.sort(key=lambda n:score(self.store.hist(g,n),group["mode"]),reverse=True)
                pos=self.rotate.get(g,0)%max(1,len(vpn));self.rotate[g]=pos+1
                if node is not None:chosen=[node] if node in opts else []
                elif all_candidates:chosen=[n for n in opts if n!="REJECT"]
                else:chosen=list(dict.fromkeys(([cur] if cur not in ("REJECT","") else [])+(["DIRECT"] if "DIRECT" in opts else [])+vpn[:1]+(vpn[pos:]+vpn[:pos])[:cfg["candidates"]]))
                for n in chosen:
                    if n not in opts:continue
                    last=self.store.hist(g,n);interval=cfg["active"] if n==cur else cfg["recover"] if n=="DIRECT" else cfg["reserve"] if n in vpn[:1] else cfg["inactive"]
                    if last:interval=max(interval,600 if last[0]["status"]=="uncertain" else 0,probe_backoff(last[0]))
                    if force or not last or now-last[0]["t"]>=interval:jobs.append((g,n))
            with self.guard:self.progress["total"]=len(jobs)
            tested={}
            def do(gn):
                g,n=gn
                if self.shutdown.is_set() or self.stop_requested.is_set() or self.cancel_check.is_set() or not self.core.running:return
                _,_,url,expect,_,_=META[g]
                previous=self.store.hist(g,n)
                try:detail=self.core.probe_detail(n,url,expect,cfg["timeout"])
                except Exception:detail={"status":"error","delay":None,"reason":"probe_internal_error","http_code":None}
                status=detail["status"]
                self.store.record(g,n,status,detail["delay"],detail["reason"],detail["http_code"])
                with self.guard:
                    tested[(g,n)]=detail
                    self.progress["done"]+=1;self.progress[status]+=1
                    evidence=probe_evidence(detail)
                    if evidence["reachability"]=="responded":self.progress["responded"]+=1
                    if evidence["service_status"]=="restricted":self.progress["limited"]+=1
                    elif evidence["service_status"]=="regional_restriction":self.progress["regional"]+=1
                    elif evidence["service_status"]=="legal_restriction":self.progress["legal"]+=1
                    elif evidence["reachability"]=="responded" and status!="ok":self.progress["service_error"]+=1
                    elif status!="ok":
                        category="transport_failed" if evidence["reachability"]=="transport_failed" else "ambiguous" if status=="uncertain" else "other_errors"
                        self.progress[category]+=1
                # Save failures, changes and explicit manual probes only; keep log bounded.
                if force or (status!="ok" and (not previous or previous[0]["status"]!=status or previous[0].get("reason")!=detail["reason"])):
                    self.store.diagnostic("route_probe",status,group=g,node=n,reason=detail["reason"],http_code=detail["http_code"],delay=detail["delay"])
            with concurrent.futures.ThreadPoolExecutor(max_workers=cfg["parallel"]) as ex:list(ex.map(do,jobs))
            with self.guard:
                if not self.core.running or self.active is None:return "Ядро остановлено"
                cancelled=self.cancel_check.is_set() or self.shutdown.is_set() or self.stop_requested.is_set()
                if not cancelled and (activate or self.st["settings"]["auto"]):
                    observed=self.routes()
                    for g in groups:
                        if g not in observed:continue
                        active_group=self.active["groups"][g];opts=allowed(active_group,nodes,g)
                        hist={n:self.store.hist(g,n) for n in opts if n!="REJECT"}
                        current=observed[g]
                        measured=[n for n in opts if n in ("REJECT",current) or tested.get((g,n),{}).get("status")=="ok"]
                        latest=hist.get(current,[])
                        regional=bool(latest and regional_probe_denied(latest[0]))
                        if latest and probe_evidence(latest[0])["service_status"]=="legal_restriction":new=None
                        elif regional:
                            # Never choose DIRECT, even via direct-first, in
                            # response to an explicit geographic denial.
                            # Fresh evidence, exact active policy, protected
                            # eligible candidate and ordinary cooldown only.
                            candidates=self._regional_alternatives(g,current,measured) if regional_probe_denied(tested.get((g,current),{})) else []
                            new=max(candidates,key=lambda n:score(hist.get(n,[]),active_group["mode"])) if candidates else None
                        else:new=choose(g,active_group,current,measured,hist,cfg,0 if current=="REJECT" else self.last_change.get(g,0),time.time())
                        # Explicit manual selection must use a success from this very
                        # check, never a cached or ambiguous route. Periodic auto
                        # also switches only after a recent successful result.
                        if new and new!=current and not (self.tun["active"] and new=="DIRECT" and not (active_group.get("allow_direct") is True and active_group["mode"] in ("direct_first","vpn_first"))) and tested.get((g,new),{}).get("status")=="ok":
                            try:
                                self.set_route(g,new);self.progress["selected"]+=1
                                trigger="regional_restriction" if regional else "no_active_route" if current in ("REJECT","") else "explicit_policy_preference" if active_group["mode"] in ("direct_first","vpn_first") and (current=="DIRECT" or new=="DIRECT") else "transport_failure" if latest and transport_probe_failed(latest[0]) else "policy_verified_route"
                                self.store.diagnostic("route_repair","ok",group=g,node=new,trigger=trigger)
                            except Exception:self.event(META[g][1]+": выбор не подтверждён ядром")
                self.progress["status"]="cancelled" if cancelled else "done"
                summary={k:self.progress[k] for k in ("done","total","ok","fail","uncertain","error","limited","regional","legal","service_error","responded","transport_failed","other_errors","ambiguous","selected")}
                if force:
                    self.store.diagnostic("route_check","cancelled" if cancelled else "completed",**summary)
                    self.event("Ручная проверка: "+str(summary["done"])+" запросов, успешных "+str(summary["ok"])+", выбрано "+str(summary["selected"]))
                prefix="Проверка отменена. " if cancelled else ""
                if force:
                    self.result_status="warning" if cancelled or summary["ok"]==0 or summary["error"] else "ok"
                if not jobs:
                    return prefix+("Нет разрешённых узлов для проверки; примените подписку или измените политику." if force else "Нет новых проверок.")
                return prefix+f'Проверено {summary["done"]} из {summary["total"]}: ожидаемый HTTP-ответ {summary["ok"]}, ограничение сервиса {summary["limited"]}, региональные {summary["regional"]}, правовые {summary["legal"]}, другие HTTP-ответы {summary["service_error"]}, ошибки транспорта {summary["transport_failed"]}, прочие ошибки {summary["other_errors"]}, неопределённые {summary["ambiguous"]}, выбрано маршрутов {summary["selected"]}. HTTP-ответ не подтверждает загрузку всей страницы. DIRECT — маршрут ядра, а не доказанный обход действующего VPN-клиента.'
        except Exception:
            with self.guard:self.progress["status"]="done"
            raise
        finally:
            with self.guard:self.matrix_job=False
    def _bridge_exited(self,owned):
        # The watcher captures the exact owned Xray process; ignore normal
        # stop/reload or an older process that was already replaced.
        with self.guard:
            if self.shutdown.is_set() or self.core.bridge.proc is not owned or self.core.bridge.running or not (self.core.config or {}).get("_xray"):return
            self.core.bridge.last_error="xray_exited"
            # Diagnostic capture must never prevent safety cleanup.
            try:detail=self.core.bridge.runtime_exit_detail(owned)
            except Exception:detail={"exit_code":None,"exit_category":"exit_code_unavailable","stderr_present":False,"stderr_capture_complete":False}
            try:verified=self._stop_owned()
            except Exception:verified=False
            if not verified:
                self.core_error={"stage":"runtime","reason":"xray_stop_failed",**detail}
                live=bool(self.core.running or self.core.bridge.running)
                self.result=("Xray завершился; остановка собственных ядер не подтверждена. Повторите остановку." if live else "Xray завершился; собственные ядра остановлены, но восстановление сети Windows не подтверждено.")
                self.result_status="error"
                self.store.diagnostic("xray_runtime","error",reason="xray_stop_failed",**detail)
                return
            self.core_error={"stage":"runtime","reason":"xray_exited",**detail}
            self.result="Xray неожиданно завершился. Собственное ядро остановлено, чтобы не использовать освободившиеся локальные порты."
            self.result_status="error"
            self.store.diagnostic("xray_runtime","error",reason="xray_exited",**detail)
            self.event("Xray неожиданно завершился; собственное ядро остановлено.")
    def _observe_tun_once(self):
        # Shared timer/guard prevents duplicate reads by scheduler and the
        # independent IPv4-only monitor. Stop on newly usable IPv6 egress.
        with self.guard:
            if not self.tun["active"] or self.tun["status"]=="uncertain" or self.stop_requested.is_set() or self.shutdown.is_set():return False
            interval=10 if self.tun["hybrid_active"] and self._tun_binding and not self._tun_binding["ipv6"] else 30
            if time.monotonic()-self._tun_last_observation<interval:return True
            self._tun_last_observation=time.monotonic()
            observation=None
            try:
                observed=tun_windows.read_snapshot(self._owned_pids())
                if self.tun["hybrid_active"] and not isinstance(self._tun_binding,dict):
                    observation={"ok":False,"reason":"binding_missing"}
                else:observation=tun_windows.observation_report(observed,self._tun_before,self._tun_device,self._tun_binding if self.tun["hybrid_active"] else None,**({"allow_local_adapter_changes":True} if self.tun.get("local_adapter_changes_allowed") is True else {}))
                okay=observation["ok"]
            except Exception:okay=False
            if okay:
                self.tun["ipv6_capture"]=tun_windows.observed_ipv6_capture(observed,self._tun_device)
                was=self.tun.get("local_adapter_warning",False)
                count=observation.get("local_adapter_warning_count",0)
                self.tun.update(local_adapter_warning=bool(count),local_adapter_warning_count=count)
                if self.tun["local_adapter_warning"] and not was:
                    self.store.diagnostic("tun_observation","warning",reason="local_adapter_dns",local_adapter_warning_count=count)
                    self.event("Появился проверенный локальный виртуальный адаптер с DNS. TUN сохранён по подтверждённому разрешению; его DNS может не проходить через TUN.")
                return True
            self.cancel_check.set()
            try:verified=self._stop_owned()
            except Exception:
                verified=False;self.tun.update(status="uncertain",cleanup="uncertain",reasons=["Остановка или восстановление сети не подтверждены."])
            self.tun["reasons"].append("Состояние TUN или сети изменилось; ядро остановлено." if verified else "Состояние TUN или сети изменилось; выполнена попытка остановки, восстановление не подтверждено.")
            reason=observation["reason"] if observation else "windows_snapshot_unavailable"
            details=self._tun_error_details("runtime_observation",reason,observation)
            details["cleanup_verified"]=bool(verified)
            self.tun.update(start_phase="failed",start_error=details)
            self.store.diagnostic("tun_observation","error",cleanup=self.tun["cleanup"],**details)
            return False
    def loop(self):
        while not self.shutdown.wait(10):
            if not self.dev and not self.live_update_pending:self.updater.tick()
            if self.stop_requested.is_set():continue
            if self.task and not self.tun["active"]:continue
            if (self.core.config or {}).get("_xray") and not self.core.bridge.running:
                self._bridge_exited(self.core.bridge.proc);continue
            if self.core.bridge.running and not self.core.running:
                try:
                    with self.guard:
                        if self.core.bridge.running and not self.core.running and not self.task:self._stop_owned()
                except Exception:pass
                continue
            if self.tun["active"] and not self.core.running:
                with self.guard:self._stop_owned()
                continue
            elif self.tun["status"]=="uncertain":continue
            elif self.tun["active"] and not self._observe_tun_once():continue
            if self.task or self.matrix_job or self._connect_probe_thread and self._connect_probe_thread.is_alive():continue
            if self.core.running and self.st["settings"]["auto"]:
                try:self.check()
                except Exception:pass
            for sub in list(self.st["subs"]):
                if self.task or self.shutdown.is_set():break
                if sub.get("auto") and sub.get("url") and time.time()-max(sub["updated"],self.last_update.get(sub["id"],0))>3600:
                    self.last_update[sub["id"]]=time.time()
                    try:self.schedule("Автообновление подписки",lambda sub=sub:self.import_sub({},sub,True),"subscription_refresh")
                    except Exception:pass
    def _configuration_changed(self,draft,active):
        if not active:return False
        # Ignore refresh timestamps and health state. A reapply is necessary for
        # changed node configs, enabled/excluded nodes, policy or compiled rules.
        def node_cfg(s):return {n:(node["config"],node.get("backend"),node.get("outbound")) for n,node in all_nodes(s).items() if not node.get("excluded")}
        def policy(s,g):
            x=s["groups"][g]
            return (x["mode"],bool(x.get("allow_direct")),x.get("region",""),x.get("pin") if x["mode"]=="fixed" else "")
        return bool(draft["settings"]["geo"]!=active["settings"]["geo"] or node_cfg(draft)!=node_cfg(active) or draft["rules"]!=active["rules"] or draft.get("app_routes",{})!=active.get("app_routes",{}) or any(policy(draft,g)!=policy(active,g) for g in META))
    def _xray_state(self,nodes=None):
        nodes=all_nodes(self.st) if nodes is None else nodes
        count=sum(n.get("backend")=="xray" and not n.get("excluded") for n in nodes.values())
        bridge=getattr(self.core,"bridge",None)
        if not isinstance(bridge,XrayBridge):
            return {"supported":False,"installed":False,"running":False,"version":XRAY_VERSION,"configured_count":count,"active_count":0,"invalid_nodes":[],"error":None,"tun_supported":False}
        running=bridge.running
        return {"supported":os.name=="nt" or bridge.exe_override is not None,"installed":bridge.installed,"running":running,"version":XRAY_VERSION,"configured_count":count,"active_count":bridge.count if running else 0,"invalid_nodes":list(bridge.invalid_nodes),"error":bridge.last_error or ("xray_exited" if bridge.count and not running else None),"tun_supported":bool(self.tun["supported"])}
    def _legacy_destination_empty(self):
        default=initial()
        with self.store.lock:
            if self.core.running or self.core.bridge.running or self.tun["active"] or self.tun["cleanup"]=="uncertain":return False
            if self.st.get("app_routes") or any(self.st.get(k)!=default[k] for k in ("subs","groups","rules","settings")):return False
            last=self.st.get("last_good")
            return last is None or isinstance(last,dict) and not last.get("app_routes") and all(last.get(k)==default[k] for k in ("subs","groups","rules","settings"))
    def _import_legacy(self):
        if not self._legacy_destination_empty():raise UserError("Импорт старых подписок доступен только в пустой конфигурации с остановленными ядрами.")
        try:old=load_legacy_settings(self.legacy_path,self.store.path,self.dev)
        except PortableError as e:raise UserError(str(e)) from None
        from xray_convert import validate_xray_node
        subs=[];accepted=0;rejected=0;duplicates=0
        if len(old["subs"])>100:raise UserError("Старое хранилище превышает допустимый размер.")
        total=0
        for source in old["subs"]:
            if not isinstance(source,dict) or not isinstance(source.get("nodes"),list):raise UserError("Старое хранилище имеет неизвестный формат.")
            rows=source["nodes"];total+=len(rows)
            if len(rows)>500 or total>2000:raise UserError("Старое хранилище превышает допустимый размер.")
            unique={};bad=0;dupe=0;protocols={};backends={"mihomo":0,"xray":0}
            for previous in rows:
                try:
                    if not isinstance(previous,dict):raise ValueError()
                    if previous.get("backend")=="xray":
                        outbound=validate_xray_node(previous);ident=previous["id"];proto=previous["protocol"]
                        node={"id":ident,"backend":"xray","protocol":proto,"outbound":outbound,"config":{"name":ident,"type":proto,"udp":True}}
                    else:
                        node=normalize(previous["config"])
                    node["label"]=safe_label(previous.get("label"),node["id"])
                    node["excluded"]=previous.get("excluded") is True
                    if node["id"] in unique:dupe+=1;continue
                    unique[node["id"]]=node
                    proto=node["config"]["type"];protocols[proto]=protocols.get(proto,0)+1
                    backends["xray" if node.get("backend")=="xray" else "mihomo"]+=1
                except Exception:bad+=1
            accepted+=len(unique);rejected+=bad;duplicates+=dupe
            if not unique:continue
            url=source.get("url","")
            if not isinstance(url,str) or len(url)>8192: url=""
            try:
                parsed=urllib.parse.urlsplit(url)
                if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:url=""
            except ValueError:url=""
            ident=uuid.uuid4().hex
            report={"format":"JSON","total":len(rows),"accepted":len(unique),"rejected":bad,"duplicates":dupe,
                    "invalid":bad,"unsupported":0,"insecure":0,"reasons":{"не удалось проверить сохранённый узел":bad} if bad else {},"protocols":protocols,"backends":backends}
            subs.append({"id":ident,"name":safe_label(source.get("name"),"Старая подписка"),"url":url,"nodes":list(unique.values()),"report":report,"expiry":None,"updated":time.time(),"auto":False})
        if not subs:raise UserError("В старом хранилище не найдено совместимых подписок. Старые данные сохранены.")
        with self.store.lock:
            if self.shutdown.is_set() or self.stop_requested.is_set() or not self._legacy_destination_empty():raise UserError("Конфигурация изменилась. Импорт отменён.")
            backup=self.st["subs"];self.st["subs"]=subs
            try:self.store.save()
            except Exception:self.st["subs"]=backup;raise
        self.migration={"status":"migrated","copied":["subscriptions"],"skipped":[]}
        self.apply_status="draft";self.apply_reason=""
        self.store.diagnostic("legacy_import","ok",accepted=accepted,rejected=rejected,duplicates=duplicates)
        return f"Из старого хранилища импортировано узлов: {accepted}; отклонено: {rejected}; дубликатов: {duplicates}. Старые данные сохранены. Автозагрузка и ядра не включены."
    def _data_location(self):
        # Local authenticated UI only. Diagnostics never calls this method.
        root=self.store.path.resolve()
        settings=root/"settings.dpapi"
        found=legacy_available(self.legacy_path,root)
        return {"root":str(root),"settings":str(settings),"executable":str(self.entry_path),
                "portable":not self.dev,"settings_exists":settings.is_file(),
                "legacy_migration":(self.migration or {}).get("status","not_checked"),
                "legacy_available":found,"can_import_legacy":bool(found and self._legacy_destination_empty()),
                "can_open":os.name=="nt" and not self.dev}
    def _live_ui_state(self,updates=None):
        updates=self.updater.snapshot() if updates is None else updates
        live=updates.get("live") or {}
        supported=callable(self.live_update_request)
        status=self.live_ui_status if self.live_update_pending or self.live_ui_status=="failed" and live.get("status") not in ("active","deferred") else live.get("status","idle")
        if status not in ("idle","staging","candidate_pending","active","deferred","failed"):
            status="active" if self.ui_version!=APP_VERSION else "idle"
        if not supported:status="idle"
        restart_required=bool(self.ui_version!=APP_VERSION or supported and live.get("status")=="deferred")
        restart_version=self.ui_version if self.ui_version!=APP_VERSION else (updates.get("staged") or {}).get("version") if restart_required else None
        return {"supported":supported,"role":"active" if supported else "legacy","status":status,
                "compatible":live.get("compatible") if supported else None,"candidate_version":live.get("candidate_version") if supported else None,
                "reason":live.get("reason") if supported else None,"backend_restart_required":restart_required,"restart_version":restart_version,
                "pending":bool(self.live_update_pending)}
    def state(self):
        # Keep UI polling responsive during guarded start/stop/verification.
        # Snapshots are captured under the short store lock, never the long
        # operation lock, and the task/status distinguishes in-flight apply.
        with self.store.lock:
            st=copy.deepcopy(self.st);active=copy.deepcopy(self.active)
            # Counts describe saved/imported nodes, not proven network availability.
            # Use effective deduplicated exclusions, including shared nodes.
            effective=all_nodes(st)
            subs=[{k:s.get(k) for k in ("id","name","expiry","updated","auto")} | {"report":safe_count_report(s.get("report",{})),"remote":bool(s.get("url")),"count":len(s["nodes"]),"included_count":len({n["id"] for n in s["nodes"] if not effective[n["id"]].get("excluded")})} for s in st["subs"]]
            events=[{"t":t,"msg":m} for t,m in self.store.db.execute("SELECT t,msg FROM events ORDER BY t DESC LIMIT 100")]
            progress=copy.deepcopy(self.progress);task=self.task;result=self.result;result_status=self.result_status;checking=self.matrix_job
            running=self.core.running;pending=self._configuration_changed(st,self._tun_original if self.tun["active"] else active)
            pending_status=self.apply_status if self.apply_status in ("applying","failed","saved_stopped") else "draft" if pending else "none"
            pending_reason=self.apply_reason if pending_status=="failed" else ""
        original=self._tun_original if self.tun["active"] else active
        structural_pending=bool(original and self._configuration_changed({**st,"groups":original["groups"]},original))
        hot_available=bool(self.tun["active"] and self._hot_session and self.tun["cleanup"]!="uncertain" and running)
        routes=self.routes() if running else {}
        nodes=all_nodes(st);applied_nodes=all_nodes(active) if active and running else {}
        xray=self._xray_state(nodes)
        def labels(source):
            return {n:{"label":safe_label(x.get("label"),n),"type":x["config"]["type"],"udp":bool(x["config"].get("udp")),"excluded":bool(x.get("excluded")),"backend":x.get("backend","mihomo")} for n,x in source.items()}
        rows=[]
        for g,title,url,expected,policy,domains in PRESETS:
            opts=allowed(st["groups"][g],nodes,g);current=routes.get(g,"")
            applied_group=active["groups"][g] if active and running else None
            applied_opts=allowed(applied_group,applied_nodes,g) if applied_group else []
            is_pending=bool(applied_group and (opts!=applied_opts or any(st["groups"][g].get(k)!=applied_group.get(k) for k in ("mode","allow_direct","region"))))
            cells={}
            for n in dict.fromkeys(["DIRECT"]+list(nodes)+list(applied_nodes)):
                h=self.store.hist(g,n)
                if h:cells[n]={"last":h[0],"score":score(h,st["groups"][g]["mode"]),"history":h}
            cell=cells.get(current,{}).get("last",{})
            if not running:route_status="stopped"
            elif not current:route_status="api_error"
            elif applied_group and applied_group["mode"]=="block":route_status="blocked"
            elif current=="REJECT":route_status="no_route"
            elif applied_nodes.get(current,{}).get("backend")=="xray" and not xray["running"]:route_status="error"
            elif not cell:route_status="unverified"
            else:
                evidence=probe_evidence(cell)
                route_status="limited" if evidence["service_status"]=="restricted" else evidence["service_status"] if evidence["service_status"] in ("regional_restriction","legal_restriction") else "service_error" if evidence["reachability"]=="responded" and evidence["service_status"]!="expected_response" else {"ok":"healthy","uncertain":"uncertain","fail":"failed","error":"error"}.get(cell["status"],"unverified")
            evidence=probe_evidence(cell) if running and current not in ("","REJECT") and route_status not in ("error","api_error","blocked") else probe_evidence(None)
            pool=self._hot_pool(g,active,st) if hot_available else []
            original_group=original["groups"][g] if original else None
            draft_group=st["groups"][g]
            policy_pending=bool(original_group and (any(draft_group.get(k)!=original_group.get(k) for k in ("mode","region","allow_direct")) or draft_group.get("mode")=="fixed" and draft_group.get("pin")!=original_group.get("pin")))
            api_history=self.store.hist(g,current,revision=CLAUDE_API_PROBE[2]) if g=="anthropic" and running and current not in ("","REJECT") and route_status not in ("error","api_error","blocked") else []
            rows.append(dict(id=g,title=title,group=st["groups"][g],options=opts,applied_group=applied_group,applied_options=applied_opts,current=current,cells=cells,url=url,expected=expected,pending=is_pending,route_status=route_status,route_reachability=evidence["reachability"],service_status=evidence["service_status"],api_probe=api_history[0] if api_history else None,hot_options=pool,hot_available=hot_available and "REJECT" in pool,hot_policy_pending=policy_pending,hot_reason="inactive" if not self.tun["active"] else "uncertain" if self.tun["cleanup"]=="uncertain" else "busy" if task or checking else "no_pool" if "REJECT" not in pool else None))
        traffic=None
        if running:
            try:
                c=self.core.api("/connections",timeout=1)
                traffic={"up":c.get("uploadTotal",0),"down":c.get("downloadTotal",0),"connections":len(c.get("connections",[]))}
            except Exception:pass
        updates=self.updater.snapshot();hot_review=self._hot_review
        return {"version":APP_VERSION,"backend_version":APP_VERSION,"owner_version":APP_VERSION,"ui_version":self.ui_version,
                "session_protocol":LIVE_SESSION_PROTOCOL,"owner_api":LIVE_OWNER_API,"ui_role":"active" if callable(self.live_update_request) else "legacy",
                "ui_candidate":False,"live_ui":self._live_ui_state(updates),"core_installed":self.core.installed,"running":running,"ports":{"mixed":self.core.mixed if running else None},"task":task,"elevation":{**copy.deepcopy(self.elevation),"recovery_allowed":self._elevation_recovery_allowed()},"stopping":self.stop_requested.is_set(),"checking":checking,"progress":progress,"result":result,"result_status":result_status,"core_error":self.core_error or ({"stage":"api","reason":"core_api_unavailable"} if running and not routes else None),"pending":pending,"pending_status":pending_status,"pending_reason":pending_reason,"tun":copy.deepcopy(self.tun),"tun_preferences":copy.deepcopy(self._tun_preferences),"xray":xray,"subs":subs,"nodes":labels(nodes),"active_nodes":labels(applied_nodes),"active_count":sum(not n.get("excluded") and (n.get("backend")!="xray" or xray["running"]) for n in applied_nodes.values()),"groups":rows,"rules":st["rules"],"settings":st["settings"],"events":events,"diag":self.diag,"traffic":traffic,"last_good":bool(st.get("last_good")),"updates":updates,"build_type":"portable" if getattr(__import__("sys"),"frozen",False) else "source","data_layout":"portable","migration":self.migration,"data_location":self._data_location(),"apps_inventory":self._inventory_state(st,active,running),"selected_route_check_supported":True,"selected_route_check":copy.deepcopy(self.selected_route_check),"hot_switch":{"available":hot_available,"session":self._hot_session if hot_available else None,"structural_pending":structural_pending,"review":{k:v for k,v in hot_review.items() if k in ("token","session","group","node","reason")} if hot_available and hot_review and time.monotonic()<=hot_review["expires"] and st["groups"][hot_review["group"]]==hot_review["draft_group"] else None}}
    def diagnostics(self):
        # This export is shareable: it deliberately includes no labels, URLs,
        # addresses, credentials, configuration, process list or Windows routes.
        with self.store.lock:
            subs=[safe_count_report(s.get("report",{})) for s in self.st["subs"]]
            count=sum(not n.get("excluded") for n in all_nodes(self.st).values())
        running=self.core.running
        routes=self.routes() if running else {}
        groups={};applied_nodes=all_nodes(self.active) if self.active else {}
        for g,n in routes.items():
            if n not in ("DIRECT","REJECT") and not re.fullmatch(r"N-[0-9a-f]{20}",n):continue
            hist=self.store.hist(g,n)
            selectable=n!="REJECT" and (applied_nodes.get(n,{}).get("backend")!="xray" or self.core.bridge.running)
            groups[g]={"route":n,"last_probe":hist[0] if hist else None,**(probe_evidence(hist[0]) if hist and selectable else probe_evidence(None))}
            if g=="anthropic" and selectable:
                api_history=self.store.hist(g,n,revision=CLAUDE_API_PROBE[2]);groups[g]["api_probe"]=api_history[0] if api_history else None
        return {"schema":1,"version":APP_VERSION,"backend_version":APP_VERSION,"ui_version":self.ui_version,
                "live_ui":self._live_ui_state(),"created_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),"platform":{"os":platform.system(),"release":platform.release(),"arch":platform.machine()},"core":{"installed":self.core.installed,"running":running,"api_responding":bool(routes),"version":VERSION if running else None,"isolated":not self.tun["active"],"error":self.core_error},"tun":{**{k:copy.deepcopy(v) for k,v in self.tun.items() if k not in ("soft_conflicts","hard_conflicts","ignored_adapters")},"ignored_adapter_count":len(self.tun["ignored_adapters"]),"soft_conflict_count":len(self.tun["soft_conflicts"]),"hard_conflict_count":len(self.tun["hard_conflicts"]),"hard_conflict_kinds":sorted({x["kind"] for x in self.tun["hard_conflicts"]})},"xray":self._xray_state(),"subscriptions":subs,"configured_nodes":count,"groups":groups,"progress":self.progress,"diagnostic_events":self.store.diagnostic_rows()}
    def _update_result(self,action,version=None):
        try:
            if action=="update_check":
                result=self.updater.check()
                self.store.diagnostic("update_check","ok")
                return "Доступно обновление "+result["available"]["version"] if result.get("available") else "Установлена актуальная стабильная версия."
            if action=="update_download":
                self.updater.download(version)
                self.store.diagnostic("update_download","ok")
                return "ZIP скачан и проверен. Новая версия не запускалась."
        except UpdateError as e:
            self.store.diagnostic(action,"error",reason=e.code)
            raise
    def _install_update(self,version):
        # Reserve the service so the scheduler cannot begin another core task.
        # The HTTP handler will ACK after this succeeds, then signal shutdown.
        with self.guard:
            if self.shutdown.is_set():raise UserError("Приложение завершает работу")
            if self.tun["active"] or self._tun_before is not None or self.tun["cleanup"]=="uncertain":raise UserError("Перед полным обновлением отключите TUN и подтвердите восстановление сети.")
            if self.stop_requested.is_set() or self.task or self.matrix_job or self.live_update_pending:raise UserError("Дождитесь завершения текущей операции")
            self.task="Подготовка новой версии";self.result="";self.result_status=""
        try:
            if self.ui_version!=APP_VERSION and version==self.ui_version:self.updater.prepare_backend_restart(version)
            else:self.updater.install(version)
            self.store.diagnostic("update_install","ok")
            self.result="Новая версия установлена. SmartRoute завершит работу и откроет её после освобождения блокировки."
            self.result_status="ok"
        except UpdateError as e:
            self.store.diagnostic("update_install","error",reason=e.code)
            self.result=str(e);self.result_status="error"
            raise
        finally:
            with self.guard:self.task=""
    def _install_live_update(self,version):
        # The native session owner alone implements authenticated candidate
        # readiness, process ownership and lease transfer. Backend/core/jobs
        # remain untouched throughout this reservation.
        with self.stop_gate:
            with self.guard:
                if self.shutdown.is_set():raise UserError("Приложение завершает работу")
                if not callable(self.live_update_request):raise UserError("Живое обновление интерфейса в этом режиме недоступно.")
                if self.stop_requested.is_set() or self.task or self.matrix_job or self.live_update_pending:raise UserError("Дождитесь завершения текущей операции")
                if self.tun["cleanup"]=="uncertain":raise UserError("Сначала подтвердите состояние сети Windows.")
                self.live_update_pending=True;self.live_ui_status="staging";self.task="Обновление интерфейса";self.result="";self.result_status=""
        try:
            message=self.live_update_request(version)
            if self.updater.live_status=="deferred":
                self.live_ui_status="deferred"
                self.result=str(message or "Версия подготовлена, но требуется полный перезапуск после отключения TUN.")
                self.result_status="warning"
                self.store.diagnostic("live_ui_update","deferred",version=version,reason=self.updater.live_reason)
            elif self.updater.ui_current==version and self.ui_version==version and self.updater.live_status=="active":
                self.live_ui_status="active"
                self.result=str(message or "Интерфейс обновлён; ядра продолжают работать. Новый backend будет активирован при обычном перезапуске.")
                self.result_status="ok"
                self.store.diagnostic("live_ui_update","ok",version=version)
            else:
                self.live_ui_status="failed"
                self.result="Новый интерфейс не подтверждён; прежняя сессия сохранена."
                self.result_status="error"
                self.store.diagnostic("live_ui_update","error",reason="candidate_not_confirmed")
                raise UserError(self.result)
        except UpdateError as e:
            self.live_ui_status="failed";self.result=str(e);self.result_status="error"
            self.store.diagnostic("live_ui_update","error",reason=e.code)
            raise
        except UserError:
            self.live_ui_status="failed";self.result_status="error"
            self.result=self.result or "Не удалось подтвердить новый интерфейс. Прежняя сессия сохранена."
            raise UserError(self.result) from None
        except Exception:
            self.live_ui_status="failed";self.result="Не удалось безопасно обновить интерфейс. Прежняя сессия не должна быть остановлена."
            self.result_status="error";self.store.diagnostic("live_ui_update","error",reason="candidate_failed")
            raise UserError(self.result) from None
        finally:
            with self.guard:self.live_update_pending=False;self.task=""
    def _elevation_recovery_allowed(self):
        # Preserve the uncertainty marker across a same-user elevation. This
        # does not permit a network restart, marker deletion or auto TUN.
        try:return bool(self.tun["cleanup"]=="uncertain" and not self.tun["active"] and self._tun_before is None and not self.core.running and not self.core.bridge.running and self._tun_marker.is_file() and not is_reparse(self._tun_marker))
        except OSError:return False
    def action(self,a,d):
        if a!="exit" and self.shutdown.is_set():raise UserError("Приложение завершает работу")
        if self.live_update_pending:raise UserError("Дождитесь окончания безопасной замены интерфейса.")
        if a in ("stop","tun_stop"):return self._request_stop()
        if a not in ("exit","cancel_check") and self.stop_requested.is_set():raise UserError("Дождитесь окончания остановки ядра.")
        if a=="apps_refresh":
            if set(d)-{"action"}:raise UserError("Некорректная команда приложений.")
            self._start_inventory();return
        if a in ("app_route","app_acknowledge"):return self._app_choice(a,d)
        if a=="open_data_folder":
            if set(d)-{"action"} or os.name!="nt" or self.dev:raise UserError("Открытие папки данных доступно только в SmartRoute Windows.")
            root=self.store.path
            try:
                validate_data_root(root)
                os.startfile(str(root.resolve()),"open")
            except Exception:
                raise UserError("Не удалось открыть выбранную папку data. Проверьте доступ Windows.") from None
            return
        if a=="import_legacy":
            if d.get("confirm") is not True or set(d)-{"action","confirm"}:raise UserError("Подтвердите импорт подписок из прежней установки.")
            if not self._legacy_destination_empty() or not legacy_available(self.legacy_path,self.store.path):raise UserError("Старая папка недоступна или текущая конфигурация не пуста.")
            self.schedule("Импорт старых подписок",self._import_legacy,"legacy_import");return
        if a=="elevate":
            if d.get("confirm") is not True:raise UserError("Явно подтвердите перезапуск с правами администратора.")
            if not self.elevation.get("available") or self.elevation.get("admin") or not self.elevation_request:
                raise UserError("Запрос прав администратора доступен только в обычном portable-окне Windows.")
            if self.tun["active"] or self._tun_before is not None or self.tun["cleanup"]=="uncertain" and not self._elevation_recovery_allowed():
                raise UserError("Сначала отключите TUN и подтвердите восстановление сети.")
            self.schedule("Запрос прав администратора",self.elevation_request,"elevation");return
        if a=="update_settings":
            self.updater.save_settings(d.get("auto"),d.get("source"),d.get("mirror"))
            self.store.diagnostic("update_settings","ok")
            return
        if a in ("update_check","update_download"):
            version=d.get("version")
            if version is not None and (not isinstance(version,str) or not re.fullmatch(r"[0-9.]{5,30}",version)):raise UserError("Некорректная версия обновления")
            self.schedule("Проверка обновлений" if a=="update_check" else "Загрузка и проверка обновления",lambda:self._update_result(a,version),a)
            return
        if a=="update_install":
            if self.core.bridge.running and not self.core.running:raise UserError("Сначала остановите оставшийся собственный Xray.")
            version=d.get("version")
            if not isinstance(version,str) or not re.fullmatch(r"[0-9.]{5,30}",version):raise UserError("Сначала выберите доступное обновление")
            if "restart" in d and type(d["restart"]) is not bool:raise UserError("Некорректный режим обновления.")
            if callable(self.live_update_request):
                if d.get("confirm") is not True or set(d)-{"action","version","confirm","restart"}:raise UserError("Явно подтвердите режим обновления.")
                if not d.get("restart",False):
                    self._install_live_update(version);return
            elif d.get("restart") is False:
                raise UserError("Живое обновление интерфейса в этом режиме недоступно.")
            if self.tun["active"] or self._tun_before is not None or self.tun["cleanup"]=="uncertain":raise UserError("Перед полным обновлением отключите TUN и подтвердите восстановление сети.")
            self._install_update(version)
            return
        if a in ("start","apply_config","rollback","download","download_xray","tun_start","tun_preflight","tun_connect") and self.core.bridge.running and not self.core.running:
            raise UserError("Сначала остановите оставшийся собственный Xray.")
        if a in ("start","apply_config","rollback","download","download_xray") and (self.tun["active"] or self._tun_before is not None or self.tun["cleanup"]=="uncertain"):raise UserError("Сначала отключите TUN и подтвердите восстановление сети.")
        if a=="tun_connect":
            if d.get("confirm") is not True or not isinstance(d.get("dns"),str) or d["dns"] not in TUN_DNS or type(d.get("hybrid")) is not bool or type(d.get("allow_local_adapter_changes",False)) is not bool or set(d)-{"action","confirm","dns","hybrid","allow_local_adapter_changes"}:
                raise UserError("Явно подтвердите подключение TUN и выберите режим и DNS.")
            dns=d["dns"];hybrid=d["hybrid"]
            local=d.get("allow_local_adapter_changes",False)
            self.schedule("Подключение TUN",lambda:self._tun_connect(dns,hybrid,**({"allow_local_adapter_changes":True} if local else {})),"tun_connect",lambda:self._accept_connect(dns,hybrid,local));return
        if a=="tun_cancel_review":
            if type(d.get("connect_attempt")) is not int or set(d)-{"action","connect_attempt"}:raise UserError("Некорректная попытка подключения.")
            with self.guard:
                if self.tun["connect_warning"] and d["connect_attempt"]==self.tun["connect_attempt"]:
                    self._invalidate_connect_warning();self.tun["connect_phase"]="cancelled"
            return
        if a=="tun_preflight":
            if type(d.get("hybrid",False)) is not bool or d.get("dns","cloudflare") not in TUN_DNS:raise UserError("Некорректный режим TUN или DNS.")
            self.schedule("Проверка Windows для TUN",lambda:self._tun_preflight_result(d.get("hybrid",False),d.get("dns","cloudflare")),"tun_preflight",self._invalidate_connect_warning);return
        if a=="tun_start":
            if d.get("confirm") is not True or d.get("dns") not in TUN_DNS or type(d.get("hybrid",False)) is not bool or type(d.get("allow_conflicts",False)) is not bool or type(d.get("allow_unverified_routes",False)) is not bool or type(d.get("allow_local_adapter_changes",False)) is not bool:raise UserError("Явно подтвердите включение TUN и выберите DNS.")
            self.schedule("Запуск TUN",lambda:self._start_reviewed_tun(d),"tun_start",lambda:self._accept_tun_start(d));return
        if a=="close_conflict":
            if d.get("confirm") is not True or self.tun["active"] or self._tun_before is not None:raise UserError("Подтвердите закрытие выбранного окна до запуска TUN.")
            if not any(x.get("kind")=="process" and x.get("pid")==d.get("pid") and x.get("name")==d.get("name") and x.get("started")==d.get("started") and x.get("can_close") is True for x in self.tun["soft_conflicts"]):raise UserError("Выбранный процесс не подтверждён проверкой.")
            self.schedule("Запрос закрытия выбранного окна",lambda:self._close_conflict(d["pid"],d["name"],d["started"]),"tun_conflict_close");return
        if a=="download_xray":
            if self.core.bridge.running:raise UserError("Остановите собственное ядро Xray перед повторной загрузкой.")
            def install_xray():
                download_xray(self.core.bridge.root,self.shutdown,self.guard)
                if self.core_error and self.core_error.get("reason")=="xray_missing":self.core_error=None
                if self.core.last_error and self.core.last_error.get("reason")=="xray_missing":self.core.last_error=None
                if self.core.bridge.last_error=="xray_missing":self.core.bridge.last_error=None
                if self.apply_status=="failed" and self.apply_reason.startswith("Скачайте проверенное ядро Xray"):
                    self.apply_status="draft";self.apply_reason=""
                return "Проверенное ядро Xray установлено. Теперь примените изменения."
            self.schedule("Загрузка и SHA-256 Xray",install_xray,"xray_download");return
        if a=="download":self.schedule("Загрузка и SHA-256 Mihomo",lambda:(download_core(self.core.root,self.shutdown,self.guard) and "Проверенное ядро установлено"),"core_download");return
        if a=="diagnose":
            def diag():self.diag=diagnose();return "Диагностика завершена (только чтение)"
            self.schedule("Диагностика Windows",diag,"windows_diagnosis");return
        if a=="start":self.schedule("Валидация и запуск ядра",self.apply,"core_apply");return
        if a=="apply_config":self.schedule("Применение сохранённой конфигурации",lambda:self.apply(start_allowed=False),"core_apply");return
        if a=="rollback":self.schedule("Восстановление тестовой конфигурации",lambda:self.apply(True,start_allowed=False),"core_restore");return
        if a=="import":self.schedule("Импорт подписки",lambda:self.import_sub(d),"subscription_import");return
        if a=="refresh":
            sub=next((x for x in self.st["subs"] if x["id"]==d.get("id")),None)
            if not sub or not sub.get("url"):raise UserError("Нет URL для обновления")
            self.schedule("Обновление подписки",lambda:self.import_sub({},sub,True),"subscription_refresh");return
        if a in ("check","pin","unpin") and self.tun["cleanup"]=="uncertain":raise UserError("Сначала восстановите сетевое состояние.")
        if a=="check_selected_routes":
            g=d.get("group")
            if set(d)-{"action","group"} or g is not None and (not isinstance(g,str) or g not in META):raise UserError("Неизвестная группа проверки.")
            self.schedule("Проверка выбранных маршрутов",lambda:self._check_selected_routes(g),"selected_route_check",lambda:self._accept_selected_check(g));return
        if a=="check":
            g=d.get("group")
            if g is not None and g not in META:raise UserError("Неизвестная группа")
            node=d.get("node")
            if node is not None and (not isinstance(node,str) or not re.fullmatch(r"(?:DIRECT|N-[0-9a-f]{20})",node)):raise UserError("Неизвестный узел")
            if d.get("all") and g is None:raise UserError("Для полной проверки выберите одну группу")
            with self.guard:
                if self.matrix_job or self.task:raise UserError("Дождитесь завершения текущей операции")
                self.cancel_check.clear()
                self.schedule("Проверка доступности",lambda:self.check(g,True,bool(d.get("activate")),node,bool(d.get("all"))),"route_check")
            return
        if a=="cancel_check":
            self._connect_probe_cancel.set()
            if self.matrix_job or self.task in ("Проверка доступности","Проверка выбранных маршрутов"):
                self.cancel_check.set();self.store.diagnostic("route_check","cancel_requested")
            return
        if a in ("hot_route","hot_policy"):return self._hot_action(a,d)
        if a=="pin":
            if self.tun["active"] and d.get("node")=="DIRECT" and d.get("confirm_direct") is not True:raise UserError("Подтвердите DIRECT явно.")
            if d.get("group") not in META:raise UserError("Неизвестная группа")
            if self.task or self.matrix_job:raise UserError("Дождитесь завершения проверки")
            self.set_route(d["group"],d.get("node"),True);return
        if a=="exit":
            with self.guard:
                if self.live_update_pending:raise UserError("Дождитесь окончания безопасной замены интерфейса.")
                self.shutdown.set()
            return
        if self.stop_requested.is_set() or self.task or self.matrix_job:raise UserError("Дождитесь завершения текущей операции")
        with self.store.lock:
            if self.shutdown.is_set():raise UserError("Приложение завершает работу")
            if a=="delete_sub":self.st["subs"]=[s for s in self.st["subs"] if s["id"]!=d.get("id")]
            elif a=="unpin":
                g=d.get("group")
                if g not in META:raise UserError("Неизвестная группа")
                if self.st["groups"][g]["mode"]=="fixed":raise UserError("Для снятия фиксированного режима измените политику")
                self.st["groups"][g]["pin"]=""
                if self.active:self.active["groups"][g]["pin"]=""
                if self.st.get("last_good"):self.st["last_good"]["groups"][g]["pin"]=""
            elif a=="policy":
                g=d.get("group");mode=d.get("mode")
                if g not in META or mode not in MODES:raise UserError("Неизвестная политика")
                if g in SENSITIVE and mode in ("direct","direct_first","vpn_first") and not d.get("allow_direct"):raise UserError("Явно разрешите DIRECT для чувствительной группы")
                pin=str(d.get("fixed","")) if mode=="fixed" else ""
                if mode=="fixed" and pin not in all_nodes(self.st):raise UserError("Выберите конкретный VPN-узел")
                self.st["groups"][g].update(mode=mode,allow_direct=bool(d.get("allow_direct")),region=str(d.get("region",""))[:80],pin=pin)
            elif a=="rule":
                r=validate_rule(d)
                self.st["rules"]=[x for x in self.st["rules"] if x["id"]!=r["id"]]+[r]
            elif a=="delete_rule":self.st["rules"]=[r for r in self.st["rules"] if r["id"]!=d.get("id")]
            elif a=="settings":
                new={}
                for k,(lo,hi) in LIMITS.items():
                    val=int(d.get(k,self.st["settings"][k]))
                    if not lo<=val<=hi:raise UserError("Параметр вне допустимого диапазона: "+k)
                    new[k]=val
                new.update(geo=bool(d.get("geo")),auto=bool(d.get("auto")))
                self.st["settings"].update(new)
                if self.active:self.active["settings"].update({k:v for k,v in new.items() if k!="geo"})
            elif a=="exclude":
                n=d.get("node")
                if n not in all_nodes(self.st):raise UserError("Узел не найден")
                for sub in self.st["subs"]:
                    for node in sub["nodes"]:
                        if node["id"]==n:node["excluded"]=bool(d.get("excluded",True))
            else:raise UserError("Неизвестная команда")
            self.store.save()
        self.apply_status="draft";self.apply_reason=""
        self.event("Настройки сохранены")
        self.store.diagnostic("settings_change","ok",kind=a)
    def _request_stop(self):
        # A separate short lock lets the user request stopping even while a
        # launch holds the operation guard. The flag prevents late starts and
        # remains set until all in-flight operations leave.
        def finish(propagate=False):
            try:
                with self.guard:
                    # Clear any review completed concurrently after the
                    # first stop request, before releasing the stop flag.
                    phase=self.tun["connect_phase"]
                    self._invalidate_connect_warning()
                    if phase in ("starting_isolated","preflight","checking_routes","warning","starting_tun"):self.tun["connect_phase"]="cancelled"
                    verified=self._stop_owned()
                if not verified:raise UserError("Остановка ядер или восстановление сети не подтверждены. Проверьте Windows.")
                self.result="Собственные ядра остановлены.";self.result_status="ok"
                self.event("Ядра остановлены");self.store.diagnostic("core_stop","ok")
            except Exception:
                self.result="Остановка собственных ядер или восстановление сети не подтверждены. Проверьте Windows и повторите остановку.";self.result_status="error"
                self.store.diagnostic("core_stop","uncertain")
                if propagate:raise UserError(self.result) from None
            finally:self.stop_requested.clear()
        def queued():
            # Route checks observe cancellation, and launches observe the stop
            # flag before each process start/rollback. Wait until their task
            # state clears so no later task result overwrites the stop result.
            while not self.shutdown.is_set():
                with self.guard:
                    if not self.task and not self.matrix_job:
                        finish();return
                if self.shutdown.wait(.05):return
        with self.stop_gate:
            if self.live_update_pending:raise UserError("Дождитесь окончания безопасной замены интерфейса.")
            if self.stop_requested.is_set():return
            self.stop_requested.set();self.cancel_check.set()
            phase=self.tun["connect_phase"]
            self._invalidate_connect_warning()
            if phase in ("starting_isolated","preflight","checking_routes","warning","starting_tun"):self.tun["connect_phase"]="cancelled"
            elif phase=="active":self.tun["connect_phase"]="idle"
            self.store.diagnostic("core_stop","requested")
            if self.task or self.matrix_job or not self.guard.acquire(blocking=False):
                self.stop_worker=threading.Thread(target=queued,daemon=True);self.stop_worker.start();return
            try:
                if self.task or self.matrix_job:
                    self.stop_worker=threading.Thread(target=queued,daemon=True);self.stop_worker.start();return
                finish(True)
            finally:self.guard.release()
    def close(self):
        self.shutdown.set()
        self.cancel_check.set()
        self._inventory_wake.set()
        self.updater.close()
        stopped=False
        try:
            with self.guard:stopped=self._stop_owned()
        except Exception:
            self.result="Не удалось подтвердить остановку собственных ядер. Проверьте Windows."
            self.result_status="error"
            self.store.diagnostic("core_close","uncertain")
        # synchronize with any in-flight vault write before releasing instance lock.
        with self.store.lock:pass
        current=threading.current_thread()
        for worker in (self.worker,self.scheduler,self.stop_worker,self._tun_monitor,self._inventory_thread,self._connect_probe_thread):
            if worker and worker is not current and worker.is_alive():worker.join(timeout=35)
        # Late subscription/download work cannot modify files after shutdown
        # (both paths re-check shutdown under the respective write locks).
        return {"stopped":bool(stopped),"tun_cleanup":self.tun["cleanup"],"mihomo_running":bool(self.core.running),"xray_running":bool(getattr(getattr(self.core,"bridge",None),"running",False))}
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def send(self,status,data,mime="application/json; charset=utf-8"):
        if isinstance(data,dict):data=json.dumps(data,ensure_ascii=False).encode()
        elif isinstance(data,str):data=data.encode()
        self.send_response(status);self.send_header("Content-Type",mime);self.send_header("Content-Length",str(len(data)));self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff");self.send_header("Referrer-Policy","no-referrer");self.send_header("X-Frame-Options","DENY");self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");self.end_headers();self.wfile.write(data)
    def good(self,api=False):
        if self.headers.get("Host")!=f"127.0.0.1:{self.server.server_port}":self.send(403,{"error":"Недопустимый Host"});return False
        if api and not secrets.compare_digest(self.headers.get("X-SmartRoute-Token",""),self.server.token):self.send(403,{"error":"Нет разрешения"});return False
        if self.headers.get("Origin") not in (None,f"http://127.0.0.1:{self.server.server_port}"):self.send(403,{"error":"Недопустимый Origin"});return False
        return True
    def do_GET(self):
        path=urllib.parse.urlsplit(self.path).path
        if not self.good(path.startswith("/api/")):return
        try:
            if path=="/":
                self.send(200,(ROOT/"web/index.html").read_text(encoding="utf-8").replace("__TOKEN__",self.server.token),"text/html; charset=utf-8")
            elif path in ("/app.js","/style.css"):
                self.send(200,(ROOT/"web"/path[1:]).read_bytes(),"text/javascript; charset=utf-8" if path.endswith(".js") else "text/css; charset=utf-8")
            elif path=="/api/state":self.send(200,self.server.service.state())
            elif path=="/api/diagnostics":self.send(200,self.server.service.diagnostics())
            elif path=="/api/licenses":
                notice=ROOT/"third_party_notices"/"THIRD_PARTY_NOTICES.txt"
                if notice.is_file() and notice.stat().st_size<=4_000_000:
                    self.send(200,{"text":notice.read_text(encoding="utf-8")})
                else:self.send(200,{"text":"В исходном Python-режиме лицензии поставляются с установленными пакетами. Portable Windows содержит полный файл уведомлений о сторонних компонентах."})
            else:self.send(404,{"error":"Не найдено"})
        except Exception:self.send(500,{"error":"Не удалось получить данные"})
    def do_POST(self):
        if not self.good(True):return
        try:
            if self.path!="/api/action":self.send(404,{"error":"Не найдено"});return
            size=int(self.headers.get("Content-Length","0"))
            if not 0<size<=4_300_000 or self.headers.get("Content-Type")!="application/json":raise UserError("Некорректный запрос")
            d=json.loads(self.rfile.read(size))
            if d.get("action") in ("exit","update_install"):
                if self.server.service.live_update_pending:raise UserError("Дождитесь окончания безопасной замены интерфейса.")
                if d.get("action")=="update_install":
                    self.server.service.action("update_install",d)
                    if callable(self.server.service.live_update_request) and not d.get("restart",False):
                        self.send(200,{"ok":True});self.wfile.flush();return
                elif self.server.service._tun_before is not None:
                    service=self.server.service
                    service.cancel_check.set()
                    with service.guard:
                        if not service._stop_owned():raise UserError("TUN остановлен, но восстановление сети не подтверждено. Проверьте Windows.")
                # Handler workers are daemon threads. Setting shutdown first lets
                # main/desktop terminate the process before the HTTP body is sent.
                # Write and flush the acknowledgement before releasing the loop.
                try:
                    self.send(200,{"ok":True})
                    self.wfile.flush()
                except OSError:
                    return
                self.server.service.action("exit",d)
                return
            self.server.service.action(d.get("action"),d)
            self.send(200,{"ok":True})
        except UserError as e:self.send(400,{"error":str(e)})
        except Exception:self.send(400,{"error":"Некорректная операция; секреты не записаны"})
class Server(http.server.ThreadingHTTPServer):daemon_threads=True
def main():
    parser=argparse.ArgumentParser();parser.add_argument("--dev",action="store_true");parser.add_argument("--data");parser.add_argument("--core");parser.add_argument("--no-browser",action="store_true");parser.add_argument("--port",type=int,default=18900);args=parser.parse_args()
    if os.name!="nt" and not args.dev:raise SystemExit("SmartRoute is for Windows. --dev is for isolated tests only.")
    if args.dev and not args.data:raise SystemExit("--dev requires explicit temporary --data")
    if args.core and not args.dev:raise SystemExit("--core is only for tests")
    if args.data and not args.dev:raise SystemExit("--data is available only in isolated dev mode")
    root=Path(args.data) if args.dev else resolve_data_root(__file__,False,legacy_root())
    validate_data_root(root)
    # One instance per data directory; lock held by process until termination.
    root.mkdir(parents=True,exist_ok=True);lf=open(root/"instance.lock","a+b")
    try:
        if os.name=="nt":
            import msvcrt
            lf.seek(0);lf.write(b"0");lf.flush();lf.seek(0);msvcrt.locking(lf.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(lf,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except OSError:raise SystemExit("SmartRoute уже запущен.")
    check_data_access(root)
    report=prepare_data_root(root,legacy_root()) if not args.dev else None
    if report and report.get("copied"):check_data_access(root)
    service=Service(root,args.dev,args.core)
    if report:
        service.migration=report
        notice=migration_message(report)
        if notice:service.result=notice;service.result_status="ok";service.event(notice)
    server=Server(("127.0.0.1",free_port(args.port)),Handler);server.service=service;server.token=secrets.token_urlsafe(32)
    url=f"http://127.0.0.1:{server.server_port}/"
    print("SmartRoute: "+url+" — Ctrl+C для выхода",flush=True)
    if not args.no_browser:webbrowser.open(url)
    try:
        server.timeout=.5
        while not service.shutdown.is_set():server.handle_request()
    except KeyboardInterrupt:pass
    finally:
        launch_path=service.updater.launch_path
        service.close();server.server_close();lf.close()
    if launch_path and os.name=="nt" and not args.dev:
        try:
            resolved=current_launcher(root,APP_VERSION)
            if resolved!=launch_path:raise UserError("Указатель новой версии не совпадает с проверенным обновлением")
            open_launcher(resolved)
        except Exception:print("Новая версия подготовлена, но её запуск не удался. Откройте Start.cmd из папки версии вручную.")
if __name__=="__main__":main()

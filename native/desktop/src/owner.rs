//! The root executable owns the vault, worker and VPN session. Updating the
//! GUI launches a verified candidate via private inherited pipes. The previous
//! GUI stays alive until the candidate shows its window and acknowledges.
use crate::{
    ipc::{Hello, Peer, Request, Response, VERSION},
    worker::{self, Command, Event},
};
use smartroute_native::{
    state::State,
    update::{self, Offer, VerifiedUi, Version},
    vault::Vault,
    Error, Result,
};
use std::{
    path::{Path, PathBuf},
    sync::mpsc,
    time::Duration,
};
struct Model {
    revision: u64,
    state: State,
    status: String,
    running: bool,
    tun: bool,
    pending: bool,
    busy: bool,
}
impl Model {
    fn hello(&self, v: Version) -> Hello {
        Hello {
            revision: self.revision,
            protocol: update::PROTOCOL,
            owner_api: update::OWNER_API,
            nonce: uuid::Uuid::new_v4().simple().to_string(),
            version: v,
            state: self.state.clone(),
            status: self.status.clone(),
            running: self.running,
            busy: self.busy,
            tun: self.tun,
            pending: self.pending,
            admin: smartroute_native::elevation::elevated().unwrap_or(false),
            full_update: true,
        }
    }
    fn observe(&mut self, vault: &Vault, event: &Event) -> bool {
        let changed = matches!(
            event,
            Event::TunRunning(..) | Event::Selected(..) | Event::AutoSelected(..)
        );
        if !matches!(
            event,
            Event::Inventory(_)
                | Event::AutoSelected(..)
                | Event::BackgroundProbe(..)
                | Event::CoreAvailability(..)
                | Event::ScanStarted
        ) {
            self.busy = false
        }
        match event {
            Event::Running(on, s) => {
                self.running = *on;
                self.status = s.clone();
            }
            Event::TunRunning(s, routes) => {
                self.running = true;
                self.tun = true;
                self.pending = false;
                self.status = s.clone();
                for (g, n) in routes {
                    if let Some(group) = self.state.groups.get_mut(g) {
                        group.selected = n.clone();
                    }
                }
                let _ = vault.save(&self.state);
            }
            Event::TunPrepared(s) => {
                self.running = false;
                self.pending = true;
                self.status = s.clone();
            }
            Event::TunCancelled => {
                self.pending = false;
                self.status = "Запуск TUN отменён".into();
            }
            Event::TunStopped(s) => {
                self.running = false;
                self.tun = false;
                self.pending = false;
                self.status = s.clone();
            }
            Event::Stopped => {
                self.running = false;
                self.tun = false;
                self.pending = false;
                self.status = "Ядра остановлены".into();
            }
            Event::Selected(g, n) | Event::AutoSelected(g, n, _) => {
                if let Some(group) = self.state.groups.get_mut(g) {
                    group.selected = n.clone();
                    if matches!(group.mode, smartroute_native::state::Mode::Fixed) {
                        group.pin = n.clone();
                    }
                }
                let _ = vault.save(&self.state);
            }
            Event::Done(s) => self.status = s.clone(),
            _ => (),
        }
        if changed {
            self.revision = self.revision.wrapping_add(1);
        }
        changed
    }
}
enum UpdateResult {
    Checked(Result<Option<Offer>>),
    Staged(Result<VerifiedUi>),
}
fn status(peer: &Peer, msg: impl Into<String>) -> Result<()> {
    peer.send(Response::Event(Event::UpdateStatus(msg.into())))
}
pub fn run(
    root: PathBuf,
    data: PathBuf,
    vault: Vault,
    state: State,
    initial_status: String,
    auto_connect: bool,
    startup_ack: Option<(&str,bool)>,
) -> Result<()> {
    let mut model = Model {
        revision: 0,
        state,
        status: initial_status,
        running: false,
        tun: false,
        pending: false,
        busy: auto_connect,
    };
    let (cmd, events, worker) = worker::spawn(data.clone());
    let mut selected = update::active(&data, VERSION).ok();
    let mut peer = match selected
        .as_ref()
        .and_then(|ui| Peer::start(ui.path(), model.hello(ui.version()), false).ok())
    {
        Some(p) => p,
        None => {
            selected = None;
            match Peer::start(&root, model.hello(VERSION), false) {
                Ok(p) => p,
                Err(e) => {
                    let _ = cmd.send(Command::Shutdown);
                    let _ = worker.join();
                    return Err(e);
                }
            }
        }
    };
    if let Some((nonce,smoke))=startup_ack {
        if auto_connect {peer.retire();let _=cmd.send(Command::Shutdown);let _=worker.join();return Err(Error::Insecure)}
        if let Err(e)=crate::full_update::ack(nonce){peer.retire();let _=cmd.send(Command::Shutdown);let _=worker.join();return Err(e)}
        if smoke {peer.retire();let _=cmd.send(Command::Shutdown);return worker.join().map_err(|_|Error::Recovery)}
        if let Some(dir)=root.parent().map(|p|p.to_owned()){std::thread::spawn(move||{std::thread::sleep(Duration::from_secs(3));smartroute_native::update::full::cleanup_completed(&dir);std::thread::sleep(Duration::from_secs(12));smartroute_native::update::full::cleanup_completed(&dir);});}
    }
    if auto_connect {
        let p = model.state.native_tun.unwrap_or_default();
        if cmd
            .send(Command::PrepareTun(model.state.clone(), p.quad9, p.hybrid))
            .is_err()
        {
            peer.retire();
            let _ = worker.join();
            return Err(Error::Io);
        }
    }
    let (update_tx, updates) = mpsc::channel();
    let mut update_busy = false;
    let (full_tx,full_rx)=mpsc::channel::<Result<crate::full_update::PreparedHelper>>();
    let mut full_busy=false;
    let mut full_handoff=None;
    let mut offer: Option<Offer> = None;
    let mut deferred: Option<Request> = None;
    let (refresh_tx, refresh_rx) = mpsc::channel::<(
        String,
        f64,
        Result<smartroute_native::subscription::RemoteImport>,
    )>();
    let mut refresh_busy = false;
    let mut refresh_attempts = std::collections::BTreeMap::<String, std::time::Instant>::new();
    let result = (|| -> Result<()> {
        loop {
            if !peer.alive() {
                return Ok(());
            }
            while let Ok(event) = events.try_recv() {
                if matches!(event,Event::FullUpdateReady(..)){continue}
                if matches!(&event, Event::Running(true, _) | Event::TunRunning(..)) {
                    let _ = cmd.send(Command::CheckCores);
                }
                if model.observe(&vault, &event) {
                    peer.send(Response::Event(Event::StateReplaced(
                        model.state.clone(),
                        model.revision,
                        String::new(),
                    )))?;
                }
                peer.send(Response::Event(event))?;
            }
            while let Ok((id, old, result)) = refresh_rx.try_recv() {
                refresh_busy = false;
                if model
                    .state
                    .subs
                    .iter()
                    .any(|s| s.id == id && s.auto && s.updated == old)
                {
                    if let Ok(remote) = result {
                        let mut draft = model.state.clone();
                        if draft
                            .refresh_remote(&id, remote, smartroute_native::history::now())
                            .and_then(|_| vault.save(&draft))
                            .is_ok()
                        {
                            model.state = draft;
                            model.revision = model.revision.wrapping_add(1);
                            peer.send(Response::Event(Event::StateReplaced(model.state.clone(),model.revision,if model.running{"Подписка обновлена в черновике; действующее ядро и маршруты не изменены".into()}else{"Подписка автоматически обновлена".into()})))?;
                        }
                    }
                }
            }
            if !refresh_busy && !model.pending && !model.busy && !update_busy && !full_busy {
                let now = smartroute_native::history::now();
                if let Some(sub) = model.state.subs.iter().find(|s| {
                    s.auto
                        && !s.url.is_empty()
                        && now - s.updated >= 3600.
                        && refresh_attempts
                            .get(&s.id)
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(600))
                }) {
                    refresh_busy = true;
                    refresh_attempts.insert(sub.id.clone(), std::time::Instant::now());
                    let id = sub.id.clone();
                    let old = sub.updated;
                    let url = sub.url.clone();
                    let tx = refresh_tx.clone();
                    std::thread::spawn(move || {
                        let _ = tx.send((id, old, smartroute_native::subscription::fetch(&url)));
                    });
                }
            }
            if worker.is_finished() {
                return Err(Error::Recovery);
            }
            while let Ok(res)=full_rx.try_recv(){
                match res{
                    Ok(h) if !model.running&&!model.tun&&!model.pending&&!model.busy&&!refresh_busy&&!update_busy=>{
                        if !peer.alive(){return Ok(())}
                        // Authoritative worker gate immediately before shutdown.
                        if full_ready(&cmd,&events,&mut model,&vault,&peer)? {
                            let _=peer.send(Response::Event(Event::PreviewInstallStatus(true,"Пакет проверен. Завершение владельца; начнётся замена с резервной копией…".into())));
                            full_handoff=Some(h);
                            return Ok(())
                        }
                        full_busy=false;
                        peer.send(Response::Event(Event::PreviewInstallStatus(false,"Установка отменена: остановка ядра или восстановление сети не подтверждены".into())))?;
                    }
                    Ok(_)=>{
                        full_busy=false;
                        peer.send(Response::Event(Event::PreviewInstallStatus(false,"Установка отменена: состояние сессии изменилось".into())))?;
                    }
                    Err(e)=>{
                        full_busy=false;
                        peer.send(Response::Event(Event::PreviewInstallStatus(false,format!("Не удалось проверить и подготовить полный пакет ({e:?}); файлы не изменены"))))?;
                    }
                }
            }
            while let Ok(res) = updates.try_recv() {
                update_busy = false;
                match res{
                    UpdateResult::Checked(Ok(Some(o)))=>{peer.send(Response::Event(Event::UpdateOffer(o.version().to_string(),o.notes().into())))?;offer=Some(o);},
                    UpdateResult::Checked(Ok(None))=>{offer=None;status(&peer,"Совместимого нового Rust-интерфейса нет")?;},
                    UpdateResult::Checked(Err(_))=>{offer=None;status(&peer,"Не удалось получить подтверждённые метаданные GitHub; ядро продолжает работу")?;},
                    UpdateResult::Staged(Err(_))=>status(&peer,"Не удалось проверить и подготовить обновление; текущий интерфейс и VPN не изменены")?,
                    UpdateResult::Staged(Ok(staged))=>{
                        // No handoff while pending or in an in-flight foreground operation.
                        if model.pending||model.busy{status(&peer,"Обновление подготовлено; завершите текущую операцию и повторите установку")?;continue}
                        let freeze=uuid::Uuid::new_v4().simple().to_string();
                        peer.send(Response::Event(Event::Freeze(freeze.clone())))?;
                        match peer.requests.recv_timeout(Duration::from_secs(3)){
                            Ok(Request::Quiesced(n)) if n==freeze=>(),
                            Ok(Request::Close)=>return Ok(()),
                            Ok(other)=>{deferred=Some(other);peer.send(Response::Event(Event::Resume))?;status(&peer,"Интерфейс ещё выполняет команду; повторите установку")?;continue;},
                            Err(_)=>{peer.send(Response::Event(Event::Resume))?;status(&peer,"Интерфейс не подтвердил готовность; обновление отложено")?;continue;}
                        }
                        let candidate=Peer::start(staged.path(),model.hello(staged.version()),false);
                        match candidate{
                            Ok(mut next)=>{
                                if !peer.alive(){next.retire();return Ok(())}
                                match peer.requests.try_recv(){Ok(Request::Close)=>{next.retire();return Ok(())},Ok(other)=>{next.retire();deferred=Some(other);peer.send(Response::Event(Event::Resume))?;status(&peer,"Команда старого окна получена; обновление отложено")?;continue},Err(mpsc::TryRecvError::Disconnected)=>{next.retire();return Ok(())},Err(mpsc::TryRecvError::Empty)=>()}
                                // The owner retains exactly the existing worker. Events that
                                // occurred during handshake are queued and delivered to new GUI.
                                if update::activate(&data,&staged).is_err(){next.retire();peer.send(Response::Event(Event::Resume))?;status(&peer,"Не удалось сохранить подтверждённое обновление; старый интерфейс оставлен")?;continue}
                                peer.retire();
                                peer=next;selected=Some(staged);offer=None;
                                status(&peer,"Интерфейс обновлён; ядра, TUN и DNS не перезапускались")?;
                            }
                            Err(_)=>{peer.send(Response::Event(Event::Resume))?;status(&peer,"Новый интерфейс не подтвердил запуск; продолжаем со старым")?},
                        }
                    }
                }
            }
            let req = match deferred
                .take()
                .map(Ok)
                .unwrap_or_else(|| peer.requests.recv_timeout(Duration::from_millis(80)))
            {
                Ok(v) => v,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            };
            match req {
                Request::Close => return Ok(()),
                Request::Save(id, rev, state) => {
                    let r = if full_busy || rev != model.revision {
                        Err(Error::Conflict)
                    } else {
                        vault.save(&state).map(|_| {
                            model.state = state;
                            model.revision = model.revision.wrapping_add(1);
                            model.revision
                        })
                    };
                    peer.send(Response::Saved(id, r))?;
                }
                Request::Work(work) => {
                    if matches!(work, Command::Shutdown | Command::FullUpdateReady(_)) {
                        return Err(Error::Insecure);
                    }
                    if full_busy {continue}
                    // Prevent uncontrolled injection of unsaved draft state into the session.
                    let work = match work {
                        Command::Start(_) => Command::Start(model.state.clone()),
                        Command::PrepareTun(_, q, h) => {
                            Command::PrepareTun(model.state.clone(), q, h)
                        }
                        Command::CheckAll(_) => Command::CheckAll(model.state.clone()),
                        x => x,
                    };
                    if !matches!(work, Command::ScanApps | Command::CheckCores) {
                        model.busy = true
                    }
                    cmd.send(work).map_err(|_| Error::Io)?;
                }
                Request::Elevation(connect) => {
                    if model.running || model.pending || model.busy || update_busy || full_busy {
                        peer.send(Response::Event(Event::Failed(Error::Conflict)))?;
                        continue;
                    }
                    match if connect {
                        smartroute_native::elevation::request_for_tun()
                    } else {
                        smartroute_native::elevation::request()
                    } {
                        Ok(()) => {
                            peer.retire();
                            return Ok(());
                        }
                        Err(e) => peer.send(Response::Event(Event::Failed(e)))?,
                    }
                }
                Request::CheckUpdate => {
                    if update_busy || full_busy {
                        continue;
                    }
                    update_busy = true;
                    let current = selected
                        .as_ref()
                        .map(VerifiedUi::version)
                        .unwrap_or(VERSION);
                    let tx = update_tx.clone();
                    std::thread::spawn(move || {
                        let _ = tx.send(UpdateResult::Checked(update::discover(current)));
                    });
                }
                Request::ApplyUpdate(version, pref) => {
                    if update_busy || full_busy
                        || model.busy
                        || model.pending
                        || offer.as_ref().is_none_or(|o| o.version() != version)
                    {
                        status(
                            &peer,
                            "Сначала проверьте совместимое обновление; завершите текущую команду",
                        )?;
                        continue;
                    }
                    update_busy = true;
                    let current = selected
                        .as_ref()
                        .map(VerifiedUi::version)
                        .unwrap_or(VERSION);
                    let tx = update_tx.clone();
                    let data = data.clone();
                    std::thread::spawn(move || {
                        let _ = tx.send(UpdateResult::Staged(update::stage(
                            &data, current, version, pref,
                        )));
                    });
                }
                Request::ApplyPreview(version,sha)=>{
                    if !full_update_token_allowed(smartroute_native::elevation::elevated()){
                        peer.send(Response::Event(Event::PreviewInstallStatus(false,"Для полного обновления закройте SmartRoute после остановки TUN и запустите обычным способом, без прав администратора".into())))?;
                        continue
                    }
                    if full_busy || update_busy || refresh_busy ||model.busy||model.running||model.tun||model.pending
                        || version<=selected.as_ref().map(VerifiedUi::version).unwrap_or(VERSION)
                    {
                        peer.send(Response::Event(Event::PreviewInstallStatus(false,"Остановите TUN, ядра и все текущие операции перед полным обновлением".into())))?;
                        continue
                    }
                    if !full_ready(&cmd,&events,&mut model,&vault,&peer)?{
                        peer.send(Response::Event(Event::PreviewInstallStatus(false,"Нельзя обновлять: остановка ядра или восстановление сети не подтверждены. Проверьте раздел «Данные»".into())))?;
                        continue
                    }
                    full_busy=true;
                    let root=root.clone();
                    let tx=full_tx.clone();
                    peer.send(Response::Event(Event::PreviewInstallStatus(true,"Проверяются официальные метаданные, загружается ZIP и проверяется SHA-256…".into())))?;
                    std::thread::spawn(move||{let _=tx.send(crate::full_update::prepare(&root,version,&sha));});
                }
                Request::Quiesced(_) => (),
                Request::Ready(..) | Request::Shown(..) => return Err(Error::Insecure),
            }
        }
    })();
    // Closing/crashing the active GUI stops our real worker and restores network
    // state, except for deliberate handoff handled above.
    peer.retire();
    let _ = cmd.send(Command::Shutdown);
    let joined = worker.join();
    drop(selected);
    if joined.is_err() {
        return Err(Error::Recovery);
    }
    if let Some(h)=full_handoff {
        result?;
        if !smartroute_native::update::full::no_recovery_marker(&data){return Err(Error::Recovery)}
        drop(vault);
        let authorized=h.authorize();
        if let Err(e)=authorized{if let Some(dir)=root.parent(){crate::full_update::show_error(dir,e);}}
        return authorized
    }
    result
}
fn full_update_token_allowed(elevated:Result<bool>)->bool{matches!(elevated,Ok(false))}
#[cfg(test)]
#[test]
fn full_update_rejects_elevated_or_unknown_token(){
    assert!(full_update_token_allowed(Ok(false)));
    assert!(!full_update_token_allowed(Ok(true)));
    assert!(!full_update_token_allowed(Err(Error::Access)));
}
// The gate is queued behind every existing worker command. The worker itself
// checks owned session, pending plan, auto-recovery and on-disk recovery marker.
fn full_ready(cmd:&mpsc::Sender<Command>,events:&mpsc::Receiver<Event>,model:&mut Model,vault:&Vault,peer:&Peer)->Result<bool>{
    static SEQ:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(1);
    let id=SEQ.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
    cmd.send(Command::FullUpdateReady(id)).map_err(|_|Error::Io)?;
    let start=std::time::Instant::now();
    loop{
        let Some(left)=Duration::from_secs(5).checked_sub(start.elapsed()) else{return Ok(false)};
        match events.recv_timeout(left){
            Ok(Event::FullUpdateReady(n,ready)) if n==id=>return Ok(ready && !model.running&&!model.tun&&!model.pending&&!model.busy),
            Ok(Event::FullUpdateReady(..))=>continue,
            Ok(event)=>{
                if model.observe(vault,&event){peer.send(Response::Event(Event::StateReplaced(model.state.clone(),model.revision,String::new())))?;}
                peer.send(Response::Event(event))?;
            }
            Err(_)=>return Ok(false),
        }
    }
}
/// Disposable CI verifies two separate child handshakes with one network
/// session, including a persistent HTTP CONNECT socket that survives handoff.
/// System capture is allowed only in an explicitly opted-in GitHub Windows VM.
pub fn smoke(exe: &Path, tun: bool) -> Result<()> {
    use smartroute_native::{
        runtime::{CoreSession, VerifiedCore},
        state::Mode,
        windows_network,
    };
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
    };
    if tun
        && (!cfg!(windows)
            || std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
            || std::env::var("SMARTROUTE_DISPOSABLE_TUN_TEST").as_deref() != Ok("1"))
    {
        return Err(Error::Insecure);
    }
    let mut m = Model {
        revision: 0,
        state: State::initial(),
        status: "IPC smoke".into(),
        running: false,
        tun: false,
        pending: false,
        busy: false,
    };
    let mut session = None;
    let mut base = None;
    if let Some(path) = std::env::var_os("SMARTROUTE_TEST_CORE") {
        let path = PathBuf::from(path);
        let bytes = std::fs::read(&path).map_err(|_| Error::Io)?;
        use sha2::{Digest, Sha256};
        let core =
            VerifiedCore::from_verified_digest(&path, &format!("{:x}", Sha256::digest(&bytes)))?;
        let root =
            std::env::temp_dir().join(format!("sr-owner-smoke-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&root).map_err(|_| Error::Io)?;
        if tun {
            // Explicit DIRECT-only fixture, no real VPN endpoint.
            // TUN preflight requires at least one encrypted eligible node;
            // this reserved .invalid endpoint is never selected or accessed.
            let dummy=smartroute_native::subscription::parse("vless://00000000-0000-4000-8000-000000000033@example.invalid:443?security=tls&type=tcp")?;
            m.state
                .add_subscription("Synthetic DIRECT-only smoke", dummy, 0.)?;
            for group in m.state.groups.values_mut() {
                group.mode = Mode::Direct;
                group.selected = "DIRECT".into();
                group.allow_direct = true;
                group.pin.clear();
            }
            let plan = smartroute_native::tun::PreparedTun::prepare(
                &m.state,
                smartroute_native::hybrid::Dns::Cloudflare,
                false,
                |_, _| false,
            )?
            .confirm(false, false, false)?;
            session = Some(CoreSession::start_tun(plan, &root, &core, None)?);
            m.tun = true;
        } else {
            session = Some(CoreSession::start_isolated(&m.state, &root, &core, None)?);
        }
        m.running = true;
        if worker::full_update_ready(session.is_some(),false,false,false,true,&root){return Err(Error::Insecure)}
        if tun && smartroute_native::update::full::no_recovery_marker(&root){return Err(Error::Insecure)}
        base = Some(root);
    } else if tun {
        return Err(Error::Missing);
    }
    let initial_port = session.as_ref().map(|s| s.proxy_port());
    // Prove one established connection survives handoff, not only a later
    // request on a new socket. The isolated fixture never contacts the internet.
    let mut echo = None;
    let mut echo_worker = None;
    if let Some(port) = initial_port {
        let server = TcpListener::bind("127.0.0.1:0").map_err(|_| Error::Io)?;
        let dest = server.local_addr().map_err(|_| Error::Io)?;
        let worker = std::thread::spawn(move || -> std::io::Result<()> {
            let (mut stream, _) = server.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(30)))?;
            for _ in 0..2 {
                let mut b = [0u8; 16];
                stream.read_exact(&mut b)?;
                stream.write_all(&b)?;
            }
            Ok(())
        });
        let mut sock = TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().unwrap(),
            Duration::from_secs(3),
        )
        .map_err(|_| Error::Io)?;
        sock.set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| Error::Io)?;
        write!(sock, "CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n").map_err(|_| Error::Io)?;
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8];
            sock.read_exact(&mut byte).map_err(|_| Error::Io)?;
            headers.push(byte[0]);
            if headers.len() > 8192 {
                return Err(Error::Limit);
            }
        }
        if !headers.starts_with(b"HTTP/1.1 200") && !headers.starts_with(b"HTTP/1.0 200") {
            return Err(Error::Io);
        }
        let before = *b"before-handoff!!";
        sock.write_all(&before).map_err(|_| Error::Io)?;
        let mut got = [0u8; 16];
        sock.read_exact(&mut got).map_err(|_| Error::Io)?;
        if got != before {
            return Err(Error::Io);
        }
        echo = Some(sock);
        echo_worker = Some(worker);
    }
    let protocol_only = !cfg!(windows);
    let mut one = Peer::start(exe, m.hello(VERSION), protocol_only)?;
    let token = uuid::Uuid::new_v4().simple().to_string();
    one.send(Response::Event(Event::Freeze(token.clone())))?;
    let start = std::time::Instant::now();
    loop {
        let timeout = Duration::from_secs(8)
            .checked_sub(start.elapsed())
            .ok_or(Error::Io)?;
        match one.requests.recv_timeout(timeout).map_err(|_| Error::Io)? {
            Request::Quiesced(n) if n == token => break,
            Request::Work(Command::ScanApps | Command::CheckCores) => continue,
            _ => return Err(Error::Insecure),
        }
    }
    let mut two = Peer::start(exe, m.hello(VERSION), protocol_only)?;
    if !one.alive() || !two.alive() {
        return Err(Error::Io);
    }
    if tun
        && session
            .as_ref()
            .is_none_or(|s| s.system_observation() != windows_network::Observation::Ready)
    {
        return Err(Error::Conflict);
    }
    one.retire();
    if !two.alive() {
        return Err(Error::Io);
    }
    if let Some(s) = session.as_mut() {
        if !s.running()
            || Some(s.proxy_port()) != initial_port
            || s.selected("github")? != if tun { "DIRECT" } else { "REJECT" }
        {
            return Err(Error::Conflict);
        }
        if tun
            && (!s.system_active() || s.system_observation() != windows_network::Observation::Ready)
        {
            return Err(Error::Conflict);
        }
    }
    if let Some(mut sock) = echo {
        let after = *b"after-handoff!!!";
        sock.write_all(&after).map_err(|_| Error::Io)?;
        let mut got = [0u8; 16];
        sock.read_exact(&mut got).map_err(|_| Error::Io)?;
        if got != after {
            return Err(Error::Io);
        }
    }
    if let Some(worker) = echo_worker {
        worker
            .join()
            .map_err(|_| Error::Io)?
            .map_err(|_| Error::Io)?;
    }
    two.retire();
    if let Some(s) = session {
        s.stop()?;
    }
    if let Some(path) = base {
        if !worker::full_update_ready(false,false,false,false,true,&path){return Err(Error::Recovery)}
        std::fs::remove_dir(path).map_err(|_| Error::Io)?;
    }
    Ok(())
}

//! One worker owns the isolated network session. Slint thread stays responsive.
use smartroute_native::{
    apps::Inventory,
    core_store::{CoreKind, CoreStore},
    history::{Action, DiagnosticContext, History, Outcome, ReadinessSummary, RouteReviewSummary},
    hybrid::Dns,
    policy::{Probe, ServiceStatus},
    runtime::CoreSession,
    state::State,
    tun::{AuthorizedTun, PreparedTun},
    windows_network, Error,
};
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::Duration,
};
#[derive(serde::Serialize, serde::Deserialize)]
pub enum Command {
    Install(bool),
    CheckCores,
    FetchSubscription(String, Option<String>),
    Start(State),
    PrepareTun(State, bool, bool),
    ConfirmTun,
    CancelTun,
    Stop,
    Readiness,
    Recover,
    ScanApps,
    History,
    ExportDiagnostics,
    ImportHistory(String),
    CheckAll(State),
    Select(String, String),
    Probe(String, String, u32),
    ProbeNode(String, u32),
    FullUpdateReady(u64),
    Shutdown,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub enum Event {
    StateReplaced(State, u64, String),
    CoreAvailability(bool, bool),
    ScanStarted,
    UpdateOffer(String, String),
    UpdateStatus(String),
    PreviewInstallStatus(bool, String),
    FullUpdateReady(u64, bool),
    Freeze(String),
    Resume,
    Retire,
    OwnerGone,
    Done(String),
    Inventory(Inventory),
    History(Vec<smartroute_native::history::Entry>),
    Diagnostic(String),
    AutoSelected(String, String, String),
    BackgroundProbe(String, String),
    Fetched(
        smartroute_native::subscription::RemoteImport,
        Option<String>,
    ),
    Running(bool, String),
    TunRunning(String, Vec<(String, String)>),
    TunPrepared(String),
    TunCancelled,
    TunStopped(String),
    Readiness(String),
    Selected(String, String),
    Probe(String, String),
    NodeProbe(String, String),
    Failed(Error),
    Stopped,
}
pub fn spawn(data: PathBuf) -> (Sender<Command>, Receiver<Event>, thread::JoinHandle<()>) {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut session: Option<CoreSession> = None;
        let mut active_state: Option<State> = None;
        let mut pending_state: Option<State> = None;
        let history = History::open(&data).ok();
        let mut scan_at = std::time::Instant::now() - Duration::from_secs(60);
        let scanning = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut scheduler = Scheduler::default();
        let mut countries = CountryCache::default();
        let mut batch = std::collections::VecDeque::<(String, String, u32)>::new();

        let mut prepared: Option<PreparedTun> = None;
        let mut stop_uncertain = false;
        let mut last_recovery: Option<std::time::Instant> = None;
        let mut recovery: Option<(
            State,
            std::collections::BTreeMap<String, String>,
            std::time::Instant,
        )> = None;
        let mut measured =
            std::collections::BTreeMap::<(String, String), (Probe, std::time::Instant)>::new();
        let start_system = |plan: AuthorizedTun| -> smartroute_native::Result<CoreSession> {
            let started=std::time::Instant::now();
            let store = CoreStore::open(&data)?;
            let m = ensure_core(&store, CoreKind::Mihomo)?;
            let x = if plan.requires_xray() {
                Some(ensure_core(&store, CoreKind::Xray)?)
            } else {
                None
            };
            CoreSession::start_tun_detailed(plan, &data, &m, x.as_ref()).inspect(|_| {
                if let Some(h)=history.as_ref() {
                    let _=h.event_diagnostic(Action::TunStartCapture,Outcome::Ok,DiagnosticContext {
                        observation:Some(windows_network::Observation::Ready), elapsed_ms:Some(elapsed_ms(started)),
                        ..DiagnosticContext::default()
                    });
                }
            }).map_err(|failure| {
                // Bounded internal enums only: never raw core output or addresses.
                use smartroute_native::runtime::TunStartStage::*;
                if let Some(h) = history.as_ref() {
                    let action = match failure.stage {
                        Preflight => Action::TunStartPreflight,
                        RecoveryMarker => Action::TunStartRecoveryMarker,
                        Compile => Action::TunStartCompile,
                        CoreBootstrap => Action::TunStartCoreBootstrap,
                        PostBootstrapPreflight => Action::TunStartPostBootstrap,
                        RouteSelection => Action::TunStartRouteSelection,
                        EnableTun => Action::TunStartEnable,
                        CaptureObservation => Action::TunStartCapture,
                        Rollback => Action::TunStartRollback,
                    };
                    let _ = h.event_diagnostic(action, Outcome::Error, DiagnosticContext {
                        error:Some(failure.error), observation:failure.observation,
                        elapsed_ms:Some(elapsed_ms(started)), capture_ms:failure.capture_ms,
                        rollback_confirmed:failure.rollback_confirmed,
                        original_stage:failure.original_stage, original_error:failure.original_error,
                        ..DiagnosticContext::default()
                    });
                }
                let stage = match failure.stage {
                    Preflight => "повторная проверка Windows",
                    RecoveryMarker => "проверка предыдущего TUN",
                    Compile => "подготовка конфигурации",
                    CoreBootstrap => "запуск ядер",
                    PostBootstrapPreflight => "проверка Windows после запуска ядер",
                    RouteSelection => "проверка выбранных маршрутов",
                    EnableTun => "включение TUN",
                    CaptureObservation => "контроль маршрутов и DNS",
                    Rollback => "восстановление сети",
                };
                let _ = event_tx.send(Event::Readiness(format!("Ошибка запуска TUN: {stage}; код {:?}; проверка {:?}", failure.error, failure.observation)));
                failure.error
            })
        };
        loop {
            // Keep batch checks responsive between origins; pending commands still win.
            let wait = if batch.is_empty() { Duration::from_secs(3) } else { Duration::from_millis(100) };
            let cmd = match cmd_rx.recv_timeout(wait) {
                Ok(c) => c,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if scan_at.elapsed() > Duration::from_secs(60) {
                        scan_at = std::time::Instant::now();
                        scan_async(&event_tx, &scanning);
                    }
                    if let Some(s) = session.as_mut() {
                        let running = s.running();
                        let system = s.system_active();
                        let observation = if running && system {
                            s.system_observation()
                        } else {
                            windows_network::Observation::AdapterMissing
                        };
                        if !running || system && observation != windows_network::Observation::Ready
                        {
                            let expected: std::collections::BTreeMap<_, _> =
                                s.selected_routes().into_iter().collect();
                            let restored = session.take().unwrap().stop();
                            stop_uncertain |= restored.is_err();
                            let can_recover = last_recovery
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(120))
                                && system
                                && restored.is_ok()
                                && active_state
                                    .as_ref()
                                    .is_some_and(|s| s.native_tun.unwrap_or_default().auto_recover)
                                && matches!(
                                    observation,
                                    windows_network::Observation::AdapterMissing
                                        | windows_network::Observation::Ipv4Capture
                                        | windows_network::Observation::Ipv6Capture
                                        | windows_network::Observation::Dns
                                );
                            if can_recover {
                                let mut state = active_state.as_ref().unwrap().clone();
                                for (g, n) in &expected {
                                    if let Some(group) = state.groups.get_mut(g) {
                                        group.selected = n.clone();
                                        if group.mode == smartroute_native::state::Mode::Fixed {
                                            group.pin = n.clone();
                                        }
                                    }
                                }
                                recovery = Some((
                                    state,
                                    expected,
                                    std::time::Instant::now() + Duration::from_secs(3),
                                ));
                            }
                            let msg = if can_recover {
                                "TUN остановлен после сбоя; исходная сеть подтверждена, выполняется одна повторная проверка"
                            } else if restored.is_ok() {
                                "Ядро остановлено, восстановление сети подтверждено"
                            } else {
                                "Ядро остановлено, восстановление сети не подтверждено"
                            };
                            if let Some(h) = history.as_ref() {
                                let _ = h.event_diagnostic(Action::TunStopObservation, Outcome::Error, DiagnosticContext {
                                    error:(!running).then_some(Error::Io),
                                    observation:(running && system).then_some(observation),
                                    rollback_confirmed:Some(restored.is_ok()), recovery_scheduled:Some(can_recover),
                                    ..DiagnosticContext::default()
                                });
                                let _ = h.event(Action::Stop, if restored.is_ok() { Outcome::Ok } else { Outcome::Error });
                            }
                            active_state = None;
                            pending_state = None;
                            prepared = None;
                            batch.clear();
                            countries.clear();
                            if event_tx.send(Event::TunStopped(format!("{msg} · причина: {observation:?}"))).is_err() {
                                break;
                            }
                        }
                    }
                    if recovery
                        .as_ref()
                        .is_some_and(|(_, _, due)| std::time::Instant::now() >= *due)
                    {
                        let (state, expected, _) = recovery.take().unwrap();
                        last_recovery = Some(std::time::Instant::now());
                        let prefs = state.native_tun.unwrap_or_default();
                        let result = PreparedTun::prepare_detailed(
                            &state,
                            if prefs.quad9 {
                                Dns::Quad9
                            } else {
                                Dns::Cloudflare
                            },
                            prefs.hybrid,
                            |g, n| {
                                measured.get(&(g.to_string(), n.to_string())).is_some_and(
                                    |(p, ts)| {
                                        ts.elapsed() < Duration::from_secs(300)
                                            && p.evidence().service_status
                                                == ServiceStatus::ExpectedResponse
                                    },
                                )
                            },
                        )
                        .map_err(|f| {
                            if let Some(h)=history.as_ref(){
                                let _=h.event_diagnostic(Action::TunPrepare,Outcome::Error,DiagnosticContext{
                                    error:Some(f.error),prepare_stage:Some(f.stage),
                                    readiness:f.readiness.as_ref().map(ReadinessSummary::from_readiness),
                                    ..DiagnosticContext::default()
                                });
                            }
                            f.error
                        })
                        .and_then(|p| {
                            // Previous consent applies only to exactly the same per-group
                            // routes and no new OS warnings. Never silently choose DIRECT.
                            if p.summary().warnings != 0 || p.planned_routes() != expected {
                                return Err(Error::Conflict);
                            }
                            p.confirm(false, true, false)
                        })
                        .and_then(start_system);
                        match result {
                            Ok(s) => {
                                let routes = s.selected_routes();
                                active_state = Some(state);
                                session = Some(s);
                                scheduler = Scheduler::default();
                                if let Some(h) = history.as_ref() { let _ = h.event(Action::NetworkRecovery, Outcome::Ok); }
                                let _ = event_tx.send(Event::TunRunning(
                                    "TUN автоматически восстановлен; маршруты не изменены".into(),
                                    routes,
                                ));
                            }
                            Err(e) => {
                                if let Some(h) = history.as_ref() { let _ = h.event_diagnostic(Action::NetworkRecovery, Outcome::Error, DiagnosticContext { error:Some(e), ..DiagnosticContext::default() }); }
                                let _=event_tx.send(Event::TunStopped(format!("Автоматическое восстановление не подтверждено ({e:?}); проверьте сеть и подключитесь явно")));
                            }
                        }
                    }
                    if let Some((g, _queued_node, t)) = batch.pop_front() {
                        if let Some(s) = session.as_mut() {
                            // Read the actual route at execution time, not the queued/draft route.
                            let n = match s.selected(&g) {
                                Ok(n) => n,
                                Err(_) => {
                                    let _ = event_tx.send(Event::BackgroundProbe(g, "Проверка не завершена: текущий маршрут неизвестен".into()));
                                    continue;
                                }
                            };
                            let label = if n == "REJECT" {
                                "REJECT · заблокировано".into()
                            } else {
                                let p = s.probe_preset_diagnostic(
                                    &g,
                                    &n,
                                    Duration::from_secs(u64::from(t.clamp(2, 20))),
                                );
                                if let Some(h) = history.as_ref() {
                                    let _ = h.record(&g, &n, &p, smartroute_native::history::now());
                                    let _ = h.event_probe(Action::Probe, probe_outcome(&p), &g, &n, &p);
                                }
                                measured
                                    .insert((g.clone(), n.clone()), (p.clone(), std::time::Instant::now()));
                                manual_probe_label(s, &g, &n, &p, t, history.as_ref(), &mut countries)
                            };
                            let _ = event_tx.send(Event::BackgroundProbe(g, label));
                        } else {
                            batch.clear();
                        }
                    } else if let (Some(s), Some(state), Some(h)) =
                        (session.as_mut(), active_state.as_mut(), history.as_ref())
                    {
                        if let Some(event) = scheduler.tick(s, state, h, &countries) {
                            let _ = event_tx.send(event);
                        }
                    }
                    continue;
                }
            };
            if matches!(
                &cmd,
                Command::Stop | Command::Start(_) | Command::PrepareTun(..) | Command::Shutdown
            ) {
                batch.clear();
                countries.clear();
                recovery = None;
                last_recovery = None;
            }
            let route_context = match &cmd { Command::Select(g,n)=>Some((g.clone(),n.clone())), _=>None };
            let action = match &cmd {
                Command::Install(_) => Some(Action::CoreInstall),
                Command::Start(_) => Some(Action::IsolatedStart),
                Command::PrepareTun(..) => Some(Action::TunPrepare),
                Command::ConfirmTun => Some(Action::TunStart),
                Command::Stop => Some(Action::Stop),
                Command::Select(..) => Some(Action::RouteSelect),
                Command::Probe(..) | Command::ProbeNode(..) | Command::CheckAll(_) => None,
                Command::FetchSubscription(..) => Some(Action::SubscriptionFetch),
                Command::Readiness => Some(Action::WindowsSnapshot),
                Command::Recover => Some(Action::NetworkRecovery),
                _ => None,
            };
            let command_started=std::time::Instant::now();
            let mut diagnostic=DiagnosticContext::default();
            let event = match cmd {
                Command::CheckCores => core_availability(&data),
                Command::History => match history
                    .as_ref()
                    .ok_or(Error::Access)
                    .and_then(|h| h.entries())
                {
                    Ok(rows) => Event::History(rows),
                    Err(e) => Event::Failed(e),
                },
                Command::ScanApps => {
                    scan_at = std::time::Instant::now();
                    scan_async(&event_tx, &scanning);
                    Event::ScanStarted
                }
                Command::ExportDiagnostics => {
                    let snapshot = if session.is_none() {
                        windows_network::read_snapshot(&[])
                            .ok()
                            .map(|s| windows_network::assess(&s))
                    } else {
                        None
                    };
                    match history
                        .as_ref()
                        .ok_or(Error::Access)
                        .and_then(|h| h.export(snapshot.as_ref()))
                    {
                        Ok(p) => Event::Diagnostic(p.display().to_string()),
                        Err(e) => Event::Failed(e),
                    }
                }
                Command::ImportHistory(path) => match History::open(&data)
                    .and_then(|mut h| h.import_legacy(std::path::Path::new(&path)))
                {
                    Ok(n) => Event::Done(format!("Импортировано обезличенных измерений: {n}")),
                    Err(e) => Event::Failed(e),
                },
                Command::Recover => {
                    if session.is_some() {
                        Event::Failed(Error::Conflict)
                    } else {
                        match smartroute_native::runtime::recover_marker(&data) {
                            Ok(()) => { stop_uncertain=false; Event::Done(
                                "Следы TUN не обнаружены; отметка восстановления снята".into(),
                            ) },
                            Err(e) => Event::Failed(e),
                        }
                    }
                }
                Command::CheckAll(state) => {
                    if let Some(s) = session.as_ref() {
                        batch = s
                            .selected_routes()
                            .into_iter()
                            .map(|(g, n)| (g, n, state.settings.timeout))
                            .collect();
                        Event::Done("Проверки поставлены в очередь".into())
                    } else {
                        Event::Failed(Error::Missing)
                    }
                }
                Command::FetchSubscription(url, id) => {
                    match smartroute_native::subscription::fetch(&url) {
                        Ok(remote) => Event::Fetched(remote, id),
                        Err(e) => Event::Failed(e),
                    }
                }
                Command::Install(x) => {
                    if session.is_some() {
                        Event::Failed(Error::Conflict)
                    } else {
                        match CoreStore::open(&data).and_then(|store| {
                            store.install(if x { CoreKind::Xray } else { CoreKind::Mihomo })
                        }) {
                            Ok(_) => {
                                let _ = event_tx.send(core_availability(&data));
                                Event::Done(
                                    if x {
                                        "Xray установлен и проверен"
                                    } else {
                                        "Mihomo установлен и проверен"
                                    }
                                    .into(),
                                )
                            }
                            Err(e) => Event::Failed(e),
                        }
                    }
                }
                Command::Start(state) => {
                    if session.is_some() {
                        Event::Failed(Error::Conflict)
                    } else {
                        let result = (|| {
                            let store = CoreStore::open(&data)?;
                            let m = ensure_core(&store, CoreKind::Mihomo)?;
                            let x = if state.all_nodes().iter().any(|n| !n.excluded && n.is_xray())
                            {
                                Some(ensure_core(&store, CoreKind::Xray)?)
                            } else {
                                None
                            };
                            CoreSession::start_isolated(&state, &data, &m, x.as_ref())
                        })();
                        match result {
                            Ok(s) => {
                                session = Some(s);
                                active_state = Some(state.clone());
                                scheduler = Scheduler::default();
                                Event::Running(true,"Изолированное ядро запущено: Windows TUN, DNS и системный прокси не изменены".into())
                            }
                            Err(e) => Event::Failed(e),
                        }
                    }
                }
                Command::PrepareTun(state, quad9, hybrid) => {
                    prepared = None;
                    pending_state = Some(state.clone());
                    if session.as_ref().is_some_and(CoreSession::system_active) {
                        Event::Failed(Error::Conflict)
                    } else {
                        if let Some(s) = session.take() {
                            if let Err(e) = s.stop() {
                                stop_uncertain = true;
                                if let Some(h)=history.as_ref() {
                                    let _=h.event_diagnostic(Action::TunPrepare,Outcome::Error,DiagnosticContext {error:Some(e),elapsed_ms:Some(elapsed_ms(command_started)),rollback_confirmed:Some(false),..DiagnosticContext::default()});
                                }
                                let _ = event_tx.send(Event::Failed(e));
                                continue;
                            }
                        }
                        let result = PreparedTun::prepare_detailed(
                            &state,
                            if quad9 { Dns::Quad9 } else { Dns::Cloudflare },
                            hybrid,
                            |g, n| {
                                measured.get(&(g.to_string(), n.to_string())).is_some_and(
                                    |(p, ts)| {
                                        ts.elapsed() < Duration::from_secs(300)
                                            && p.evidence().service_status
                                                == ServiceStatus::ExpectedResponse
                                    },
                                )
                            },
                        );
                        match result {
                            Ok(p) => {
                                diagnostic.readiness=Some(ReadinessSummary::from_readiness(&p.readiness()));
                                let sum = p.summary();
                                diagnostic.route_review=Some(RouteReviewSummary::from_summary(&sum));
                                let text=format!("Готовы {} узлов, Xray-адреса: {}.\nНепроверенные группы: {}. Заблокированные группы: {}.\nНеподтверждённые выбранные маршруты используются только после явного согласия.\n{}",sum.selected_nodes,sum.xray_resolved,sum.unverified_groups.join(", "),sum.blocked_groups.join(", "),readiness_text(&p.readiness()));
                                if sum.warnings == 0
                                    && sum.unverified_groups.is_empty()
                                    && sum.blocked_groups.is_empty()
                                {
                                    match p.confirm(false, false, false).and_then(start_system) {
                                        Ok(s) => {
                                            let routes = s.selected_routes();
                                            active_state = pending_state.take();
                                            if let Some(state) = active_state.as_mut() {
                                                for (g, n) in &routes {
                                                    if let Some(group) = state.groups.get_mut(g) {
                                                        group.selected = n.clone();
                                                    }
                                                }
                                            }
                                            session = Some(s);
                                            scheduler = Scheduler::default();
                                            Event::TunRunning("TUN включён, системные маршруты и DNS подтверждены".into(),routes)
                                        }
                                        Err(e) => Event::Failed(e),
                                    }
                                } else {
                                    prepared = Some(p);
                                    Event::TunPrepared(text)
                                }
                            }
                            Err(f) => {
                                diagnostic.prepare_stage=Some(f.stage);
                                if let Some(r)=f.readiness.as_ref(){
                                    diagnostic.readiness=Some(ReadinessSummary::from_readiness(r));
                                    if !r.blockers.is_empty() {let _=event_tx.send(Event::Readiness(readiness_text(r)));}
                                }
                                Event::Failed(f.error)
                            },
                        }
                    }
                }
                Command::ConfirmTun => match prepared
                    .take()
                    .ok_or(Error::Conflict)
                    .and_then(|p| p.confirm(true, true, false))
                    .and_then(start_system)
                {
                    Ok(s) => {
                        let routes = s.selected_routes();
                        active_state = pending_state.take();
                        if let Some(state) = active_state.as_mut() {
                            for (g, n) in &routes {
                                if let Some(group) = state.groups.get_mut(g) {
                                    group.selected = n.clone();
                                }
                            }
                        }
                        session = Some(s);
                        scheduler = Scheduler::default();
                        Event::TunRunning(
                            "TUN включён, системные маршруты и DNS подтверждены".into(),
                            routes,
                        )
                    }
                    Err(e) => {
                        pending_state = None;
                        active_state = None;
                        Event::Failed(e)
                    }
                },
                Command::CancelTun => {
                    prepared = None;
                    pending_state = None;
                    Event::TunCancelled
                }
                Command::Stop => {
                    prepared = None;
                    pending_state = None;
                    active_state = None;
                    match session.take() {
                        Some(s) => {
                            let system = s.system_active();
                            match s.stop() {
                                Ok(()) if system => {
                                    diagnostic.rollback_confirmed=Some(true);
                                    Event::TunStopped("TUN отключён, восстановление сети подтверждено".into())
                                },
                                Ok(()) => Event::Stopped,
                                Err(e) => {
                                    stop_uncertain=true;
                                    diagnostic.error=Some(e);
                                    diagnostic.rollback_confirmed=Some(false);
                                    Event::TunStopped("TUN остановлен, восстановление сети не подтверждено".into())
                                },
                            }
                        }
                        None => Event::Stopped,
                    }
                }
                Command::Readiness => {
                    let readiness = match session.as_ref().filter(|s| s.system_active()) {
                        Some(s) => s.system_readiness(),
                        None => windows_network::read_snapshot(&[]).map(|s| windows_network::assess(&s)),
                    };
                    match readiness {
                        Ok(r) => {
                            diagnostic.readiness=Some(ReadinessSummary::from_readiness(&r));
                            Event::Readiness(readiness_text(&r))
                        },
                        Err(e) => Event::Failed(e),
                    }
                },
                Command::Select(g, n) => match session.as_mut() {
                    Some(s) => match s.select(&g, &n) {
                        Ok(()) => {
                            if let Some(state) = active_state.as_mut() {
                                if let Some(group) = state.groups.get_mut(&g) {
                                    group.selected = n.clone();
                                }
                            }
                            scheduler
                                .last_change
                                .insert(g.clone(), smartroute_native::history::now());
                            Event::Selected(g, n)
                        }
                        Err(e) => Event::Failed(e),
                    },
                    None => Event::Failed(Error::Missing),
                },
                Command::ProbeNode(n, t) => match session.as_mut() {
                    Some(s) => {
                        let p = s.probe_node(&n, Duration::from_secs(u64::from(t.clamp(2, 30))));
                        if let Some(h) = history.as_ref() {
                            let _ = h.record("default", &n, &p, smartroute_native::history::now());
                            let _ = h.event_probe(Action::NodeProbe, probe_outcome(&p), "default", &n, &p);
                        }
                        Event::NodeProbe(n, probe_label(&p))
                    }
                    None => Event::Failed(Error::Conflict),
                },
                Command::Probe(g, _requested_node, t) => match session.as_mut() {
                    Some(s) => match s.selected(&g) {
                        Ok(n) if n == "REJECT" => Event::Probe(g, "REJECT · заблокировано".into()),
                        Ok(n) => {
                        let p = s.probe_preset_diagnostic(&g, &n, Duration::from_secs(u64::from(t.clamp(2, 20))));
                        if let Some(h) = history.as_ref() {
                            let _ = h.record(&g, &n, &p, smartroute_native::history::now());
                            let _ = h.event_probe(Action::Probe, probe_outcome(&p), &g, &n, &p);
                        }
                        measured.insert(
                            (g.clone(), n.clone()),
                            (p.clone(), std::time::Instant::now()),
                        );
                        let detail = manual_probe_label(s, &g, &n, &p, t, history.as_ref(), &mut countries);
                        Event::Probe(g, detail)
                        }
                        Err(e) => Event::Failed(e),
                    },
                    None => Event::Failed(Error::Missing),
                },
                Command::FullUpdateReady(id) => Event::FullUpdateReady(id,full_update_ready(
                    session.is_some(), prepared.is_some()||pending_state.is_some(), recovery.is_some(),
                    stop_uncertain, batch.is_empty(), &data)),
                Command::Shutdown => break,
            };
            if let (Some(h), Some(action)) = (history.as_ref(), action) {
                diagnostic.elapsed_ms=Some(elapsed_ms(command_started));
                if let Event::Failed(e)=&event {diagnostic.error=Some(*e);}
                let outcome = match &event {
                    Event::Failed(_) => Outcome::Error,
                    _ if diagnostic.error.is_some() => Outcome::Error,
                    Event::TunPrepared(_) => Outcome::Uncertain,
                    Event::Readiness(_) if diagnostic.readiness.as_ref().is_some_and(|r| !r.blockers.is_empty() || !r.warnings.is_empty()) => Outcome::Uncertain,
                    _ => Outcome::Ok,
                };
                if let Some((g,n))=route_context.as_ref(){
                    let _=h.event_route(action,outcome,g,n);
                    if diagnostic.error.is_some() {let _=h.event_diagnostic(action,outcome,diagnostic);}
                } else { let _=h.event_diagnostic(action,outcome,diagnostic); }
            }
            if event_tx.send(event).is_err() {
                break;
            }
        }
        if let Some(s) = session.take() {
            let outcome = if s.stop().is_ok() {
                Outcome::Ok
            } else {
                Outcome::Error
            };
            if let Some(h) = history.as_ref() {
                let _ = h.event(Action::Stop, outcome);
            }
        }
    });
    (cmd_tx, event_rx, handle)
}

fn elapsed_ms(start: std::time::Instant) -> u64 {
    start.elapsed().as_millis().min(3_600_000) as u64
}
fn readiness_text(r: &windows_network::Readiness) -> String {
    let mut text = format!(
        "Проверки Windows: препятствий {}, предупреждений {}, локальных адаптеров {}. {}",
        r.blockers.len(),
        r.warnings.len(),
        r.ignored_local_count,
        if r.ipv4_only {
            "IPv4-only"
        } else {
            "IPv6 проверен"
        }
    );
    for c in r.blockers.iter().chain(&r.warnings) {
        use windows_network::Reason::*;
        let label = match c.reason {
            Admin => "Требуются права администратора",
            SystemProxy => "Системный прокси",
            DefaultRoute => "Маршрут по умолчанию",
            SplitRoute => "Конфликт split-маршрута",
            Forwarding => "Пересылка пакетов",
            WeakHost => "WeakHost",
            UnknownIdentity => "Не подтверждён интерфейс",
            PublicRoute => "Нелокальный маршрут",
            AdapterDns => "DNS виртуального адаптера",
            AdapterUnknown => "Не подтверждён виртуальный адаптер",
            LocalDns => "Локальный DNS, требуется подтверждение",
            OtherVpn => "Другой VPN-процесс",
            Ipv6Egress => "Не подтверждён IPv6",
        };
        text.push_str("\n");
        text.push_str(label);
        if let Some(name) = &c.name {
            text.push_str(": ");
            text.push_str(name);
        }
        if let Some(pid) = c.pid {
            text.push_str(&format!(" · PID {pid}"));
        }
    }
    text
}
fn ensure_core(
    store: &CoreStore,
    kind: CoreKind,
) -> smartroute_native::Result<smartroute_native::runtime::VerifiedCore> {
    match store.verified(kind) {
        Ok(c) => Ok(c),
        Err(Error::Missing | Error::Insecure) => store.install(kind),
        Err(e) => Err(e),
    }
}
fn core_availability(data: &std::path::Path) -> Event {
    if let Ok(store) = CoreStore::open(data) {
        Event::CoreAvailability(
            store.verified(CoreKind::Mihomo).is_ok(),
            store.verified(CoreKind::Xray).is_ok(),
        )
    } else {
        Event::CoreAvailability(false, false)
    }
}
fn scan_async(tx: &Sender<Event>, running: &std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::Ordering;
    if running.swap(true, Ordering::AcqRel) {
        return;
    }
    let running = running.clone();
    let tx = tx.clone();
    thread::spawn(move || {
        let scan = smartroute_native::apps::scan();
        let _ = tx.send(Event::Inventory(scan));
        running.store(false, Ordering::Release);
    });
}


type CountryEstimate = (String, &'static str);
#[derive(Default)]
struct CountryCache {
    rows: std::collections::BTreeMap<(String,String), (Option<CountryEstimate>, std::time::Instant)>,
}
impl CountryCache {
    fn clear(&mut self) { self.rows.clear(); }
    fn key(group: &str, node: &str) -> (String,String) {
        let scope = match group { "anthropic" | "chatgpt" | "openai" => group, _ => "generic" };
        (scope.to_owned(), node.to_owned())
    }
    fn cached(&self, group: &str, node: &str) -> Option<&Option<CountryEstimate>> {
        self.rows.get(&Self::key(group,node)).filter(|(_, when)| when.elapsed() < Duration::from_secs(60)).map(|(value, _)| value)
    }
    fn get(&mut self, s: &mut CoreSession, group: &str, node: &str, timeout: u32) -> Option<CountryEstimate> {
        if let Some(value) = self.cached(group,node) { return value.clone(); }
        if self.rows.len() >= 512 { self.clear(); }
        let value = s.probe_exit_country(group, node, Duration::from_secs(u64::from(timeout.clamp(2, 5))));
        self.rows.insert(Self::key(group,node), (value.clone(), std::time::Instant::now()));
        value
    }
}
fn with_country(mut label: String, country: Option<&CountryEstimate>) -> String {
    if let Some((code, source)) = country {
        label.push_str("\nСтрана по IP (");
        label.push_str(source);
        label.push_str(")\nВыход: ");
        label.push_str(code);
    } else { label.push_str("\nВыход: —"); }
    label
}
/// The web result remains the first/authoritative label for the card and
/// routing policy. The API result only provides additional connectivity evidence.
/// Country is the approximate exit IP's location from a separate Cloudflare
/// trace, and is never substituted for service-specific regional evidence.
fn manual_probe_label(s: &mut CoreSession, group: &str, node: &str, web: &Probe, timeout: u32, history: Option<&History>, countries: &mut CountryCache) -> String {
    let mut label = probe_label(web);
    if group == "chatgpt" {
        let check = s.probe_chatgpt_region(node, Duration::from_secs(u64::from(timeout.clamp(2, 5))));
        if check.evidence().service_status == ServiceStatus::RegionalRestriction {
            label = format!("{} · признак от сервиса\nHTTPS Web: {}", probe_label(&check), label);
        } else {
            // No country error is not proof of login or service availability.
            label.push_str("\nРегиональный признак ChatGPT не подтверждён; показан HTTPS-тест.");
        }
        if let Some(h) = history { let _ = h.event_probe(Action::ChatgptRegionProbe, probe_outcome(&check), group, node, &check); }
    }
    if group == "anthropic" {
        let api = s.probe_anthropic_api(node, Duration::from_secs(u64::from(timeout.clamp(2, 5))));
        if let Some(h) = history { let _ = h.event_probe(Action::AnthropicApiProbe, probe_outcome(&api), group, node, &api); }
        label = format!("{label} · Claude Web\nAPI (без ключа): {}", probe_label(&api));
    }
    if group == "gemini" {
        // Anonymous metadata connectivity only; never generates content,
        // consumes an API key, or becomes policy evidence for the Web service.
        let api = s.probe_gemini_api(node, Duration::from_secs(u64::from(timeout.clamp(2, 20))));
        if let Some(h) = history {
            let _ = h.event_probe(Action::GeminiApiProbe, probe_outcome(&api), group, node, &api);
        }
        label = format!("{label} · Gemini Web\nAPI (без ключа, не генерация): {}", probe_label(&api));
    }
    // Only the explicit manual test performs geolocation. No IP or
    // country is stored to disk; cache is session-scoped for batch efficiency.
    let country = countries.get(s, group, node, timeout);
    // Date-bound advisory only: IP country is not proof of user location or
    // account eligibility. Never use a static country table for auto-switch.
    if group == "anthropic" && web.evidence().service_status != ServiceStatus::RegionalRestriction {
        if let Some((code, source)) = country.as_ref() {
            if *source == "Claude Web" && ["AF","BY","CN","CU","HK","IR","KP","MO","RU","SY"].contains(&code.as_str()) {
                label = format!("Регион? · IP не входит в опубликованный список (12.11.2026)\nHTTPS Web: {label}");
            }
        }
    }
    with_country(label, country.as_ref())
}
fn probe_outcome(p: &Probe) -> Outcome {
    let evidence = p.evidence();
    if evidence.reachability == smartroute_native::policy::Reachability::Connected {
        return Outcome::Uncertain;
    }
    match evidence.service_status {
        ServiceStatus::ExpectedResponse => Outcome::Ok,
        _ if p.status == "fail" || p.status == "error" => Outcome::Error,
        _ => Outcome::Uncertain,
    }
}
pub(crate) fn probe_detail(p: &Probe) -> String {
    let evidence = p.evidence();
    let label = match evidence.service_status {
        ServiceStatus::ExpectedResponse if p.http_code == Some(401) => "Ответ соответствует ожидаемому: API требует авторизацию",
        ServiceStatus::ExpectedResponse => "Ответ соответствует ожидаемому",
        ServiceStatus::RegionalRestriction => "Региональное ограничение",
        ServiceStatus::LegalRestriction => "Правовое ограничение",
        ServiceStatus::Restricted => match p.http_code {
            Some(401) => "Требуется авторизация",
            Some(403) if p.reason.as_deref() == Some("http_api_key_required") => "Требуется API-ключ",
            Some(403) => "Доступ ограничен; регион не подтверждён",
            Some(429) => "Слишком много запросов",
            Some(405) => "Метод не поддержан",
            _ => "Доступ/частота запросов ограничены",
        },
        ServiceStatus::ServiceError => "Ошибка сервиса",
        ServiceStatus::UnexpectedResponse => "Неожиданный HTTP-ответ",
        ServiceStatus::Unknown => {
            match evidence.reachability {
                smartroute_native::policy::Reachability::Connected => "TCP/TLS подтверждены; HTTP-ответ не получен",
                smartroute_native::policy::Reachability::TransportFailed => "Сетевое соединение не подтверждено",
                _ => "Проверка не завершена",
            }
        }
    };
    format!(
        "{}{}{}{}",
        label,
        p.http_code
            .map(|n| format!(" · HTTP {n}"))
            .unwrap_or_default(),
        p.connect_delay
            .map(|v| format!(" · TCP+TLS {} мс", v as u64))
            .unwrap_or_default(),
        p.delay
            .map(|v| format!(" · HTTPS {} мс", v as u64))
            .unwrap_or_default(),
    )
}
fn probe_label(p: &Probe) -> String { format!("{} · {}",probe_detail(p),smartroute_native::history::local_time_label()) }
#[derive(Default)]
struct Scheduler {
    cursor: usize,
    last_change: std::collections::BTreeMap<String, f64>,
}
impl Scheduler {
    fn tick(&mut self, session: &mut CoreSession, state: &mut State, h: &History, countries: &CountryCache) -> Option<Event> {
        use smartroute_native::{
            history::now,
            policy::{self, Reachability},
        };
        if !state.settings.auto || !session.running() {
            return None;
        }
        let presets = smartroute_native::state::presets();
        let t = now();
        for _ in 0..presets.len() {
            let g = &presets[self.cursor % presets.len()].0;
            self.cursor = (self.cursor + 1) % presets.len();
            let group = state.groups.get(g)?.clone();
            if group.paused || group.mode == smartroute_native::state::Mode::Block {
                continue;
            }
            let current = session.selected(g).ok()?;
            let opts = session.allowed_routes(g);
            let recent = h.recent(g, &current).unwrap_or_default();
            let last = recent.first();
            let due = last
                .is_none_or(|(ts, p)| t - ts >= f64::from(state.settings.active.max(p.backoff())));
            let regional = last.is_some_and(|(ts, p)| {
                t - ts <= f64::from(state.settings.active.max(900)) * 2.0
                    && p.evidence().service_status == ServiceStatus::RegionalRestriction
            });
            let transport_failed = recent.iter().take(state.settings.errors).count()
                >= state.settings.errors
                && recent.iter().take(state.settings.errors).all(|(ts, p)| {
                    t - ts <= f64::from(state.settings.active) * state.settings.errors as f64 * 2.0
                        && p.evidence().reachability == Reachability::TransportFailed
                });
            let protected = smartroute_native::state::protected(g);
            let repair = !protected
                && (regional
                    || transport_failed
                    || current == "REJECT"
                    || group.mode == smartroute_native::state::Mode::DirectFirst
                        && current != "DIRECT"
                    || group.mode == smartroute_native::state::Mode::VpnFirst
                        && current == "DIRECT")
                && !matches!(
                    group.mode,
                    smartroute_native::state::Mode::Fixed
                        | smartroute_native::state::Mode::Direct
                        | smartroute_native::state::Mode::Block
                )
                && group.pin.is_empty();
            let candidate = if due && current != "REJECT" {
                Some(current.clone())
            } else if repair {
                opts.iter()
                    .filter(|n| {
                        n.as_str() != current
                            && n.as_str() != "REJECT"
                            && (!regional || n.as_str() != "DIRECT")
                    })
                    .take(state.settings.candidates as usize)
                    .find(|n| {
                        h.recent(g, n)
                            .ok()
                            .and_then(|v| v.first().cloned())
                            .is_none_or(|(ts, p)| {
                                t - ts >= f64::from(state.settings.recover.max(p.backoff()))
                            })
                    })
                    .cloned()
            } else {
                None
            };
            let n = if let Some(n) = candidate { n } else { continue };
            let p = session.probe_preset(
                g,
                &n,
                Duration::from_secs(u64::from(state.settings.timeout.min(5))),
            );
            let _ = h.record(g, &n, &p, now());
            let _ = h.event_probe(Action::Probe, probe_outcome(&p), g, &n, &p);
            // Only recent authenticated positive alternatives qualify. Region repair never
            // uses ordinary HTTP 403, legal restrictions, CONNECT failures or DIRECT.
            let mut hist = std::collections::BTreeMap::new();
            for candidate in &opts {
                if candidate == "REJECT" {
                    continue;
                }
                let rows = h
                    .recent(g, candidate)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(ts, _)| {
                        t - ts <= f64::from(state.settings.reserve.max(state.settings.active)) * 2.0
                    })
                    .map(|(_, p)| p)
                    .collect::<Vec<_>>();
                hist.insert(candidate.clone(), rows);
            }
            let last_change = self
                .last_change
                .get(g)
                .copied()
                .unwrap_or(t - f64::from(state.settings.cooldown));
            let current_probe = hist.get(&current).and_then(|h| h.first());
            let target = if let Some(cp) = current_probe
                .filter(|p| p.evidence().service_status == ServiceStatus::RegionalRestriction)
            {
                policy::regional_candidate(
                    g,
                    &group,
                    &group,
                    &group,
                    &current,
                    cp,
                    &hist,
                    &opts,
                    &opts,
                    &state.settings,
                    last_change,
                    t,
                )
            } else {
                policy::choose(
                    g,
                    &group,
                    &current,
                    &opts,
                    &hist,
                    &state.settings,
                    last_change,
                    t,
                )
            };
            if !protected {
                if let Some(target) = target.filter(|x| x != &current) {
                    if session.select(g, &target).is_ok() {
                        self.last_change.insert(g.clone(), now());
                        if let Some(v) = state.groups.get_mut(g) {
                            v.selected = target.clone();
                        }
                        let _ = h.event_route(Action::AutoSwitch, Outcome::Ok, g, &target);
                        return Some(Event::AutoSelected(
                            g.clone(),
                            target,
                            if regional {
                                "Региональное ограничение"
                            } else {
                                "Проверенный альтернативный маршрут"
                            }
                            .into(),
                        ));
                    }
                }
            }
            // A reserve candidate is not the selected route. Do not display its
            // result on the active service card unless selection was confirmed.
            return (n == current).then(|| Event::BackgroundProbe(g.clone(), with_country(probe_label(&p), countries.cached(g,&n).and_then(|v| v.as_ref()))));
        }
        None
    }
}

#[cfg(test)]
mod gemini_diagnostic_labels {
    use super::*;
    #[test]
    fn confirmed_connector_without_http_is_uncertain_not_transport_failure() {
        let mut p = Probe { status:"uncertain".into(), reason:Some("network_error".into()), http_code:None, delay:None, connect_delay:Some(450.) };
        assert!(probe_detail(&p).starts_with("TCP/TLS подтверждены; HTTP-ответ не получен"));
        assert!(probe_detail(&p).contains("TCP+TLS 450 мс"));
        assert!(!probe_detail(&p).contains("HTTPS "));
        assert!(matches!(probe_outcome(&p), Outcome::Uncertain));
        // Same evidence in imported/older fail rows remains uncertain.
        p.status="fail".into();
        assert!(matches!(probe_outcome(&p), Outcome::Uncertain));
        p.connect_delay=None;
        assert!(probe_detail(&p).starts_with("Сетевое соединение не подтверждено"));
    }
    #[test]
    fn gemini_api_key_requirement_is_not_generic_forbidden_or_geography() {
        let mut api=Probe { status:"uncertain".into(), reason:Some("http_api_key_required".into()), http_code:Some(403), delay:Some(117.), connect_delay:Some(55.) };
        assert!(probe_detail(&api).starts_with("Требуется API-ключ · HTTP 403"));
        assert!(matches!(probe_outcome(&api), Outcome::Uncertain));
        api.reason=Some("http_forbidden".into());
        assert!(probe_detail(&api).starts_with("Доступ ограничен; регион не подтверждён"));
    }
}

pub(crate) fn full_update_ready(running:bool,pending:bool,recovering:bool,uncertain:bool,batch_empty:bool,data:&std::path::Path)->bool{
    !running && !pending && !recovering && !uncertain && batch_empty
        && smartroute_native::update::full::no_recovery_marker(data)
}
#[cfg(test)]
#[test]
fn full_update_refuses_active_pending_recovery_uncertain_or_marker(){
    let p=std::env::temp_dir().join(format!("sr-full-ready-{}",uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&p).unwrap();
    assert!(full_update_ready(false,false,false,false,true,&p));
    for (a,b,c,d,e) in [(true,false,false,false,true),(false,true,false,false,true),(false,false,true,false,true),(false,false,false,true,true),(false,false,false,false,false)]{
        assert!(!full_update_ready(a,b,c,d,e,&p));
    }
    std::fs::write(p.join("tun-recovery.json"),b"marker").unwrap();
    assert!(!full_update_ready(false,false,false,false,true,&p));
    std::fs::remove_dir_all(&p).unwrap();
}

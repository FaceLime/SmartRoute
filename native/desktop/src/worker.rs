//! One worker owns the isolated network session. Slint thread stays responsive.
use smartroute_native::{
    core_store::{CoreKind, CoreStore},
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
pub enum Command {
    Install(bool),
    FetchSubscription(String, Option<String>),
    Start(State),
    PrepareTun(State, bool, bool),
    ConfirmTun,
    CancelTun,
    Stop,
    Readiness,
    Select(String, String),
    Probe(String, String, u32),
    Shutdown,
}
pub enum Event {
    Done(String),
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
    Failed(Error),
    Stopped,
}
pub fn spawn(data: PathBuf) -> (Sender<Command>, Receiver<Event>) {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut session: Option<CoreSession> = None;
        let mut prepared: Option<PreparedTun> = None;
        let mut measured =
            std::collections::BTreeMap::<(String, String), (Probe, std::time::Instant)>::new();
        let start_system = |plan: AuthorizedTun| -> smartroute_native::Result<CoreSession> {
            let store = CoreStore::open(&data)?;
            let m = store.verified(CoreKind::Mihomo)?;
            let x = if plan.requires_xray() {
                Some(store.verified(CoreKind::Xray)?)
            } else {
                None
            };
            CoreSession::start_tun(plan, &data, &m, x.as_ref())
        };
        loop {
            let cmd = match cmd_rx.recv_timeout(Duration::from_secs(3)) {
                Ok(c) => c,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(s) = session.as_mut() {
                        let running = s.running();
                        let system = s.system_active();
                        if !running
                            || system
                                && s.system_observation() != windows_network::Observation::Ready
                        {
                            let restored = session.take().unwrap().stop();
                            let msg = if restored.is_ok() {
                                "Ядро остановлено, восстановление сети подтверждено"
                            } else {
                                "Ядро остановлено, восстановление сети не подтверждено"
                            };
                            if event_tx.send(Event::TunStopped(msg.into())).is_err() {
                                break;
                            }
                        }
                    }
                    continue;
                }
            };
            let event = match cmd {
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
                            Ok(_) => Event::Done(
                                if x {
                                    "Xray установлен и проверен"
                                } else {
                                    "Mihomo установлен и проверен"
                                }
                                .into(),
                            ),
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
                            let m = store.verified(CoreKind::Mihomo)?;
                            let x = if state.all_nodes().iter().any(|n| !n.excluded && n.is_xray())
                            {
                                Some(store.verified(CoreKind::Xray)?)
                            } else {
                                None
                            };
                            CoreSession::start_isolated(&state, &data, &m, x.as_ref())
                        })();
                        match result {
                            Ok(s) => {
                                session = Some(s);
                                Event::Running(true,"Изолированное ядро запущено: Windows TUN, DNS и системный прокси не изменены".into())
                            }
                            Err(e) => Event::Failed(e),
                        }
                    }
                }
                Command::PrepareTun(state, quad9, hybrid) => {
                    prepared = None;
                    if session.as_ref().is_some_and(CoreSession::system_active) {
                        Event::Failed(Error::Conflict)
                    } else {
                        if let Some(s) = session.take() {
                            if let Err(e) = s.stop() {
                                let _ = event_tx.send(Event::Failed(e));
                                continue;
                            }
                        }
                        let result = PreparedTun::prepare(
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
                                let sum = p.summary();
                                let text=format!("Готовы {} узлов, Xray-адреса: {}. Предупреждения: {}. Непроверенные группы: {}. Заблокированные группы: {}. Неподтверждённые выбранные маршруты используются только после явного согласия.",sum.selected_nodes,sum.xray_resolved,sum.warnings,sum.unverified_groups.join(", "),sum.blocked_groups.join(", "));
                                if sum.warnings == 0
                                    && sum.unverified_groups.is_empty()
                                    && sum.blocked_groups.is_empty()
                                {
                                    match p.confirm(false, false, false).and_then(start_system) {
                                        Ok(s) => {
                                            let routes = s.selected_routes();
                                            session = Some(s);
                                            Event::TunRunning("TUN включён, системные маршруты и DNS подтверждены".into(),routes)
                                        }
                                        Err(e) => Event::Failed(e),
                                    }
                                } else {
                                    prepared = Some(p);
                                    Event::TunPrepared(text)
                                }
                            }
                            Err(e) => Event::Failed(e),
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
                        session = Some(s);
                        Event::TunRunning(
                            "TUN включён, системные маршруты и DNS подтверждены".into(),
                            routes,
                        )
                    }
                    Err(e) => Event::Failed(e),
                },
                Command::CancelTun => {
                    prepared = None;
                    Event::TunCancelled
                }
                Command::Stop => {
                    prepared = None;
                    match session.take() {
                        Some(s) => {
                            let system = s.system_active();
                            match s.stop() {
                                Ok(()) if system => Event::TunStopped(
                                    "TUN отключён, восстановление сети подтверждено".into(),
                                ),
                                Ok(()) => Event::Stopped,
                                Err(_) => Event::TunStopped(
                                    "TUN остановлен, восстановление сети не подтверждено".into(),
                                ),
                            }
                        }
                        None => Event::Stopped,
                    }
                }
                Command::Readiness => match windows_network::read_snapshot(&[]) {
                    Ok(s) => {
                        let r = windows_network::assess(&s);
                        let mut text=format!("Проверки Windows: препятствий {}, предупреждений {}, локальных адаптеров {}. {}",r.blockers.len(),r.warnings.len(),r.ignored_local_count,if r.ipv4_only{"IPv4-only"}else{"IPv6 проверен"});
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
                        Event::Readiness(text)
                    }
                    Err(e) => Event::Failed(e),
                },
                Command::Select(g, n) => match session.as_mut() {
                    Some(s) => match s.select(&g, &n) {
                        Ok(()) => Event::Selected(g, n),
                        Err(e) => Event::Failed(e),
                    },
                    None => Event::Failed(Error::Missing),
                },
                Command::Probe(g, n, t) => match session.as_mut() {
                    Some(s) => {
                        let p = s.probe_preset(&g, &n, Duration::from_secs(u64::from(t)));
                        let evidence = p.evidence();
                        measured.insert(
                            (g.clone(), n.clone()),
                            (p.clone(), std::time::Instant::now()),
                        );
                        use smartroute_native::policy::ServiceStatus::*;
                        let label = match evidence.service_status {
                            ExpectedResponse => "Ответ соответствует ожидаемому",
                            RegionalRestriction => "Региональное ограничение",
                            LegalRestriction => "Правовое ограничение",
                            Restricted => "Доступ/частота запросов ограничены",
                            ServiceError => "Ошибка сервиса",
                            UnexpectedResponse => "Неожиданный HTTP-ответ",
                            Unknown => {
                                if evidence.reachability
                                    == smartroute_native::policy::Reachability::TransportFailed
                                {
                                    "Сетевое соединение не подтверждено"
                                } else {
                                    "Проверка не завершена"
                                }
                            }
                        };
                        let detail = format!(
                            "{}{}{}",
                            label,
                            p.http_code
                                .map(|n| format!(" · HTTP {n}"))
                                .unwrap_or_default(),
                            p.delay
                                .map(|v| format!(" · {} мс", v as u64))
                                .unwrap_or_default()
                        );
                        Event::Probe(g, detail)
                    }
                    None => Event::Failed(Error::Missing),
                },
                Command::Shutdown => break,
            };
            if event_tx.send(event).is_err() {
                break;
            }
        }
        drop(session);
    });
    (cmd_tx, event_rx)
}

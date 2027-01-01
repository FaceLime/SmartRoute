//! One worker owns the isolated network session. Slint thread stays responsive.
use smartroute_native::{
    core_store::{CoreKind, CoreStore},
    runtime::CoreSession,
    state::State,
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
    Start(State),
    Stop,
    Readiness,
    Select(String, String),
    Probe(String, String, u32),
    Shutdown,
}
pub enum Event {
    Done(String),
    Running(bool, String),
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
        while let Ok(cmd) = cmd_rx.recv() {
            let event = match cmd {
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
                Command::Stop => {
                    session.take();
                    Event::Stopped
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

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use smartroute_native::{
    state::{self, Mode, State},
    subscription,
    vault::Vault,
};
use std::{
    cell::RefCell,
    path::Path,
    rc::Rc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
slint::include_modules!();
mod worker;
use worker::{Command, Event};
struct Runtime {
    state: State,
    vault: Option<Vault>,
    preview: Option<String>,
    data: Option<std::path::PathBuf>,
    results: std::collections::BTreeMap<String, String>,
    remote: Option<subscription::RemoteImport>,
}
fn txt(s: impl AsRef<str>) -> SharedString {
    s.as_ref().into()
}
fn error(e: smartroute_native::Error) -> SharedString {
    use smartroute_native::Error::*;
    txt(match e {
        Invalid => "Некорректные данные",
        Unsupported => "Не все записи поддерживаются нативным кодом",
        Insecure => "Небезопасный файл или параметры",
        Limit => "Превышен допустимый размер",
        Missing => "Файл отсутствует",
        Access => "Не удалось безопасно прочитать или сохранить данные",
        Platform => "DPAPI доступен только на Windows",
        Io => "Ошибка записи",
        Conflict => "Конфликт данных, маршрутов или сетевого состояния",
        Recovery => "Восстановление сети не подтверждено; запустите диагностику",
    })
}
fn mode(m: Mode) -> &'static str {
    match m {
        Mode::Direct => "DIRECT",
        Mode::Vpn => "VPN",
        Mode::DirectFirst => "Сначала DIRECT",
        Mode::VpnFirst => "Сначала VPN",
        Mode::Latency => "Минимум задержки",
        Mode::Stable => "Стабильный",
        Mode::Fixed => "Закреплён",
        Mode::Region => "Регион",
        Mode::Auto => "Авто",
        Mode::Block => "REJECT",
    }
}
fn render(ui: &AppWindow, state: &State, results: &std::collections::BTreeMap<String, String>) {
    let s = state.summary();
    ui.set_subscriptions(s.subscriptions as i32);
    ui.set_subs(ModelRc::new(VecModel::from(
        state
            .subs
            .iter()
            .map(|s| SubscriptionRow {
                id: txt(&s.id),
                name: txt(&s.name),
                nodes: s.nodes.len() as i32,
                remote: !s.url.is_empty(),
                expiry: txt(s
                    .expiry
                    .map(|v| format!("Срок: {}", v))
                    .unwrap_or_else(|| "Срок не указан".into())),
            })
            .collect::<Vec<_>>(),
    )));
    ui.set_count_nodes(s.nodes as i32);
    ui.set_mihomo(s.mihomo as i32);
    ui.set_xray(s.xray as i32);
    ui.set_count_groups(s.groups as i32);
    ui.set_nodes(ModelRc::new(VecModel::from(
        state
            .all_nodes()
            .iter()
            .map(|n| NodeRow {
                name: txt(&n.label),
                protocol: txt(n.protocol()),
                backend: txt(if n.is_xray() { "Xray" } else { "Mihomo" }),
                state: txt(if n.excluded {
                    "Исключён"
                } else {
                    "Не проверен"
                }),
            })
            .collect::<Vec<_>>(),
    )));
    ui.set_groups(ModelRc::new(VecModel::from(
        state::presets()
            .iter()
            .map(|p| {
                let g = &state.groups[&p.0];
                let id = if g.pin.is_empty() {
                    &g.selected
                } else {
                    &g.pin
                };
                let nodes = state.all_nodes();
                let route = if id.is_empty() {
                    "Не выбран"
                } else {
                    nodes
                        .iter()
                        .find(|n| &n.id == id)
                        .map(|n| n.label.as_str())
                        .unwrap_or(id)
                };
                let opts = smartroute_native::policy::allowed(g, &nodes, &p.0);
                let selected_index = opts.iter().position(|v| v == id).unwrap_or(0) as i32;
                let labels = opts
                    .iter()
                    .map(|id| {
                        txt(nodes
                            .iter()
                            .find(|n| &n.id == id)
                            .map(|n| n.label.as_str())
                            .unwrap_or(id))
                    })
                    .collect::<Vec<_>>();
                GroupRow {
                    id: txt(&p.0),
                    name: txt(&p.1),
                    mode: txt(mode(g.mode)),
                    route: txt(route),
                    options: ModelRc::new(VecModel::from(labels)),
                    selected_index,
                    result: txt(results
                        .get(&p.0)
                        .map(String::as_str)
                        .unwrap_or("Не проверен")),
                }
            })
            .collect::<Vec<_>>(),
    )));
}
fn app(
    runtime: Runtime,
    initial_status: &str,
    smoke: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ui = AppWindow::new()?;
    let runtime = Rc::new(RefCell::new(runtime));
    ui.set_status(txt(initial_status));
    ui.set_ready(runtime.borrow().vault.is_some());
    {
        let r = runtime.borrow();
        render(&ui, &r.state, &r.results);
    }
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_preview_import(move |links| {
        if let Some(ui) = weak.upgrade() {
            let mut r = r.borrow_mut();
            r.preview = None;
            r.remote = None;
            ui.set_import_ready(false);
            match subscription::parse(&links) {
                Ok(v) => {
                    ui.set_status(txt(format!(
                        "Принято: {}; отклонено: {}; дубликаты: {}",
                        v.report.accepted, v.report.rejected, v.report.duplicates
                    )));
                    if v.report.rejected == 0 && v.report.accepted > 0 {
                        r.preview = Some(links.to_string());
                        ui.set_import_ready(true);
                    }
                }
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_save_import(move |name, links| {
        if let Some(ui) = weak.upgrade() {
            let mut r = r.borrow_mut();
            if r.preview.as_deref() != Some(links.as_str())
                && r.remote
                    .as_ref()
                    .is_none_or(|v| v.url != links.as_str().trim())
            {
                ui.set_import_ready(false);
                ui.set_status(txt("Текст изменился. Проверь подписку снова."));
                return;
            }
            let mut candidate = r.state.clone();
            let result = (|| {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| smartroute_native::Error::Invalid)?
                    .as_secs_f64();
                if ui.get_remote_mode() {
                    let remote = r.remote.take().ok_or(smartroute_native::Error::Invalid)?;
                    if remote.url != links.as_str().trim() {
                        return Err(smartroute_native::Error::Conflict);
                    }
                    candidate.add_remote(&name, remote, now)?;
                } else {
                    let parsed = subscription::parse(&links)?;
                    candidate.add_subscription(&name, parsed, now)?;
                }
                r.vault
                    .as_ref()
                    .ok_or(smartroute_native::Error::Access)?
                    .save(&candidate)
            })();
            match result {
                Ok(()) => {
                    r.state = candidate;
                    r.preview = None;
                    ui.set_import_ready(false);
                    ui.set_links(txt(""));
                    ui.set_status(txt("Подписка сохранена в новом хранилище"));
                    render(&ui, &r.state, &r.results)
                }
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_migrate(move |path| {
        if let Some(ui) = weak.upgrade() {
            let mut r = r.borrow_mut();
            let result = (|| {
                if r.state.json()? != State::initial().json()? {
                    return Err(smartroute_native::Error::Conflict);
                }
                let state = smartroute_native::vault::inspect_legacy(Path::new(path.as_str()))?;
                r.vault
                    .as_ref()
                    .ok_or(smartroute_native::Error::Access)?
                    .save(&state)?;
                Ok(state)
            })();
            match result {
                Ok(state) => {
                    r.state = state;
                    ui.set_legacy_path(txt(""));
                    ui.set_status(txt(
                        "Копия старых подписок и правил импортирована; ядра не запускались.",
                    ));
                    render(&ui, &r.state, &r.results)
                }
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let worker = runtime.borrow().data.clone().map(worker::spawn);
    let timer = slint::Timer::default();
    let mut shutdown = None;
    if let Some((tx, rx)) = worker {
        shutdown = Some(tx.clone());
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_fetch_subscription(move |url| {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                ui.set_import_ready(false);
                if t.send(Command::FetchSubscription(url.to_string(), None))
                    .is_err()
                {
                    ui.set_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        let r = runtime.clone();
        ui.on_refresh_subscription(move |id| {
            if let Some(ui) = weak.upgrade() {
                if let Some(s) = r.borrow().state.subs.iter().find(|s| s.id == id.as_str()) {
                    ui.set_busy(true);
                    if t.send(Command::FetchSubscription(
                        s.url.clone(),
                        Some(s.id.clone()),
                    ))
                    .is_err()
                    {
                        ui.set_busy(false);
                    }
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        ui.on_remove_subscription(move |id| {
            if let Some(ui) = weak.upgrade() {
                let mut r = r.borrow_mut();
                let mut candidate = r.state.clone();
                match candidate.remove_subscription(id.as_str()).and_then(|_| {
                    r.vault
                        .as_ref()
                        .ok_or(smartroute_native::Error::Access)?
                        .save(&candidate)
                }) {
                    Ok(()) => {
                        r.state = candidate;
                        render(&ui, &r.state, &r.results);
                        ui.set_status(txt("Подписка удалена из нового хранилища"));
                    }
                    Err(e) => ui.set_status(error(e)),
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_install_core(move |x| {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                ui.set_status(txt("Загрузка официального архива…"));
                if t.send(Command::Install(x)).is_err() {
                    ui.set_busy(false);
                    ui.set_status(txt("Рабочий процесс недоступен"));
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        let t = tx.clone();
        ui.on_toggle_core(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let cmd = if ui.get_running() {
                    Command::Stop
                } else {
                    Command::Start(r.borrow().state.clone())
                };
                if t.send(cmd).is_err() {
                    ui.set_busy(false);
                    ui.set_status(txt("Рабочий процесс недоступен"));
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        let r = runtime.clone();
        ui.on_prepare_tun(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                ui.set_running(false);
                ui.set_tun_active(false);
                ui.set_status(txt("Проверка Windows и защищённых адресов…"));
                if t.send(Command::PrepareTun(
                    r.borrow().state.clone(),
                    ui.get_quad9(),
                    ui.get_hybrid(),
                ))
                .is_err()
                {
                    ui.set_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_confirm_tun(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                ui.set_tun_pending(false);
                ui.set_status(txt("Включение TUN и проверка маршрутов…"));
                if t.send(Command::ConfirmTun).is_err() {
                    ui.set_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_cancel_tun(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_tun_pending(false);
                let _ = t.send(Command::CancelTun);
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_check_windows(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                if t.send(Command::Readiness).is_err() {
                    ui.set_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        let t = tx.clone();
        ui.on_probe_group(move |g| {
            if let Some(ui) = weak.upgrade() {
                let r = r.borrow();
                if let Some(group) = r.state.groups.get(g.as_str()) {
                    let n = if group.pin.is_empty() {
                        &group.selected
                    } else {
                        &group.pin
                    };
                    if n.is_empty() || n == "REJECT" {
                        ui.set_status(txt("Сначала выберите маршрут"));
                        return;
                    }
                    ui.set_busy(true);
                    if t.send(Command::Probe(
                        g.to_string(),
                        n.clone(),
                        r.state.settings.timeout,
                    ))
                    .is_err()
                    {
                        ui.set_busy(false);
                    }
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        let t = tx.clone();
        ui.on_choose_route(move |g, index| {
            if let Some(ui) = weak.upgrade() {
                let mut r = r.borrow_mut();
                let Some(group) = r.state.groups.get(g.as_str()) else {
                    return;
                };
                let opts =
                    smartroute_native::policy::allowed(group, &r.state.all_nodes(), g.as_str());
                let Some(n) = usize::try_from(index)
                    .ok()
                    .and_then(|i| opts.get(i))
                    .cloned()
                else {
                    return;
                };
                if ui.get_running() {
                    ui.set_busy(true);
                    if t.send(Command::Select(g.to_string(), n)).is_err() {
                        ui.set_busy(false);
                    }
                } else {
                    let mut s = r.state.clone();
                    let group = s.groups.get_mut(g.as_str()).unwrap();
                    group.selected = n;
                    if group.mode == Mode::Fixed {
                        group.pin = group.selected.clone();
                    }
                    match r
                        .vault
                        .as_ref()
                        .ok_or(smartroute_native::Error::Access)
                        .and_then(|v| v.save(&s))
                    {
                        Ok(()) => {
                            r.state = s;
                            r.results.remove(g.as_str());
                            ui.set_status(txt("Маршрут сохранён"));
                            render(&ui, &r.state, &r.results)
                        }
                        Err(e) => ui.set_status(error(e)),
                    }
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        let rx = std::cell::RefCell::new(rx);
        timer.start(slint::TimerMode::Repeated,Duration::from_millis(100),move||{if let Some(ui)=weak.upgrade(){while let Ok(event)=rx.borrow_mut().try_recv(){ui.set_busy(false);match event{Event::Done(s)=>ui.set_status(txt(s)),Event::Fetched(remote,id)=>{let mut r=r.borrow_mut();if let Some(id)=id{let mut candidate=r.state.clone();let now=SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs_f64()).unwrap_or(0.);match candidate.refresh_remote(&id,remote,now).and_then(|_|r.vault.as_ref().ok_or(smartroute_native::Error::Access)?.save(&candidate)){Ok(())=>{r.state=candidate;render(&ui,&r.state,&r.results);ui.set_status(txt("Подписка обновлена"));},Err(e)=>ui.set_status(error(e))}}else{let report=&remote.import.report;ui.set_status(txt(format!("Принято: {}; отклонено: {}; дубликаты: {}",report.accepted,report.rejected,report.duplicates)));ui.set_import_ready(report.accepted>0&&report.rejected==0&&ui.get_links().as_str().trim()==remote.url);r.preview=None;r.remote=Some(remote);}},Event::Running(running,s)=>{ui.set_running(running);ui.set_status(txt(s));},Event::Stopped=>{ui.set_running(false);ui.set_tun_active(false);ui.set_status(txt("Собственные ядра остановлены"));},Event::TunPrepared(s)=>{ui.set_running(false);ui.set_tun_pending(true);ui.set_readiness(txt(s));ui.set_status(txt("Требуется подтверждение маршрутов"));},Event::TunCancelled=>{ui.set_tun_pending(false);ui.set_status(txt("Запуск TUN отменён"));},Event::TunRunning(s,routes)=>{ui.set_running(true);ui.set_tun_active(true);ui.set_tun_pending(false);let mut r=r.borrow_mut();for(g,n)in routes{if let Some(group)=r.state.groups.get_mut(&g){group.selected=n;}}render(&ui,&r.state,&r.results);ui.set_status(txt(s));},Event::TunStopped(s)=>{ui.set_running(false);ui.set_tun_active(false);ui.set_tun_pending(false);ui.set_status(txt(s));},Event::Readiness(s)=>{ui.set_readiness(txt(s));ui.set_status(txt("Проверка Windows выполнена"));},Event::Failed(e)=>ui.set_status(error(e)),Event::Probe(g,s)=>{let mut r=r.borrow_mut();r.results.insert(g,s);render(&ui,&r.state,&r.results)},Event::Selected(g,n)=>{let mut r=r.borrow_mut();let mut candidate=r.state.clone();if let Some(group)=candidate.groups.get_mut(&g){group.selected=n;if group.mode==Mode::Fixed{group.pin=group.selected.clone();}}let stored=r.vault.as_ref().ok_or(smartroute_native::Error::Access).and_then(|v|v.save(&candidate));r.state=candidate;r.results.remove(&g);ui.set_status(if stored.is_ok(){txt("Маршрут переключён ядром и сохранён")}else{txt("Ядро переключило маршрут, но сохранить настройки не удалось")});render(&ui,&r.state,&r.results)}}}}});
    }
    if smoke {
        slint::Timer::single_shot(Duration::from_millis(250), || {
            let _ = slint::quit_event_loop();
        });
    }
    ui.run()?;
    if let Some(tx) = shutdown {
        let _ = tx.send(Command::Shutdown);
    }
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // CI smoke never opens or creates a portable data directory.
    let smoke = std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("--ui-smoke")]);
    if smoke {
        return app(
            Runtime {
                state: State::initial(),
                vault: None,
                preview: None,
                data: None,
                results: Default::default(),
                remote: None,
            },
            "Проверка окна",
            true,
        );
    }
    let exe = std::env::current_exe()?;
    let data = exe
        .parent()
        .ok_or("Missing application directory")?
        .join("data");
    let (state, vault, status) = match Vault::open(&data) {
        Ok(v) => match v.load() {
            Ok(s) => (s, Some(v), "Локальные данные загружены".to_owned()),
            Err(e) => (State::initial(), None, error(e).to_string()),
        },
        Err(e) => (State::initial(), None, error(e).to_string()),
    };
    app(
        Runtime {
            state,
            data: vault.as_ref().map(|_| data),
            vault,
            preview: None,
            results: Default::default(),
            remote: None,
        },
        &status,
        false,
    )
}

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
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
mod ipc;
mod owner;
mod worker;
use worker::{Command, Event};
struct Runtime {
    state: State,
    vault: Option<ipc::Client>,
    preview: Option<String>,
    results: std::collections::BTreeMap<String, String>,
    remote: Option<subscription::RemoteImport>,
    inventory: Vec<smartroute_native::apps::App>,
    pending_direct: Option<String>,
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
fn probe_kind(s: &str) -> i32 {
    if s.starts_with("Ответ соответствует") {
        1
    } else if s.starts_with("Региональное ограничение") {
        2
    } else if s.starts_with("Сетевое соединение не подтверждено") || s.starts_with("Ошибка сервиса")
    {
        3
    } else if s.starts_with("Правовое ограничение")
        || s.starts_with("Доступ/частота")
        || s.starts_with("Требуется авторизация")
        || s.starts_with("Доступ ограничен")
        || s.starts_with("Слишком много запросов")
        || s.starts_with("Метод не поддержан")
        || s.starts_with("Неожиданный")
    {
        4
    } else {
        0
    }
}
fn update_probe(ui: &AppWindow, id: &str, result: &str) {
    let model = ui.get_groups();
    for i in 0..model.row_count() {
        if let Some(mut row) = model.row_data(i) {
            if row.id.as_str() == id {
                row.result = txt(result);
                row.result_kind = probe_kind(result);
                model.set_row_data(i, row);
                break;
            }
        }
    }
}
// Measurements belong to the route and policy that were tested, not merely
// to the name of a service. Draft/owner changes invalidate affected cards.
fn invalidate_changed_results(
    results: &mut std::collections::BTreeMap<String, String>,
    previous: &State,
    next: &State,
) {
    results.retain(|id, _| {
        previous.groups.get(id).zip(next.groups.get(id)).is_some_and(|(a,b)| {
            a.mode == b.mode && a.pin == b.pin && a.selected == b.selected
                && a.region == b.region && a.allow_direct == b.allow_direct
                && a.paused == b.paused
        })
    });
}
fn clear_session_results(ui: &AppWindow, runtime: &mut Runtime) {
    runtime.results.clear();
    let nodes = ui.get_nodes();
    for i in 0..nodes.row_count() {
        if let Some(mut row) = nodes.row_data(i) {
            if !row.excluded {
                row.state = txt("Не проверен");
                nodes.set_row_data(i, row);
            }
        }
    }
    render(ui, &runtime.state, &runtime.results);
}
fn sync_rows<T: Clone + 'static>(
    old: ModelRc<T>,
    rows: Vec<T>,
    key: impl Fn(&T) -> SharedString,
    replace: impl FnOnce(ModelRc<T>),
) {
    if old.row_count() == rows.len()
        && rows
            .iter()
            .enumerate()
            .all(|(i, r)| old.row_data(i).is_some_and(|x| key(&x) == key(r)))
    {
        for (i, row) in rows.into_iter().enumerate() {
            old.set_row_data(i, row)
        }
    } else {
        replace(ModelRc::new(VecModel::from(rows)))
    }
}
fn render(ui: &AppWindow, state: &State, results: &std::collections::BTreeMap<String, String>) {
    let s = state.summary();
    ui.set_subscriptions(s.subscriptions as i32);
    let subs = state
        .subs
        .iter()
        .map(|s| SubscriptionRow {
            id: txt(&s.id),
            name: txt(&s.name),
            nodes: s.nodes.len() as i32,
            remote: !s.url.is_empty(),
            auto_refresh: s.auto,
            summary: txt(format!(
                "Принято: {} · Отклонено: {} · Дубликаты: {}",
                s.nodes.len(),
                s.report
                    .get("rejected")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                s.report
                    .get("duplicates")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
            )),
            expiry: txt(s
                .expiry
                .map(|v| format!("Срок: {}", v))
                .unwrap_or_else(|| "Срок не указан".into())),
        })
        .collect::<Vec<_>>();
    sync_rows(ui.get_subs(), subs, |r| r.id.clone(), |m| ui.set_subs(m));
    ui.set_count_nodes(s.nodes as i32);
    ui.set_available_nodes(s.nodes.saturating_sub(s.excluded) as i32);
    ui.set_mihomo(s.mihomo as i32);
    ui.set_xray(s.xray as i32);
    ui.set_count_groups(s.groups as i32);
    let all_nodes = state.all_nodes();
    let existing = ui.get_nodes();
    let existing_node_status: std::collections::BTreeMap<String, SharedString> = (0..existing
        .row_count())
        .filter_map(|i| existing.row_data(i))
        .filter(|r| !r.excluded)
        .map(|r| (r.id.to_string(), r.state))
        .collect();
    let node_rows = all_nodes
        .iter()
        .map(|n| NodeRow {
            id: txt(&n.id),
            name: txt(&n.label),
            protocol: txt(n.protocol()),
            backend: txt(if n.is_xray() { "Xray" } else { "Mihomo" }),
            state: if n.excluded {
                txt("Исключён")
            } else {
                existing_node_status
                    .get(&n.id)
                    .cloned()
                    .unwrap_or_else(|| txt("Не проверен"))
            },
            excluded: n.excluded,
        })
        .collect::<Vec<_>>();
    sync_rows(
        ui.get_nodes(),
        node_rows,
        |r| r.id.clone(),
        |m| ui.set_nodes(m),
    );
    let labels: std::collections::BTreeMap<&str, &str> = all_nodes
        .iter()
        .map(|n| (n.id.as_str(), n.label.as_str()))
        .collect();
    let rows = state::presets()
        .iter()
        .map(|p| {
            let g = &state.groups[&p.0];
            let id = if ui.get_running() || g.pin.is_empty() {
                &g.selected
            } else {
                &g.pin
            };
            let route = if id.is_empty() {
                "Не выбран"
            } else {
                labels.get(id.as_str()).copied().unwrap_or(id)
            };
            let opts = smartroute_native::policy::allowed(g, &all_nodes, &p.0);
            let selected_index = opts.iter().position(|v| v == id).map(|p| p as i32).unwrap_or(-1);
            let labels = opts
                .iter()
                .map(|id| txt(labels.get(id.as_str()).copied().unwrap_or(id)))
                .collect::<Vec<_>>();
            GroupRow {
                id: txt(&p.0),
                name: txt(&p.1),
                mode: txt(mode(g.mode)),
                route: txt(route),
                options: ModelRc::new(VecModel::from(labels)),
                selected_index,
                mode_index: modes().iter().position(|v| *v == g.mode).unwrap_or(0) as i32,
                region: txt(&g.region),
                allow_direct: g.allow_direct,
                paused: g.paused,
                result: txt(results
                    .get(&p.0)
                    .map(String::as_str)
                    .unwrap_or("Не проверен")),
                result_kind: probe_kind(
                    results
                        .get(&p.0)
                        .map(String::as_str)
                        .unwrap_or("Не проверен"),
                ),
            }
        })
        .collect::<Vec<_>>();
    sync_rows(
        ui.get_groups(),
        rows,
        |r| r.id.clone(),
        |m| ui.set_groups(m),
    );
}
fn modes() -> &'static [Mode] {
    &[
        Mode::Direct,
        Mode::Vpn,
        Mode::DirectFirst,
        Mode::VpnFirst,
        Mode::Latency,
        Mode::Stable,
        Mode::Fixed,
        Mode::Region,
        Mode::Auto,
        Mode::Block,
    ]
}
fn render_settings(ui: &AppWindow, state: &State) {
    let s = &state.settings;
    ui.set_auto_check(s.auto);
    ui.set_active_secs(s.active as i32);
    ui.set_reserve_secs(s.reserve as i32);
    ui.set_timeout_secs(s.timeout as i32);
    ui.set_cooldown_secs(s.cooldown as i32);
    ui.set_error_limit(s.errors as i32);
    ui.set_success_limit(s.successes as i32);
    ui.set_rules(ModelRc::new(VecModel::from(
        state
            .rules
            .iter()
            .map(|r| RuleRow {
                id: txt(&r.id),
                kind: txt(&r.kind),
                value: txt(&r.value),
                group: txt(&r.group),
            })
            .collect::<Vec<_>>(),
    )));
}
fn save_state(ui: &AppWindow, r: &mut Runtime, candidate: State) {
    match r
        .vault
        .as_ref()
        .ok_or(smartroute_native::Error::Access)
        .and_then(|v| v.save(&candidate))
    {
        Ok(()) => {
            invalidate_changed_results(&mut r.results, &r.state, &candidate);
            r.state = candidate;
            render(ui, &r.state, &r.results);
            render_settings(ui, &r.state);
            ui.set_status(txt("Настройки сохранены"));
        }
        Err(e) => ui.set_status(error(e)),
    }
}
fn app_choices() -> Vec<(String, String)> {
    let mut choices = vec![
        ("inherit".into(), "По общим правилам".into()),
        ("DIRECT".into(), "DIRECT (без VPN)".into()),
    ];
    choices.extend(
        state::presets()
            .into_iter()
            .map(|p| (p.0.clone(), p.1.clone())),
    );
    choices
}
fn render_apps(ui: &AppWindow, r: &Runtime) {
    let choices = app_choices();
    let mut rows = r.inventory.clone();
    for id in r.state.app_routes.keys() {
        if !rows.iter().any(|a| &a.id == id) {
            rows.push(smartroute_native::apps::App {
                id: id.clone(),
                name: "Ранее настроенное приложение".into(),
                path: None,
                source: "saved".into(),
                reason: Some("missing_executable".into()),
            });
        }
    }
    let app_rows = rows
        .iter()
        .map(|a| {
            let chosen = r
                .state
                .app_routes
                .get(&a.id)
                .and_then(|v| v.get("choice"))
                .and_then(|v| v.as_str())
                .unwrap_or("inherit");
            let is_new = r
                .state
                .apps_inventory
                .as_ref()
                .is_some_and(|k| k.new_ids.contains(&a.id));
            AppRow {
                id: txt(&a.id),
                name: txt(&a.name),
                state: txt(if is_new {
                    "Новое приложение"
                } else if a.path.is_none() {
                    "Путь не подтверждён"
                } else {
                    "Путь подтверждён"
                }),
                options: ModelRc::new(VecModel::from(
                    choices.iter().map(|(_, v)| txt(v)).collect::<Vec<_>>(),
                )),
                selected_index: choices.iter().position(|(id, _)| id == chosen).unwrap_or(0) as i32,
                available: a.path.is_some(),
            }
        })
        .collect::<Vec<_>>();
    sync_rows(
        ui.get_apps(),
        app_rows,
        |r| r.id.clone(),
        |m| ui.set_apps(m),
    );
}
fn save_app(ui: &AppWindow, r: &mut Runtime, id: &str, choice: &str, confirm: bool) {
    let app = r
        .inventory
        .iter()
        .find(|a| a.id == id)
        .cloned()
        .or_else(|| {
            if choice == "inherit" && r.state.app_routes.contains_key(id) {
                Some(smartroute_native::apps::App {
                    id: id.into(),
                    name: String::new(),
                    path: None,
                    source: "saved".into(),
                    reason: None,
                })
            } else {
                None
            }
        });
    let Some(app) = app else { return };
    let mut candidate = r.state.clone();
    match smartroute_native::apps::assign(&mut candidate, &app, choice, confirm).and_then(|_| {
        r.vault
            .as_ref()
            .ok_or(smartroute_native::Error::Access)?
            .save(&candidate)
    }) {
        Ok(()) => {
            r.state = candidate;
            ui.set_status(txt(if ui.get_running() {
                "Правило приложения сохранено в черновике; текущая сессия не изменена"
            } else {
                "Правило приложения сохранено"
            }));
        }
        Err(e) => ui.set_status(error(e)),
    }
    render_apps(ui, r);
}
fn app(
    runtime: Runtime,
    initial_status: &str,
    smoke: bool,
    connection: Option<ipc::ChildConnection>,
) -> Result<(), Box<dyn std::error::Error>> {
    let ui = AppWindow::new()?;
    let runtime = Rc::new(RefCell::new(runtime));
    if let Some(c) = connection.as_ref() {
        ui.set_running(c.hello.running);
        ui.set_busy(c.hello.busy);
        ui.set_tun_active(c.hello.tun);
        ui.set_tun_pending(c.hello.pending);
        ui.set_admin(c.hello.admin);
    }
    ui.set_status(txt(initial_status));
    ui.set_version_label(txt(ipc::VERSION.to_string()));
    ui.set_ready(runtime.borrow().vault.is_some());
    {
        let r = runtime.borrow();
        render(&ui, &r.state, &r.results);
    }
    {
        let r = runtime.borrow();
        let pref = r.state.native_tun.unwrap_or_default();
        ui.set_quad9(pref.quad9);
        ui.set_hybrid(pref.hybrid);
        ui.set_auto_recover(pref.auto_recover);
        render_settings(&ui, &r.state);
    }
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_save_tun_options(move || {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            candidate.native_tun = Some(state::TunPreferences {
                quad9: ui.get_quad9(),
                hybrid: ui.get_hybrid(),
                auto_recover: ui.get_auto_recover(),
            });
            save_state(&ui, &mut r, candidate);
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_save_settings(move || {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            let a = &mut candidate.settings;
            a.auto = ui.get_auto_check();
            a.active = ui.get_active_secs() as u32;
            a.reserve = ui.get_reserve_secs() as u32;
            a.timeout = ui.get_timeout_secs() as u32;
            a.cooldown = ui.get_cooldown_secs() as u32;
            a.errors = ui.get_error_limit() as usize;
            a.successes = ui.get_success_limit() as usize;
            save_state(&ui, &mut r, candidate);
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_edit_group(move |id, index, region, direct, paused| {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            let Some(mode) = usize::try_from(index)
                .ok()
                .and_then(|i| modes().get(i))
                .copied()
            else {
                return;
            };
            if let Some(g) = candidate.groups.get_mut(id.as_str()) {
                g.mode = mode;
                g.region = region.to_string();
                g.paused = paused;
                g.allow_direct = direct;
                if mode == Mode::Fixed {
                    g.pin = g.selected.clone()
                } else {
                    g.pin.clear()
                }
                let allowed = smartroute_native::policy::allowed(g, &r.state.all_nodes(), &id);
                if !allowed.contains(&g.selected) {
                    g.selected = "REJECT".into();
                    if mode == Mode::Fixed {
                        g.pin = "REJECT".into();
                    }
                }
                save_state(&ui, &mut r, candidate);
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_add_rule(move |kind, value, group, confirm| {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            if group == "DIRECT" && !confirm {
                ui.set_status(txt("Подтверди прямое подключение явно"));
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            match candidate.add_rule(&kind, &value, &group, 100) {
                Ok(()) => save_state(&ui, &mut r, candidate),
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_remove_rule(move |id| {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            match candidate.remove_rule(&id) {
                Ok(()) => save_state(&ui, &mut r, candidate),
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let weak = ui.as_weak();
    let r = runtime.clone();
    ui.on_auto_refresh(move |id, on| {
        if let Some(ui) = weak.upgrade() {
            if ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            if let Some(s) = candidate
                .subs
                .iter_mut()
                .find(|s| s.id == id.as_str() && !s.url.is_empty())
            {
                s.auto = on;
                save_state(&ui, &mut r, candidate);
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_preview_import(move |links| {
        if let Some(ui) = weak.upgrade() {
            let mut r = r.borrow_mut();
            r.preview = None;
            r.remote = None;
            ui.set_import_ready(false);
            ui.set_import_partial(false);
            ui.set_accept_partial(false);
            match subscription::parse(&links) {
                Ok(v) => {
                    ui.set_status(txt(format!(
                        "Принято: {}; отклонено: {}; дубликаты: {}",
                        v.report.accepted, v.report.rejected, v.report.duplicates
                    )));
                    ui.set_import_partial(v.report.rejected > 0);
                    if v.report.accepted > 0 {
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
                    candidate.add_remote_reviewed(&name, remote, now, ui.get_accept_partial())?;
                } else {
                    let parsed = subscription::parse(&links)?;
                    candidate.add_subscription_reviewed(
                        &name,
                        parsed,
                        now,
                        ui.get_accept_partial(),
                    )?;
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
    let weak = ui.as_weak();
    let elevation_client = runtime.borrow().vault.clone();
    ui.on_elevate(move || {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            match elevation_client
                .as_ref()
                .ok_or(smartroute_native::Error::Access)
                .and_then(|v| v.send(ipc::Request::Elevation(false)))
            {
                Ok(()) => {
                    ui.set_busy(true);
                }
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let retired = Rc::new(std::cell::Cell::new(false));
    let timer = slint::Timer::default();
    let close_client = runtime.borrow().vault.clone();
    if let Some(connection) = connection {
        connection.ready()?;
        ui.show()?;
        connection.shown()?;
        let tx = connection.commands;
        let rx = connection.events;
        let retired_event = retired.clone();
        let weak = ui.as_weak();
        let c = connection.client.clone();
        ui.on_check_update(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_update_busy(true);
                ui.set_update_offer(txt(""));
                if c.send(ipc::Request::CheckUpdate).is_err() {
                    ui.set_update_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let c = connection.client.clone();
        ui.on_apply_update(move |version, source| {
            if let Some(ui) = weak.upgrade() {
                use smartroute_native::update::{Mirror, Preference, Source, Version};
                if let Ok(v) = Version::parse(&version) {
                    let pref = Preference {
                        source: match source {
                            1 => Source::Auto,
                            2 => Source::Mirror,
                            _ => Source::Official,
                        },
                        mirror: Mirror::GhProxyCom,
                    };
                    ui.set_update_busy(true);
                    if c.send(ipc::Request::ApplyUpdate(v, pref)).is_err() {
                        ui.set_update_busy(false);
                    }
                }
            }
        });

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
                {
                    let mut r = r.borrow_mut();
                    let mut candidate = r.state.clone();
                    candidate.native_tun = Some(state::TunPreferences {
                        quad9: ui.get_quad9(),
                        hybrid: ui.get_hybrid(),
                        auto_recover: ui.get_auto_recover(),
                    });
                    if r.vault.as_ref().is_none_or(|v| v.save(&candidate).is_err()) {
                        ui.set_status(txt("Не удалось сохранить параметры TUN"));
                        return;
                    }
                    r.state = candidate;
                }
                if !ui.get_admin() {
                    if ui.get_running() {
                        ui.set_status(txt("Сначала останови изолированное ядро"));
                        return;
                    }
                    match r
                        .borrow()
                        .vault
                        .as_ref()
                        .ok_or(smartroute_native::Error::Access)
                        .and_then(|v| v.send(ipc::Request::Elevation(true)))
                    {
                        Ok(()) => {
                            ui.set_busy(true);
                            ui.set_status(txt("Запрашиваются права администратора"));
                        }
                        Err(e) => ui.set_status(error(e)),
                    }
                    return;
                }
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
                    let n = &group.selected;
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
        ui.on_probe_node(move |id| {
            if let Some(ui) = weak.upgrade() {
                if !ui.get_running() || ui.get_busy() {
                    return;
                }
                ui.set_busy(true);
                let timeout = r.borrow().state.settings.timeout;
                if t.send(Command::ProbeNode(id.to_string(), timeout)).is_err() {
                    ui.set_busy(false);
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
                    r.results.remove(g.as_str());
                    update_probe(&ui, &g, "Не проверен");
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
        let t = tx.clone();
        ui.on_scan_apps(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_status(txt("Сканирование приложений…"));
                let _ = t.send(Command::ScanApps);
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        ui.on_choose_app(move |id, index| {
            if let Some(ui) = weak.upgrade() {
                if ui.get_busy() || ui.get_tun_pending() {
                    return;
                }
                let mut r = r.borrow_mut();
                let choices = app_choices();
                if let Some((choice, _)) = usize::try_from(index).ok().and_then(|i| choices.get(i))
                {
                    if choice == "DIRECT" {
                        r.pending_direct = Some(id.to_string());
                        ui.set_app_confirm(true);
                        ui.set_status(txt(
                            "DIRECT отправит трафик приложения без VPN. Подтверди явно.",
                        ));
                        render_apps(&ui, &r);
                    } else {
                        r.pending_direct = None;
                        ui.set_app_confirm(false);
                        save_app(&ui, &mut r, &id, choice, false);
                    }
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        ui.on_confirm_app(move |accept| {
            if let Some(ui) = weak.upgrade() {
                let mut r = r.borrow_mut();
                let id = r.pending_direct.take();
                ui.set_app_confirm(false);
                if accept && !ui.get_busy() && !ui.get_tun_pending() {
                    if let Some(id) = id {
                        save_app(&ui, &mut r, &id, "DIRECT", true);
                    }
                } else {
                    render_apps(&ui, &r);
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_history(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let _ = t.send(Command::History);
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_export_diagnostics(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let _ = t.send(Command::ExportDiagnostics);
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_import_history(move |path| {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let _ = t.send(Command::ImportHistory(path.to_string()));
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_recover(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let _ = t.send(Command::Recover);
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        let r = runtime.clone();
        ui.on_check_all(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                if t.send(Command::CheckAll(r.borrow().state.clone())).is_err() {
                    ui.set_busy(false);
                    ui.set_status(txt("Владелец сессии недоступен"));
                }
            }
        });
        let _ = tx.send(Command::ScanApps);
        let _ = tx.send(Command::CheckCores);
        let weak = ui.as_weak();
        let r = runtime.clone();
        let rx = std::cell::RefCell::new(rx);
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(100),
            move || {
                if let Some(ui) = weak.upgrade() {
                    while let Ok(event) = rx.borrow_mut().try_recv() {
                        if !matches!(
                            &event,
                            Event::Inventory(_)
                                | Event::AutoSelected(..)
                                | Event::BackgroundProbe(..)
                                | Event::UpdateStatus(_)
                                | Event::UpdateOffer(..)
                                | Event::StateReplaced(..)
                                | Event::CoreAvailability(..)
                                | Event::ScanStarted
                        ) {
                            ui.set_busy(false);
                        }
                        match event {
                            Event::ScanStarted => ui.set_apps_note(txt("Сканирование…")),
                            Event::CoreAvailability(m, x) => {
                                ui.set_mihomo_installed(m);
                                ui.set_xray_installed(x);
                                ui.set_core_checked(true);
                            }
                            Event::StateReplaced(state, rev, status) => {
                                let mut r = r.borrow_mut();
                                let Runtime { results, state: old_state, .. } = &mut *r;
                                invalidate_changed_results(results, old_state, &state);
                                r.state = state;
                                if let Some(c) = r.vault.as_ref() {
                                    c.adopt(rev);
                                }
                                render(&ui, &r.state, &r.results);
                                render_apps(&ui, &r);
                                if !status.is_empty() {
                                    ui.set_status(txt(status));
                                }
                            }
                            Event::Freeze(n) => {
                                ui.set_ready(false);
                                ui.set_busy(true);
                                if let Some(c) = r.borrow().vault.as_ref() {
                                    let _ = c.send(ipc::Request::Quiesced(n));
                                }
                            }
                            Event::Resume => {
                                ui.set_ready(true);
                                ui.set_busy(false);
                            }
                            Event::Retire => {
                                retired_event.set(true);
                                let _ = slint::quit_event_loop();
                            }
                            Event::OwnerGone => {
                                retired_event.set(true);
                                ui.set_status(txt("Владелец сессии завершился"));
                                let _ = slint::quit_event_loop();
                            }
                            Event::UpdateOffer(version, notes) => {
                                ui.set_update_busy(false);
                                ui.set_update_offer(txt(version));
                                ui.set_update_notes(txt(notes));
                                ui.set_update_status(txt("Новая версия доступна"));
                            }
                            Event::UpdateStatus(s) => {
                                ui.set_update_busy(false);
                                ui.set_update_status(txt(s));
                            }
                            Event::Done(s) => ui.set_status(txt(s)),
                            Event::Inventory(scan) => {
                                let mut r = r.borrow_mut();
                                let mut candidate = r.state.clone();
                                let merged = candidate
                                    .apps_inventory
                                    .clone()
                                    .unwrap_or_default()
                                    .merge(&scan);
                                if candidate.apps_inventory.as_ref() != Some(&merged)
                                    && scan.supported
                                {
                                    candidate.apps_inventory = Some(merged);
                                    if r.vault.as_ref().is_some_and(|v| v.save(&candidate).is_ok())
                                    {
                                        r.state = candidate;
                                    }
                                }
                                let changed = r.inventory != scan.apps;
                                r.inventory = scan.apps;
                                ui.set_apps_note(txt(if !scan.supported {
                                    "Инвентаризация доступна на Windows"
                                } else if !scan.complete {
                                    "Часть реестра недоступна"
                                } else {
                                    "Сканирование завершено"
                                }));
                                if changed || ui.get_apps().row_count() == 0 {
                                    render_apps(&ui, &r);
                                }
                            }
                            Event::History(rows) => {
                                ui.set_entries(ModelRc::new(VecModel::from(
                                    rows.iter()
                                        .map(|v| EventRow {
                                            timestamp: txt(&v.timestamp),
                                            action: txt(&v.action),
                                            outcome: txt(&v.outcome),
                                        })
                                        .collect::<Vec<_>>(),
                                )));
                                ui.set_status(txt("Журнал загружен"));
                            }
                            Event::Diagnostic(path) => {
                                ui.set_report_path(txt(&path));
                                ui.set_status(txt("Диагностический отчёт сохранён"));
                            }
                            Event::AutoSelected(g, _n, reason) => {
                                r.borrow_mut().results.remove(&g);
                                update_probe(&ui, &g, "Не проверен");
                                ui.set_status(txt(format!(
                                    "Автоматически переключён {g}: {reason}"
                                )));
                            }
                            Event::BackgroundProbe(g, s) => {
                                let mut r = r.borrow_mut();
                                update_probe(&ui, &g, &s);
                                r.results.insert(g, s);
                            }
                            Event::Fetched(remote, id) => {
                                let mut r = r.borrow_mut();
                                if let Some(id) = id {
                                    let mut candidate = r.state.clone();
                                    let now = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .map(|d| d.as_secs_f64())
                                        .unwrap_or(0.);
                                    match candidate.refresh_remote(&id, remote, now).and_then(
                                        |_| {
                                            r.vault
                                                .as_ref()
                                                .ok_or(smartroute_native::Error::Access)?
                                                .save(&candidate)
                                        },
                                    ) {
                                        Ok(()) => {
                                            r.state = candidate;
                                            render(&ui, &r.state, &r.results);
                                            ui.set_status(txt("Подписка обновлена"));
                                        }
                                        Err(e) => ui.set_status(error(e)),
                                    }
                                } else {
                                    let report = &remote.import.report;
                                    ui.set_status(txt(format!(
                                        "Принято: {}; отклонено: {}; дубликаты: {}",
                                        report.accepted, report.rejected, report.duplicates
                                    )));
                                    ui.set_import_partial(report.rejected > 0);
                                    ui.set_accept_partial(false);
                                    ui.set_import_ready(
                                        report.accepted > 0
                                            && ui.get_links().as_str().trim() == remote.url,
                                    );
                                    r.preview = None;
                                    r.remote = Some(remote);
                                }
                            }
                            Event::Running(running, s) => {
                                ui.set_running(running);
                                clear_session_results(&ui, &mut r.borrow_mut());
                                ui.set_status(txt(s));
                            }
                            Event::Stopped => {
                                ui.set_running(false);
                                ui.set_tun_active(false);
                                clear_session_results(&ui, &mut r.borrow_mut());
                                ui.set_status(txt("Собственные ядра остановлены"));
                            }
                            Event::TunPrepared(s) => {
                                ui.set_running(false);
                                ui.set_tun_pending(true);
                                ui.set_readiness(txt(s));
                                ui.set_status(txt("Требуется подтверждение маршрутов"));
                            }
                            Event::TunCancelled => {
                                ui.set_tun_pending(false);
                                ui.set_status(txt("Запуск TUN отменён"));
                            }
                            Event::TunRunning(s, _routes) => {
                                ui.set_running(true);
                                ui.set_tun_active(true);
                                ui.set_tun_pending(false);
                                clear_session_results(&ui, &mut r.borrow_mut());
                                ui.set_status(txt(s));
                            }
                            Event::TunStopped(s) => {
                                ui.set_running(false);
                                ui.set_tun_active(false);
                                ui.set_tun_pending(false);
                                clear_session_results(&ui, &mut r.borrow_mut());
                                ui.set_status(txt(s));
                            }
                            Event::Readiness(s) => {
                                ui.set_readiness(txt(s));
                                ui.set_status(txt("Проверка Windows выполнена"));
                            }
                            Event::Failed(e) => {
                                // Restore the selection displayed in case a hot switch was rejected.
                                let r = r.borrow();
                                render(&ui, &r.state, &r.results);
                                ui.set_status(error(e));
                            }
                            Event::NodeProbe(id, result) => {
                                let model = ui.get_nodes();
                                for i in 0..model.row_count() {
                                    if let Some(mut row) = model.row_data(i) {
                                        if row.id.as_str() == id {
                                            row.state = txt(&result);
                                            model.set_row_data(i, row);
                                            break;
                                        }
                                    }
                                }
                            }
                            Event::Probe(g, s) => {
                                let mut r = r.borrow_mut();
                                update_probe(&ui, &g, &s);
                                r.results.insert(g, s);
                            }
                            Event::Selected(g, _n) => {
                                let mut r = r.borrow_mut();
                                r.results.remove(&g);
                                ui.set_status(txt("Маршрут переключён ядром"));
                                update_probe(&ui, &g, "Не проверен")
                            }
                        }
                    }
                }
            },
        );
    }
    let smoke_timer = slint::Timer::default();
    if smoke {
        // Offline UI-only fixtures: render all pages at the reported narrow
        // width, then exercise the wider, two-column service test layout.
        ui.window().set_size(slint::LogicalSize::new(740.0, 650.0));
        ui.set_ready(true);
        ui.set_running(true);
        ui.set_tun_active(true);
        ui.set_readiness(txt("Проверка Windows: активные маршруты и DNS. Предупреждение: очень длинное имя виртуального интерфейса для проверки переноса строки. Необходимо показать весь текст, без горизонтального прокручивания.\nОбнаружены локальные адаптеры."));
        ui.set_nodes(ModelRc::new(VecModel::from(vec![NodeRow {
            id: txt("smoke-node"),
            name: txt("Тестовый сервер · длинное название для проверки узкого окна · IPv4-only"),
            protocol: txt("vless"),
            backend: txt("Xray"),
            state: txt("Ответ соответствует ожидаемому · HTTP 204 · 142 мс"),
            excluded: false,
        }])));
        let group_model = ui.get_groups();
        for i in 0..group_model.row_count() {
            if let Some(mut row) = group_model.row_data(i) {
                row.route = txt("Синтетический тестовый маршрут · очень длинное название");
                row.options = ModelRc::new(VecModel::from(vec![row.route.clone(), txt("DIRECT")]));
                row.selected_index = 0;
                let label = match i % 4 {
                    0 => "Ответ соответствует ожидаемому · HTTP 200 · 142 мс",
                    1 => "Требуется авторизация · HTTP 401 · 101 мс",
                    2 => "Доступ ограничен · HTTP 403 · 93 мс",
                    _ => "Региональное ограничение · HTTP 403 · 88 мс",
                };
                row.result = txt(label);
                row.result_kind = probe_kind(label);
                group_model.set_row_data(i, row);
            }
        }
        let weak = ui.as_weak();
        let step = std::cell::Cell::new(0);
        smoke_timer.start(slint::TimerMode::Repeated, Duration::from_millis(90), move || {
            if let Some(ui) = weak.upgrade() {
                let i = step.get();
                step.set(i+1);
                match i {
                    0..=8 => ui.set_page(i),
                    9 => {
                        ui.window().set_size(slint::LogicalSize::new(1120.0, 760.0));
                        ui.set_page(8);
                    }
                    _ => { let _ = slint::quit_event_loop(); }
                }
            }
        });
    }
    ui.run()?;
    if !retired.get() {
        if let Some(c) = close_client {
            let _ = c.send(ipc::Request::Close);
        }
    }
    Ok(())
}
fn runtime(state: State, vault: Option<ipc::Client>) -> Runtime {
    Runtime {
        state,
        vault,
        preview: None,
        results: Default::default(),
        remote: None,
        inventory: vec![],
        pending_direct: None,
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args == ["--ui-smoke"] {
        return app(runtime(State::initial(), None), "Проверка окна", true, None);
    }
    let exe = std::env::current_exe()?;
    if args == ["--owner-smoke"] {
        return owner::smoke(&exe, false).map_err(Into::into);
    }
    if args == ["--owner-tun-smoke"] {
        return owner::smoke(&exe, true).map_err(Into::into);
    }
    if args == ["--owned-peer-test"] {
        let c = ipc::ChildConnection::connect()?;
        c.ready()?;
        c.shown()?;
        loop {
            match c.events.recv_timeout(Duration::from_secs(30)) {
                Ok(Event::Retire | Event::OwnerGone) | Err(_) => return Ok(()),
                Ok(Event::Freeze(n)) => {
                    c.client.send(ipc::Request::Quiesced(n))?;
                }
                _ => (),
            }
        }
    }
    if args == ["--owned-ui"] {
        let connection = ipc::ChildConnection::connect()?;
        return app(
            runtime(
                connection.hello.state.clone(),
                Some(connection.client.clone()),
            ),
            &connection.hello.status.clone(),
            false,
            Some(connection),
        );
    }
    let data = exe
        .parent()
        .ok_or("Missing application directory")?
        .join("data");
    let auto_connect =
        args.len() == 3 && args[0] == "--elevated-user" && args[2] == "--connect-tun";
    let restart = (args.len() == 2 && args[0] == "--elevated-user") || auto_connect;
    if !args.is_empty() && !restart {
        return Err("Unsupported invocation".into());
    }
    if restart
        && args[1]
            .to_str()
            .is_none_or(|sid| smartroute_native::elevation::verify_elevated_user(sid).is_err())
    {
        return app(
            runtime(State::initial(), None),
            "Повышение прав отклонено: должна быть та же учётная запись Windows",
            false,
            None,
        );
    }
    let mut opened = Vault::open(&data);
    if restart {
        let start = std::time::Instant::now();
        while matches!(opened, Err(smartroute_native::Error::Conflict))
            && start.elapsed() < Duration::from_secs(8)
        {
            std::thread::sleep(Duration::from_millis(150));
            opened = Vault::open(&data);
        }
    }
    match opened {
        Ok(v) => match v.load() {
            Ok(state) => owner::run(
                exe,
                data,
                v,
                state,
                if auto_connect {
                    "Проверка TUN после повышения прав".into()
                } else {
                    "Локальные данные загружены".into()
                },
                auto_connect,
            )
            .map_err(Into::into),
            Err(e) => app(runtime(State::initial(), None), &error(e), false, None),
        },
        Err(e) => app(runtime(State::initial(), None), &error(e), false, None),
    }
}

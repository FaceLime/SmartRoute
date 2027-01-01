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
struct Runtime {
    state: State,
    vault: Option<Vault>,
    preview: Option<String>,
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
        Conflict => "Данные заняты или это папка прежней Python-версии",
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
fn render(ui: &AppWindow, state: &State) {
    let s = state.summary();
    ui.set_subscriptions(s.subscriptions as i32);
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
                GroupRow {
                    name: txt(&p.1),
                    mode: txt(mode(g.mode)),
                    route: txt(route),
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
    render(&ui, &runtime.borrow().state);
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_preview_import(move |links| {
        if let Some(ui) = weak.upgrade() {
            let mut r = r.borrow_mut();
            r.preview = None;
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
            if r.preview.as_deref() != Some(links.as_str()) {
                ui.set_import_ready(false);
                ui.set_status(txt("Текст изменился. Проверь подписку снова."));
                return;
            }
            let mut candidate = r.state.clone();
            let result = (|| {
                let parsed = subscription::parse(&links)?;
                candidate.add_subscription(
                    &name,
                    parsed,
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_err(|_| smartroute_native::Error::Invalid)?
                        .as_secs_f64(),
                )?;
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
                    render(&ui, &r.state)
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
                    render(&ui, &r.state)
                }
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    if smoke {
        slint::Timer::single_shot(Duration::from_millis(250), || {
            let _ = slint::quit_event_loop();
        });
    }
    ui.run()?;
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
            vault,
            preview: None,
        },
        &status,
        false,
    )
}

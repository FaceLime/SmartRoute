#![cfg_attr(all(target_os = "windows", not(debug_assertions), not(feature = "console-bench")), windows_subsystem = "windows")]

mod model;
use model::{DemoModel, Outcome, FIXTURES};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::{cell::RefCell, io::Write, rc::Rc, time::{Duration, Instant}};
slint::include_modules!();
const STEP_DELAY: Duration = Duration::from_millis(115);

fn text(s: impl AsRef<str>) -> SharedString { s.as_ref().into() }
fn color(hex: &str) -> slint::Color {
    let n = u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap_or(0x9baec3);
    slint::Color::from_rgb_u8((n >> 16) as u8, (n >> 8) as u8, n as u8)
}
fn service_row(m: &DemoModel, i: usize) -> ServiceData {
    let f = &FIXTURES[i];
    ServiceData {
        name: text(f.name), symbol: text(f.icon), route: text(f.route), tint: color(f.color),
        status: text(m.outcomes[i].label()), level: m.outcomes[i].level(),
        http: text(m.http_text(i)), sample_time: text(m.sample_text(i)),
    }
}
fn service_model(m: &DemoModel) -> Rc<VecModel<ServiceData>> {
    Rc::new(VecModel::from((0..FIXTURES.len()).map(|i|service_row(m,i)).collect::<Vec<_>>()))
}
// Keep the model identity and notify only the rows whose visible results change.
// Recreating the complete model on every 115ms tick can rebuild the grid while
// a wheel/trackpad gesture is in progress. This also keeps focus and scroll state.
fn sync_rows(rows: &VecModel<ServiceData>, m: &DemoModel) -> usize {
    let mut changed = 0;
    for i in 0..FIXTURES.len() {
        let next = service_row(m, i);
        let same = rows.row_data(i).is_some_and(|old| {
            old.status == next.status && old.level == next.level &&
            old.http == next.http && old.sample_time == next.sample_time
        });
        if !same { rows.set_row_data(i, next); changed += 1; }
    }
    changed
}
fn present(ui: &AppWindow, m: &DemoModel, rows: &VecModel<ServiceData>) {
    ui.set_demo_connected(m.connected);
    ui.set_test_running(m.running);
    ui.set_tested(m.tested() as i32);
    ui.set_eligible(m.eligible() as i32);
    ui.set_expected(m.count(Outcome::Expected) as i32);
    ui.set_regional(m.count(Outcome::Regional) as i32);
    ui.set_limited(m.count(Outcome::Restricted) as i32);
    ui.set_legal(m.count(Outcome::Legal) as i32);
    ui.set_failures((m.count(Outcome::HttpError) + m.count(Outcome::Transport)) as i32);
    ui.set_elapsed(text(m.elapsed_ms.map(|v| format!("{v} мс · локальная симуляция с паузами")).unwrap_or_else(|| if m.running { "Симуляция выполняется…".into() } else { "Симуляция ещё не выполнена".into() })));
    sync_rows(rows, m);
}

fn self_test() -> Result<(), &'static str> {
    let mut m = DemoModel::default();
    m.toggle(); if !m.start() { return Err("start failed"); }
    let started = Instant::now(); while m.step() {}
    if m.tested() != 11 || m.count(Outcome::Regional) != 1 || m.count(Outcome::Blocked) != 1 { return Err("fixture mismatch"); }
    println!("SMARTROUTE_MODEL_OK services={} synthetic_results={} elapsed_us={} network_actions=0", FIXTURES.len(), m.tested(), started.elapsed().as_micros());
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--self-test"] { return self_test().map_err(|e| e.into()); }
    let benchmark = match args.as_slice() {
        [] => None,
        [a] if a == "--benchmark" => Some(15),
        [a,b] if a == "--benchmark-seconds" => Some(b.parse::<u64>()?.clamp(2, 120)),
        _ => return Err("usage: smartroute-slint-prototype [--self-test | --benchmark | --benchmark-seconds N]".into()),
    };
    let startup = Instant::now();
    let ui = AppWindow::new()?;
    let model = Rc::new(RefCell::new(DemoModel::default()));
    let timer = Rc::new(Timer::default());
    let rows = service_model(&model.borrow());
    ui.set_services(ModelRc::from(rows.clone()));
    present(&ui, &model.borrow(), &rows);
    let weak = ui.as_weak();
    let m = model.clone();
    let view_rows = rows.clone();
    ui.on_toggle_demo(move || { m.borrow_mut().toggle(); if let Some(ui)=weak.upgrade() { present(&ui,&m.borrow(),&view_rows); } });
    let weak = ui.as_weak();
    let m = model.clone();
    let t = timer.clone();
    let view_rows = rows;
    ui.on_run_test(move || {
        if !m.borrow_mut().start() { return; }
        if let Some(ui) = weak.upgrade() { present(&ui, &m.borrow(), &view_rows); }
        let weak = weak.clone(); let m = m.clone(); let view_rows = view_rows.clone(); let stop = Rc::downgrade(&t); let started=Instant::now();
        t.start(TimerMode::Repeated, STEP_DELAY, move || {
            let running = m.borrow_mut().step();
            if !running { m.borrow_mut().elapsed_ms = Some(started.elapsed().as_millis()); if let Some(t)=stop.upgrade(){t.stop();} }
            if let Some(ui)=weak.upgrade() { present(&ui,&m.borrow(),&view_rows); }
            else if let Some(t)=stop.upgrade(){t.stop();}
        });
    });
    ui.show()?;
    if let Some(seconds) = benchmark {
        // First event-loop turn after show; not a claim that the OS rendered a frame.
        Timer::single_shot(Duration::from_millis(60), move || {
            println!("SMARTROUTE_UI_READY elapsed_ms={} mode=offline_demo", startup.elapsed().as_millis());
            let _=std::io::stdout().flush();
            Timer::single_shot(Duration::from_secs(seconds), || { let _=slint::quit_event_loop(); });
        });
    }
    slint::run_event_loop()?;
    ui.hide()?;
    Ok(())
}


#[cfg(test)]
mod presentation_tests {
    use super::*;
    #[test]
    fn sidebar_selection_is_exclusive_and_not_a_toggle() {
        let ui = include_str!("../ui/main.slint");
        assert!(!ui.contains("checkable: true; checked: root.active-page"));
        for page in 0..3 {
            let binding = format!("primary: root.active-page == {page};");
            let selection = format!("clicked => {{ root.active-page = {page}; }}");
            assert_eq!(ui.matches(&binding).count(), 1);
            assert!(ui.contains(&selection));
        }
    }
    #[test]
    fn result_updates_keep_one_model_and_only_dirty_rows() {
        let mut m = DemoModel::default();
        let rows = service_model(&m);
        assert_eq!(rows.row_count(), FIXTURES.len());
        assert_eq!(sync_rows(&rows, &m), 0);
        m.toggle(); assert!(m.start()); assert_eq!(sync_rows(&rows, &m), 0);
        assert!(m.step()); assert_eq!(sync_rows(&rows, &m), 1);
        assert_eq!(rows.row_data(0).unwrap().status, text(Outcome::Expected.label()));
        assert_eq!(sync_rows(&rows, &m), 0);
        while m.step() { assert_eq!(sync_rows(&rows, &m), 1); }
        assert_eq!(sync_rows(&rows, &m), 1);
        assert!(m.start()); assert_eq!(sync_rows(&rows, &m), m.eligible());
        assert_eq!(rows.row_count(), FIXTURES.len());
        assert_eq!(rows.row_data(FIXTURES.len()-1).unwrap().status, text(Outcome::Blocked.label()));
    }
}

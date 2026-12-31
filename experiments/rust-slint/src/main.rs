mod model;
use model::{DemoModel, Outcome, FIXTURES};
use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::{cell::RefCell, io::Write, rc::Rc, time::{Duration, Instant}};
slint::include_modules!();
const STEP_DELAY: Duration = Duration::from_millis(115);

fn text(s: impl AsRef<str>) -> SharedString { s.as_ref().into() }
fn color(hex: &str) -> slint::Color {
    let n = u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap_or(0x9baec3);
    slint::Color::from_rgb_u8((n >> 16) as u8, (n >> 8) as u8, n as u8)
}
fn present(ui: &AppWindow, m: &DemoModel) {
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
    let entries: Vec<ServiceData> = FIXTURES.iter().enumerate().map(|(i,f)| ServiceData {
        name: text(f.name), symbol: text(f.icon), route: text(f.route), tint: color(f.color),
        status: text(m.outcomes[i].label()), level: m.outcomes[i].level(), http: text(m.http_text(i)), sample_time: text(m.sample_text(i)),
    }).collect();
    ui.set_services(ModelRc::new(VecModel::from(entries)));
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
    present(&ui, &model.borrow());
    let weak = ui.as_weak();
    let m = model.clone();
    ui.on_toggle_demo(move || { m.borrow_mut().toggle(); if let Some(ui)=weak.upgrade() { present(&ui,&m.borrow()); } });
    let weak = ui.as_weak();
    let m = model.clone();
    let t = timer.clone();
    ui.on_run_test(move || {
        if !m.borrow_mut().start() { return; }
        if let Some(ui) = weak.upgrade() { present(&ui, &m.borrow()); }
        let weak = weak.clone(); let m = m.clone(); let stop = Rc::downgrade(&t); let started=Instant::now();
        t.start(TimerMode::Repeated, STEP_DELAY, move || {
            let running = m.borrow_mut().step();
            if !running { m.borrow_mut().elapsed_ms = Some(started.elapsed().as_millis()); if let Some(t)=stop.upgrade(){t.stop();} }
            if let Some(ui)=weak.upgrade() { present(&ui,&m.borrow()); }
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

//! Pure local fixture model. No network, subprocess, filesystem or system APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Untested,
    Expected,
    Regional,
    Restricted,
    Legal,
    HttpError,
    Transport,
    Blocked,
}
impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Untested => "Не проверено",
            Self::Expected => "Ожидаемый HTTP-ответ",
            Self::Regional => "Региональное ограничение",
            Self::Restricted => "HTTP-ограничение",
            Self::Legal => "Правовое ограничение",
            Self::HttpError => "HTTP-ошибка сервиса",
            Self::Transport => "Нет ответа HTTPS",
            Self::Blocked => "Заблокировано политикой",
        }
    }
    pub fn level(self) -> i32 {
        match self {
            Self::Expected => 1,
            Self::Regional | Self::Restricted | Self::Legal | Self::HttpError => 2,
            Self::Transport => 3,
            Self::Untested | Self::Blocked => 0,
        }
    }
    pub fn received_response(self) -> bool {
        matches!(self, Self::Expected | Self::Regional | Self::Restricted | Self::Legal | Self::HttpError)
    }
}
#[derive(Debug, Clone, Copy)]
pub struct Fixture {
    pub name: &'static str,
    pub icon: &'static str,
    pub route: &'static str,
    pub color: &'static str,
    pub outcome: Outcome,
    pub http: Option<u16>,
    pub sample_ms: Option<u32>,
}
pub const FIXTURES: [Fixture; 12] = [
    Fixture { name: "OpenCode", icon: "<>" , route: "Demo VPN · 01", color: "#60bce3", outcome: Outcome::Expected, http: Some(200), sample_ms: Some(57) },
    Fixture { name: "Claude Web", icon: "AI", route: "Demo VPN · 01", color: "#e9ad86", outcome: Outcome::Regional, http: Some(403), sample_ms: Some(116) },
    Fixture { name: "4PDA", icon: "4P", route: "Demo VPN · 02", color: "#8aadf2", outcome: Outcome::Restricted, http: Some(403), sample_ms: Some(82) },
    Fixture { name: "GitHub", icon: "GH", route: "Demo VPN · 03", color: "#b0c5d5", outcome: Outcome::Legal, http: Some(451), sample_ms: Some(90) },
    Fixture { name: "Steam · чат", icon: "ST", route: "Demo VPN · 02", color: "#8cbdf0", outcome: Outcome::HttpError, http: Some(503), sample_ms: Some(122) },
    Fixture { name: "Discord · медиа", icon: "DC", route: "Demo VPN · 03", color: "#a69bff", outcome: Outcome::Transport, http: None, sample_ms: None },
    Fixture { name: "YouTube", icon: "YT", route: "Demo VPN · 02", color: "#ff9595", outcome: Outcome::Expected, http: Some(200), sample_ms: Some(48) },
    Fixture { name: "ChatGPT", icon: "CG", route: "Demo VPN · 01", color: "#79d7b6", outcome: Outcome::Expected, http: Some(200), sample_ms: Some(65) },
    Fixture { name: "Gemini", icon: "GM", route: "Demo VPN · 03", color: "#8aadf2", outcome: Outcome::Expected, http: Some(200), sample_ms: Some(74) },
    Fixture { name: "Steam · магазин", icon: "ST", route: "Demo VPN · 02", color: "#8cbdf0", outcome: Outcome::Restricted, http: Some(429), sample_ms: Some(91) },
    Fixture { name: "Discord · текст", icon: "DC", route: "Demo VPN · 03", color: "#a69bff", outcome: Outcome::Expected, http: Some(200), sample_ms: Some(52) },
    Fixture { name: "Локальная группа", icon: "L", route: "REJECT", color: "#9baec3", outcome: Outcome::Blocked, http: None, sample_ms: None },
];
#[derive(Debug)]
pub struct DemoModel {
    pub connected: bool,
    pub running: bool,
    pub next: usize,
    pub outcomes: [Outcome; FIXTURES.len()],
    pub elapsed_ms: Option<u128>,
}
impl Default for DemoModel {
    fn default() -> Self {
        let mut outcomes = [Outcome::Untested; FIXTURES.len()];
        for (i, fixture) in FIXTURES.iter().enumerate() {
            if fixture.outcome == Outcome::Blocked { outcomes[i] = Outcome::Blocked; }
        }
        Self { connected: false, running: false, next: 0, outcomes, elapsed_ms: None }
    }
}
impl DemoModel {
    pub fn toggle(&mut self) {
        if !self.running { self.connected = !self.connected; }
    }
    pub fn start(&mut self) -> bool {
        if !self.connected || self.running { return false; }
        self.outcomes = Self::default().outcomes;
        self.next = 0;
        self.elapsed_ms = None;
        self.running = true;
        true
    }
    /// A deterministic synthetic result; REJECT remains blocked and is not probed.
    pub fn step(&mut self) -> bool {
        if !self.running { return false; }
        while self.next < FIXTURES.len() && FIXTURES[self.next].outcome == Outcome::Blocked {
            self.next += 1;
        }
        if self.next < FIXTURES.len() {
            self.outcomes[self.next] = FIXTURES[self.next].outcome;
            self.next += 1;
        }
        if self.next >= FIXTURES.len() || FIXTURES[self.next..].iter().all(|f| f.outcome == Outcome::Blocked) {
            self.next = FIXTURES.len();
            self.running = false;
        }
        self.running
    }
    pub fn tested(&self) -> usize { self.outcomes.iter().filter(|o| !matches!(o, Outcome::Untested | Outcome::Blocked)).count() }
    pub fn eligible(&self) -> usize { FIXTURES.iter().filter(|f| f.outcome != Outcome::Blocked).count() }
    pub fn count(&self, outcome: Outcome) -> usize { self.outcomes.iter().filter(|&&o| o == outcome).count() }
    pub fn http_text(&self, i: usize) -> String {
        if self.outcomes[i].received_response() { FIXTURES[i].http.map(|c| format!("HTTP {c}")).unwrap_or_else(|| "HTTPS —".into()) } else { "HTTPS —".into() }
    }
    pub fn sample_text(&self, i: usize) -> String {
        if self.outcomes[i].received_response() { FIXTURES[i].sample_ms.map(|v| format!("{v} мс · пример")).unwrap_or_else(|| "—".into()) } else { "—".into() }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn default_is_disconnected_and_untested() { let mut m=DemoModel::default(); assert!(!m.connected); assert!(!m.start()); assert_eq!(m.tested(),0); assert_eq!(m.count(Outcome::Blocked),1); }
    #[test] fn simulation_keeps_routes_and_excludes_blocked() {
        let mut m=DemoModel::default(); m.toggle(); assert!(m.start()); assert!(!m.start()); m.toggle(); assert!(m.connected); while m.step() {}
        assert_eq!(m.tested(),11); assert_eq!(m.eligible(),11); assert_eq!(m.count(Outcome::Expected),5); assert_eq!(m.count(Outcome::Regional),1); assert_eq!(m.count(Outcome::Legal),1); assert_eq!(m.count(Outcome::Restricted),2); assert_eq!(m.count(Outcome::Transport),1); assert_eq!(m.count(Outcome::Blocked),1);
        assert_eq!(m.http_text(1),"HTTP 403"); assert_eq!(m.http_text(2),"HTTP 403"); assert_ne!(m.outcomes[1],m.outcomes[2]); assert_eq!(m.http_text(3),"HTTP 451"); assert_eq!(m.sample_text(5),"—"); assert_eq!(m.sample_text(11),"—");
    }
    #[test] fn repeated_test_resets_results_only() { let mut m=DemoModel::default(); m.toggle(); assert!(m.start()); while m.step() {} m.elapsed_ms=Some(42); assert!(m.start()); assert!(m.connected);assert_eq!(m.tested(),0);assert_eq!(m.elapsed_ms,None); }
    #[test] fn responses_are_not_transport_or_proofs_of_access() { assert!(Outcome::Regional.received_response()); assert!(Outcome::Legal.received_response()); assert!(!Outcome::Transport.received_response()); assert_ne!(Outcome::Expected.level(), Outcome::Regional.level()); }
}

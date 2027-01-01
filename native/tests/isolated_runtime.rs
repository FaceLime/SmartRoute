//! Real pinned-core smoke, local synthetic traffic only. No external traffic or host TUN.
use sha2::{Digest, Sha256};
use smartroute_native::{
    runtime::{CoreSession, VerifiedCore},
    state::State,
    subscription,
};
use std::{
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    time::Duration,
};
fn verified(p: &Path) -> VerifiedCore {
    let raw = std::fs::read(p).unwrap();
    VerifiedCore::from_verified_digest(p, &format!("{:x}", Sha256::digest(raw))).unwrap()
}
#[test]
fn actual_cores_and_hot_selector() {
    let Some(m) = std::env::var_os("SMARTROUTE_TEST_CORE") else {
        return;
    };
    let Some(x) = std::env::var_os("SMARTROUTE_TEST_XRAY") else {
        return;
    };
    let mihomo = verified(Path::new(&m));
    let xray = verified(Path::new(&x));
    let base =
        std::env::temp_dir().join(format!("sr-native-core-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&base).unwrap();
    let mut state = State::initial();
    let fixtures: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("python_xray_parity.json")).unwrap();
    let line = fixtures[0]["uri"].as_str().unwrap();
    let parsed = subscription::parse(line).unwrap();
    let id = parsed.nodes[0].id.clone();
    state.add_subscription("Synthetic", parsed, 0.).unwrap();
    {
        let mut session = CoreSession::start_isolated(&state, &base, &mihomo, Some(&xray))
            .expect("local pinned cores start");
        assert!(session.running());
        assert_eq!(session.selected("github").unwrap(), "REJECT");
        session.select("github", &id).unwrap();
        assert_eq!(session.selected("github").unwrap(), id);
        session.select("github", "REJECT").unwrap();
        assert_eq!(session.selected("github").unwrap(), "REJECT");
        assert!(session.select("github", "DIRECT").is_err());
        // LAN rule provides a local-only HTTP fixture through the actual mixed proxy.
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        server.set_nonblocking(true).unwrap();
        let worker = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            loop {
                match server.accept() {
                    Ok((mut s, _)) => {
                        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                        let mut b = [0; 4096];
                        let _ = s.read(&mut b);
                        s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .unwrap();
                        break;
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && start.elapsed() < Duration::from_secs(5) =>
                    {
                        std::thread::sleep(Duration::from_millis(20))
                    }
                    Err(_) => panic!("fixture not reached"),
                }
            }
        });
        let p = reqwest::Proxy::all(format!("http://127.0.0.1:{}", session.proxy_port())).unwrap();
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .proxy(p)
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let res = client
            .get(format!("http://127.0.0.1:{port}/health"))
            .send()
            .unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(res.text().unwrap(), "OK");
        worker.join().unwrap();
    }
    assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
    std::fs::remove_dir(&base).unwrap();
}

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
                        // Windows accepted sockets inherit the listener's nonblocking mode.
                        s.set_nonblocking(false).unwrap();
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

/// An encrypted node is exercised end-to-end, not merely accepted by the
/// configuration parser. Both endpoints are local and use synthetic credentials.
/// The reserved target name cannot reach the fixture without traversing the
/// selected Shadowsocks server, whose outbound is a local synthetic SOCKS endpoint.
#[test]
fn encrypted_shadowsocks_local_roundtrip() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde_json::json;
    use smartroute_native::{policy, state::Mode};
    use std::{
        net::TcpStream,
        process::{Child, Command, Stdio},
        time::Instant,
    };

    let (Some(m), Some(x)) = (
        std::env::var_os("SMARTROUTE_TEST_CORE"),
        std::env::var_os("SMARTROUTE_TEST_XRAY"),
    ) else {
        return;
    };
    let mihomo = verified(Path::new(&m));
    let xray = verified(Path::new(&x));
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let base = std::env::temp_dir().join(format!("sr-encrypted-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&base).unwrap();
    let _cleanup = Cleanup(base.clone());
    let fixture = TcpListener::bind("127.0.0.1:0").unwrap();
    let fixture_port = fixture.local_addr().unwrap().port();
    fixture.set_nonblocking(true).unwrap();
    let reserve = TcpListener::bind("127.0.0.1:0").unwrap();
    let ss_port = reserve.local_addr().unwrap().port();
    let password = uuid::Uuid::new_v4().simple().to_string();
    let config = json!({
        "log":{"loglevel":"error"},
        "inbounds":[{"listen":"127.0.0.1","port":ss_port,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":password,"network":"tcp"}}],
        "outbounds":[{"protocol":"socks","settings":{"address":"127.0.0.1","port":fixture_port}}]
    });
    let config_path = base.join("synthetic-server.json");
    std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    drop(reserve);
    let mut child = ChildGuard(
        Command::new(Path::new(&x))
            .args(["run", "-c"])
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    // Keep the separately verified executable locked for the whole test.
    let _xray_lock = xray;
    let start = Instant::now();
    loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "synthetic encrypted server exited"
        );
        if TcpStream::connect_timeout(
            &format!("127.0.0.1:{ss_port}").parse().unwrap(),
            Duration::from_millis(100),
        )
        .is_ok()
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "encrypted server not ready"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let marker = format!("encrypted-roundtrip-{}", uuid::Uuid::new_v4().simple());
    let expected = marker.clone();
    let server = std::thread::spawn(move || {
        let start = Instant::now();
        loop {
            match fixture.accept() {
                Ok((mut stream, _)) => {
                    // Windows accepted sockets inherit nonblocking mode from the listener.
                    // The accept loop is nonblocking, but this SOCKS handshake has a read timeout.
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    // Local synthetic SOCKS endpoint. This never dials the requested
                    // host; it only answers the known test challenge after Xray has
                    // decrypted the Shadowsocks payload.
                    let mut greeting = [0u8; 2];
                    stream.read_exact(&mut greeting).unwrap();
                    assert_eq!(greeting[0], 5);
                    let mut methods = vec![0u8; greeting[1] as usize];
                    stream.read_exact(&mut methods).unwrap();
                    assert!(methods.contains(&0));
                    stream.write_all(&[5, 0]).unwrap();
                    let mut head = [0u8; 4];
                    stream.read_exact(&mut head).unwrap();
                    assert_eq!(head, [5, 1, 0, 3]);
                    let mut length = [0u8];
                    stream.read_exact(&mut length).unwrap();
                    let mut address = vec![0u8; length[0] as usize];
                    stream.read_exact(&mut address).unwrap();
                    let mut port = [0u8; 2];
                    stream.read_exact(&mut port).unwrap();
                    assert_eq!(address, b"sr-encrypted.invalid");
                    assert_eq!(u16::from_be_bytes(port), 80);
                    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
                    let mut request = Vec::new();
                    loop {
                        let mut b = [0; 512];
                        let n = stream.read(&mut b).unwrap();
                        if n == 0 {
                            break;
                        }
                        request.extend_from_slice(&b[..n]);
                        assert!(request.len() < 8192);
                        if request.windows(4).any(|x| x == b"\r\n\r\n") {
                            break;
                        }
                    }
                    assert!(std::str::from_utf8(&request)
                        .unwrap()
                        .contains("/encrypted-proof"));
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        marker.len(),
                        marker
                    )
                    .unwrap();
                    return;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(15) =>
                {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(_) => panic!("encrypted fixture not reached"),
            }
        }
    });
    let userinfo = URL_SAFE_NO_PAD.encode(format!("aes-128-gcm:{password}"));
    let parsed =
        subscription::parse(&format!("ss://{userinfo}@127.0.0.1:{ss_port}#Synthetic-SS")).unwrap();
    assert_eq!(parsed.nodes.len(), 1);
    assert!(policy::encrypted_mihomo(&parsed.nodes[0]));
    let id = parsed.nodes[0].id.clone();
    let mut state = State::initial();
    state
        .add_subscription("Synthetic encrypted test", parsed, 0.)
        .unwrap();
    let group = state.groups.get_mut("github").unwrap();
    group.mode = Mode::Vpn;
    group.allow_direct = false;
    state
        .add_rule("DOMAIN", "sr-encrypted.invalid", "github", -100)
        .unwrap();
    let data = base.join("session");
    std::fs::create_dir(&data).unwrap();
    let mut session = CoreSession::start_isolated(&state, &data, &mihomo, None).unwrap();
    session.select("github", &id).unwrap();
    assert_eq!(session.selected("github").unwrap(), id);
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", session.proxy_port())).unwrap())
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let url = "http://sr-encrypted.invalid/encrypted-proof";
    let response = client
        .get(url)
        .send()
        .expect("authenticated encrypted data path");
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().unwrap(), expected);
    server.join().unwrap();
    session.select("github", "REJECT").unwrap();
    assert_eq!(session.selected("github").unwrap(), "REJECT");
    assert!(!client
        .get(url)
        .send()
        .is_ok_and(|r| r.status().is_success()));
    session.stop().unwrap();
    println!("SYNTHETIC_ENCRYPTED_SHADOWSOCKS_ROUNDTRIP_CONFIRMED");
}

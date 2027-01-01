//! Explicitly opt-in, disposable Windows CI only. No private subscription,
//! no VPN endpoint connection, and never run on the user's computer. The
//! profile is DIRECT by explicit policy, synthetic encrypted candidate unused.

// A harmless child of the test executable, named like a VPN GUI fixture so
// the real Windows process enumerator sees it. No network activity is performed.
#[cfg(windows)]
#[test]
#[ignore]
fn inert_vpn_process_fixture() {
    std::thread::sleep(std::time::Duration::from_secs(60));
}
#[cfg(windows)]
#[test]
fn disposable_windows_tun_capture_and_restore() {
    use sha2::{Digest, Sha256};
    use smartroute_native::{
        hybrid::Dns,
        runtime::{CoreSession, VerifiedCore},
        state::{Mode, State},
        subscription,
        tun::PreparedTun,
        windows_network,
    };
    use std::{
        path::Path,
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    if std::env::var("SMARTROUTE_DISPOSABLE_TUN_TEST")
        .ok()
        .as_deref()
        != Some("1")
        || std::env::var("GITHUB_ACTIONS").ok().as_deref() != Some("true")
    {
        return;
    }
    let before = windows_network::read_snapshot(&[]).expect("read-only Windows state");
    let r = windows_network::assess(&before);
    println!("DISPOSABLE_TUN_PREFLIGHT {}", r.report());
    if !r.blockers.is_empty() || !r.warnings.is_empty() {
        println!("DISPOSABLE_TUN_SKIPPED preflight did not establish safe exclusive capture");
        return;
    }
    let Some(exe) = std::env::var_os("SMARTROUTE_TEST_CORE") else {
        panic!("no pinned core fixture")
    };
    let digest = format!("{:x}", Sha256::digest(std::fs::read(&exe).unwrap()));
    let core = VerifiedCore::from_verified_digest(Path::new(&exe), &digest).unwrap();
    let data = std::env::temp_dir().join(format!(
        "sr-disposable-tun-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir(&data).unwrap();
    let mut state = State::initial();
    let n = subscription::parse(
        "vless://00000000-0000-4000-8000-000000000033@example.invalid:443?security=tls&type=tcp",
    )
    .unwrap();
    state.add_subscription("Synthetic", n, 0.).unwrap();
    for g in state.groups.values_mut() {
        g.mode = Mode::Direct;
        g.allow_direct = true;
        g.selected = "DIRECT".into();
        g.pin.clear();
    }
    let plan = PreparedTun::prepare(&state, Dns::Cloudflare, false, |_, _| false).unwrap();
    assert!(
        plan.summary().blocked_groups.is_empty() && plan.summary().unverified_groups.is_empty()
    );
    let plan = plan.confirm(false, false, false).unwrap();
    // Process-only appearance between review and activation must not stale a
    // safe topology. Launch our own inert child, never a real installed VPN.
    struct InertChild(Child);
    impl Drop for InertChild {
        fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); }
    }
    let fixture = data.join("clash-verge-fixture.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &fixture).unwrap();
    let launch = || {
        let c = Command::new(&fixture)
            .args(["--ignored", "--exact", "inert_vpn_process_fixture"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let guard = InertChild(c);
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let advisory = windows_network::assess(&windows_network::read_snapshot(&[]).unwrap());
            if advisory.warnings.iter().any(|w| w.pid == Some(guard.0.id())) {
                break;
            }
            assert!(Instant::now() < deadline, "inert VPN process not detected");
            std::thread::sleep(Duration::from_millis(50));
        }
        guard
    };
    let inert = launch();
    let started = Instant::now();
    let session = CoreSession::start_tun_detailed(plan, &data, &core, None);
    match session {
        Ok(s) => {
            assert!(s.system_active());
            assert_eq!(s.system_observation(), windows_network::Observation::Ready);
            println!(
                "DISPOSABLE_TUN_CAPTURE_CONFIRMED elapsed_ms={}",
                started.elapsed().as_millis()
            );
            assert!(s.system_readiness().unwrap().warnings.iter().any(|w| w.pid == Some(inert.0.id())));
            drop(inert);
            assert_eq!(s.system_observation(), windows_network::Observation::Ready);
            // Launching a new process while TUN is verified is only a warning.
            let inert = launch();
            assert_eq!(s.system_observation(), windows_network::Observation::Ready);
            assert!(s.system_readiness().unwrap().warnings.iter().any(|w| w.pid == Some(inert.0.id())));
            println!("DISPOSABLE_TUN_PROCESS_ONLY_CHURN_CONFIRMED");
            s.stop().expect("rollback verification");
            drop(inert);
            println!("DISPOSABLE_TUN_RESTORATION_CONFIRMED");
        }
        Err(e) => {
            println!("DISPOSABLE_TUN_ACTIVATION_FAILED category={e:?}");
            assert!(
                !data.join("tun-recovery.json").exists(),
                "recovery marker remains"
            );
            panic!("TUN activation failed on disposable runner");
        }
    }
    assert!(!data.join("tun-recovery.json").exists());
    let again = PreparedTun::prepare(&state, Dns::Cloudflare, false, |_, _| false).unwrap().confirm(false, false, false).unwrap();
    let second = CoreSession::start_tun_detailed(again, &data, &core, None).expect("reconnect after inert VPN process closed");
    assert_eq!(second.system_observation(), windows_network::Observation::Ready);
    second.stop().expect("second rollback verification");
    println!("DISPOSABLE_TUN_RECONNECT_CONFIRMED");
    assert!(!data.join("tun-recovery.json").exists());
    assert!(
        windows_network::assess(&windows_network::read_snapshot(&[]).unwrap())
            .blockers
            .is_empty()
    );
    std::fs::remove_dir_all(data).unwrap();
}

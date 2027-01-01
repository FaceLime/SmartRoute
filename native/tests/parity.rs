use smartroute_native::subscription;
#[test]
fn python_node_id_and_tls_parity() {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("python_uri_parity.json")).unwrap();
    for (i, row) in rows.iter().enumerate() {
        let got = subscription::parse(row["uri"].as_str().unwrap()).unwrap();
        assert_eq!(
            got.report.accepted,
            row["accepted"].as_u64().unwrap() as usize,
            "fixture {i}"
        );
        assert_eq!(
            got.report.insecure,
            row["insecure"].as_u64().unwrap() as usize,
            "fixture {i}"
        );
        assert_eq!(
            got.nodes.first().map(|n| n.id.as_str()),
            row["id"].as_str(),
            "fixture {i}"
        );
    }
}

#[test]
fn python_advanced_xray_parity() {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("python_xray_parity.json")).unwrap();
    for (i, row) in rows.iter().enumerate() {
        let got = subscription::parse(row["uri"].as_str().unwrap()).unwrap();
        assert_eq!(got.report.accepted, 1, "fixture {i}");
        let n = &got.nodes[0];
        assert_eq!(Some(n.id.as_str()), row["id"].as_str(), "fixture {i}");
        assert_eq!(
            n.outbound.as_ref(),
            row.get("outbound").filter(|v| !v.is_null()),
            "fixture {i}"
        );
        if n.is_xray() {
            assert!(
                smartroute_native::xray::validate_node(n).is_ok(),
                "fixture {i}"
            );
            let mut bad = n.clone();
            bad.outbound.as_mut().unwrap()["streamSettings"]["sockopt"] =
                serde_json::json!({"interface":"invalid"});
            assert!(smartroute_native::xray::validate_node(&bad).is_err());
        }
    }
}

#[test]
fn python_mihomo_62_plus_advanced() {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("python_mihomo_parity.json")).unwrap();
    for (i, row) in rows.iter().enumerate() {
        let n = subscription::parse(row["uri"].as_str().unwrap()).unwrap();
        assert_eq!(n.report.accepted, 1, "fixture {i}");
        assert_eq!(n.nodes[0].id, row["id"], "fixture {i}");
        assert_eq!(n.nodes[0].config, row["config"], "fixture {i}");
        assert!(
            smartroute_native::config::validate_mihomo(&n.nodes[0]).is_ok(),
            "fixture {i}"
        );
    }
}

#[test]
fn structured_imports_are_safe() {
    let good = serde_json::json!({"proxies":[{"name":"example", "type":"vless","server":"example.invalid","port":"443","uuid":"00000000-0000-4000-8000-000000000033","network":"xhttp","tls":true,"xhttp-opts":{"download-settings":{"skip-cert-verify":false,"tls":true}}}]});
    let n = subscription::parse(&good.to_string()).unwrap();
    assert_eq!(n.report.accepted, 1);
    let mut unsafe_doc = good.clone();
    unsafe_doc["proxies"][0]["xhttp-opts"]["download-settings"]["skip-cert-verify"] =
        serde_json::json!(true);
    assert_eq!(
        subscription::parse(&unsafe_doc.to_string())
            .unwrap()
            .report
            .insecure,
        1
    );
    let yaml="proxies:\n  - name: example\n    type: vless\n    server: example.invalid\n    port: 443\n    uuid: 00000000-0000-4000-8000-000000000033\n    network: tcp\n    tls: true\n";
    assert_eq!(subscription::parse(yaml).unwrap().report.accepted, 1);
    assert!(subscription::parse("proxies: &p []\ncopy: *p").is_err());
    assert!(subscription::parse("{\"proxies\":[],\"proxies\":[]}").is_err());
    let x = serde_json::json!({"outbounds":[{"protocol":"vless","tag":"node","settings":{"vnext":[{"address":"example.invalid","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000033","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.invalid"},"xhttpSettings":{"mode":"packet-up","path":"/","extra":{"xmux":{"maxConnections":2}}}}}]});
    let n = subscription::parse(&x.to_string()).unwrap();
    assert_eq!(n.report.accepted, 1);
    assert_eq!(
        n.nodes[0].config["xhttp-opts"]["reuse-settings"]["max-connections"],
        "2"
    );
}

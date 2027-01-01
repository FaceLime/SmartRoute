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

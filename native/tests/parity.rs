use smartroute_native::subscription;
#[test]
fn python_node_id_and_tls_parity() {
    let rows: Vec<serde_json::Value>=serde_json::from_str(include_str!("python_uri_parity.json")).unwrap();
    for (i,row) in rows.iter().enumerate(){let got=subscription::parse(row["uri"].as_str().unwrap()).unwrap();assert_eq!(got.report.accepted,row["accepted"].as_u64().unwrap() as usize,"fixture {i}");assert_eq!(got.report.insecure,row["insecure"].as_u64().unwrap() as usize,"fixture {i}");assert_eq!(got.nodes.first().map(|n|n.id.as_str()),row["id"].as_str(),"fixture {i}");}
}

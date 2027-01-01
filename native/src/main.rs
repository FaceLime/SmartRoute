//! Diagnostic CLI for the native migration work. Deliberately has no TUN commands yet.
use smartroute_native::{state::State, subscription, vault};
use std::{io::Read, path::Path};
fn main() {
    if let Err(e) = run() {
        eprintln!("SmartRoute: {e}");
        std::process::exit(1)
    }
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let output =
        match args.as_slice() {
            [a] if a == "--initial-summary" => serde_json::to_value(State::initial().summary())?,
            [a] if a == "--parse-stdin" => {
                let mut input = String::new();
                std::io::stdin()
                    .take(4_000_001)
                    .read_to_string(&mut input)?;
                serde_json::to_value(subscription::parse(&input)?.report)?
            }
            [a, p] if a == "--inspect-vault" => {
                serde_json::to_value(vault::inspect_legacy(Path::new(p))?.summary())?
            }
            _ => return Err(
                "usage: smartroute-native --initial-summary | --parse-stdin | --inspect-vault FILE"
                    .into(),
            ),
        };
    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}

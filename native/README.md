# SmartRoute native migration

This branch is work in progress, not a release or a replacement for the Python 0.2.14 installation. It preserves the Python reference implementation (including the tested access-rights correction in `next`) while migrating behavior into an independent Rust backend and native Slint UI. Mihomo and Xray remain official third-party networking engines. No user subscriptions, credentials, provider names or live settings are committed.

## Milestone gates

| Area | Native status | Remaining before production |
|---|---|---|
| Portable settings | Native typed settings and explicit DPAPI import from a copied Python vault, separate new data; unknown JSON fields preserved | Real same-user UAC transition, hardened directory and ACL handle verification, repair of official legacy update artifacts, crash recovery and migration of SQLite history |
| Subscription import | Native bounded URI/Base64, native Xray converter for VLESS/Hysteria2 FinalMask and heartbeat; matching IDs and outbounds for 16 synthetic Python Xray fixtures; native UI preview | Full JSON/YAML, VMess JSON, all remaining Mihomo transports and special fields, complete differential coverage, subscription refresh and expiry |
| Routing | Native preset/state validation, candidate filtering, HTTP evidence and regional-repair policy, fail-closed route review | Isolated compiler and finite schema checks implemented; verified Xray hybrid bindings for TUN, policy edits, installed-app rules, hot selector change and readback |
| Core lifecycle | Native isolated Mihomo/Xray process ownership, authenticated controller and bridge, hot selector readback; actual local pinned Linux cores routed a local HTTP fixture | Verified official Windows download/install, hardened file handles, single persistent owner, native Windows job and crash tests |
| Windows TUN/DNS | Not wired | Read-only native IP Helper APIs, UAC, actual adapter/DNS verification and recovery, cold/hot route tests, rollback |
| UI | Slint views with real native state, preview and explicit vault import; no simulated network status | Remaining controls, diagnosis/report export, update UX, accessibility and actual Windows testing |
| Updates | Python reference only | Authenticated release verification and safe install, live session handoff, same-user repair |

The native GUI never reads a previous install automatically, never starts a VPN and reports no fake connection status. It refuses to open a writable native vault in a directory containing `settings.dpapi`. It writes new encrypted portable data only on explicit save/import under its own `data/` folder. This is intentionally not an automatic migration of a working VPN. Do not copy the development executable over an active installation.

## Native tests

`cargo test --locked --all-targets` in `native` runs backend checks with synthetic data. `cargo run --locked -- --initial-summary`, `--parse-stdin` and `--inspect-vault FILE` return only counts, never keys or addresses. `--inspect-vault` is read-only and requires Windows and the original user's DPAPI context.

`cargo build --release --locked` in `native/desktop` builds the separate native GUI. The existing offline prototype's Slint dependency is retained with the same version; see its license texts under `desktop/LICENSES`. The branch CI validates the GUI subsystem and startup/exit in a disposable Windows environment. Do not publish a stable release before all gates have actual evidence; CI success for a partial module is not evidence that TUN works.

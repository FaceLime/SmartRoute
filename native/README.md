# SmartRoute native migration

This branch is work in progress, not a release or a replacement for the Python 0.2.14 installation. It preserves the Python reference implementation (including the tested access-rights correction in `next`) while migrating behavior into an independent Rust backend and native Slint UI. Mihomo and Xray remain official third-party networking engines. No user subscriptions, credentials, provider names or live settings are committed.

## Milestone gates

| Area | Native status | Remaining before production |
|---|---|---|
| Portable settings | Native typed settings and explicit DPAPI import from a copied Python vault, separate new data; unknown JSON fields preserved | Real same-user UAC transition, hardened directory and ACL handle verification, repair of official legacy update artifacts, crash recovery and migration of SQLite history |
| Subscription import | Native URI/Base64/strict JSON/YAML/Xray JSON, HTTPS fetch and refresh with safe preview, native Xray converter (16 matching fixtures), 67 matching Mihomo URI fixtures and actual Mihomo validation of 62-node subscription | Automatic refresh scheduling and remaining exhaustive differential coverage |
| Routing | Native preset/state validation, candidate filtering, HTTP evidence and regional-repair policy, fail-closed route review | Isolated compiler and finite schema checks implemented; native Xray pinned DoH and hybrid binding/guard compilation, policy edits, installed-app rules, hot selector change and readback |
| Core lifecycle | Native isolated Mihomo/Xray process ownership, authenticated controller and bridge, hot selector readback; actual local pinned Linux cores routed a local HTTP fixture | Native pinned ZIP installer/locked file publication and isolated GUI controls; CI previous Windows job and local core tests passed. Persistent owner and forced-close/UAC crash tests remain |
| Windows TUN/DNS | Native IP Helper/registry/ToolHelp snapshot passed Windows CI; explicit reviewed activation, DoH/Xray pinning, post-observation and rollback code. Actual official core TUN profile parse passed locally | Actual Windows TUN activation/restoration not yet verified; UAC, cold/hot route tests and recovery remain |
| UI | Slint views with real native state, preview and explicit vault import, core install/isolated and explicitly reviewed system connection controls, selector control and service probe, read-only Windows diagnosis; no simulated network status | Remaining settings, selected-route protections, download/operation cancellation, history/report export, update UX, accessibility and actual Windows testing |
| Updates | Python reference only | Authenticated release verification and safe install, live session handoff, same-user repair |

The native GUI never reads a previous install automatically. Explicit isolated core start does not enable TUN/DNS or change Windows proxy settings. System mode is separately reviewed, authenticated and observed before reporting active. It is not yet a production release: actual Windows capture/rollback still requires verification; a disposable CI test is opt-in and refuses to bypass network preflight. It refuses to open a writable native vault in a directory containing `settings.dpapi`. It writes new encrypted portable data only on explicit save/import under its own `data/` folder. This is intentionally not an automatic migration of a working VPN. Do not copy the development executable over an active installation.

## Native tests

`cargo test --locked --all-targets` in `native` runs backend checks with synthetic data. `cargo run --locked -- --initial-summary`, `--parse-stdin` and `--inspect-vault FILE` return only counts, never keys or addresses. `--inspect-vault` is read-only and requires Windows and the original user's DPAPI context.

`cargo build --release --locked` in `native/desktop` builds the separate native GUI. The existing offline prototype's Slint dependency is retained with the same version; see its license texts under `desktop/LICENSES`. The branch CI validates the GUI subsystem and startup/exit in a disposable Windows environment. Do not publish a stable release before all gates have actual evidence; CI success for a partial module is not evidence that TUN works.

# SmartRoute native migration

This branch is work in progress, not a release or a replacement for the Python 0.2.14 installation. It preserves the Python reference implementation (including the tested access-rights correction in `next`) while migrating behavior into an independent Rust backend and native Slint UI. Mihomo and Xray remain official third-party networking engines. No user subscriptions, credentials, provider names or live settings are committed.

## Milestone gates

| Area | Native status | Remaining before production |
|---|---|---|
| Portable settings | Native typed settings and explicit DPAPI import from a copied Python vault, separate new data; unknown JSON fields preserved | New native data directory uses exact same-user and SYSTEM ACLs; explicit same-user elevation, SQLite history import/export and recovery marker verification implemented. Actual GUI UAC transition and previous updater artifact migration still need verification. |
| Subscription import | Native URI/Base64/strict JSON/YAML/Xray JSON, HTTPS fetch and refresh with safe preview, native Xray converter (16 matching fixtures), 67 matching Mihomo URI fixtures and actual Mihomo validation of 62-node subscription | Automatic refresh scheduling and remaining differential coverage |
| Routing | Native preset/state validation, candidate filtering, HTTP evidence and regional-repair policy, fail-closed route review | Native policy/rule edits, exact validated installed-app routes, hot selector/readback, native Xray pinned DoH and hybrid binding/guard compilation implemented; live structural apply remains. |
| Core lifecycle | Native isolated Mihomo/Xray process ownership, authenticated controller and bridge, hot selector readback; actual local pinned Linux cores routed a local HTTP fixture | Native pinned ZIP installer/locked file publication and isolated GUI controls; normal close joins worker and performs restoration. Persistent owner and forced-close/UAC crash tests remain. |
| Windows TUN/DNS | Native IP Helper/registry/ToolHelp snapshot passed Windows CI; explicit reviewed activation, DoH/Xray pinning, post-observation and rollback code. Actual official core TUN profile parse passed locally | Actual disposable Windows DIRECT-only TUN activation in 5.275 s and restoration passed; encrypted hybrid traffic, UAC, and repeated connection recovery need end-to-end testing. |
| UI | Slint views with real native state, preview and explicit vault import, core install/isolated and explicitly reviewed system connection controls, selector control and service probe, read-only Windows diagnosis; no simulated network status | Native settings/policy editor, applications inventory, background probes and sanitized timestamped reports implemented; download cancellation, update UX, accessibility and actual Windows testing remain. |
| Updates | Python reference only | Authenticated release verification and safe install, live session handoff, same-user repair |

The native GUI never reads a previous install automatically. Explicit isolated core start does not enable TUN/DNS or change Windows proxy settings. System mode is separately reviewed, authenticated and observed before reporting active. It is not yet a production release: DIRECT-only capture/rollback is verified on a disposable Windows CI machine; encrypted hybrid traffic still needs actual verification. The disposable CI test is opt-in and refuses to bypass network preflight. It refuses to open a writable native vault in a directory containing `settings.dpapi`. It writes new encrypted portable data only on explicit save/import under its own `data/` folder. This is intentionally not an automatic migration of a working VPN. Do not copy the development executable over an active installation.

## Native tests

`cargo test --locked --all-targets` in `native` runs backend checks with synthetic data. `cargo run --locked -- --initial-summary`, `--parse-stdin` and `--inspect-vault FILE` return only counts, never keys or addresses. `--inspect-vault` is read-only and requires Windows and the original user's DPAPI context.

`cargo build --release --locked` in `native/desktop` builds the separate native GUI. The existing offline prototype's Slint dependency is retained with the same version; see its license texts under `desktop/LICENSES`. The branch CI validates the GUI subsystem and startup/exit in a disposable Windows environment. Do not publish a stable release before all gates have actual evidence; CI success for a partial module is not evidence that encrypted hybrid routing works.

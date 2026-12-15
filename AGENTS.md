# myproxy

GPUI controller for a bundled mihomo core (`https://github.com/leaperone/myproxy`). Canonical rules: `~/project/vibe/AGENTS.md`.

UI layout, CLI subcommands, and per-page polling live in code; this file records only invariants, safety boundaries, commands, and pinned reference sources.

## Architecture & safety invariants

- **Strategy & groups**: Strategy JSON (`<data dir>/strategy.json`) is authoritative intent, never proof of activation. Empty groups must use an unavailable `REJECT` sentinel (never implicit `DIRECT`); UI counts and selections exclude it. `RuleSet` matchers are OR conditions; `name_excludes` drops automatic group matches only; pins (`include`) keep pin order.
- **System Extension (`NETransparentProxyProvider`)**:
  - Process/`app` rules pin a private loopback SOCKS listener; if a group listener is missing, fall back to profile-rules instead of leaking `DIRECT`. Unmatched traffic uses profile-rules so domain/IP/MATCH stay in mihomo YAML.
  - Built-in `builtin-dns-port-direct` keeps port 53 off the transparent proxy so `NEDNSProxyProvider` owns DNS while tailnet MagicDNS and fake-ip destinations still reach mihomo.
  - Never pass a `198.18.0.0/16` fake-ip destination natively (`mihomoFakeIPNetwork` mirrors `fake-ip-range`); relay it through profile-rules so mihomo restores the domain.
  - Loopback relays and probes (`127.0.0.1` / `::1`) must use non-blocking POSIX sockets (`LoopbackTCPSocket` / `LoopbackUDPSocket`), not `NWConnection`, to avoid `Network.framework` `nw_association_update_paths` CPU storms under concurrency.
  - NE never embeds a GeoIP database or the Loyalsoldier GFW domain list (`gfw` stays a mihomo rule-provider; `cidr` + `gfw:` is rejected).
  - Under System Extension, mihomo uses `find-process-mode: strict` and guards `PROCESS-NAME` rules with `NOT(IN-NAME,...)` so forwarded SE flows avoid per-connection kernel `sysctl` PCB-table scans (the real process comes from the NE `relayLocalPort` overlay).
- **DNS (`NEDNSProxyProvider`)**:
  - Public queries go directly from the provider's socket to mihomo fake-ip DNS (`127.0.0.1:1053`), never through a SOCKS listener (whose `proxy:` in proxy/global mode would send loopback queries to the remote node).
  - Trusted myproxy components, LAN names (`.lan`, `.local`, `.home.arpa`, single label, reverse `arpa`), unparseable LAN queries, and lookups from apps sent `DIRECT` by an app-only rule stay direct (fake-ip is unusable natively; hostname `DIRECT` rules still get fake-ip).
  - System-resolver name endpoints (`<name>:53`) dial configured `upstreamResolvers` when going direct while keeping the original endpoint as conversation key and reply source.
  - Do not call `flow.setMetadata` on the DNS provider's own direct sockets.
  - While `127.0.0.1:1053` or three consecutive SOCKS backend probes fail, public lookups degrade to a real resolver.
- **Lifecycle & shutdown safety**:
  - Report core, System Extension, and DNS separately, and address controller requests using the applied runtime identity.
  - `NEDNSProxyProvider` must not stay enabled after the DNS backend is gone: `disconnect` / `connect` must prove capture and DNS are down before stopping or reclaiming mihomo; if DNS disable is unproven, keep the core up so system DNS is not blackholed.
  - After five failed automatic core recoveries, Supervisor disconnects (capture, DNS, system proxy) and keeps the reason visible until the next connect.
- **Tailscale**:
  - The transparent proxy leaves UDP from the verified standalone Tailscale extension (`io.tailscale.ipn.macsys.network-extension`, Apple signing chain + Tailscale team ID) on the native macOS path before app rules.
  - Embedded `tailscaled` (`--tun=userspace-networking`, loopback SOCKS at `endpoints::tailscale_socks_port`) starts without the app's proxy env vars, is a trusted myproxy component, lifts private-network bypass for `fd7a:115c:a1e0::/48` only while enabled, and routes `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, and `ts.net` ahead of local bypasses and user rules (`ts.net` stays fake-ip; port 53 stays on the DNS provider).
- **Signing, updates & privacy**:
  - System Extension requires a Developer ID `.app` (release signing embeds `MYPROXY_HOST_DEVID_PROFILE` / `MYPROXY_NETWORK_EXTENSION_DEVID_PROFILE`). TUN remains a mutually exclusive admin setuid fallback.
  - Stable Sparkle channel: `https://github.com/leaperone/myproxy/releases/latest/download/appcast.xml`. When Mixed is listening, update checks/downloads open a new `CONNECT` per host so GitHub 302 redirects to `release-assets.githubusercontent.com` do not reuse the tunnel; Sparkle reads a loopback appcast preserving `.zip` / `.delta` paths.
  - Never log subscription URLs; diagnostics (`myproxyctl diag`) omit `strategy.json` and `runtime.yaml` and redact URLs carrying paths or credentials.

## Runtime control ownership

The bundled macOS CLI delegates `status`, `diag`, `apply`, `subscription refresh`, `connect`, and `disconnect` to the signed Host app over a private same-user Unix socket (protocol v1). When `lite_mode` is enabled on macOS, the long-lived signed Host runs a pure AppKit/Rust process without GPUI/Metal and spawns an ephemeral `--ui-window` child process on demand that exits when closed; `--ui-window` delegates all lifecycle, Network Extension, Sparkle, login-item, and shutdown operations to the Host over the same private socket (protocol v2, matching the Host's canonical bundle or executable identity; unbundled Hosts still reject v1 CLI requests). Mutating commands may launch the Host in the background (suppressing launch-time auto-connect); `status` and `diag` are read-only and never launch it. Never fall back to CLI-owned Network Extension calls after an IPC failure or replay a command after losing its reply. Pending authorization belongs to the long-lived Host. Unbundled macOS CLI runtime commands are refused when saved or applied configuration uses System Extension; its local strategy writes may not enable System Extension. Linux keeps local CLI execution. Reuse capture only for an identical request with confirmed capture, DNS, and applied revision; DNS-stop failure must retain the core without an immediate duplicate stop in rollback.

## Commands & environment

```sh
scripts/fetch-mihomo.sh
scripts/fetch-tailscale.sh        # builds pinned tailscaled + tailscale CLI into resources/tailscale
scripts/fetch-sparkle.sh
scripts/test-network-shared.sh    # Swift NetworkShared unit tests
scripts/build-network-extension.sh
scripts/build-network-host.sh
scripts/dev.sh                    # local watchexec restart
scripts/install-macbook-air.sh    # signed /Applications app on macbook-air, mixed-port 7891
scripts/package-macos-app.sh
scripts/release-macos.sh
cargo run --bin myproxyctl -- capabilities
```

Cloud Agent VMs are Linux: `scripts/fetch-mihomo.sh` is darwin-arm64 (fetch host-native mihomo into `resources/mihomo/mihomo`), data dir is `~/.local/share/myproxy/` (`dirs::data_dir`), System Extension / Sparkle / login items / TUN setuid stay macOS-only, and GPUI builds need `DISPLAY=:1 WGPU_BACKEND=gl LIBGL_ALWAYS_SOFTWARE=1`. Do not start the GUI or Mixed inbound from `install`.

## Reference sources

Local snapshots under `~/project/myproxy-references/` (retrieved **2026-09-15**, outside this repo) are reading material, not bundled dependencies. Preserve the recorded revision when checking a claim; check `scripts/fetch-mihomo.sh` for the actual bundled version.

| Source | Official source and local directory | Recorded revision | Purpose / license |
| --- | --- | --- | --- |
| Core Text bindings | [Servo fix](https://github.com/servo/core-foundation-rs/commit/6f844cf1a1a18e25b70fcdf1bcdc458555bd2eff) · `ThirdParty/core-text/` | `core-text 21.0.0` plus the descriptor ownership fix | GPUI font lookup, MIT or Apache-2.0 |
| Bundled mihomo source | [MetaCubeX/mihomo v1.19.30](https://github.com/MetaCubeX/mihomo/tree/ac017cdd246ce8bd547653d927e7bf77d7ee73d5) · `mihomo-v1.19.30/` | `v1.19.30`, `ac017cdd246ce8bd547653d927e7bf77d7ee73d5` | Primary reference for default bundled core; GPL-3.0 |
| mihomo comparison binary | [MetaCubeX/mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) | `mihomo-darwin-arm64-v1.19.35.gz`, SHA-256 `82964a173f0c8741e22cf361dd9b78da1e8840c02ec0a1af6b5aa849a684aed7` | Loopback benchmark only, GPL-3.0 |
| Xray channel | [MyProxy Xray](https://github.com/leaperone/myproxy/tree/1ccadc111fe725a36ba3c3e7165cfce29f3e8d29) | `xray`, `1ccadc111fe725a36ba3c3e7165cfce29f3e8d29` | Compare admission, relay and routing architecture |
| Upstream mihomo core | [MetaCubeX/mihomo, Meta branch](https://github.com/MetaCubeX/mihomo/tree/Meta) · `mihomo/` | `Meta`, `ab405bad5beeeac8b003bb01f60f134f6df54471` | Compare newer core behavior; GPL-3.0 |
| mihomo docs | [Website](https://wiki.metacubex.one/) · `Meta-Docs/`, `mihomo-official-pages/` | Docs `main`, `517f4c2303aae17eee681129bde6422e9f7a4e67` | YAML and controller contracts |
| Proxifier for Mac | [Official v3 docs](https://www.proxifier.com/docs/mac-v3/) · `Proxifier-official-docs/` | 7 snapshots (`SOURCE.json`) | User-facing rules/DNS reference; closed-source |
| MClash | [leaperone/MClash](https://github.com/leaperone/MClash) · `MClash/` | `main`, `ba641e5e2ccdb195f9a4edcecef082878725c2c6` | Design comparison only; do not copy restricted source |
| Clash Verge Rev | [clash-verge-rev/clash-verge-rev](https://github.com/clash-verge-rev/clash-verge-rev) · `clash-verge-rev/` | `dev`, `a8e8fe66dc09ed1824e550075aefda382c6da165` | mihomo lifecycle, IPC, health; GPL-3.0 |
| sing-box for Apple | [SagerNet/sing-box-for-apple](https://github.com/SagerNet/sing-box-for-apple) · `sing-box-for-apple/` | `dev`, `fd47fb0debf3f08c7f32c4a9e9c84342bd03f450` | Apple NE lifecycle/control; GPL-3.0-or-later |
| Apple NE & App Groups | [NEDNSProxyManager](https://developer.apple.com/documentation/networkextension/nednsproxymanager) / [NETransparentProxyManager](https://developer.apple.com/documentation/networkextension/netransparentproxymanager) · `apple-networkextension/`, `apple-app-groups/` | DocC JSON snapshots (`SOURCE.json`) | Primary API & entitlement contract |

Key mihomo implementation entry points: `hub/route/configs.go`, `hub/executor/executor.go`, `listener/listener.go`, `dns/server.go`, `component/fakeip/`, `tunnel/tunnel.go`. A config-reload response is not proof that DNS or listeners are ready; mihomo's DNS backend is separate from macOS `NEDNSProxyManager`.

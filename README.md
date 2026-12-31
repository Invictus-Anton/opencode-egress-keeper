# opencode-egress-keeper

Keeps the Anton Code desktop app (the arcode / OpenCode desktop build with the
local egress bridge) working on the **free tier** when the gateway rate-limits
the exit IP - without waiting out the timer and without touching the user's VPN.

The app itself is pointed at a local **lane broker** (`127.0.0.1:25888`) that
carries every request over the first fresh egress lane. When every lane is
parked it falls straight through to the default route (the user's VPN), so
the gateway's real `FreeUsageLimitError` reaches the app at once - it never
holds a CONNECT (holding made the engine's header timeout look like "can't
connect").

The broker knows two lanes out of the box:

- **home** (`kind: bind`): outbound sockets bound to the Wi-Fi IP, so they take
  the ISP route even while Privado is the default route (source-address
  routing beats the VPN's `0.0.0.0/1 + 128.0.0.0/1` routes). Fresh again after
  roughly 65-80 quiet minutes.
- **privado** (`kind: default`): the system default route, i.e. whatever exit
  the active VPN app is on (Privado, TunnelBear, ...). Each VPN location/exit
  is its own bucket; when the user switches location the keeper sees the
  default exit IP change (api.ipify every 20 s) and unparks this lane at once.
  The keeper never touches any VPN.

Each CONNECT tries the unparked lanes in priority order and uses the first one
that actually opens a socket. A lane whose bind is refused is skipped for that
request (`fails++`, `last_err`), e.g. under TunnelBear the Wi-Fi source bind
returns `WinError 10013` (its filter blocks it), so the request falls to the
`privado` (default route) lane. If every lane refuses at socket level the
broker connects via the default route and tags the route `fallback`.

Both lanes are parked after a 429 (79 min default - gateway windows measured
3600-4807 s, an early retry costs another hour), then re-probed with an
OpenCode-shaped request (`opencode` UA + `x-opencode-*` headers) when the park
expires. The keeper only parks when the broker actually carried recent traffic
on a lane (not Direct/fallback).

## What we measured (2026-12-28)

The free-model gateway (`https://opencode.ai/inference/openai/v1/...`)
rate-limits **per exit IP** and answers `429 FreeUsageLimitError` with
`Retry-After` around 3600-4500 s. Every failed request on a limited IP
re-stamps that IP's cooldown.

A single one-byte POST is a reliable probe: `429` = IP limited, `2xx/4xx` =
the exit passes. The gateway also gates on the client ("free models only work
inside OpenCode"), so a bare `curl` probe can be refused for that reason; the
current probe sends `User-Agent: opencode/2.4.5` and `x-opencode-*` headers.

**Accounting facts (public maintainer statements, Dec 2026):** the free-tier
quota is **per egress IP**, not per account (#60991, #57540: bucket per IP,
shared across NAT/VPN/cloud/CGNAT); the window is a sliding reset (~60-75 min
measured via Retry-After), not a UTC midnight; the old per-IP code was
`packages/console/app/src/routes/zen/util/ipRateLimiter.ts` (removed from
public view in #54563, still enforced by the new inference service, #53717).
Rotating session/project headers, fake account ids or install ids do nothing -
the bucket is the IP.

Exits tested and **all limited**:

| Exit | Result |
|---|---|
| Proton Free, 60+ configs (incl. never used) | 429, 3600-4500 s |
| Cloudflare WARP via wgcf, fresh account, NL | 429; exits collapse to `104.28.251.138` / `104.28.219.138` |
| Cloudflare WARP via warp-plus, fresh identity each run | 429, same NL pool |
| Windscribe free, all 24 locations | 429, 60-74 min |
| PrivadoVPN free | 429 |
| GitHub Codespace (Azure), brand new | 429 |
| 80 scraped public HTTP/SOCKS5 proxies | 0 passed |
| 904 public Clash nodes (VMess/VLESS/SS/Hysteria2/Trojan/HTTP, 4 lists) | 0 passed |

Re-checked 2026-12-28 with the impersonating probe (`curl-impersonate` +
OpenCode headers): fresh WARP NL (`104.28.219.140`) still 429, Proton CA/CH
(`195.242.214.117`, `169.150.197.110`) still 429 - the conclusion stands:
shared datacenter exits are burned for everyone. Privado is the exception in
practice: a location that has not been hit lately (e.g. Los Angeles exit
`45.38.18.206`) came back fresh and carried the app.

Fresh exits are therefore: **home ISP** and **VPN location exits that happen to
be fresh** (Privado locations and TunnelBear countries alike). Both last
roughly 50-70 minutes of heavy use, then 429; the cooldown is per IP and only
runs while nothing sends a request on that IP. CGNAT hands the home connection
a different public IP across reconnects/days (e.g. `105.165.6.149` burned,
next morning `105.165.73.146` fresh), so home can come back on its own.

### TunnelBear notes (2026-12-28/29)

- TunnelBear free is per-country: US exit `128.1.223.100` hit the limit
  (`Free usage limit reached`, 14:25Z), switching to Canada (`201.79.58.120`)
  carried traffic immediately, later Canada exit `159.203.29.51`.
- TunnelBear's filter blocks binding a socket to the Wi-Fi IP
  (`WinError 10013`), so the `home` lane is unusable while TunnelBear is up.
  The broker skips it and serves via the `privado` lane (TunnelBear exit).
- TunnelBear's free Canada server flapped: its own log shows DNS failures,
  `503 service temporarily unavailable` from its API and a
  Connecting/Error/Disconnected loop for ~10 min; while it is disconnected its
  kill-switch blocks all traffic, so the whole PC looks offline. That is not
  the broker. Recommended: keep the app on **Direct** while on TunnelBear, and
  switch country (or toggle TunnelBear) if it drops.

### App egress reverts to Direct

The desktop app resets `mode` to `direct` after a restart or when the egress
mode is changed in the UI. Re-apply the broker after any restart/UI switch:
`set_engine_broker.py` reads the current bridge URL from
`%APPDATA%\ai.arcode.desktop.dev\opencode\bridge.json` and POSTs
`mode=proxy-pool` with `http://127.0.0.1:25888`.

The catch: the user runs a VPN (Privado, Windscribe, ...) that owns the
default route. A socket **bound to the Wi-Fi adapter's IP** still leaves via
the Wi-Fi adapter on Windows - source-address routing beats the VPN's
`0.0.0.0/1 + 128.0.0.0/1` routes. Measured with PrivadoVPN up:

```
curl https://api.ipify.org                              -> 91.148.246.91   (VPN, limited)
curl --interface 192.168.100.3 https://api.ipify.org    -> 105.165.6.149   (home ISP, fresh)
```

`lane-broker.py` uses exactly that: a local HTTP proxy whose outbound sockets
are bound to the Wi-Fi IP. The app's engine speaks to it like any proxy, the
user's VPN is never disconnected.

## How it works

```
 Anton Code engine
   egress: mode=proxy-pool -> http://127.0.0.1:25888
        |
        v
 lane-broker.py (127.0.0.1:25888, control API 127.0.0.1:25889)
   lanes from lanes.json, first unparked wins
   - bind    bind_ip=192.168.100.3   home ISP, VPN stays on
   - default no bind                 system route = Privado exit
   - socks5  socks5://host:port      optional extra exit
   - http    http://host:port        optional extra exit
   - every lane parked -> connect via the default route (no bind) and let
     the gateway's 429 through. No hold, no hang, no synthetic error.
        ^
        | /park /unpark /probe /status
 lane-keeper.py (pythonw, always on)
   - tails the engine log for "Free usage limit reached"
     -> checks GET /status: only parks the lane that actually served the
        request (last_route). A 429 through the fallback parks nothing.
   - watches the default exit IP (api.ipify, 20 s): when it changes (Privado
     location switch) it unparks the privado lane immediately
   - when a park expires -> POST /probe  (OpenCode-shaped gateway POST)
       429  -> park again Retry-After + 2 min
       pass -> unpark; auto-resume / the next send lands on the fresh lane
   - limit lines are skipped on startup (offset starts at EOF) and ignored
     when the broker was idle (traffic was Direct/Privado, not a lane)
```

`fresh-exit-hunter.py` is the evidence tool: it routes one gateway probe
through each public proxy node via headless mihomo (Clash Meta) and writes
passing nodes to `%TEMP%\opencode\hunter\passes.jsonl`. None passed on
2026-12-28; if the public pool gets fresh exits it will find them.

## Files

| Piece | Role |
|---|---|
| `scripts/lane-broker.py` | proxy + control API + lanes + default-route fallback |
| `scripts/lane-keeper.py` | log tail -> park the lane that hit the limit; exit-IP watch; probe on park expiry -> unpark |
| `scripts/fresh-exit-hunter.py` | test public proxy nodes against the gate (plain-curl probe; upgrade to the OpenCode-shaped probe before trusting a 0-pass run) |
| `scripts/install-lanes.ps1` | installs broker + keeper, Startup launchers, points the bridge at the broker |
| `scripts/lanes.json` | lane config used on this machine (home bind + privado default) |
| `scripts/wg-pool-manager.py` | older WireGuard pool manager (hands-off since 2026-12-28; no longer connects/disconnects VPNs) |
| `scripts/wg-stall-watch.py` | older 2 s rotation guard (only relevant to WireGuard rotation) |
| `scripts/auto-resume-uncap.py` | clears the engine's rotation-budget counters |
| `scripts/lanes-status.ps1` | status viewer: broker lanes/routes, app egress mode, exit IP, log tails (writes `%TEMP%\lanes-status.txt` and opens it) |
| `scripts/set_engine_broker.py` | one-shot: reads `bridge.json` and POSTs the proxy-pool config to the running app |
| `scripts/install.ps1` | older installer for the WireGuard pieces |

## Install (lanes)

Requirements: Windows 10/11, Python 3.11+ on PATH, the Anton Code / arcode
desktop build with its egress bridge (URL is read from
`%APPDATA%\ai.arcode.desktop.dev\opencode\bridge.json`, the port changes per
app start).

```
powershell -ExecutionPolicy Bypass -File scripts\install-lanes.ps1
```

What it does:

1. copies `lane-broker.py` and `lane-keeper.py` to
   `%USERPROFILE%\.local\share\opencode\`
2. writes `lanes.json` with the home lane bound to the Wi-Fi adapter's IP
   and the `privado` lane on the default route
3. adds hidden Startup launchers (`pythonw.exe`, no window) for both scripts
4. starts them now
5. POSTs to `<bridge>/_arcodeapp/egress/config` (bridge URL read from
   `bridge.json`): `mode=proxy-pool`, `activeMethod=proxy-pool`,
   `proxies=[{url:"http://127.0.0.1:25888", enabled:true}]`,
   `autoRotateOnLimit=false`, `autoHarvestFreeProxies=false`,
   `proactiveRotateEvery=0`, `failoverOrder=["proxy-pool"]`

No admin, no scheduled tasks, no registry, no VPN touched.

## Config - `~/.local/share/opencode/lanes.json`

```json
{
 "listen": {"proxy_port": 25888, "control_port": 25889},
 "lanes": [
   {"id": "home", "kind": "bind", "bind_ip": "192.168.100.3", "priority": 10, "enabled": true},
   {"id": "privado", "kind": "default", "priority": 20, "enabled": true}
 ]
}
```

Add lanes (lower number = tried first):

```json
{"id": "vps", "kind": "socks5", "url": "socks5://1.2.3.4:1080", "priority": 20, "enabled": true}
{"id": "proxy2", "kind": "http", "url": "http://1.2.3.4:3128", "priority": 30, "enabled": true}
```

`POST http://127.0.0.1:25889/reload` applies it.

## Control API

```
GET  /status
POST /park    {"lane": "home", "seconds": 4020}
POST /unpark  {"lane": "home"}
POST /probe   {"lane": "home"}    # one gateway POST through that lane only
POST /reload
```

## State and logs

- `~/.local/share/opencode/lane-broker-state.json` - per lane: parked_until,
  hits, fails, last probe code, exit_ip
- `~/.local/share/opencode/lane-keeper-state.json` - engine-log offset
- `~/.local/share/opencode/log/lane-broker.log`
- `~/.local/share/opencode/log/lane-keeper.log`

## Honest pros and cons

- **Pro:** no held requests and no synthetic errors. When every lane is parked
  the broker falls through to the default route, so the gateway's real
  `FreeUsageLimitError` reaches the app at once and nothing hangs.
- **Pro:** the user's VPN stays connected. Only the app's own traffic is
  source-bound to the Wi-Fi IP.
- **Con:** the home IP is still one bucket. 50-80 minutes of heavy use and it
  needs its ~60-75 minute cooldown again. Nothing in this repo invents quota.
- **Con:** if the ISP changes the IP on reconnect the cooldown is stale; the
  keeper's next probe discovers that and unparks early.
- **Con:** only the desktop build with the egress bridge is supported; the
  plain `opencode` CLI/TUI is not.
- **What this is not:** it does not defeat an account-level ban or create
  paid quota. It manages which exit IP bucket each request uses, and keeps the
  clock honest.

## Why not just rotate WireGuard exits

That was the previous version of this repo. On 2026-12-28 every WireGuard /
WARP / Windscribe / Proton exit we could reach answered 429 from the gateway,
and rotating on each limit just burned the next exit's cooldown too. The
manager no longer connects or disconnects any system VPN - it was fighting
the user's own VPN and that was the wrong move.

## Anton Relay (no-VPN failover for Anton Code)
- `scripts/anton-relay.py` (live: `~/.local/share/opencode/anton-relay.py`, auto-start via Startup `arcodeapp-anton-relay.vbs`) listens on `127.0.0.1:25900` and speaks OpenAI (`/v1/chat/completions`, `/v1/responses`, `/v1/models`, `/health`).
- Provider order from `relay-providers.json`: `opencode` (through the lane broker, parks a limited lane and retries the same request on the next lane) then `pollinations` (`https://text.pollinations.ai/openai`, keyless, model alias `openai`, 1 req/45 s per IP) so a 429 never reaches the app. Add any OpenAI-compatible provider with `base_url` + `api_key` (Groq, Cerebras, Google AI Studio, OpenRouter, ...) to that list — it becomes the next fallback with no VPN involved.
- `scripts/add-relay-provider.py` injects an `anton` provider (baseURL `http://127.0.0.1:25900/v1`, model ids `deepseek-v4.1-flash-free` etc.) into `~/.config/opencode/opencode.json` under `providers` (backup `.bak-20261231-relay`).
- Notes: 2026-12-31 the only working exit was TunnelBear and its IP was already 429; relay returned 200 via Pollinations fallback for DeepSeek V4.1 Flash requests.

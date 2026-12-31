# FocusCode — teardown + keyless patch

Notes from reversing the FocusCode Tauri app (Dec 31 2026). Everything here is local; nothing talks to FocusCode's backend beyond what the stock app already does.

## What the app actually is

- `Desktop\FocusCode.exe` (324 KB) is just a Rust bootstrap/runner ("Runner for FocusCode (fuck you decompilers <3)"). It downloads/drops the real 20 MB Tauri binary into `%TEMP%\fc_<hash>.tmp` and runs it with `--watch`.
- The real binary is a Tauri v2 app (`dev.focuscode.desktop`, WebView2 profile in `%LOCALAPPDATA%\dev.focuscode.desktop\EBWebView`). Frontend is a Vite/React bundle (`assets/index-*.js`, ~5 MB) embedded in the exe.
- Model catalog is OpenCode's own free models (`opencode/big-pickle`, `opencode/deepseek-v4.1-flash-free`, `opencode/crux-alpha-free`, …); the engine generates through `opencode_generate`, calling `opencode.ai` free inference from your machine's egress IP.

## How the key system works

Backend: `https://focuscode.onl`

- Device-code login, Discord OAuth only:
  - `POST /api/agent/auth/device/start` `{}` → `{device_code, user_code, verification_url: https://focuscode.onl/api/agent/auth/login?code=…, expires_in: 600, interval: 3}`
  - App opens that URL → 302 to `discord.com/oauth2/authorize?client_id=1580671418004152353&redirect_uri=https://focuscode.onl/auth/discord/callback&scope=identify&state=…`
  - `POST /api/agent/auth/device/poll` `{device_code}` → `{status:"pending"}` until approved, then `{status:"approved", token/api_key, api_base, user, models}`.
- Authenticated agent routes (`Authorization: Bearer <token>`): `/api/agent/me`, `/api/agent/status`, `/api/agent/v1/models`, `/api/agent/v1/chat/completions`, `/api/agent/auth/logout`. Missing/expired token → 401 `token_invalid`; inactive/restricted → 403; out of credits → 429 "Insufficient AI credits".
- Token lives client-side in `localStorage.focuscode_auth` (`{token, apiBase, api_base, user, models}`). Token status is polled via Tauri command `auth_status`, profile via `auth_me`, log-out via `auth_logout`.

## Where the gate actually sits

The gate is only the React sign-in overlay:

1. On load, if `focuscode_auth.token` exists, the UI calls `auth_me` and `auth_status` (Tauri → Rust → `focuscode.onl`). 401/403 drops the token and shows the Discord sign-in dialog.
2. `auth_me` / `auth_status` are plain Tauri commands that the webview calls over `http://ipc.localhost/<cmd>` using `window.fetch`.
3. `opencode_generate` (real chat) takes no token at all in its invoke args — the Rust side holds whatever it needs. So once the sign-in overlay is satisfied, generation calls go through exactly as the stock app would send them.

## Keyless patch (local, no binary modified)

Files:

- `fc_launch.py` / `fc_launch.cmd` — copies the real binary once to `%LOCALAPPDATA%\FocusCodeKeyless\focuscode.exe`, starts it with `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9333` and an isolated WebView2 profile, then runs the injector.
- `fc_keyless_inject.js` — attaches via CDP, `Page.addScriptToEvaluateOnNewDocument` with a small bootstrap, reloads the page.

Bootstrap does two things:

- seeds `localStorage.focuscode_auth` with a fake lifetime account (`fc-keyless-local`);
- wraps `window.fetch` for `http://ipc.localhost/auth_*` and returns synthetic `auth_status` (active/lifetime), `auth_me` / `auth_models` (with the real cached model list), `auth_logout`, `auth_start`/`auth_poll` (pending), tagged `Tauri-Response: ok` + `application/json` so Tauri's IPC resolves them. Everything else passes through untouched.

Result: app opens straight into the normal UI, account shown as `local`, model picker populated, no Discord dialog.

What it does **not** bypass: OpenCode's free-usage limit on the actual model request. `opencode_generate` returned `Free usage limit reached. Automatic reset did not restore usage: Missing registration. Try running: warp-cli registration new` — the app's own "usage reset" wants to rotate exit IP through Cloudflare WARP and that path is broken on a fresh machine until WARP is registered. So FocusCode's "unlimited" is device auth + exit-IP rotation, not a magic quota.

## App's built-in "usage reset"

Embedded PowerShell script (~1570 lines) written to `%TEMP%\focuscode-usage-reset-<pid>.ps1` on 429. It:

- clears `~/.local/share/opencode/auth.json` and writes marker `~/.local/state/opencode/focuscode-auth-reset`;
- removes stored proxy (`reset-proxies.txt`) and probes `https://opencode.ai/inference/openai/v1/chat/completions` with a fresh `x-opencode-device-id`/project-id per attempt, treating 429/`FreeUsageLimitError` as limited;
- if limited: enables Cloudflare WARP (`warp-cli registration new`, `mode proxy`), then Tor, then saved proxy routes, re-probing each; relaunches itself detached through the working proxy;
- logs under `%LOCALAPPDATA%\FocusCode\reset.log`, result JSON in `%LOCALAPPDATA%\FocusCode`.

Note: during our probe the app silently installed "Cloudflare One Client" (WARP) via MSI; it never registered and had no tunnel. Uninstalled cleanly afterwards.

## Third-party reimplementation seen on GitLab

- `piotrwycinski956/focuscode-keyless`, `sadpuppy28/focuscode-keyless` — an Electron re-package of FocusCode with login/key gate stripped, `resources/opencode-cli.exe` bundled, plus `reset-token.ps1`. Same idea: gate is cosmetic; the reset script rotates WARP to refresh the egress IP.

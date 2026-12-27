# opencode-egress-keeper

Keeps the Anton Code desktop app (the arcode / OpenCode desktop build with the
local egress bridge) on a **fresh WireGuard exit** whenever the free tier
rate-limits the current exit — automatically, in place, mid-session, with no
clicking around in the UI.

> **What this is not:** it does not create quota and it does not defeat an
> account-level cap. It rotates the egress IP bucket the free tier counts
> against, so a limited exit is swapped for a clean one instead of waiting.
> Read [Honest pros and cons](#honest-pros-and-cons) before using it.

## How it works

Free-tier quotas are counted per egress IP bucket (IPv4 `/32`, IPv6 `/64`).
A new WireGuard tunnel usually gives a new exit IP, which is a fresh bucket.

```
 free-limit hit
      │
      ▼
 engine auto-resume ──► rotate tunnel ──► resume session
      │                                        │
      │   fails or slow (>22 s)                │ no request (>9 s)
      ▼                                        ▼
 wg-stall-watch.py (2 s poll) ──► POST /_arcodeapp/egress/rotate
      │
      ▼
 wg-pool-manager.py (1 min health task)
   ├─ exitHealth ledger: 429s in 24 h, last good, probation
   ├─ ranked enabled order (healthy first, probation last)
   ├─ parks exits that get re-limited within 2 min
   ├─ recycles parked exits: 20 min → 40 min → hard 24 h floor
   └─ cleans stale wireproxy processes, follows engine rotations
```

| Piece | Role |
|---|---|
| `scripts/wg-pool-manager.py` | pool manager: rankings, ledger, parking, recycling, health, probe, restore |
| `scripts/wg-stall-watch.py` | 2 s fast guard: rotates if the engine's reset fails or a resume stalls |
| `scripts/auto-resume-uncap.py` | clears the engine's rotation-budget counters (`12/h`, `2 per session`, `25 s` pacing) so heals never stop |
| `scripts/install.ps1` | copies scripts, registers the two scheduled tasks, installs the Startup launchers |

## Requirements

- Windows 10/11
- The **Anton Code / arcode desktop build** with the local egress bridge
  (`%APPDATA%\ai.arcode.desktop.dev\opencode\bridge.json`, endpoints under
  `/_arcodeapp/egress`). This is required: the plain official `opencode`
  CLI/TUI does not expose that bridge or the engine files these scripts watch,
  so it is **not supported out of the box**. Other builds exposing the same
  bridge work too.
- Python 3.11+ on `PATH` (the `pythonw.exe` of the same install is used)
- One or more **Proton Free WireGuard `.conf`** profiles imported into the app's
  egress pool. The scripts never read or log WireGuard keys — they talk to the
  app's local bridge, which owns the configs.
- Proton Free allows **one active WireGuard tunnel per account** at a time.
  All probing in the manager happens only while egress is on Direct, never on
  top of the live tunnel.

## Install

1. Get the files, either way:
   - **Download ZIP:** on the GitHub page click **Code → Download ZIP**, then
     right-click the zip → **Extract All** (keep the folder structure).
   - **Clone:** `git clone https://github.com/Invictus-Anton/opencode-egress-keeper.git`
2. Open PowerShell inside the extracted/cloned folder (in Explorer: click the
   address bar, type `powershell`, press Enter), then run — normal user is
   enough:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

The script copies the three `.py` files to
`%USERPROFILE%\.local\share\opencode\`, registers:

- `arcodeapp-wg-manager-health` — runs `wg-pool-manager.py health` every minute
- `arcodeapp-wg-manager-probe` — runs `wg-pool-manager.py probe` every 10 minutes

and drops two hidden Startup launchers for `wg-stall-watch.py` and
`auto-resume-uncap.py`.

### Verify it is alive

```powershell
Get-ScheduledTask arcodeapp-wg-manager-health, arcodeapp-wg-manager-probe |
  Select-Object TaskName, State

Get-Content "$env:USERPROFILE\.local\share\opencode\log\wg-pool-manager.log" -Tail 10
Get-Content "$env:USERPROFILE\.local\share\opencode\log\wg-stall-watch.log" -Tail 5
Get-Content "$env:USERPROFILE\.local\share\opencode\log\auto-resume-uncap.log" -Tail 5
```

Manual commands:

```powershell
python "$env:USERPROFILE\.local\share\opencode\wg-pool-manager.py" health
python "$env:USERPROFILE\.local\share\opencode\wg-pool-manager.py" probe
python "$env:USERPROFILE\.local\share\opencode\wg-pool-manager.py" restore   # back to WireGuard from Direct
python "$env:USERPROFILE\.local\share\opencode\wg-pool-manager.py" status
```

## Tuning

All knobs are constants at the top of each script (edit the copy in
`%USERPROFILE%\.local\share\opencode\` or edit here and re-run `install.ps1`):

**`wg-pool-manager.py`**

| Constant | Default | Meaning |
|---|---|---|
| `STALL_GRACE_SEC` | 12 | resume sent with no request for this long counts as stalled (backup to the 2 s watcher) |
| `STALL_MAX_AGE_SEC` | 900 | ignore older stalls when scanning the diag log |
| `BAD_HOP_SEC` | 120 | a limit hit within this many seconds of a resume marks that exit as bad |
| `RECYCLE_BASE_MIN` | 20 | first cooldown for a parked exit (minutes) |
| `RECYCLE_MAX_MIN` | 180 | exponential cap for first-time parks |
| hard floor | 24 h | exits with 2+ burns wait at least this long from the last burn |
| `MAX_PARKED_PROBES` | 4 | parked exits health-probed per probe run (Direct mode only) |
| `PARKED_RETEST_BASE_SEC` | 600 | backoff base for failed probes |
| `PARKED_RETEST_MAX_SEC` | 3600 | backoff cap |

**`wg-stall-watch.py`**: `ROTATE_COOLDOWN` (45 s), `RESET_WAIT` (22 s),
`SPOOF_WAIT` (9 s).

The noclick toggle: set `autoRotateOnLimit` in the app's egress settings; these
scripts assume it is on so the engine calls its own heal hook.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `health: bridge unreachable` | app not running or bridge port changed | bridge URL is re-read from `bridge.json`; start the app |
| Live request dies with `ECONNRESET` right after a park | active index moved, cleanup killed the tunnel in use | fixed: parking works on a fresh config and never disables the active tunnel |
| Auto-switch fired but limit is back in seconds | landed on a burned exit / rolling cap | ledger parks it; restart on WireGuard or wait for recycle |
| "reset at 5:57 PM" → then later "wait till 7:40" | server-side rolling cap that can follow the account, not the IP | no exit swap clears that; only time does |
| `all WireGuard profiles failed to pass traffic` | Proton endpoint down or network blocked | manager falls back to Direct and retries every 60 s |
| Everything stuck on Direct | `restore` was not called or restore fails | `python wg-pool-manager.py restore`, check log |

## Honest pros and cons

**Pros**

- No clicks: limit → rotate → resume → request lands on a fresh exit in seconds.
- In-place: no restarting the client, no clearing logins, no editing `auth.json`.
- Self-healing pool: dead exits are parked, re-tested later, and ranked last
  until they prove healthy again.
- No Tor, no public proxy lists: WireGuard exits are fast and stable; Tor stays
  in the app's failover chain only as a last resort.
- Requests come from the official `opencode` engine, so its TLS fingerprint
  matches without custom proxies.

**Cons and limits**

- Quota is still consumed; a fresh bucket just means it is not *that* bucket.
  Under heavy use a pool of Free exits can still run dry.
- An account-level or rolling cap cannot be bypassed by an IP swap.
- Proton Free = one tunnel at a time, so a true parallel multi-exit pool is not
  possible on Free.
- A rotating exit to dodge free-tier buckets may conflict with the provider's
  terms and a gateway can change how it counts at any time. Use at your own
  risk; support the project if you rely on it.
- Windows-first, and the bridge endpoint (`/_arcodeapp/egress`) is specific to
  the arcode desktop build.

## License

MIT — see [LICENSE](LICENSE).

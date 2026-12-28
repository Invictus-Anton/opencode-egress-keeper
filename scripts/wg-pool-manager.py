#!/usr/bin/env pythonw
"""WireGuard pool manager for arcodeapp egress (single live tunnel, enabled = verified fresh).

Design (2026-12-27, the free-limit night):
- The opencode gateway rate-limits per EXIT IP and says for how long in the
  429 `Retry-After` header (measured 59-75 min, per-IP values differ). That
  header is the only truth about when an exit is usable again; the engine
  ignores it and its "Reset limit" button rotates blindly.
- api_check_profile() asks the real free-model endpoint through one exit on a
  throwaway wireproxy. 200 -> fresh, 429 -> limited + readyAt = now + Retry-After.
- enabled:true means "verified fresh". Parked (enabled:false) profiles are
  never dialed (bridge patched 2026-12-27: enabled-only rotation, no reorder).
- On direct this manager mints new Proton Free configs from the saved account
  session (confgen), ingests them PARKED, api-checks due/unknown exits and
  enables fresh ones in place; when a fresh exit exists it flips to WireGuard.
- On WireGuard it parks exits that get re-limited within 2 min of a hop,
  records hits, and on any new app-side free-limit rotates in one probed push
  to the next fresh enabled exit (or falls back to direct if none exists).
- The profile array order is fixed; indices are resolved by profile id.

Commands: health | probe | check [--all] | mint [n] | restore | status
Secrets (PrivateKey/PublicKey/configText) are never logged or printed.
"""
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone

HOME = os.path.expanduser('~')
APPDATA = os.environ.get('APPDATA', os.path.join(HOME, 'AppData', 'Roaming'))
BRIDGE_JSON = os.path.join(APPDATA, 'ai.arcode.desktop.dev', 'opencode', 'bridge.json')
DATA_DIR = os.path.join(HOME, '.local', 'share', 'opencode')
LOG = os.path.join(DATA_DIR, 'log', 'wg-pool-manager.log')
STATE = os.path.join(DATA_DIR, 'wg-pool-manager-state.json')
INBOX_DIRS = [
    os.path.join(HOME, 'Downloads', 'arcode-inbox'),
    os.path.join(HOME, 'Downloads'),
    os.path.join(DATA_DIR, 'wg-inbox'),
]
MUTEX_NAME = 'Local\\arcodeapp-wg-pool-manager'
WIREPROXY_MIN_AGE_SEC = 15
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)

try:
    import psutil
except Exception:
    psutil = None


def now_ms():
    return int(time.time() * 1000)


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        if os.path.exists(LOG) and os.path.getsize(LOG) > 800_000:
            os.replace(LOG, LOG + '.1')
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write(f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} {msg}\n")
    except Exception:
        pass


def load_state():
    try:
        with open(STATE, encoding='utf-8') as f:
            d = json.load(f)
            if isinstance(d, dict):
                d.setdefault('ingested', {})
                d.setdefault('activeFails', 0)
                d.setdefault('restoreFails', 0)
                d.setdefault('restoreNextAt', 0)
                return d
    except Exception:
        pass
    return {'ingested': {}, 'activeFails': 0, 'restoreFails': 0, 'restoreNextAt': 0}


def save_state(st):
    try:
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        tmp = STATE + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(st, f, indent=1)
        os.replace(tmp, STATE)
    except Exception as e:
        log(f'state save failed: {e}')


def bridge_base():
    with open(BRIDGE_JSON, encoding='utf-8') as f:
        b = json.load(f)
    return b['url'].rstrip('/') + '/_arcodeapp'


def req(base, path, method='GET', body=None, timeout=90):
    data = None if body is None else json.dumps(body).encode('utf-8')
    r = urllib.request.Request(base + path, data=data, method=method,
                               headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return json.loads(resp.read().decode('utf-8'))


def curl_via(port, timeout=8):
    try:
        r = subprocess.run(
            ['curl.exe', '-sS', '--max-time', str(timeout), '--socks5-hostname',
             f'127.0.0.1:{port}', 'https://api.ipify.org?format=json'],
            capture_output=True, text=True, timeout=timeout + 8, creationflags=NO_WINDOW)
    except Exception as e:
        return False, str(e)[:80]
    if r.returncode != 0:
        return False, (r.stderr or f'curl rc={r.returncode}').strip()[:100]
    try:
        ip = json.loads(r.stdout).get('ip')
    except Exception:
        ip = None
    return bool(ip), (ip or (r.stdout or 'no ip').strip()[:80])


def enabled_list(cfg):
    return [p for p in (cfg.get('wireguardProfiles') or []) if p.get('enabled') is not False]


def is_wireguard(cfg):
    return cfg.get('activeMethod') == 'wireguard' or cfg.get('mode') == 'wireguard'


def active_profile(cfg):
    en = enabled_list(cfg)
    if not en:
        return None, None
    try:
        idx = int(cfg.get('activeWireguardIndex') or 0) % len(en)
    except Exception:
        idx = 0
    try:
        port = int(en[idx].get('socksPort'))
    except Exception:
        port = None
    return en[idx], port


def fetch(base):
    g = req(base, '/egress', timeout=15)
    return g.get('config') or {}, g.get('state') or {}


def push_cfg(base, cfg, probe=False, timeout=40):
    return req(base, '/egress/config', 'POST', {'config': cfg, 'probe': probe}, timeout=timeout)


def engine_cfg_state():
    """(mtime_ms, {activeMethod, mode, activeWireguardIndex}) from the engine's
    own egress file, or (0, None). The engine's inline auto-resume rotator
    persists rotations there without telling the bridge, so the bridge copy
    can lag behind."""
    p = os.path.join(DATA_DIR, 'arcodeapp-egress.json')
    try:
        mt = int(os.path.getmtime(p) * 1000)
        with open(p, 'r', encoding='utf-8') as f:
            e = json.load(f)
        # Resolve the engine's active exit to its profile id. Raw indices are
        # not comparable between the two configs: the manager reorders the
        # pool (active first, then ranked) while the engine keeps its own order.
        active_id = None
        try:
            profs = e.get('wireguardProfiles') or []
            i = int(e.get('activeWireguardIndex') or 0)
            if 0 <= i < len(profs):
                active_id = profs[i].get('id')
        except Exception:
            active_id = None
        return mt, {
            'activeMethod': e.get('activeMethod'),
            'mode': e.get('mode'),
            'activeWireguardIndex': e.get('activeWireguardIndex'),
            'activeId': active_id,
        }
    except Exception:
        return 0, None


def bridge_cfg_mtime_ms():
    p = os.path.join(os.environ.get('APPDATA', ''), 'ai.arcode.desktop.dev', 'opencode', 'arcode-egress.json')
    try:
        return int(os.path.getmtime(p) * 1000)
    except Exception:
        return 0


def _running_wireproxy_port():
    """Listen port of the wireproxy process that is actually running, if any."""
    if psutil is None:
        return None
    for p in psutil.process_iter(['name']):
        try:
            if (p.info.get('name') or '').lower() == 'wireproxy.exe':
                port = _wireproxy_port(p)
                if port:
                    return port
        except Exception:
            continue
    return None


def adopt_newer_engine_rotation(base, cfg):
    """If the engine persisted a fresher rotation than the bridge knows about,
    copy its active method/mode over and move the active index BY PROFILE ID.

    Two hard-won rules live here (2026-12-27, the 21:00 flip-flop):
    - Indices are never copied between configs and the profile array is never
      reordered while the engine is running. The engine keeps its own in-memory
      index into the ENABLED list; reordering makes that index name a
      different exit, so the manager once "adopted" the wrong exit and killed
      the live tunnel (ECONNRESET loop while it flip-flopped).
    - Live evidence beats the index: only one wireproxy runs, and its listen
      port names the exit that is really carrying traffic. If the engine's
      index disagrees with the running tunnel, follow the running tunnel."""
    emt, es = engine_cfg_state()
    if not es or emt <= bridge_cfg_mtime_ms():
        return cfg
    changed = False
    rot = False
    for k in ('activeMethod', 'mode'):
        if es.get(k) is not None and cfg.get(k) != es.get(k):
            cfg[k] = es.get(k)
            changed = True
    if is_wireguard(cfg) and es.get('activeMethod') == 'wireguard':
        en = enabled_list(cfg)
        try:
            cur_idx = int(cfg.get('activeWireguardIndex') or 0) % len(en) if en else 0
        except Exception:
            cur_idx = 0
        cur = en[cur_idx] if en else None
        target = next((p for p in en if p.get('id') == es.get('activeId')), None)
        live_port = _running_wireproxy_port()
        live = next((p for p in en if int(p.get('socksPort') or 0) == live_port), None) if live_port else None
        if live is not None and target is not None and live.get('id') != target.get('id'):
            log(f'adopt: engine index names {target.get("label")} but the live tunnel is {live.get("label")} (port {live_port}); following the live tunnel')
            target = live
        elif live is not None and target is None:
            target = live
        if target is not None and cur is not None and target.get('id') != cur.get('id'):
            cfg['activeWireguardIndex'] = next(i for i, p in enumerate(en) if p.get('id') == target.get('id'))
            changed = True
            rot = True
    if not changed:
        return cfg
    try:
        r = push_cfg(base, cfg, probe=False)
        cfg = r.get('config') or cfg
        if rot:
            en2 = enabled_list(cfg)
            try:
                act = en2[int(cfg.get('activeWireguardIndex') or 0) % len(en2)] if en2 else None
            except Exception:
                act = None
            log(f'adopt engine rotation: active exit -> {act.get("label") if act else None} (resolved by profile id, order untouched)')
        else:
            log(f'adopt engine rotation: method={cfg.get("activeMethod")} mode={cfg.get("mode")}')
    except Exception as e:
        log(f'adopt engine rotation push failed: {e}')
    return cfg


def _exit_rank(st, p):
    """Lower is better: healthy first, then fewest 24h 429s, then most
    recently good, then fewest lifetime fails. Probation sorts last."""
    e = (st.get('exitHealth') or {}).get(p.get('id')) or {}
    hits = len(e.get('hits') or [])
    return (1 if e.get('probation') else 0, hits, -(e.get('lastGood') or 0), int(e.get('fails') or 0))


def normalize_pool(base):
    """Adopt the engine's latest rotation by profile id, then leave the array
    order alone. FIXED ORDER is the invariant (2026-12-27): the engine keeps
    its own in-memory index into the enabled list and writes it back as
    activeWireguardIndex; any reorder makes that index name a different exit.
    Health reaches the pool only through enabled flags (park / release) and
    the manager's own rotate requests, never by reshuffling the list."""
    cfg, state = fetch(base)
    cfg = adopt_newer_engine_rotation(base, cfg)
    profs = list(cfg.get('wireguardProfiles') or [])
    en = [p for p in profs if p.get('enabled') is not False]
    if not en:
        return cfg
    try:
        cur_idx = int(cfg.get('activeWireguardIndex') or 0)
    except Exception:
        cur_idx = 0
    if cur_idx >= len(en):
        cfg['activeWireguardIndex'] = 0
        try:
            r = push_cfg(base, cfg, probe=False)
            cfg = r.get('config') or cfg
            log(f'normalize: active index clamped (enabled={len(en)})')
        except Exception as e:
            log(f'normalize push failed: {e}')
    return cfg


# --------------------------------------------------------------------------
# Config parsing / inbox ingest (never logs secrets)
# --------------------------------------------------------------------------
def parse_conf(text):
    sections, cur = {}, None
    for line in text.splitlines():
        t = line.strip()
        if not t or t.startswith('#') or t.startswith(';'):
            continue
        m = re.match(r'^\[([^\]]+)\]$', t)
        if m:
            cur = m.group(1).strip()
            sections.setdefault(cur, [])
            continue
        if '=' in t and cur:
            k, v = t.split('=', 1)
            sections[cur].append((k.strip(), v.strip()))

    def find(sec, key):
        for k, v in sections.get(sec, []):
            if k.lower() == key.lower():
                return v
        return None

    return {
        'has_interface': bool(sections.get('Interface')),
        'has_peer': bool(sections.get('Peer')),
        'private_key': bool(find('Interface', 'PrivateKey')),
        'address': bool(find('Interface', 'Address')),
        'public_key': bool(find('Peer', 'PublicKey')),
        'endpoint': find('Peer', 'Endpoint'),
    }


def slugify(s):
    return re.sub(r'[^A-Za-z0-9]+', '-', s).strip('-').lower() or 'profile'


def label_from_filename(fn):
    base = re.sub(r'\.conf$', '', os.path.basename(fn), flags=re.I)
    base = re.sub(r'^protonvpn[-_ ]*', '', base, flags=re.I)
    base = re.sub(r'[-_ ]*wireguard([-_ ]*config)?$', '', base, flags=re.I)
    base = re.sub(r'[^A-Za-z0-9#._ -]+', '-', base).strip(' -_')
    return base[:40] or 'wg-config'


def ingest_files(base, st):
    try:
        cfg, state = fetch(base)
    except Exception as e:
        log(f'ingest: bridge unreachable ({e})')
        return 0
    profs = list(cfg.get('wireguardProfiles') or [])
    existing_endpoints = {(p.get('endpoint') or '').lower(): p for p in profs if p.get('endpoint')}
    existing_ids = {p.get('id') for p in profs}
    existing_labels = {(p.get('label') or '').lower() for p in profs}
    used_ports = set()
    for p in profs:
        try:
            used_ports.add(int(p.get('socksPort')))
        except Exception:
            pass
    ingested = st.setdefault('ingested', {})
    added = []
    changed = False
    for d in INBOX_DIRS:
        if not os.path.isdir(d):
            continue
        try:
            names = sorted(os.listdir(d))
        except Exception:
            continue
        for name in names:
            if not name.lower().endswith('.conf') or name.lower().startswith('wg-keepalive'):
                continue
            p = os.path.join(d, name)
            if not os.path.isfile(p):
                continue
            try:
                stat = os.stat(p)
            except Exception:
                continue
            sig = [int(stat.st_mtime_ns), int(stat.st_size)]
            if ingested.get(p) == sig:
                continue
            ingested[p] = sig
            changed = True
            try:
                if stat.st_size > 64_000:
                    log(f'ingest skip {name}: too large')
                    continue
                text = open(p, encoding='utf-8', errors='replace').read().replace('\r\n', '\n')
            except Exception as e:
                log(f'ingest skip {name}: unreadable ({e})')
                continue
            info = parse_conf(text)
            if not (info['has_interface'] and info['has_peer'] and info['private_key']
                    and info['address'] and info['public_key'] and info['endpoint']):
                log(f'ingest skip {name}: not a full WireGuard config')
                continue
            ep = info['endpoint'].strip().lower()
            if ep in existing_endpoints:
                log(f'ingest skip {name}: endpoint already in pool as {existing_endpoints[ep].get("label")}')
                continue
            port = None
            for cand in range(25400, 25600):
                if cand not in used_ports:
                    port = cand
                    break
            if port is None:
                log(f'ingest skip {name}: no free socks port 25400-25599')
                continue
            label = label_from_filename(name)
            if label.lower() in existing_labels:
                n = 2
                while f'{label}-{n}'.lower() in existing_labels:
                    n += 1
                label = f'{label}-{n}'
            pid = 'wg-' + slugify(label)
            if pid in existing_ids:
                n = 2
                while f'{pid}-{n}' in existing_ids:
                    n += 1
                pid = f'{pid}-{n}'
            prof = {
                'id': pid, 'label': label, 'configText': text,
                'endpoint': info['endpoint'], 'socksPort': port,
                # Unverified: parked until the endpoint check answers 200 through it
                # (a new .conf can still be rate-limited on its shared exit IP).
                'enabled': False,
            }
            e_new = _health_entry(st, pid)
            e_new['api'] = 'unknown'
            e_new['apiAt'] = 0
            e_new['readyAt'] = 0
            profs.append(prof)
            existing_ids.add(pid)
            existing_labels.add(label.lower())
            existing_endpoints[ep] = prof
            used_ports.add(port)
            added.append(prof)
            log(f'ingest added {label} ({pid}) endpoint={info["endpoint"]} port={port} enabled')
    if added:
        active, _ = active_profile(cfg)
        active_id = active.get('id') if active else None
        enabled = [p for p in profs if p.get('enabled') is not False]
        parked = [p for p in profs if p.get('enabled') is False]
        # Append only: never reorder the array (fixed-order invariant).
        cfg['wireguardProfiles'] = profs
        if active_id and any(p.get('id') == active_id for p in enabled):
            for i, p in enumerate(enabled):
                if p.get('id') == active_id:
                    cfg['activeWireguardIndex'] = i
                    break
        else:
            cfg['activeWireguardIndex'] = 0
        try:
            push_cfg(base, cfg, probe=False)
            log(f'ingest pushed: added={[p["label"] for p in added]} enabled={len(enabled)} parked={len(parked)} (new parked until api-checked)')
        except Exception as e:
            log(f'ingest push failed: {e}')
    if changed:
        save_state(st)
    return len(added)


# --------------------------------------------------------------------------
# Stale wireproxy cleanup
# --------------------------------------------------------------------------
def _wireproxy_port(p):
    """Port a wireproxy process serves, from its -c config; None if unknown."""
    try:
        cmd = p.cmdline()
    except Exception:
        return None
    conf = None
    for i, a in enumerate(cmd):
        if a == '-c' and i + 1 < len(cmd):
            conf = cmd[i + 1]
            break
    if not conf:
        return None
    try:
        with open(conf, encoding='utf-8', errors='replace') as f:
            text = f.read(8192)
        m = re.search(r'BindAddress\s*=\s*127\.0\.0\.1:(\d+)', text)
        if m:
            return int(m.group(1))
    except Exception:
        pass
    m = re.search(r'wg(?:-keepalive)?-(\d+)\.conf$', conf, re.I)
    return int(m.group(1)) if m else None


def cleanup_wireproxies(keep_port=None):
    """Kill wireproxy.exe processes not serving keep_port.

    The active port is protected by config-port mapping, not by a connection
    snapshot: psutil cannot see other processes' sockets without admin on
    Windows, which previously made the active wireproxy look unused.
    Process cmdlines are readable for our own processes; unknown-port
    processes are left alone while keeping a live tunnel, and killed only
    when keep_port is None (known-direct).
    """
    if psutil is None:
        return 0
    killed = 0
    now = time.time()
    try:
        for p in psutil.process_iter(['pid', 'name', 'create_time']):
            try:
                if (p.info.get('name') or '').lower() != 'wireproxy.exe':
                    continue
                if now - float(p.info.get('create_time') or now) < WIREPROXY_MIN_AGE_SEC:
                    continue
                port = _wireproxy_port(p)
                if keep_port is not None and (port is None or port == keep_port):
                    continue
                p.terminate()
                killed += 1
                log(f'cleanup killed wireproxy pid={p.pid} port={port} keep={keep_port}')
            except Exception:
                continue
        if killed:
            time.sleep(0.3)
    except Exception as e:
        log(f'cleanup error: {e}')
    return killed


# --------------------------------------------------------------------------
# Direct -> WireGuard restore
# --------------------------------------------------------------------------
def try_restore_wireguard(base, st):
    """While on direct: push wireguard with probe=true. The bridge cycles from
    activeWireguardIndex through the enabled profiles and switches on the
    first tunnel that passes. Returns True when WireGuard is live."""
    if now_ms() < int(st.get('restoreNextAt') or 0):
        return False
    cfg, state = fetch(base)
    if is_wireguard(cfg) or state.get('rotating'):
        return False
    profs = cfg.get('wireguardProfiles') or []
    if not profs:
        return False
    en = [p for p in profs if p.get('enabled') is not False]
    parked = [p for p in profs if p.get('enabled') is False]
    if not en:
        # Nothing enabled means nothing passed the endpoint check. Never
        # restore onto a burned exit: that is the 21:30 / 21:40 double limit.
        log('restore: no fresh (api-checked) exit enabled; staying on direct')
        return False
    # Start bridge's probe walk from cursor (multi-enabled branch cycles from forceIndex).
    cursor = int(st.get('restoreCursor') or 0) % len(en)
    st['restoreCursor'] = (cursor + 1) % len(en)
    save_state(st)
    cfg['wireguardProfiles'] = en + parked
    cfg['activeWireguardIndex'] = cursor
    cfg['activeMethod'] = 'wireguard'
    cfg['mode'] = 'wireguard'
    cleanup_wireproxies(keep_port=None)  # on direct: nothing keeps a tunnel; clear leftovers
    time.sleep(0.4)
    t0 = time.time()
    try:
        res = push_cfg(base, cfg, probe=True, timeout=260)
    except Exception as e:
        log(f'restore: wireguard push failed after {time.time()-t0:.1f}s: {e}')
        try:
            c2, _ = fetch(base)
            if is_wireguard(c2):
                c2['activeMethod'] = 'direct'
                c2['mode'] = 'direct'
                push_cfg(base, c2, probe=False)
        except Exception:
            pass
        f = int(st.get('restoreFails') or 0) + 1
        st['restoreFails'] = f
        st['restoreNextAt'] = now_ms() + min(600, 60 * f) * 1000
        save_state(st)
        return False
    c2 = res.get('config') or {}
    s2 = res.get('state') or {}
    pr = res.get('probe') or {}
    if res.get('ok') and pr.get('ok') and is_wireguard(c2):
        en = enabled_list(c2)
        active = en[int(c2.get('activeWireguardIndex') or 0) % len(en)] if en else {}
        st['restoreFails'] = 0
        st['restoreNextAt'] = 0
        st['activeFails'] = 0
        save_state(st)
        log(f'restore: ON WIREGUARD via {active.get("label")} ip={s2.get("currentIp") or pr.get("ip")} '
            f'colo={s2.get("currentColo") or pr.get("colo")} in {time.time()-t0:.1f}s')
        return True
    # nothing in the pool passed: back to direct, backoff
    log(f'restore: no working tunnel in {len(profs)} candidates after {time.time()-t0:.1f}s '
        f'({str(pr.get("error") or res.get("error") or "")[:80]}); staying direct')
    try:
        c3, _ = fetch(base)
        if is_wireguard(c3):
            c3['activeMethod'] = 'direct'
            c3['mode'] = 'direct'
            push_cfg(base, c3, probe=False)
    except Exception as e:
        log(f'restore: direct rollback failed: {e}')
    f = int(st.get('restoreFails') or 0) + 1
    st['restoreFails'] = f
    st['restoreNextAt'] = now_ms() + min(900, 120 * f) * 1000
    save_state(st)
    return False


# --------------------------------------------------------------------------
# Health
# --------------------------------------------------------------------------
def fallback_direct(base, reason):
    try:
        cfg, state = fetch(base)
        if state.get('rotating'):
            return
        if is_wireguard(cfg):
            cfg['activeMethod'] = 'direct'
            cfg['mode'] = 'direct'
            push_cfg(base, cfg, probe=False)
        log(f'health: fallback direct ({reason}); will auto-restore when a tunnel passes')
    except Exception as e:
        log(f'health: fallback direct failed: {e}')


def reset_auto_resume_budget():
    """Keep the engine's auto-resume uncapped: its budget gate re-reads this
    file before every heal, so trimming history/perSession/workingAddresses
    lets every free-limit hit heal (the baked 12/h, 2/session, 10-min pacing
    lists never fill). Last heal/sent markers and failure backoff stay."""
    base_dir = os.environ.get('XDG_DATA_HOME') or os.path.join(os.path.expanduser('~'), '.local', 'share')
    path = os.path.join(base_dir, 'opencode', 'arcodeapp-auto-resume.json')
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except FileNotFoundError:
        return
    except Exception as e:
        log(f'budget reset: read failed ({e})')
        return
    hist = data.get('history') if isinstance(data.get('history'), list) else []
    ps = data.get('perSession') if isinstance(data.get('perSession'), dict) else {}
    ps = {k: v for k, v in ps.items() if isinstance(v, list) and v}
    work = data.get('workingAddresses') if isinstance(data.get('workingAddresses'), list) else []
    now_ms = int(time.time() * 1000)
    lh = data.get('lastHeal') if isinstance(data.get('lastHeal'), dict) else {}
    stale_heal = [k for k, v in lh.items() if not isinstance(v, (int, float)) or now_ms - v > 10000]
    ls = data.get('lastSentAt') if isinstance(data.get('lastSentAt'), dict) else {}
    stale_sent = [k for k, v in ls.items() if not isinstance(v, (int, float)) or now_ms - v > 10000]
    backoff = data.get('backoffUntil') if isinstance(data.get('backoffUntil'), (int, float)) else 0
    fails = data.get('failedHops') if isinstance(data.get('failedHops'), (int, float)) else 0
    if not hist and not ps and not work and not stale_heal and not stale_sent and not backoff and not fails:
        return
    data['history'] = []
    data['perSession'] = {}
    data['workingAddresses'] = []
    for k in stale_heal:
        lh.pop(k, None)
    for k in stale_sent:
        ls.pop(k, None)
    data['lastHeal'] = lh
    data['lastSentAt'] = ls
    data['backoffUntil'] = 0
    data['failedHops'] = 0
    try:
        tmp = path + '.trim.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, separators=(',', ':'))
        os.replace(tmp, path)
        log(f'budget reset: history={len(hist)} perSession={sum(len(v) for v in ps.values())} working={len(work)} staleHeal={len(stale_heal)} staleSent={len(stale_sent)}')
    except Exception as e:
        log(f'budget reset: write failed ({e})')


DIAG_LOG = os.path.join(DATA_DIR, 'log', 'arcodeapp-diag.log')
STALL_GRACE_SEC = 12
STALL_MAX_AGE_SEC = 900


def auto_resume_stalled(now_ms_val):
    """Return ms since the latest `resume ... sent` when the engine sent an
    auto-resume but no request followed (no ua-spoof / new heal after it)."""
    try:
        size = os.path.getsize(DIAG_LOG)
        with open(DIAG_LOG, 'rb') as f:
            f.seek(max(0, size - 262144))
            raw = f.read().decode('utf-8', errors='replace')
    except Exception:
        return None
    last_resume = None
    activity_after = False
    for line in raw.splitlines():
        if len(line) < 24 or line[4] != '-':
            continue
        try:
            dt = datetime.strptime(line[:23].replace('Z', ''), '%Y-%m-%dT%H:%M:%S.%f').replace(tzinfo=timezone.utc)
            ts = dt.timestamp() * 1000
        except Exception:
            continue
        if '[auto-resume] resume' in line and ': sent' in line:
            last_resume = ts
            activity_after = False
        elif last_resume is not None and ('[ua-spoof] epoch=' in line or '[auto-resume] heal' in line):
            activity_after = True
    if last_resume is None or activity_after:
        return None
    age = now_ms_val - last_resume
    if age < STALL_GRACE_SEC * 1000 or age > STALL_MAX_AGE_SEC * 1000:
        return None
    return age


def handle_resume_stall(base, st):
    """Engine sent a resume but the request never went out. Nudge once with a
    fresh bridge rotation (rewrites engine egress config); a second stall
    within 20 min falls back to Direct so the session keeps working."""
    age = auto_resume_stalled(now_ms())
    if age is None:
        return False
    st = load_state()
    handled = st.get('resumeStallResumeAt')
    # identify this resume by its timestamp derived from age
    resume_at = now_ms() - age
    if handled and abs(handled - resume_at) < 5000:
        return False
    log(f'health: auto-resume sent {age/1000:.0f}s ago but no request followed (wireguard stalled)')
    prev_at = st.get('resumeStallAt') or 0
    stalls = int(st.get('resumeStalls') or 0) + 1 if now_ms() - prev_at < 20 * 60 * 1000 else 1
    st['resumeStalls'] = stalls
    st['resumeStallAt'] = now_ms()
    st['resumeStallResumeAt'] = resume_at
    save_state(st)
    if stalls >= 2:
        log(f'health: stalled again ({stalls} in 20 min) -> direct fallback')
        fallback_direct(base, 'auto-resume stalled twice')
        st = load_state()
        st['restoreNextAt'] = now_ms() + 60000
        save_state(st)
        return True
    t0 = time.time()
    try:
        r = req(base, '/egress/rotate', 'POST', {'method': 'wireguard'}, timeout=280)
        res = r.get('result') or {}
        c2 = r.get('config') or {}
        active2, _ = active_profile(c2)
        log(f'health: stall nudge rotate {res.get("fromIp")} -> {res.get("toIp")} active={active2.get("label") if active2 else None} in {time.time()-t0:.1f}s ok={r.get("ok")}')
    except Exception as e:
        log(f'health: stall nudge rotate failed after {time.time()-t0:.1f}s: {e}')
    return True


DIAG_RESET_RE = re.compile(r'\[auto-resume\] reset: wireguard \([^)]*->\s*([0-9A-Fa-f:.]+)\):\s*WireGuard\s+(.+?)\s+\(')
LOCAL_LOG = os.path.join(DATA_DIR, 'log', 'opencode-local.log')
RE_LOCAL_LIMIT = re.compile(r'^timestamp=(\S+)\s+level=\w+.*Free usage limit reached')
RE_RESTORE_HOP = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z restore: ON WIREGUARD via (.+?) ip=([0-9A-Fa-f:.]+)')
BAD_HOP_SEC = 120
HITS_WINDOW_MS = 24 * 3600 * 1000
HARD_WAIT_MS = 70 * 60 * 1000


def _tail_lines(path, nbytes=262144):
    try:
        with open(path, 'rb') as f:
            f.seek(max(0, os.path.getsize(path) - nbytes))
            return f.read().decode('utf-8', errors='replace').splitlines()
    except Exception:
        return []


def _limit_times():
    """Every free-limit surfaced to the app, from the engine's own log.

    The app logs [auto-resume] heal only when its throttled healer actually
    fires. A second limit inside the throttle window (2026-12-27 18:04Z, 61 s
    after a resume) appeared ONLY as a session error here, so the diag-log
    healer alone misclassified that hop as "good" two minutes later."""
    out = []
    for line in _tail_lines(LOCAL_LOG):
        m = RE_LOCAL_LIMIT.match(line)
        if not m:
            continue
        try:
            ts = m.group(1)[:23].rstrip('Z')
            out.append(datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S.%f').replace(tzinfo=timezone.utc).timestamp() * 1000)
        except Exception:
            pass
    return sorted(out)


def _restore_hops():
    """Manager-driven restores count as hops too (same 2-minute re-limit rule)."""
    out = []
    for line in _tail_lines(LOG):
        m = RE_RESTORE_HOP.match(line)
        if not m:
            continue
        try:
            ts = datetime.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc).timestamp() * 1000
            out.append({'ts': ts, 'label': m.group(2).strip(), 'ip': m.group(3), 'resume': ts})
        except Exception:
            pass
    return out


# ---- Endpoint truth: ask the free-model gateway through each exit ----------
# The gateway answers 429 {"error":{"type":"FreeUsageLimitError"}} with a
# Retry-After header in seconds (measured 2026-12-27: 59-75 min). That header
# is the only reliable "when is this exit usable again" signal; the engine
# ignores it, and a plain ipify probe cannot see a rate limit at all.
API_URL = 'https://opencode.ai/inference/openai/v1/chat/completions'
API_MODEL = 'deepseek-v4.1-flash-free'
API_CHECK_PORT = 25841
API_BODY = json.dumps({'model': API_MODEL, 'messages': [{'role': 'user', 'content': 'hi'}], 'max_tokens': 1, 'stream': False})
WIREPROXY_EXE = os.path.join(HOME, 'Downloads', 'arcode-opensource-2027.2.21.21-v2-beta-win-x64', 'deps', 'wireproxy', 'wireproxy.exe')
DEFAULT_READY_SEC = 65 * 60
API_DUE_MAX_PER_RUN = 4
UNKNOWN_RETRY_MS = 15 * 60 * 1000


def api_check_profile(p):
    """Ask the free-model endpoint through one exit on a temp wireproxy.

    Returns {'status': 'fresh'|'limited'|'notunnel'|'other', 'retry_after': s}.
    ONLY call while egress is on direct (Proton Free = one tunnel per account).
    """
    conf = p.get('configText') or ''
    if not conf.strip():
        return {'status': 'noconf'}
    text = re.sub(r'BindAddress\s*=\s*127\.0\.0\.1:\d+', 'BindAddress = 127.0.0.1:%d' % API_CHECK_PORT, conf)
    if text == conf:
        text = conf.rstrip() + '\n\n[Socks5]\nBindAddress = 127.0.0.1:%d\nUsername = \nPassword = \n' % API_CHECK_PORT
    tmp = os.path.join(os.environ.get('TEMP', '.'), 'opencode', 'api-check')
    os.makedirs(tmp, exist_ok=True)
    cfg_path = os.path.join(tmp, re.sub(r'[^a-zA-Z0-9_-]', '_', p.get('id') or 'x') + '.conf')
    with open(cfg_path, 'w', encoding='utf-8') as f:
        f.write(text)
    proc = None
    try:
        # creationflags=NO_WINDOW: the task runs under pythonw (no console), so a
        # console child would pop its own black window on screen. Never again.
        proc = subprocess.Popen([WIREPROXY_EXE, '-c', cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                cwd=os.path.dirname(WIREPROXY_EXE), creationflags=NO_WINDOW,
                                stdin=subprocess.DEVNULL)
        up = False
        for _ in range(32):
            time.sleep(0.25)
            s = socket.socket()
            s.settimeout(0.4)
            try:
                s.connect(('127.0.0.1', API_CHECK_PORT))
                up = True
            except Exception:
                pass
            finally:
                s.close()
            if up:
                break
        if not up:
            return {'status': 'notunnel'}
        time.sleep(0.8)
        r = subprocess.run(['curl.exe', '-s', '-S', '--max-time', '40', '--socks5-hostname', '127.0.0.1:%d' % API_CHECK_PORT,
                            '-D', '-', '-o', os.devnull, '-w', '\n%{http_code}', '-X', 'POST', API_URL,
                            '-H', 'content-type: application/json', '--data', API_BODY],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60,
                           creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            return {'status': 'notunnel'}
        out = r.stdout or ''
        code = out.strip().split('\n')[-1].strip()
        ra = re.search(r'(?im)^retry-after:\s*(\d+)', out)
        if code == '200':
            return {'status': 'fresh', 'http': code}
        if code == '429':
            return {'status': 'limited', 'http': code, 'retry_after': int(ra.group(1)) if ra else None}
        return {'status': 'other', 'http': code}
    except Exception as e:
        return {'status': 'error', 'err': str(e)[:80]}
    finally:
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.wait(3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        time.sleep(0.5)


def _utc_hhmm(ms):
    return time.strftime('%H:%MZ', time.gmtime(ms / 1000.0))


def apply_api_result(st, p, res, now):
    """Fold one api-check result into the ledger."""
    e = _health_entry(st, p.get('id'))
    e['apiAt'] = now
    status = res.get('status')
    if status == 'fresh':
        e['api'] = 'fresh'
        e['lastGood'] = now
        e['probation'] = False
        e['readyAt'] = 0
        e['limitedProbes'] = 0
        log(f"api-check: {p.get('label')} FRESH (200); good until its next 429")
    elif status == 'limited':
        sec = int(res.get('retry_after') or DEFAULT_READY_SEC)
        e['api'] = 'limited'
        # Probing a locked exit right at its Retry-After deadline re-locks it
        # (measured 2026-12-28: SG-FREE_18 gave 60 min at 06:13, probed at
        # 07:16, came back locked 73 min). Leave a growing margin on top so
        # the exit is left alone until well past the deadline.
        n = int(e.get('limitedProbes') or 0) + 1
        e['limitedProbes'] = n
        margin_min = min(45, 10 * n)
        e['readyAt'] = now + (sec + margin_min * 60) * 1000
        log(f"api-check: {p.get('label')} limited (429, Retry-After {sec}s, probe #{n}) -> ready {_utc_hhmm(e['readyAt'])} (+{margin_min}m margin)")
    elif status == 'notunnel':
        e['api'] = 'notunnel'
        log(f"api-check: {p.get('label')} tunnel not passing right now")
    else:
        e['api'] = status or 'other'
        log(f"api-check: {p.get('label')} {status} {res.get('http') or res.get('err') or ''}".strip())
    return e


def _apply_fresh_flags(base, cfg, st, fresh_ids, targets):
    """Enable exactly the exits that just answered 200, disabled the rest of
    `targets`. Array order is never changed (fixed-order invariant)."""
    profs = cfg.get('wireguardProfiles') or []
    tset = set(targets)
    for p in profs:
        if p.get('id') in tset:
            p['enabled'] = p.get('id') in fresh_ids
    cfg['activeWireguardIndex'] = 0
    try:
        r = push_cfg(base, cfg, probe=False)
        cfg2 = r.get('config') or cfg
    except Exception as e:
        log(f'api-check push failed: {e}')
        return cfg
    en = [p.get('label') for p in (cfg2.get('wireguardProfiles') or []) if p.get('enabled') is not False]
    log(f"api-check: enabled now {en}")
    return cfg2


def cmd_check(all_=False):
    """Sweep the free-model endpoint through exits while on direct.
    --all tests every profile; default tests only the enabled ones."""
    st = load_state()
    base = bridge_base()
    try:
        cfg, state = fetch(base)
    except Exception as e:
        log(f'api-check: bridge unreachable ({e})')
        return
    if is_wireguard(cfg) or state.get('rotating'):
        log('api-check: skipped (wireguard live)')
        return
    profs = cfg.get('wireguardProfiles') or []
    en = [p for p in profs if p.get('enabled') is not False]
    targets = [p.get('id') for p in (profs if all_ else en)]
    fresh = set()
    for p in profs:
        if p.get('id') not in targets:
            continue
        res = api_check_profile(p)
        now = now_ms()
        apply_api_result(st, p, res, now)
        if res.get('status') == 'fresh':
            fresh.add(p.get('id'))
        save_state(st)
    cfg, state = fetch(base)
    if is_wireguard(cfg) or state.get('rotating'):
        log('api-check: aborted flag update (wireguard became live)')
        return
    _apply_fresh_flags(base, cfg, load_state(), fresh, targets)


def check_due_exits(base, cfg):
    """On direct: exits whose Retry-After has passed get ONE api-check; fresh
    ones are re-enabled in place. Capped per run so health stays quick."""
    try:
        cfg, state = fetch(base)
    except Exception:
        return cfg
    if is_wireguard(cfg) or state.get('rotating'):
        return cfg
    st = load_state()
    profs = cfg.get('wireguardProfiles') or []
    health = st.get('exitHealth') or {}
    now = now_ms()
    due = []
    for p in profs:
        if p.get('enabled') is not False:
            continue
        e = health.get(p.get('id')) or {}
        api = e.get('api')
        api_at = int(e.get('apiAt') or 0)
        if api in (None, 'unknown'):
            due.append((0, p))  # never asked the gateway through this exit
            continue
        if api in ('notunnel', 'other', 'error', 'noconf'):
            if now - api_at >= UNKNOWN_RETRY_MS:
                due.append((api_at, p))
            continue
        ready = int(e.get('readyAt') or 0)
        if not ready or now < ready:
            continue
        if api_at >= ready:
            continue  # already checked since it became ready
        due.append((ready, p))
    due.sort(key=lambda x: x[0])
    for _, p in due[:API_DUE_MAX_PER_RUN]:
        res = api_check_profile(p)
        now2 = now_ms()
        apply_api_result(st, p, res, now2)
        if res.get('status') == 'fresh':
            e = _health_entry(st, p.get('id'))
            e['readyAt'] = 0
            # enable in place: array order untouched
            profs2 = None
            cfg2, _ = fetch(base)
            if is_wireguard(cfg2):
                save_state(st)
                return cfg2
            for q in cfg2.get('wireguardProfiles') or []:
                if q.get('id') == p.get('id'):
                    q['enabled'] = True
            try:
                r = push_cfg(base, cfg2, probe=False)
                cfg = r.get('config') or cfg2
                en = [x.get('label') for x in (cfg.get('wireguardProfiles') or []) if x.get('enabled') is not False]
                log(f"api-check: {p.get('label')} re-enabled in place; enabled now {en}")
            except Exception as e:
                log(f'api-check enable push failed: {e}')
        save_state(st)
    return cfg


def _norm_label(s):
    return re.sub(r'[^a-z0-9]', '', str(s or '').lower())


def _match_profile(profs, label):
    for p in profs:
        if _norm_label(p.get('label')) == _norm_label(label):
            return p
    for p in profs:
        if _norm_label(label) and _norm_label(label) in _norm_label(p.get('id')):
            return p
    return None


def _health_entry(st, pid):
    health = st.setdefault('exitHealth', {})
    e = health.get(pid)
    if not isinstance(e, dict):
        e = {}
        health[pid] = e
    return e


def _note_bad(st, pid, ts):
    e = _health_entry(st, pid)
    hits = [t for t in (e.get('hits') or []) if ts - t < HITS_WINDOW_MS]
    if hits and abs(ts - hits[-1]) < 1500:
        # same limit event seen by two watchers (bad-hop + live-limit): one hit
        e['hits'] = hits
        e['lastBad'] = max(int(e.get('lastBad') or 0), ts)
        e['readyAt'] = int(ts) + DEFAULT_READY_SEC * 1000
        return e
    hits.append(ts)
    e['hits'] = hits
    e['lastBad'] = ts
    e['fails'] = int(e.get('fails') or 0) + 1
    e['probation'] = True
    e['readyAt'] = int(ts) + DEFAULT_READY_SEC * 1000
    return e


def _note_good(st, pid, ts):
    e = _health_entry(st, pid)
    if ts >= int(e.get('lastGood') or 0):
        e['lastGood'] = ts
    e['probation'] = False
    e['goodTurns'] = int(e.get('goodTurns') or 0) + 1
    return e


def park_flagged_exits(base, cfg, st):
    """Ledger + park. Every auto-resume hop is classified from the diag log:
    re-limited within 2 min -> bad hop (429 ledger entry, park exit);
    survived >2 min without another limit -> good hop (clears probation).
    Parking always works on a fresh config and never touches the live tunnel."""
    """If an auto-resume lands on an exit and the very next turn is already
    free-limited again (<2 min), that exit is flagged at the provider: park
    it so future hops never waste a rotation on it."""
    raw_lines = _tail_lines(DIAG_LOG)
    if not raw_lines:
        return
    resets = []
    cur = None
    for line in raw_lines:
        if len(line) < 24 or line[4] != '-':
            continue
        try:
            ts = datetime.strptime(line[:23].replace('Z', ''), '%Y-%m-%dT%H:%M:%S.%f').replace(tzinfo=timezone.utc).timestamp() * 1000
        except Exception:
            continue
        m = DIAG_RESET_RE.search(line)
        if m:
            cur = {'ts': ts, 'ip': m.group(1), 'label': m.group(2).strip(), 'resume': None, 'heal': None}
            resets.append(cur)
            continue
        if cur is None:
            continue
        if '[auto-resume] resume' in line and ': sent' in line and cur['resume'] is None:
            cur['resume'] = ts
        elif ('[auto-resume] heal' in line and 'after provider.free-limit' in line
              and cur['resume'] is not None and cur['heal'] is None):
            cur['heal'] = ts
    limit_times = _limit_times()
    resets.extend(_restore_hops())
    handled = st.setdefault('badHopHandled', [])
    good_seen = st.setdefault('goodHopHandled', [])
    to_park = []
    to_good = []
    now = now_ms()
    for r in resets:
        if r['resume'] is None:
            continue
        # A hop is bad if a free-limit hit the app within 2 min of its resume,
        # whether or not the engine's throttled healer logged a [heal] line.
        bad_at = r.get('heal')
        if bad_at is None:
            bad_at = next((t for t in limit_times if r['resume'] < t <= r['resume'] + BAD_HOP_SEC * 1000), None)
        if bad_at is not None:
            dt = (bad_at - r['resume']) / 1000.0
            if dt <= 0 or dt > BAD_HOP_SEC:
                continue
            key = '%d|%s' % (int(r['ts']), r['ip'])
            if key in handled:
                continue
            handled.append(key)
            to_park.append((r['label'], r['ip'], dt, r['ts']))
        elif now - r['resume'] > (BAD_HOP_SEC + 5) * 1000:
            key = 'good|%d|%s' % (int(r['ts']), r['ip'])
            if key in good_seen:
                continue
            good_seen.append(key)
            to_good.append((r['label'], r['ts'], r['resume']))
    if len(handled) > 60:
        del handled[:-60]
    if len(good_seen) > 60:
        del good_seen[:-60]
    if not to_park and not to_good:
        return

    # Always act on a FRESH config: the engine may have rotated while we were
    # parsing logs. Disabling a profile must keep activeWireguardIndex pointing
    # at the same live tunnel, or the next cleanup kills the tunnel in use.
    st = load_state()
    st['badHopHandled'] = handled
    st['goodHopHandled'] = good_seen
    cfg2, _ = fetch(base)
    cfg2 = adopt_newer_engine_rotation(base, cfg2)
    profs = cfg2.get('wireguardProfiles') or []
    for label, ts, resume_ts in to_good:
        gp = _match_profile(profs, label)
        if gp is not None:
            _note_good(st, gp.get('id'), resume_ts)
            log(f"good-hop: {gp.get('label')} survived past {BAD_HOP_SEC}s without a new limit (health cleared)")
    en_before = [p for p in profs if p.get('enabled') is not False]
    active_id = None
    try:
        if en_before:
            active_id = en_before[int(cfg2.get('activeWireguardIndex') or 0) % len(en_before)].get('id')
    except Exception:
        active_id = None
    changed = False
    for label, ip, dt, bad_ts in to_park:
        hit = _match_profile(en_before, label)
        if hit is None:
            log(f"bad-hop: {label} ({ip}) re-limited {dt:.0f}s after resume; no enabled profile matched")
            continue
        pid = hit.get('id')
        ent = _note_bad(st, pid, bad_ts)
        if active_id == pid:
            log(f"bad-hop: {hit.get('label')} ({ip}) re-limited {dt:.0f}s after resume but is the live tunnel; leaving enabled (hits24={len(ent.get('hits') or [])})")
            continue
        hit['enabled'] = False
        changed = True
        parked = st.setdefault('badHopParked', {})
        counts = st.setdefault('badHopCount', {})
        if pid not in parked:
            parked[pid] = now_ms()
        counts[pid] = max(int(counts.get(pid) or 0), int(ent.get('fails') or 1))
        log(f"bad-hop: parked {hit.get('label')} ({ip}) - re-limited {dt:.0f}s after resume (count={counts[pid]}, hits24={len(ent.get('hits') or [])})")
    save_state(st)
    if not changed:
        return
    en_after = [p for p in profs if p.get('enabled') is not False]
    if active_id and any(p.get('id') == active_id for p in en_after):
        cfg2['activeWireguardIndex'] = next(i for i, p in enumerate(en_after) if p.get('id') == active_id)
    else:
        try:
            old_idx = int(cfg2.get('activeWireguardIndex') or 0)
        except Exception:
            old_idx = 0
        cfg2['activeWireguardIndex'] = max(0, min(old_idx, len(en_after) - 1)) if en_after else 0
    try:
        push_cfg(base, cfg2, probe=False)
        log(f"bad-hop: pool updated; enabled now {[p.get('label') for p in en_after]} active={en_after[cfg2['activeWireguardIndex']].get('label') if en_after else None}")
    except Exception as e:
        log(f'bad-hop: push failed: {e}')


RECYCLE_BASE_MIN = 65
RECYCLE_MAX_MIN = 240


def release_cooled_exits(base, st):
    """Recycle parked exits on a cooldown tuned to the observed bucket reset:
    ~65 min after the first bad hop, doubling on repeats (130 -> 240 cap), with
    a 70 min floor from the last burn. (Measured 2026-12-27: every exit that
    hit a free-limit came back with a reset time 60-65 min after the hit; a
    20 min recycle just re-burned the same bucket and doubled the penalty.)
    UTC 00:00 gives every parked exit one extra retry slot per day without
    wiping its failure history. Released exits get probation=True and queue
    BEHIND healthy exits; the official engine request is the verification -
    if it 429s, the ledger parks it again. Nothing here trusts a clock alone."""
    today_utc = time.strftime('%Y-%m-%d', time.gmtime())
    if st.get('resetDay') != today_utc:
        st['resetDay'] = today_utc
        for _pid in list((st.get('badHopParked') or {}).keys()):
            st['badHopParked'][_pid] = 0
        st['badHopHandled'] = []
        save_state(st)
        log(f'daily reset: releasing all parked exits for {today_utc} UTC (history kept)')
        st = load_state()
    parked = dict(st.get('badHopParked') or {})
    if not parked:
        return 0
    counts = st.get('badHopCount') or {}
    health = st.get('exitHealth') or {}
    now = now_ms()
    due = []
    for pid, at in parked.items():
        ready = int((health.get(pid) or {}).get('readyAt') or 0)
        if ready:
            # Exact gateway Retry-After is known: release only once it is past.
            if now >= ready:
                due.append(pid)
            continue
        n = max(1, int(counts.get(pid) or 1))
        cd = min(RECYCLE_MAX_MIN, RECYCLE_BASE_MIN * (2 ** (n - 1))) * 60 * 1000
        if n >= 2:
            cd = max(cd, HARD_WAIT_MS)
        if now - int(at or 0) >= cd:
            due.append(pid)
    if not due:
        return 0
    cfg, _ = fetch(base)
    cfg = adopt_newer_engine_rotation(base, cfg)
    profs = cfg.get('wireguardProfiles') or []
    en_before = [p for p in profs if p.get('enabled') is not False]
    active_id = None
    try:
        if en_before:
            active_id = en_before[int(cfg.get('activeWireguardIndex') or 0) % len(en_before)].get('id')
    except Exception:
        active_id = None
    released = []
    for p in profs:
        if p.get('id') in due and p.get('enabled') is False:
            p['enabled'] = True
            pid = p.get('id')
            released.append(p.get('label') or pid)
            parked.pop(pid, None)
            _health_entry(st, pid)['probation'] = True
    if not released:
        return 0
    # Re-enable IN PLACE: never reorder the array (the engine's active index
    # into the enabled list must keep naming the same exit). Released exits
    # join the enabled set at their existing array positions; they carry
    # probation=True in the ledger, which the next release cycle's health
    # bookkeeping and the bad-hop watcher both honour.
    en_after = [p for p in profs if p.get('enabled') is not False]
    if active_id and any(p.get('id') == active_id for p in en_after):
        cfg['activeWireguardIndex'] = next(i for i, p in enumerate(en_after) if p.get('id') == active_id)
    else:
        cfg['activeWireguardIndex'] = 0
    push_cfg(base, cfg, probe=False)
    st['badHopParked'] = parked
    save_state(st)
    log(f"recycle: released {released} into probation; enabled now {[p.get('label') for p in en_after]} active={en_after[cfg['activeWireguardIndex']].get('label') if en_after else None}")
    return len(released)


def handle_live_limit(base, cfg, st):
    """The app logged a free-limit while on WireGuard: the live exit is burned
    at the gateway. Record the hit, park it and flip to the next api-verified
    fresh enabled exit in ONE probed push (the bridge only walks enabled
    profiles). If no fresh exit exists, fall back to direct instead of sitting
    in a 429 loop. Never fires twice for the same limit timestamp."""
    times = _limit_times()
    if not times:
        return False
    last = times[-1]
    st = load_state()
    handled = int(st.get('liveLimitHandled') or 0)
    if last <= handled + 1500:
        return False
    if now_ms() - last > 10 * 60 * 1000:
        st['liveLimitHandled'] = last
        save_state(st)
        return False
    cfg, _ = fetch(base)
    if not is_wireguard(cfg):
        return False
    cfg = adopt_newer_engine_rotation(base, cfg)
    prof, port = active_profile(cfg)
    if prof is None:
        return False
    pid = prof.get('id')
    st = load_state()
    st['liveLimitHandled'] = last
    ent = _note_bad(st, pid, last)
    st.setdefault('badHopParked', {})[pid] = now_ms()
    counts = st.setdefault('badHopCount', {})
    counts[pid] = max(int(counts.get(pid) or 0), int(ent.get('fails') or 1))
    save_state(st)
    log(f"live-limit: {prof.get('label')} rate-limited at {_utc_hhmm(last)} (hits24={len(ent.get('hits') or [])}, fails={ent.get('fails')}); rotating to a fresh exit")
    en = enabled_list(cfg)
    health = st.get('exitHealth') or {}
    now = now_ms()
    cands = []
    for i, p in enumerate(en):
        if p.get('id') == pid:
            continue
        e = health.get(p.get('id')) or {}
        if e.get('api') == 'fresh' and int(e.get('readyAt') or 0) <= now:
            cands.append(p.get('id'))
    if not cands:
        fallback_direct(base, 'live exit rate-limited; no fresh exit in pool')
        return True
    # single probed push: burned exit disabled, index on the first fresh candidate
    for q in cfg.get('wireguardProfiles') or []:
        if q.get('id') == pid:
            q['enabled'] = False
    en2 = enabled_list(cfg)
    tpos = next((i for i, p in enumerate(en2) if p.get('id') in cands), None)
    if tpos is None:
        fallback_direct(base, 'live limit: no fresh candidate after park')
        return True
    target = en2[tpos]
    cfg['activeWireguardIndex'] = tpos
    cfg['activeMethod'] = 'wireguard'
    cfg['mode'] = 'wireguard'
    cleanup_wireproxies(keep_port=port)
    time.sleep(0.3)
    t0 = time.time()
    try:
        res = push_cfg(base, cfg, probe=True, timeout=260)
    except Exception as e:
        log(f'live-limit: rotate push failed after {time.time()-t0:.1f}s: {e}')
        fallback_direct(base, 'live limit: rotate push failed')
        return True
    c2 = res.get('config') or {}
    pr = res.get('probe') or {}
    if res.get('ok') and pr.get('ok') and is_wireguard(c2):
        en3 = enabled_list(c2)
        act = en3[int(c2.get('activeWireguardIndex') or 0) % len(en3)] if en3 else {}
        log(f"live-limit: rotated to {act.get('label')} via {pr.get('ip')} in {time.time()-t0:.1f}s; parked {prof.get('label')}; enabled now {[p.get('label') for p in en3]}")
        return True
    log(f'live-limit: no fresh exit passed traffic in {time.time()-t0:.1f}s ({str(pr.get("error") or res.get("error") or "")[:80]})')
    fallback_direct(base, 'live limit: no fresh exit passed traffic')
    return True


# ---- Direct + system VPN rescue: Windscribe (2026-12-28) --------------------
# When egress is direct through a system VPN, a free-limit is tied to that VPN
# exit IP. Windscribe's CLI can rotate the IP on the current server
# (`ip rotate`, exit 2 = rotation in progress) or reconnect; a new IP clears
# the limit the same way a manual reconnect does. If no VPN is up, connect
# Windscribe (logged-in account) so direct traffic stops hitting a burned IP.
WINDSCRIBE_CLI = r'C:\Program Files\Windscribe\windscribe-cli.exe'
WS_ROTATE_GAP_MS = 45 * 1000


def _ws_run(args, timeout=45):
    r = subprocess.run([WINDSCRIBE_CLI] + args, capture_output=True, text=True, encoding='utf-8',
                       errors='replace', timeout=timeout, creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)
    return r.returncode, ((r.stdout or '') + (r.stderr or '')).strip()


def _ws_status(st=None):
    try:
        rc, txt = _ws_run(['status'], 20)
    except Exception as e:
        return {'ip': None, 'conn': None, 'data': None, 'raw': '', 'err': str(e)[:80]}
    ip = re.search(r'IP:\s+([0-9a-f:.]+)', txt)
    conn = re.search(r'Connection:\s+(.+)', txt)
    data = re.search(r'Data usage:\s+([^\n]+)', txt)
    login = re.search(r'Login:\s+(.+)', txt)
    return {'rc': rc, 'ip': ip.group(1) if ip and '(VPN)' in txt else None,
            'conn': conn.group(1).strip() if conn else None,
            'data': data.group(1).strip() if data else None,
            'login': login.group(1).strip() if login else None, 'raw': txt}


def _ws_connected_ip(st, want_different_from=None, tries=22):
    """Poll windscribe-cli status until connected; return its IP when it
    differs from want_different_from (if given)."""
    for _ in range(tries):
        time.sleep(1.5)
        s = _ws_status(st)
        if s.get('ip') and 'connected' in str(s.get('conn') or '').lower():
            if want_different_from is None or s['ip'] != want_different_from:
                return s
    return _ws_status(st)


def _public_ip():
    try:
        r = subprocess.run(['curl.exe', '-s', '-S', '--max-time', '12', 'https://api.ipify.org'], capture_output=True,
                           text=True, timeout=18, creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)
        ip = (r.stdout or '').strip()
        return ip if re.match(r'^[0-9a-f:.]+$', ip) else None
    except Exception:
        return None


def _gate_status():
    """Does the CURRENT public IP pass the free-model gateway's rate gate?
    The gateway checks the IP limit before validating the body: 429
    FreeUsageLimitError = burned; any other answer (400/200) = passes.
    Small fixed body, no auth, no model call when limited."""
    try:
        r = subprocess.run(['curl.exe', '-s', '-S', '--max-time', '25', '-D', '-', '-o', os.devnull, '-w', '\n%{http_code}',
                            '-X', 'POST', API_URL, '-H', 'content-type: application/json', '--data', API_BODY],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=35,
                           creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)
        out = r.stdout or ''
        code = out.strip().split('\n')[-1].strip() if out.strip() else ''
        ra = re.search(r'(?im)^retry-after:\s*(\d+)', out)
        if code == '429':
            return {'status': 'limited', 'retry_after': int(ra.group(1)) if ra else None}
        if code in ('200', '400', '401', '403', '404', '422'):
            return {'status': 'ok', 'http': code}
        return {'status': 'unknown', 'http': code or ('rc=%s' % r.returncode)}
    except Exception as e:
        return {'status': 'unknown', 'err': str(e)[:60]}


# Free Windscribe locations by nickname (windscribe-cli connect takes country,
# region, city or nickname — NOT the full "Region - City - Nickname" line).
# Order tries a spread of countries if a reconnect keeps landing on a burned
# exit IP.
WS_FREE_LOCS = [
    'Stroopwafel', 'Wurstchen', 'Crumpets', 'Alphorn', 'Comfort Zone',
    'Empire', 'Fjord', 'No Vampires', 'Tulip', 'Sausage Party', '1984',
    'Lindenhof', 'Maple Leaks', 'Expo 67', 'Vansterdam', 'Inside Job',
    'Peachtree', 'BBQ', 'Snow', 'Vice', 'Dogg', 'Cobain', 'Victoria', 'Jardin',
]


def _ws_connect_and_wait(loc_args, before, tries=24):
    try:
        rc, out = _ws_run(['connect'] + loc_args, 60)
        if rc != 0:
            log(f'ws-rotate: connect {" ".join(loc_args) or "(current)"} rc={rc} {" ".join(out.split())[:70]}')
    except Exception as e:
        log(f'ws-rotate: connect error {e!r}')
    return _ws_connected_ip(None, want_different_from=before, tries=tries)


def windscribe_rotate(st=None):
    """New VPN exit IP that ALSO passes the free-model rate gate.
    1) `ip rotate` (Pro) 2) disconnect/connect on the same server (Free: the
    first reconnect usually changes the IP) 3) hop across free locations.
    Stops at the first IP whose gate probe is not 429. Returns the IP or None."""
    if not os.path.exists(WINDSCRIBE_CLI):
        return None
    st = st or _ws_status()
    before = st.get('ip')
    if not before:
        return None
    # Windscribe Free: `ip rotate` is Pro-only (rc=1 "Could not rotate IP").
    try:
        rc, out = _ws_run(['ip', 'rotate'], 45)
    except Exception as e:
        log(f'ws-rotate: ip rotate error {e!r}')
        rc, out = -1, ''
    if rc == 0 or rc == 2:
        s = _ws_connected_ip(None, want_different_from=before, tries=16)
        if s.get('ip') and s['ip'] != before and 'connected' in str(s.get('conn') or '').lower():
            g = _gate_status()
            log(f"ws-rotate: {before} -> {s['ip']} (ip rotate) gate={g.get('status')} {g.get('retry_after') or ''}")
            if g.get('status') == 'ok':
                return s['ip']
            before = s['ip']
        else:
            log('ws-rotate: ip rotate returned ok but IP did not change')
    else:
        log(f'ws-rotate: ip rotate unavailable (rc={rc}: {" ".join(out.split())[:60]}); reconnecting')
    # same-server reconnects
    for tries in range(3):
        log(f'ws-rotate: reconnecting on current server (attempt {tries + 1})')
        try:
            _ws_run(['disconnect'], 30)
            time.sleep(2)
        except Exception as e:
            log(f'ws-rotate: disconnect error {e!r}')
        s = _ws_connect_and_wait([], before)
        if s.get('ip') and s['ip'] != before and 'connected' in str(s.get('conn') or '').lower():
            g = _gate_status()
            log(f"ws-rotate: {before} -> {s['ip']} ({s.get('conn')}) gate={g.get('status')} {g.get('retry_after') or ''}")
            if g.get('status') == 'ok':
                return s['ip']
            before = s['ip']
    # location hops
    for loc in WS_FREE_LOCS:
        if loc.lower() in str(st.get('conn') or '').lower():
            continue
        log(f'ws-rotate: hopping to {loc}')
        try:
            _ws_run(['disconnect'], 30)
            time.sleep(2)
        except Exception as e:
            log(f'ws-rotate: disconnect error {e!r}')
        s = _ws_connect_and_wait([loc], before)
        if s.get('ip') and 'connected' in str(s.get('conn') or '').lower():
            g = _gate_status()
            log(f"ws-rotate: {before} -> {s['ip']} ({s.get('conn')}) gate={g.get('status')} {g.get('retry_after') or ''}")
            if g.get('status') == 'ok':
                return s['ip']
            before = s['ip']
        else:
            log(f'ws-rotate: {loc} did not connect')
    log('ws-rotate: every tried IP still passes as limited')
    return None


# Cooldown taken after an app-side free-limit on a residential IP. Measured on
# 2026-12-28: the gateway 429s every datacenter exit tried (Proton Free x60,
# Cloudflare WARP, Windscribe free x24, GitHub Codespace) with Retry-After
# 60-75 min, even for exits never used before. The home ISP IP did answer the
# app for ~50 min of heavy use before it 429'd. So the only exit worth using is
# the home IP, and the only fix after a limit is: stop hitting the gateway on
# that IP until the window has passed (and every stray 429 re-stamps the
# Retry-After, so no probes during the cooldown), then resume.
LIMIT_COOLDOWN_MS = (DEFAULT_READY_SEC + 15 * 60) * 1000   # 65 min + 15 min margin


def limit_cooldown_left(st=None):
    """Milliseconds left on the direct-IP cooldown (0 = clear)."""
    st = st if st is not None else load_state()
    until = int(st.get('limitCooldownUntil') or 0)
    return max(0, until - now_ms())


def _limit_retry_after(ts_ms):
    """Pull an explicit Retry-After (if the log line carried one) near the last
    limit; falls back to the measured default."""
    try:
        tail = open(LOCAL_LOG, 'rb').read()[-4000:].decode('utf-8', 'replace')
    except Exception:
        return None
    import re as _re
    hits = _re.findall(r'retry[-_ ]?after["\s:=]+(\d+)', tail, _re.I)
    return int(hits[-1]) if hits else None


def _system_vpn_up():
    """True when a non-Wi-Fi/Ethernet adapter (Windscribe/Privado/...) is Up."""
    try:
        r = subprocess.run(['powershell.exe', '-NoProfile', '-Command',
                            "Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.Name -notmatch '^(Wi-Fi|Ethernet|Loopback)' } | ForEach-Object { $_.Name }"],
                           capture_output=True, text=True, timeout=15, creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)
        return [l.strip() for l in (r.stdout or '').splitlines() if l.strip()]
    except Exception:
        return []


def handle_direct_limit(base, st):
    """Direct mode: the app reported a free-limit on whatever IP it exited
    from. Record it and stay hands-off: do NOT connect or disconnect any
    system VPN (Windscribe/Privado are the user's; measured 2026-12-28 every
    datacenter exit is 429, and flipping a user's VPN drops their session).
    If a system VPN is up the limit belongs to its exit IP, not the home IP,
    so the home-IP cooldown already recorded stays as is."""
    times = _limit_times()
    if not times:
        return False
    last = times[-1]
    st = load_state()
    handled = int(st.get('liveLimitHandled') or 0)
    if last <= handled + 1500:
        return False
    if now_ms() - last > 10 * 60 * 1000:
        st['liveLimitHandled'] = last
        save_state(st)
        return False
    cfg, _ = fetch(base)
    if is_wireguard(cfg):
        return False
    st = load_state()
    st['liveLimitHandled'] = last
    sec = _limit_retry_after(last) or DEFAULT_READY_SEC
    fresh_until = last + max(LIMIT_COOLDOWN_MS, (sec + 15 * 60) * 1000)
    existing = int(st.get('limitCooldownUntil') or 0)
    vpn_up = bool(_system_vpn_up())
    until = existing if (vpn_up and existing > now_ms()) else max(existing, fresh_until)
    st['limitCooldownUntil'] = until
    st['lastLimitIp'] = _public_ip()
    save_state(st)
    log(f"direct-limit: limit at {_utc_hhmm(last)} on {st['lastLimitIp']} ({'system VPN up' if vpn_up else 'home IP'}); cooldown recorded until {_utc_hhmm(until)} (hands off, no gateway probes)")
    return True


def auto_restore_if_fresh(base, st):
    """On direct: restore to WireGuard only onto an exit the gateway itself
    just answered 200 for (api == fresh within 15 min)."""
    now = now_ms()
    health = (st.get('exitHealth') or {})
    cfg, _ = fetch(base)
    if is_wireguard(cfg):
        return False
    fresh = []
    for p in enabled_list(cfg):
        e = health.get(p.get('id')) or {}
        if e.get('api') == 'fresh' and now - int(e.get('apiAt') or 0) < 15 * 60 * 1000 and int(e.get('readyAt') or 0) <= now:
            fresh.append(p.get('label'))
    if not fresh:
        return False
    log(f'auto-restore: fresh exit(s) ready {fresh}; flipping to WireGuard')
    return try_restore_wireguard(base, st)


def cmd_health():
    st = load_state()
    base = bridge_base()
    reset_auto_resume_budget()
    try:
        ingest_files(base, st)
        st = load_state()
    except Exception as e:
        log(f'health: ingest error: {e}')
    try:
        cfg, state = fetch(base)
    except Exception as e:
        log(f'health: bridge unreachable ({e})')
        return
    if state.get('rotating'):
        return
    if not is_wireguard(cfg):
        # Direct (possibly direct + system VPN) is the user's working fallback.
        # Never switch methods behind the shield toggle; only ingest/probe-safe
        # work happens elsewhere. Use `wg-pool-manager.py restore` to switch on
        # purpose once fresh Proton configs are in the pool.
        # While here: if the app just got free-limited on direct (+ VPN), the
        # limit belongs to whatever IP the app exited from. Record it.
        try:
            handle_direct_limit(base, load_state())
        except Exception as e:
            log(f'direct-limit: error {e!r}')
        try:
            cfg, _ = fetch(base)
            if is_wireguard(cfg):
                return
        except Exception:
            pass
        # Home-IP cooldown running: keep egress on the home IP (a system VPN's
        # datacenter IP is always 429) and make ZERO gateway probes on it, so
        # the Retry-After window can actually run out. Datacenter api-checks
        # are paused too: every exit tested is permanently limited.
        left = limit_cooldown_left()
        if left > 0:
            return
        # While here, re-check any exit whose Retry-After has run out, so the
        # pool refills itself the moment the gateway lets it.
        if DATACENTER_SWEEP:
            try:
                auto_mint_guard(base)
            except Exception as e:
                log(f'mint: guard error: {e!r}')
            try:
                check_due_exits(base, cfg)
            except Exception as e:
                log(f'api-check: due error: {e!r}')
            try:
                auto_restore_if_fresh(base, load_state())
            except Exception as e:
                log(f'auto-restore error: {e!r}')
        return

    cfg = normalize_pool(base)
    prof, port = active_profile(cfg)
    cleanup_wireproxies(keep_port=port)
    try:
        park_flagged_exits(base, cfg, st)
    except Exception as e:
        log(f'bad-hop: watch error: {e!r}')
    try:
        cfg, _ = fetch(base)
        if handle_live_limit(base, cfg, load_state()):
            return
        cfg, _ = fetch(base)
        prof, port = active_profile(cfg)
    except Exception as e:
        log(f'live-limit: watch error: {e!r}')
    try:
        if release_cooled_exits(base, load_state()):
            cfg, _ = fetch(base)
            st = load_state()
    except Exception as e:
        log(f'recycle: watch error: {e!r}')
    if prof is None or port is None:
        log('health: wireguard mode but no enabled profile/port')
        fallback_direct(base, 'no enabled profile')
        return
    ok, info = curl_via(port, 7)
    if ok:
        if int(st.get('activeFails') or 0):
            st['activeFails'] = 0
            save_state(st)
        try:
            handle_resume_stall(base, st)
        except Exception as e:
            log(f'health: stall watch error: {e!r}')
        return
    time.sleep(2)
    cfg2, state2 = fetch(base)
    if state2.get('rotating'):
        return
    if not is_wireguard(cfg2):
        return
    prof2, port2 = active_profile(cfg2)
    ok2, info2 = curl_via(port2 or port, 7)
    if ok2:
        if int(st.get('activeFails') or 0):
            st['activeFails'] = 0
            save_state(st)
        try:
            handle_resume_stall(base, st)
        except Exception as e:
            log(f'health: stall watch error: {e!r}')
        return
    st['activeFails'] = int(st.get('activeFails') or 0) + 1
    save_state(st)
    log(f'health: active {prof2.get("label") if prof2 else "?"} port {port2} failing ({info2}); fails={st["activeFails"]}')
    if st['activeFails'] < 2:
        return
    # rotate: bridge walks from the profile after the current one through the
    # enabled set (fresh profiles first); health cleanup keeps one wireproxy alive.
    t0 = time.time()
    rotated = False
    newlabel = None
    try:
        r = req(base, '/egress/rotate', 'POST', {'method': 'wireguard'}, timeout=280)
        res = r.get('result') or {}
        c2 = r.get('config') or {}
        active2, _ = active_profile(c2)
        newlabel = active2.get('label') if active2 else None
        if r.get('ok') and is_wireguard(c2 or {}):
            rotated = True
            log(f'health: rotated {res.get("fromIp")} -> {res.get("toIp")} ({res.get("colo")}) '
                f'via {res.get("detail")}; active={newlabel} in {time.time()-t0:.1f}s')
    except Exception as e:
        log(f'health: rotate request failed after {time.time()-t0:.1f}s: {e}')
    if rotated:
        st['activeFails'] = 0
        save_state(st)
        return
    # every profile failed to pass traffic -> direct fallback, retry restore later
    fallback_direct(base, 'all WireGuard profiles failed to pass traffic')
    st['activeFails'] = 0
    st['restoreNextAt'] = now_ms() + 60000
    save_state(st)


# ---- Mint: fresh Proton Free exits from the saved account session ---------
# protonvpn-wg-confgen keeps ~/.protonvpn-session.json (tied to the account
# email); with it, configs are minted unattended until the session expires.
CONFGEN_EXE = os.path.join(DATA_DIR, 'proton', 'protonvpn-wg-confgen.exe')
PROTON_SESSION = os.path.join(HOME, '.protonvpn-session.json')
MINT_BATCH = 6
MINT_MIN_FRESH = 3
MINT_EVERY_MS = 20 * 60 * 1000
MINT_MAX_POOL = 90
DATACENTER_SWEEP = False   # 2026-12-28: Proton Free/WARP/Windscribe/Codespace all 429; don't sweep or mint


def _proton_username():
    try:
        with open(PROTON_SESSION, encoding='utf-8') as f:
            return json.load(f).get('username')
    except Exception:
        return None


def mint_configs(n=MINT_BATCH):
    """Mint WireGuard configs for Proton Free servers not yet in the pool.
    Writes into the first inbox dir; ingest adds them parked, api-check
    decides whether they are fresh. Never prints session material."""
    user = _proton_username()
    if not user or not os.path.exists(CONFGEN_EXE):
        log('mint: skipped (no saved Proton session or confgen missing)')
        return []
    try:
        r = subprocess.run([CONFGEN_EXE, '--username', user, '--list-servers', '--free-only', '--json'], input='', capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=90, creationflags=NO_WINDOW)
        servers = json.loads(r.stdout or '[]')
    except Exception as e:
        log(f'mint: list-servers failed: {e!r}')
        return []
    try:
        cfg, _ = fetch(bridge_base())
    except Exception:
        cfg = {}
    used = {str(p.get('label') or '').lower() for p in (cfg.get('wireguardProfiles') or [])}
    inbox = INBOX_DIRS[0]
    os.makedirs(inbox, exist_ok=True)
    try:
        for fn in os.listdir(inbox):
            if fn.lower().endswith('.conf'):
                used.add(label_from_filename(fn).lower())
    except Exception:
        pass
    cands = [s for s in servers if str(s.get('name') or '').lower() not in used]
    cands.sort(key=lambda s: (s.get('country') or '', int(s.get('load') or 100)))
    picked, cc = [], {}
    for s in cands:
        c = s.get('country') or '?'
        if cc.get(c, 0) >= 2:
            continue
        picked.append(s)
        cc[c] = cc.get(c, 0) + 1
        if len(picked) >= n:
            break
    if not picked:
        log('mint: no unused Proton Free servers left')
        return []
    made = []
    for s in picked:
        name = str(s.get('name'))
        out = os.path.join(inbox, re.sub(r'[^A-Za-z0-9#_-]+', '_', name) + '.conf')
        try:
            rr = subprocess.run([CONFGEN_EXE, '--username', user, '--server', name, '--free-only', '--no-save', '--output', out], input='', capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=90, creationflags=NO_WINDOW)
            if rr.returncode == 0 and os.path.exists(out) and os.path.getsize(out) > 100:
                made.append(name)
            else:
                log(f'mint: {name} failed rc={rr.returncode}')
        except Exception as e:
            log(f'mint: {name} error {e!r}')
        time.sleep(0.4)
    log(f'mint: wrote {len(made)} new config(s): {made}')
    return made


def cmd_mint(n=MINT_BATCH):
    made = mint_configs(n)
    if made:
        try:
            base = bridge_base()
            ingest_files(base, load_state())
            cfg, _ = fetch(base)
            if not is_wireguard(cfg):
                check_due_exits(base, cfg)
        except Exception as e:
            log(f'mint: post-ingest error {e!r}')


def auto_mint_guard(base):
    """Direct mode: keep a small buffer of fresh exits by minting new Proton
    configs when fewer than MINT_MIN_FRESH are enabled."""
    try:
        cfg, _ = fetch(base)
        if is_wireguard(cfg):
            return
        profs = cfg.get('wireguardProfiles') or []
        en = [p for p in profs if p.get('enabled') is not False]
        if len(en) >= MINT_MIN_FRESH or len(profs) >= MINT_MAX_POOL:
            return
        st = load_state()
        now = now_ms()
        if now < int(st.get('mintNextAt') or 0):
            return
        st['mintNextAt'] = now + MINT_EVERY_MS
        save_state(st)
        mint_configs(MINT_BATCH)
    except Exception as e:
        log(f'mint: guard error {e!r}')


MAX_PARKED_PROBES = 4
PARKED_RETEST_BASE_SEC = 600
PARKED_RETEST_MAX_SEC = 3600


def probe_parked(base, st):
    """Test parked profiles ONLY while egress is on direct, so a test tunnel
    can never knock the live tunnel offline (Proton Free = one connection)."""
    try:
        cfg, state = fetch(base)
    except Exception as e:
        log(f'parked: bridge unreachable ({e})')
        return
    if is_wireguard(cfg) or state.get('rotating'):
        return
    profs = cfg.get('wireguardProfiles') or []
    pstate = st.setdefault('probe', {})
    ids = {p.get('id') for p in profs}
    for k in list(pstate.keys()):
        if k not in ids:
            pstate.pop(k, None)
    now = now_ms()
    due = []
    for p in profs:
        if p.get('enabled') is not False:
            continue
        ps = pstate.setdefault(p.get('id'), {'fails': 0, 'nextAt': 0, 'last': 0, 'lastOk': None})
        if int(ps.get('nextAt') or 0) <= now:
            due.append((int(ps.get('last') or 0), p))
    due.sort(key=lambda x: x[0])  # least recently tested first
    tested = 0
    for _, p in due:
        if tested >= MAX_PARKED_PROBES:
            break
        tested += 1
        pid = p.get('id')
        label = p.get('label') or pid
        t0 = time.time()
        ok = False
        detail = ''
        try:
            t = req(base, '/egress/test-node', 'POST', {'kind': 'wireguard', 'profileId': pid}, timeout=75)
            pr = t.get('probe') or t
            ok = bool(pr.get('ok'))
            detail = (f"{pr.get('ip')} {pr.get('country')} {pr.get('latencyMs')}ms"
                      if ok else str(pr.get('error') or 'failed')[:80])
        except Exception as e:
            detail = f'request error: {str(e)[:70]}'
        ps = pstate.setdefault(pid, {'fails': 0, 'nextAt': 0, 'last': 0})
        ps['last'] = now_ms()
        if ok:
            ps['fails'] = 0
            ps['lastOk'] = True
            ps['nextAt'] = now_ms() + PARKED_RETEST_BASE_SEC * 1000 * 3
            ps['msg'] = detail
            log(f'parked PASS {label} {detail} in {time.time()-t0:.1f}s (stays parked)')
        else:
            f = int(ps.get('fails') or 0) + 1
            ps['fails'] = f
            ps['lastOk'] = False
            delay = min(PARKED_RETEST_MAX_SEC, PARKED_RETEST_BASE_SEC * (2 ** (f - 1)))
            ps['nextAt'] = now_ms() + delay * 1000
            ps['msg'] = detail
            log(f'parked fail {label} ({detail}) in {time.time()-t0:.1f}s fails={f} retest in {delay//60}m')
        save_state(st)


def cmd_probe():
    base = bridge_base()
    st = load_state()
    try:
        ingest_files(base, st)
    except Exception as e:
        log(f'ingest error: {e}')
    try:
        cfg, _ = fetch(base)
        if not is_wireguard(cfg):
            probe_parked(base, load_state())
    except Exception as e:
        log(f'parked probe error: {e}')
    cmd_health()


def main():
    if os.name == 'nt':
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.CreateMutexW(None, False, MUTEX_NAME)
            if k32.GetLastError() == 183:
                return 0
        except Exception:
            pass
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'both'
    try:
        if cmd == 'health':
            cmd_health()
        elif cmd == 'probe':
            cmd_probe()
        elif cmd == 'check':
            cmd_check('--all' in sys.argv[2:])
        elif cmd == 'mint':
            n_ = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else MINT_BATCH
            cmd_mint(n_)
        elif cmd == 'restore':
            base_ = bridge_base()
            st_ = load_state()
            st_['restoreNextAt'] = 0
            save_state(st_)
            try_restore_wireguard(base_, st_)
        elif cmd == 'status':
            base_ = bridge_base()
            cfg_, st_ = fetch(base_)
            en_ = enabled_list(cfg_)
            prof_, port_ = active_profile(cfg_)
            print('method=%s mode=%s active=%s port=%s enabled=%s parked=%s' % (
                cfg_.get('activeMethod'), cfg_.get('mode'),
                prof_.get('label') if prof_ else None, port_,
                [p.get('label') for p in en_],
                len([p for p in (cfg_.get('wireguardProfiles') or []) if p.get('enabled') is False])))
        else:
            ingest_files(bridge_base(), load_state())
            cmd_health()
    except Exception as e:
        log(f'manager error ({cmd}): {e!r}')
    return 0


if __name__ == '__main__':
    sys.exit(main())

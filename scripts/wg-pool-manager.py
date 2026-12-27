#!/usr/bin/env pythonw
"""WireGuard pool manager for arcodeapp egress (single live tunnel, multi-enabled pool).

Proton Free allows ONE simultaneous WireGuard connection per account, but the
engine's own auto-resume rotator only walks profiles marked enabled:true. So
the pool keeps fresh profiles enabled (so auto-resume can walk them) while
this manager guarantees at most one wireproxy tunnel runs at a time by killing
leftovers on every health pass.

Old/burned profiles stay enabled:false (parked) and are only traffic-probed
from direct.

Commands:
  health  - every minute. Reorders enabled-first, kills stray wireproxies,
            checks the active tunnel and rotates when it dies. While on
            direct: if the manager itself fell back to direct, retries
            restoring WireGuard with backoff.
  probe   - every 10 min. Ingests new WireGuard .conf files dropped into
            Downloads / Downloads\arcode-inbox / wg-inbox as enabled pool
            members, and traffic-probes parked profiles only while egress is
            direct, then runs health.
  restore - one-shot: switch from direct back to WireGuard on the first
            profile that passes traffic.
  status  - one-line summary of bridge config/state.
  both    - ingest + health.

Secrets (PrivateKey/PublicKey/configText) are never logged or printed.
"""
import json
import os
import re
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
        return mt, {
            'activeMethod': e.get('activeMethod'),
            'mode': e.get('mode'),
            'activeWireguardIndex': e.get('activeWireguardIndex'),
        }
    except Exception:
        return 0, None


def bridge_cfg_mtime_ms():
    p = os.path.join(os.environ.get('APPDATA', ''), 'ai.arcode.desktop.dev', 'opencode', 'arcode-egress.json')
    try:
        return int(os.path.getmtime(p) * 1000)
    except Exception:
        return 0


def adopt_newer_engine_rotation(base, cfg):
    """If the engine persisted a fresher rotation than the bridge knows about,
    copy its active method/mode/index into the bridge config (non-disruptive)."""
    emt, es = engine_cfg_state()
    if not es or emt <= bridge_cfg_mtime_ms():
        return cfg
    changed = False
    for k in ('activeMethod', 'mode', 'activeWireguardIndex'):
        if es.get(k) is not None and cfg.get(k) != es.get(k):
            cfg[k] = es.get(k)
            changed = True
    if not changed:
        return cfg
    try:
        r = push_cfg(base, cfg, probe=False)
        cfg = r.get('config') or cfg
        log(f'adopt engine rotation: method={cfg.get("activeMethod")} idx={cfg.get("activeWireguardIndex")}')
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
    """Enabled profiles first, ranked by exit health, parked after.
    Active tunnel is index 0 inside the enabled prefix so the engine's next
    hop (activeIdx+1) lands on the best healthy exit. Multi-enable is
    intentional: the engine's auto-resume rotator only walks profiles whose
    enabled flag is true. No live disruption: the active index always follows
    the active tunnel's id."""
    cfg, state = fetch(base)
    cfg = adopt_newer_engine_rotation(base, cfg)
    state = fetch(base)[1]
    profs = list(cfg.get('wireguardProfiles') or [])
    if not profs:
        return cfg
    en = [p for p in profs if p.get('enabled') is not False]
    parked = [p for p in profs if p.get('enabled') is False]
    active, _ = active_profile(cfg)
    if not en:
        return cfg
    try:
        st = load_state()
    except Exception:
        st = {}
    active_id = active.get('id') if active else en[0].get('id')
    act = next((p for p in en if p.get('id') == active_id), en[0])
    others = [p for p in en if p.get('id') != act.get('id')]
    others.sort(key=lambda p: _exit_rank(st, p))
    ordered_en = [act] + others
    ordered = ordered_en + parked
    idx = 0
    same_order = [id(p) for p in ordered] == [id(p) for p in profs]
    cur_idx = cfg.get('activeWireguardIndex')
    if same_order and cur_idx == idx:
        return cfg
    cfg['wireguardProfiles'] = ordered
    cfg['activeWireguardIndex'] = idx
    try:
        r = push_cfg(base, cfg, probe=False)
        cfg = r.get('config') or cfg
        en2 = enabled_list(cfg)
        log(f'normalize: enabled={len(en2)} active={en2[0].get("label") if en2 else None} '
            f'next={[p.get("label") for p in en2[1:4]]} parked={len(parked)}')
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
                'enabled': True,  # fresh config = enabled member the engine rotator can walk
            }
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
        cfg['wireguardProfiles'] = enabled + parked
        if active_id and any(p.get('id') == active_id for p in enabled):
            for i, p in enumerate(enabled):
                if p.get('id') == active_id:
                    cfg['activeWireguardIndex'] = i
                    break
        else:
            cfg['activeWireguardIndex'] = 0
            if enabled and not active_id:
                pass
        try:
            push_cfg(base, cfg, probe=False)
            log(f'ingest pushed: added={[p["label"] for p in added]} enabled={len(enabled)} parked={len(parked)}')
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
        # Nothing enabled: promote parked profiles into the walkable set.
        for p in parked:
            p['enabled'] = True
        en, parked = parked, []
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
BAD_HOP_SEC = 120
HITS_WINDOW_MS = 24 * 3600 * 1000
HARD_WAIT_MS = 24 * 3600 * 1000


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
    hits.append(ts)
    e['hits'] = hits
    e['lastBad'] = ts
    e['fails'] = int(e.get('fails') or 0) + 1
    e['probation'] = True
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
    try:
        size = os.path.getsize(DIAG_LOG)
        with open(DIAG_LOG, 'rb') as f:
            f.seek(max(0, size - 262144))
            raw = f.read().decode('utf-8', errors='replace')
    except Exception:
        return
    resets = []
    cur = None
    for line in raw.splitlines():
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
    handled = st.setdefault('badHopHandled', [])
    good_seen = st.setdefault('goodHopHandled', [])
    to_park = []
    to_good = []
    now = now_ms()
    for r in resets:
        if r['resume'] is None:
            continue
        if r['heal'] is not None:
            dt = (r['heal'] - r['resume']) / 1000.0
            if dt < 0 or dt > BAD_HOP_SEC:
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


RECYCLE_BASE_MIN = 20
RECYCLE_MAX_MIN = 180


def release_cooled_exits(base, st):
    """Recycle parked exits with a health-budget cooldown: 20 min after the
    first bad hop, 40 min after the second, then a hard 24 h floor from the
    last burn (rolling-reset safe). UTC 00:00 gives every parked exit one
    extra retry slot per day without wiping its failure history. Released
    exits get probation=True and queue BEHIND healthy exits; the official
    engine request is the verification - if it 429s, the ledger parks it
    again. Nothing here trusts a clock alone."""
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
    en_after = [p for p in profs if p.get('enabled') is not False]
    parked_list = [p for p in profs if p.get('enabled') is False]
    if active_id and any(p.get('id') == active_id for p in en_after):
        act = next(p for p in en_after if p.get('id') == active_id)
        others = [p for p in en_after if p.get('id') != active_id]
        healthy = [p for p in others if not ((st.get('exitHealth') or {}).get(p.get('id')) or {}).get('probation')]
        probation = [p for p in others if p not in healthy]
        healthy.sort(key=lambda p: _exit_rank(st, p))
        probation.sort(key=lambda p: _exit_rank(st, p))
        en_after = [act] + healthy + probation
    cfg['wireguardProfiles'] = en_after + parked_list
    if active_id and any(p.get('id') == active_id for p in en_after):
        cfg['activeWireguardIndex'] = next(i for i, p in enumerate(en_after) if p.get('id') == active_id)
    else:
        cfg['activeWireguardIndex'] = 0
    push_cfg(base, cfg, probe=False)
    st['badHopParked'] = parked
    save_state(st)
    log(f"recycle: released {released} into probation; enabled now {[p.get('label') for p in en_after]} active={active_id}")
    return len(released)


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
        return

    cfg = normalize_pool(base)
    prof, port = active_profile(cfg)
    cleanup_wireproxies(keep_port=port)
    try:
        park_flagged_exits(base, cfg, st)
    except Exception as e:
        log(f'bad-hop: watch error: {e!r}')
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

"""lane-keeper - watches the app's engine log for free-limit errors and keeps
the lane-broker lanes honest.

  new "Free usage limit reached" line  -> park the lane that served the app
  parked lane's timer expires           -> one gateway probe through that lane
       429                              -> park again for Retry-After + margin
       200/400/other                    -> unpark (fresh); app auto-resume lands on it

Never touches any system VPN, never kills processes, never probes while lanes
are parked (a 429 probe re-stamps that exit's cooldown).

Files: ~/.local/share/opencode/lane-keeper-state.json
       ~/.local/share/opencode/log/lane-keeper.log
"""
import json
import os
import time
import urllib.request

HOME = os.path.expanduser('~')
ROOT = os.path.join(HOME, '.local', 'share', 'opencode')
LOG_DIR = os.path.join(ROOT, 'log')
ENGINE_LOG = os.path.join(LOG_DIR, 'opencode-local.log')
STATE_FILE = os.path.join(ROOT, 'lane-keeper-state.json')
LOG_FILE = os.path.join(LOG_DIR, 'lane-keeper.log')
CTL = 'http://127.0.0.1:25889'
# Auto-probe sends a curl-UA request which the gateway may refuse as
# 'not inside OpenCode' even on a fresh exit, parking the lane wrongly.
# Off: when parked_until passes the lane simply becomes eligible again and
# the real app request is the judge.
AUTO_PROBE = True

DEFAULT_PARK_S = 4860
FRESH_CODES = (200, 400, 401, 403, 404, 422)


def log(msg):
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write('%s %s\n' % (time.strftime('%H:%M:%SZ', time.gmtime()), msg))
    except Exception:
        pass


def api(path, body=None, timeout=40):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(CTL + path, data=data, headers=headers, method='POST' if body is not None else 'GET')
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8'))


def load_state():
    try:
        return json.load(open(STATE_FILE, encoding='utf-8'))
    except Exception:
        return {}


def save_state(st):
    try:
        tmp = STATE_FILE + '.tmp'
        open(tmp, 'w', encoding='utf-8').write(json.dumps(st, indent=1))
        os.replace(tmp, STATE_FILE)
    except Exception as e:
        log('state save err %r' % (e,))


def broker_up():
    try:
        api('/status', timeout=4)
        return True
    except Exception:
        return False


def read_new_lines(st):
    """Return new complete lines since st['offset']. A rotated/truncated log,
    or a first run, jumps to the end: history is never replayed (replaying an
    old limit line would park a perfectly fresh lane)."""
    try:
        size = os.path.getsize(ENGINE_LOG)
    except Exception:
        return []
    off = int(st.get('offset') or 0)
    if off <= 0 or size < off:
        st['offset'] = size
        save_state(st)
        return []
    if size == off:
        return []
    with open(ENGINE_LOG, 'rb') as f:
        f.seek(off)
        chunk = f.read(min(size - off, 4 * 1024 * 1024))
    if not chunk:
        return []
    lines = chunk.split(b'\n')
    if not chunk.endswith(b'\n'):
        lines = lines[:-1]  # keep partial for next pass (do not advance past it)
    consumed = sum(len(l) + 1 for l in lines)
    st['offset'] = off + consumed
    save_state(st)
    return [l.decode('utf-8', 'replace') for l in lines]


def recent_broker_activity(st, window=180):
    """True when the broker carried an app CONNECT within the last `window` s.
    A limit line in the engine log only belongs to a lane when the app was
    actually going through the broker; a limit on Direct/Privado must never
    park the home lane."""
    try:
        s = api('/status', timeout=5)
    except Exception:
        return False
    conn = int(s.get('connects') or 0)
    now = time.time()
    if conn != int(st.get('seen_connects') or 0):
        st['seen_connects'] = conn
        st['last_connect_at'] = now
        save_state(st)
        return True
    return (now - float(st.get('last_connect_at') or 0)) <= window


def on_limit_line(st):
    if not recent_broker_activity(st):
        global _last_idle_note
        if time.time() - _last_idle_note > 300:
            _last_idle_note = time.time()
            log('limit line seen but broker idle (traffic was not through a lane); ignoring')
        return
    try:
        s = api('/status', timeout=5)
    except Exception as e:
        log('limit seen but broker unreachable: %r' % (e,))
        return
    # A 429 that came back through the default-route fallback is the gateway's
    # own answer while a lane is parked (or the app is on Direct). Never park a
    # lane for it; only a limit on the lane's own route belongs to the lane.
    route = s.get('last_route')
    route_at = float(s.get('last_route_at') or 0)
    if route != 'fallback' and (time.time() - route_at) > 90:
        # a direct/app request may have produced the line; judge by the last lane used
        route = s.get('last_used')
    if route == 'fallback' or route is None:
        global _last_route_note
        if time.time() - _last_route_note > 120:
            _last_route_note = time.time()
            log('limit line seen but last broker route was fallback/default; not parking any lane')
        return
    unparked = [l for l in s.get('lanes', []) if l.get('state') != 'parked']
    if not unparked:
        global _last_parked_note
        if time.time() - _last_parked_note > 300:
            _last_parked_note = time.time()
            log('limit seen while all lanes parked (synthetic block); nothing to park')
        return
    last = route if any(l['id'] == route for l in unparked) else s.get('last_used')
    target = None
    for l in unparked:
        if l['id'] == last:
            target = l['id']
    if target is None:
        target = unparked[0]['id']
    try:
        r = api('/park', {'lane': target, 'seconds': DEFAULT_PARK_S})
        log('app hit limit -> parked lane %s for %ds (until %s)' % (target, DEFAULT_PARK_S, time.strftime('%H:%M:%SZ', time.gmtime(r['parked_until']))))
    except Exception as e:
        log('park failed: %r' % (e,))


def probe_due_lanes():
    try:
        s = api('/status', timeout=5)
    except Exception:
        return
    now = s.get('now') or time.time()
    for lane in s.get('lanes', []):
        if lane.get('state') != 'parked':
            continue
        until = float(lane.get('parked_until') or 0)
        if until > now:
            continue
        lid = lane['id']
        try:
            r = api('/probe', {'lane': lid}, timeout=70)
        except Exception as e:
            log('probe %s transport err %r; retry in 120s' % (lid, e))
            try:
                api('/park', {'lane': lid, 'seconds': 120})
            except Exception:
                pass
            continue
        code = r.get('code')
        ip = r.get('exit_ip') or ''
        if r.get('ok') and code in FRESH_CODES:
            api('/unpark', {'lane': lid})
            log('probe %s -> %s via %s FRESH: lane unparked; app auto-resume can go' % (lid, code, ip))
        elif code == 429:
            sec = int(r.get('retry_after') or 3600) + 120
            api('/park', {'lane': lid, 'seconds': sec, 'exit_ip': ip})
            log('probe %s -> 429 via %s; parked %ds (until %s)' % (lid, ip, sec, time.strftime('%H:%M:%SZ', time.gmtime(time.time() + sec))))
        else:
            api('/park', {'lane': lid, 'seconds': 180})
            log('probe %s -> %s; retry in 180s' % (lid, json.dumps(r)[:160]))




_last_ip_check = 0.0


def watch_default_exit(st):
    """Privado is the 'privado' lane (system default route). When the default
    exit IP changes (maya switches Privado location) its bucket is new, so
    unpark that lane right away."""
    global _last_ip_check
    now = time.time()
    if now - _last_ip_check < 20:
        return
    _last_ip_check = now
    try:
        req = urllib.request.Request('https://api.ipify.org', headers={'User-Agent': 'curl/8.5.0'})
        ip = urllib.request.urlopen(req, timeout=6).read().decode('utf-8', 'replace').strip()[:40]
    except Exception:
        return
    prev = st.get('default_ip')
    if prev and ip and ip != prev:
        try:
            api('/unpark', {'lane': 'privado'})
            log('default exit changed %s -> %s: privado lane unparked (new bucket)' % (prev, ip))
        except Exception as e:
            log('privado unpark on exit change failed: %r' % (e,))
    if ip and ip != prev:
        st['default_ip'] = ip
        save_state(st)


_last_parked_note = 0.0
_last_idle_note = 0.0
_last_route_note = 0.0


def main():
    os.makedirs(LOG_DIR, exist_ok=True)
    st = load_state()
    if not st.get('offset'):
        try:
            st['offset'] = os.path.getsize(ENGINE_LOG)
        except Exception:
            st['offset'] = 0
        save_state(st)
    log('lane-keeper up (offset=%s, skipping history)' % st.get('offset'))
    last_probe_scan = 0
    while True:
        try:
            lines = read_new_lines(st)
            if any('Free usage limit reached' in l for l in lines):
                on_limit_line(st)
            now = time.time()
            if now - last_probe_scan >= 15 and broker_up():
                last_probe_scan = now
                if AUTO_PROBE:
                    probe_due_lanes()
            watch_default_exit(st)
        except Exception as e:
            log('loop error %r' % (e,))
        time.sleep(3)


if __name__ == '__main__':
    main()

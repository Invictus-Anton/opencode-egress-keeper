"""Fast auto-resume guard for Anton Code's WireGuard egress.

Polls the engine diag log every 2 s. When a free-limit heal fires and the
engine's own rotation fails or the resumed request does not go out within a
few seconds, this nudges the local egress bridge to rotate to the next fresh
WireGuard exit immediately (instead of waiting for the 60 s health task).
It never switches egress mode; in Direct mode it does nothing.
"""
import ctypes
import json
import os
import re
import sys
import time
import urllib.request

HOME = os.path.expanduser('~')
APPDATA = os.environ.get('APPDATA', os.path.join(HOME, 'AppData', 'Roaming'))
BRIDGE_JSON = os.path.join(APPDATA, 'ai.arcode.desktop.dev', 'opencode', 'bridge.json')
DATA_DIR = os.path.join(HOME, '.local', 'share', 'opencode')
DIAG = os.path.join(DATA_DIR, 'log', 'arcodeapp-diag.log')
LOG = os.path.join(DATA_DIR, 'log', 'wg-stall-watch.log')
MUTEX = 'Local\\arcodeapp-wg-stall-watch'

RE_HEAL = re.compile(r'\[auto-resume\] heal .* after provider\.free-limit')
RE_RESET_OK = re.compile(r'\[auto-resume\] reset: wireguard \(')
RE_RESET_FAIL = re.compile(r'\[auto-resume\] reset: .*(fallback failed|failed)')
RE_RESUME_SENT = re.compile(r'\[auto-resume\] resume .*: sent')
RE_RESUME_SKIP = re.compile(r'\[auto-resume\] resume .*: skipped')
RE_SPOOF = re.compile(r'\[ua-spoof\] epoch=([0-9a-f]+)')

ROTATE_COOLDOWN = 45.0
RESET_WAIT = 22.0
SPOOF_WAIT = 9.0


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write('%s %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), msg))
    except Exception:
        pass


def base_url():
    try:
        with open(BRIDGE_JSON, encoding='utf-8') as f:
            return json.load(f)['url'].rstrip('/') + '/_arcodeapp'
    except Exception:
        return None


def call(base, path, method='GET', body=None, timeout=15):
    data = None if body is None else json.dumps(body).encode('utf-8')
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8'))


def get_state(base):
    try:
        d = call(base, '/egress', timeout=6)
        return d.get('config') or {}, d.get('state') or {}
    except Exception:
        return None, None


def main():
    k32 = ctypes.windll.kernel32
    k32.CreateMutexW(None, False, MUTEX)
    if k32.GetLastError() == 183:
        return 0
    log('watcher started')
    pos = 0
    try:
        pos = max(0, os.path.getsize(DIAG) - 4096)
    except Exception:
        pass

    pending_reset = None   # ts when first line seen (heal or reset-fail)
    pending_spoof = None   # ts when resume sent
    last_rotate = 0.0
    last_busy_log = 0.0

    while True:
        time.sleep(2.0)
        base = base_url()
        if not base:
            continue
        try:
            size = os.path.getsize(DIAG)
            if size < pos:
                pos = 0
            if size == pos:
                continue
            with open(DIAG, 'rb') as f:
                f.seek(pos)
                chunk = f.read(262144)
                pos = f.tell()
        except Exception:
            continue
        now = time.time()
        lines = chunk.decode('utf-8', errors='replace').splitlines()
        for line in lines:
            if len(line) < 24 or line[4] != '-':
                continue
            if RE_HEAL.search(line):
                pending_reset = pending_reset or now
                pending_spoof = None
                continue
            if RE_RESET_FAIL.search(line):
                # engine's own reset gave up -> immediate nudge
                pending_reset = now
                pending_spoof = None
                continue
            if RE_RESET_OK.search(line):
                pending_reset = None
                continue
            if RE_RESUME_SKIP.search(line):
                pending_reset = pending_reset or now
                continue
            if RE_RESUME_SENT.search(line):
                pending_spoof = now
                pending_reset = None
                continue
            if RE_SPOOF.search(line):
                pending_spoof = None
                pending_reset = None
                continue

        want = None
        if pending_reset is not None and now - pending_reset >= RESET_WAIT:
            want = 'engine reset failed/slow (%.0fs)' % (now - pending_reset)
        elif pending_spoof is not None and now - pending_spoof >= SPOOF_WAIT:
            want = 'resume sent but no request (%.0fs)' % (now - pending_spoof)
        if want is None:
            continue
        if now - last_rotate < ROTATE_COOLDOWN:
            pending_reset = None
            pending_spoof = None
            continue
        cfg, state = get_state(base)
        if cfg is None:
            continue
        if cfg.get('activeMethod') != 'wireguard' or cfg.get('mode') == 'direct':
            pending_reset = None
            pending_spoof = None
            continue  # user is on direct on purpose
        if state.get('rotating'):
            if now - last_busy_log > 30:
                last_busy_log = now
                log('nudge deferred (%s): bridge already rotating' % want)
            continue  # keep pending and retry once the bridge is free
        pending_reset = None
        pending_spoof = None
        last_rotate = now
        t0 = time.time()
        try:
            r = call(base, '/egress/rotate', 'POST', {'method': 'wireguard'}, timeout=200)
            res = r.get('result') or {}
            c2 = r.get('config') or {}
            en = [p for p in c2.get('wireguardProfiles', []) if p.get('enabled') is not False]
            idx = int(c2.get('activeWireguardIndex') or 0) % len(en) if en else 0
            act = en[idx].get('label') if en else None
            log('nudged rotate (%s): ok=%s %s -> %s active=%s in %.1fs' % (
                want, r.get('ok'), res.get('fromIp'), res.get('toIp'), act, time.time() - t0))
        except Exception as e:
            log('nudge rotate failed (%s): %r' % (want, e))


if __name__ == '__main__':
    sys.exit(main())

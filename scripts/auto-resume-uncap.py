"""Auto-resume uncapper: watches the engine's auto-resume state file and clears
the rolling history lists the moment the engine writes them, so its baked
hourly (12/h), per-session (2 per 10 min) and 25 s pacing caps never fill.
A manual heal click also skips failed-hop backoff. Runs hidden via pythonw."""
import ctypes
import json
import os
import time

BASE = os.environ.get('XDG_DATA_HOME') or os.path.join(os.path.expanduser('~'), '.local', 'share')
STATE = os.path.join(BASE, 'opencode', 'arcodeapp-auto-resume.json')
LOG = os.path.join(BASE, 'opencode', 'log', 'auto-resume-uncap.log')


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write(f'{time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())} {msg}\n')
        if os.path.getsize(LOG) > 200_000:
            with open(LOG, 'rb') as f:
                tail = f.read()[-40_000:]
            with open(LOG, 'wb') as f:
                f.write(tail)
    except Exception:
        pass


def trim_once():
    try:
        with open(STATE, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except FileNotFoundError:
        return False
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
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
        return False
    data['history'] = []
    data['perSession'] = {}
    data['workingAddresses'] = []
    # let the SAME session heal again if its post-rotate resume is still limited
    for k in stale_heal:
        lh.pop(k, None)
    for k in stale_sent:
        ls.pop(k, None)
    data['lastHeal'] = lh
    data['lastSentAt'] = ls
    data['backoffUntil'] = 0
    data['failedHops'] = 0
    tmp = STATE + '.uncap.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, separators=(',', ':'))
    os.replace(tmp, STATE)
    log(f'trim history={len(hist)} perSession={sum(len(v) for v in ps.values())} working={len(work)} staleHeal={len(stale_heal)} staleSent={len(stale_sent)} fails={fails}')
    return True


def main():
    # one instance per logon session
    mutex = ctypes.windll.kernel32.CreateMutexW(None, False, 'Local\\arcodeapp-auto-resume-uncap')
    if ctypes.windll.kernel32.GetLastError() == 183:
        return
    log('watcher started')
    last_sig = None
    while True:
        try:
            st = os.stat(STATE)
            sig = (st.st_mtime_ns, st.st_size)
        except FileNotFoundError:
            sig = None
        if sig != last_sig:
            last_sig = sig
            if sig is not None:
                try:
                    trim_once()
                except Exception as e:
                    log(f'trim error: {e}')
        time.sleep(0.4)


if __name__ == '__main__':
    main()

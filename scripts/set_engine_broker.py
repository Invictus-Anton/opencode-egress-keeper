"""Point the Anton Code engine egress at the local lane-broker (proxy-pool).

Reads the bridge URL from %APPDATA%\\ai.arcode.desktop.dev\\opencode\\bridge.json
(the port changes on every app launch)."""
import json
import os
import urllib.request

ROOT = '/_arcodeapp/egress'


def bridge_base():
    candidates = [
        os.path.join(os.environ.get('APPDATA', ''), 'ai.arcode.desktop.dev', 'opencode', 'bridge.json'),
        os.path.expanduser('~/.local/share/opencode/bridge.json'),
    ]
    for p in candidates:
        try:
            d = json.load(open(p, encoding='utf-8'))
            if d.get('url'):
                return d['url'].rstrip('/')
        except Exception:
            continue
    raise SystemExit('bridge.json not found; is Anton Code running?')


def call(base, method, path, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={'Content-Type': 'application/json'} if data else {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8'))


base = bridge_base()
print('bridge', base)
proxies = [{
    'id': 'home-lane-broker',
    'label': 'Home lane (lane-broker)',
    'url': 'http://127.0.0.1:25888',
    'enabled': True,
    'source': 'user',
}]
cfg = {
    'enabled': True,
    'mode': 'proxy-pool',
    'activeMethod': 'proxy-pool',
    'proxies': proxies,
    'activeProxyIndex': 0,
    'failoverOrder': ['proxy-pool'],
    'autoRotateOnLimit': False,
    'autoResumeOnRotate': True,
    'autoHarvestFreeProxies': False,
    'proactiveRotateEvery': 0,
    'rotateIdentity': False,
    'maxRotationsPerHour': 6,
}
r = call(base, 'POST', ROOT + '/config', {'config': cfg})
c = r.get('config', {})
print('mode=%s activeMethod=%s enabled=%s proxies=%d harvest=%s autoRotateOnLimit=%s' % (
    c.get('mode'), c.get('activeMethod'), c.get('enabled'), len(c.get('proxies') or []),
    c.get('autoHarvestFreeProxies'), c.get('autoRotateOnLimit')))
print('failoverOrder', c.get('failoverOrder'))
st = r.get('state', {})
print('state currentIp=%s lastStatus=%s lastError=%s' % (st.get('currentIp'), st.get('lastStatus'), st.get('lastError')))

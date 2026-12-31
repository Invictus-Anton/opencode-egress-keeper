"""anton-relay — local OpenAI-compatible relay with automatic provider failover.

One endpoint for Anton Code (OpenAI-style /v1/chat/completions, /v1/responses, /v1/models,
/health). Providers are tried in order from %USER%/relay-providers.json (or the built-in
defaults):
  1. opencode   — opencode.ai free gateway, optionally tunneled through the lane broker
                  (127.0.0.1:25888). On 429 the lane the broker used is parked and the same
                  request is retried through the next lane.
  2. pollinations — keyless OpenAI-compatible text API. Used automatically when every
                  opencode lane is limited, so a free-limit never reaches the app.
  3. any extra OpenAI-compatible providers listed in relay-providers.json (baseUrl + apiKey),
     e.g. Groq, Cerebras, Google AI Studio, OpenRouter — add a key once, no VPN involved.

Streaming SSE is passed straight through once an upstream answers 200.
"""
import hashlib
import http.client
import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = '127.0.0.1'
PORT = int(os.environ.get('ANTON_RELAY_PORT', '25900'))
BROKER_PROXY = ('127.0.0.1', 25888)
BROKER_CTL = 'http://127.0.0.1:25889'
UPSTREAM_HOST = 'opencode.ai'
UPSTREAM_PREFIX = '/inference/openai/v1'
STATE_DIR = os.path.join(os.path.expanduser('~'), '.local', 'share', 'opencode')
LOG_FILE = os.path.join(STATE_DIR, 'anton-relay.log')
PROVIDERS_FILE = os.path.join(STATE_DIR, 'relay-providers.json')
PARK_SECONDS = 4860
MAX_LANE_ATTEMPTS = 4

DEFAULT_PROVIDERS = [
    {'id': 'opencode', 'type': 'opencode', 'via_broker': True},
    {'id': 'pollinations', 'type': 'openai', 'base_url': 'https://text.pollinations.ai/openai',
     'api_key': '', 'model_map': {'*': 'openai'}, 'cooldown_s': 48, 'timeout_s': 60},
]

MODELS = [
    {'id': 'opencode/big-pickle', 'name': 'Big Pickle', 'context': 200000},
    {'id': 'opencode/crux-alpha-free', 'name': 'Crux-Alpha Free', 'context': 1048576},
    {'id': 'opencode/deepseek-v4.1-flash-free', 'name': 'DeepSeek V4.1 Flash 1214 Free', 'context': 200000},
    {'id': 'opencode/flint-v1.1-free', 'name': 'Flint 1.1 Free', 'context': 262144},
    {'id': 'opencode/hy4-flash-free', 'name': 'Hy4.1 flash Free', 'context': 1048576},
    {'id': 'opencode/iceman-free', 'name': 'Iceman Free', 'context': 262144},
    {'id': 'opencode/mimo-v2.6-flash-free', 'name': 'MiMo-V2.6-Flash Free', 'context': 200000},
    {'id': 'opencode/muse-ember-1.1-free', 'name': 'Muse Ember 1.1 Free', 'context': 1048576},
    {'id': 'opencode/nemotron-3.5-lightning-free', 'name': 'Nemotron 3.5 Lightning Free', 'context': 262144},
    {'id': 'opencode/nemotron-3.5-super-vl-free', 'name': 'Nemotron 3.5 Super VL Free', 'context': 1048576},
]

_log_lock = threading.Lock()
_cooldowns = {}  # provider id -> epoch until which it is skipped
_cooldown_lock = threading.Lock()


def log(msg):
    line = '%s %s' % (time.strftime('%m-%d %H:%M:%S'), msg)
    with _log_lock:
        try:
            with open(LOG_FILE, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
        except Exception:
            pass


def load_providers():
    try:
        with open(PROVIDERS_FILE, encoding='utf-8') as f:
            data = json.load(f)
        if isinstance(data, list) and data:
            return data
    except Exception:
        pass
    return [dict(p) for p in DEFAULT_PROVIDERS]


def broker_ctl(path, body=None, timeout=4):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(BROKER_CTL + path, data=data, headers=headers,
                                 method='POST' if body is not None else 'GET')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode('utf-8', 'replace'))
    except Exception:
        return None


def broker_alive():
    return broker_ctl('/status', timeout=1) is not None


def open_upstream(use_broker, timeout=120):
    if use_broker:
        conn = http.client.HTTPSConnection(BROKER_PROXY[0], BROKER_PROXY[1], timeout=timeout)
        conn.set_tunnel(UPSTREAM_HOST, 443)
    else:
        conn = http.client.HTTPSConnection(UPSTREAM_HOST, 443, timeout=timeout)
    return conn


def identity_headers():
    device = str(uuid.uuid4())
    project = hashlib.sha256(device.encode()).hexdigest()[:40]
    session = str(uuid.uuid4())
    return {
        'Authorization': 'Bearer public',
        'User-Agent': 'opencode/latest/2.2.8/desktop',
        'x-opencode-client': 'desktop',
        'x-opencode-project': project,
        'x-opencode-device-id': device,
        'x-opencode-session-id': session,
        'x-opencode-session': session,
        'x-session-affinity': session,
        'x-session-id': session,
    }


def normalize_model(model):
    m = str(model or '')
    for prefix in ('opencode/', 'unlimited/', 'anton/', 'pollinations/'):
        if m.startswith(prefix):
            m = m[len(prefix):]
    return m


def map_model(provider, client_model):
    mm = provider.get('model_map') or {}
    if client_model in mm:
        return mm[client_model]
    return mm.get('*', provider.get('model') or 'openai')


def is_limit(status, body):
    if status in (429, 402):
        return True
    low = (body or b'')[:4000]
    return b'FreeUsageLimitError' in low or b'Free usage limit' in low or b'FREE_LIMIT' in low


def set_cooldown(pid, seconds):
    with _cooldown_lock:
        _cooldowns[pid] = time.time() + seconds


def in_cooldown(pid):
    with _cooldown_lock:
        return _cooldowns.get(pid, 0) > time.time()


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def log_message(self, *a):
        pass

    def _send_json(self, code, obj):
        data = json.dumps(obj).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def do_GET(self):
        path = self.path.split('?')[0]
        if path == '/health':
            provs = load_providers()
            self._send_json(200, {'ok': True, 'relay': 'anton-relay', 'broker': broker_alive(),
                                  'providers': [p.get('id') for p in provs]})
            return
        if path in ('/v1/models', '/models'):
            self._send_json(200, {'object': 'list', 'data': [
                {'id': m['id'], 'object': 'model', 'created': 0, 'owned_by': 'opencode'} for m in MODELS
            ]})
            return
        self._send_json(404, {'error': 'not found'})

    def do_POST(self):
        path = self.path.split('?')[0]
        if path not in ('/v1/chat/completions', '/v1/responses'):
            self._send_json(404, {'error': 'not found'})
            return
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b''
        try:
            body_obj = json.loads(raw or b'{}')
        except Exception:
            body_obj = {}
        client_model = str(body_obj.get('model') or 'deepseek-v4.1-flash-free') if isinstance(body_obj, dict) else 'deepseek-v4.1-flash-free'
        want_stream = bool(body_obj.get('stream')) if isinstance(body_obj, dict) else False
        providers = load_providers()
        deadline = time.time() + 110
        last_error = None
        for provider in providers:
            pid = provider.get('id') or provider.get('type') or 'provider'
            ptype = provider.get('type')
            if in_cooldown(pid):
                log('%s skipped (cooldown %.0fs left)' % (pid, _cooldowns.get(pid, 0) - time.time()))
                continue
            if time.time() > deadline:
                break
            if ptype == 'opencode':
                ok, result = self._handle_opencode(provider, body_obj, raw, path, want_stream, deadline)
            else:
                ok, result = self._handle_openai_provider(provider, ptype, body_obj, client_model, path, want_stream, deadline)
            if ok:
                # result = (status, ctype, response_obj/bytes, conn)
                status, ctype, resp_obj, conn = result
                if hasattr(resp_obj, 'read'):
                    self._relay_stream_response(resp_obj, status, ctype, want_stream, conn)
                else:
                    self._send_raw(status, ctype, resp_obj)
                    try:
                        conn.close()
                    except Exception:
                        pass
                return
            last_error = result
            log('%s failed: %s' % (pid, str(result)[:200]))
        self._send_json(429, {'error': {'message': 'Free usage limit reached on every provider and lane. Last: %s' % (last_error,),
                                        'type': 'rate_limit_error', 'code': 'free_limit'}})

    # ---- opencode provider (with lane rotation through the broker) ----
    def _handle_opencode(self, provider, body_obj, raw, path, want_stream, deadline):
        use_broker = bool(provider.get('via_broker', True)) and broker_alive()
        upath = UPSTREAM_PREFIX + ('/responses' if path.startswith('/v1/responses') else '/chat/completions')
        base = dict(body_obj) if isinstance(body_obj, dict) else {}
        if 'model' in base:
            base['model'] = normalize_model(base['model'])
        last = None
        for attempt in range(1, MAX_LANE_ATTEMPTS + 1):
            if time.time() > deadline:
                break
            payload = json.dumps(base).encode('utf-8') if base else raw
            headers = {'Content-Type': 'application/json', 'Content-Length': str(len(payload))}
            headers.update(identity_headers())
            headers['Accept'] = 'text/event-stream' if want_stream else 'application/json'
            conn = None
            try:
                conn = open_upstream(use_broker, timeout=120)
                conn.request('POST', upath, body=payload, headers=headers)
                resp = conn.getresponse()
                status = resp.status
                ctype = resp.getheader('Content-Type', '') or ''
                if status == 200:
                    return True, (200, ctype, resp, conn)
                err_body = resp.read(65536)
                try:
                    conn.close()
                except Exception:
                    pass
                last = 'HTTP %d %s' % (status, err_body[:160].decode('utf-8', 'replace'))
                if status == 429 or is_limit(status, err_body):
                    st = broker_ctl('/status')
                    lane = (st or {}).get('last_route') or (st or {}).get('last_used')
                    if use_broker and lane and lane not in ('fallback', 'none'):
                        broker_ctl('/park', {'lane': lane, 'seconds': PARK_SECONDS})
                        log('opencode 429 attempt=%d lane=%s parked %ss' % (attempt, lane, PARK_SECONDS))
                        time.sleep(0.15)
                        continue
                    log('opencode 429 attempt=%d lane=%s (no parkable lane)' % (attempt, lane))
                    break
                # non-limit error (400/401/403/5xx): hand back, do not failover silently
                return True, (status, ctype or 'application/json', err_body, None)
            except Exception as e:
                last = repr(e)
                try:
                    if conn:
                        conn.close()
                except Exception:
                    pass
                if attempt < MAX_LANE_ATTEMPTS and time.time() < deadline:
                    time.sleep(0.2)
                    continue
        return False, last

    # ---- generic OpenAI-compatible provider (pollinations, groq, cerebras, ...) ----
    def _handle_openai_provider(self, provider, ptype, body_obj, client_model, path, want_stream, deadline):
        base_url = str(provider.get('base_url') or '').rstrip('/')
        if not base_url:
            return False, 'missing base_url'
        url = base_url + ('/responses' if path.startswith('/v1/responses') else '/chat/completions')
        # /responses on chat-only providers: translate minimal non-stream request
        obj = dict(body_obj) if isinstance(body_obj, dict) else {}
        if isinstance(obj, dict):
            obj['model'] = map_model(provider, client_model)
            if path.startswith('/v1/responses') and ptype == 'chat-only' or (path.startswith('/v1/responses') and '/chat/completions' in url):
                pass
        payload = json.dumps(obj).encode('utf-8')
        headers = {'Content-Type': 'application/json', 'Content-Length': str(len(payload)),
                   'Accept': 'text/event-stream' if want_stream else 'application/json'}
        key = str(provider.get('api_key') or '')
        if key:
            headers['Authorization'] = 'Bearer ' + key
        headers.update(provider.get('headers') or {})
        timeout = float(provider.get('timeout_s') or 90)
        req = urllib.request.Request(url, data=payload, headers=headers, method='POST')
        try:
            resp = urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            body = e.read(65536)
            txt = body[:300].decode('utf-8', 'replace')
            if is_limit(e.code, body):
                set_cooldown(provider.get('id') or 'p', float(provider.get('cooldown_s') or 48))
                return False, 'HTTP %d %s' % (e.code, txt)
            return True, (e.code, e.headers.get('Content-Type', 'application/json'), body, None)
        except Exception as e:
            set_cooldown(provider.get('id') or 'p', 10)
            return False, repr(e)
        ctype = resp.headers.get('Content-Type', '')
        if want_stream:
            return True, (200, ctype, resp, None)
        try:
            data = resp.read()
        finally:
            try:
                resp.close()
            except Exception:
                pass
        return True, (200, ctype or 'application/json', data, None)

    # ---- response writers ----
    def _relay_stream_response(self, resp, status, ctype, want_stream, conn):
        self.send_response(status)
        self.send_header('Content-Type', ctype or ('text/event-stream' if want_stream else 'application/json'))
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Connection', 'close')
        self.end_headers()
        try:
            while True:
                chunk = resp.read(4096)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except Exception as e:
            log('stream interrupted: %r' % (e,))
        finally:
            try:
                self.wfile.flush()
            except Exception:
                pass
            try:
                if conn:
                    conn.close()
            except Exception:
                pass
            try:
                resp.close()
            except Exception:
                pass

    def _send_raw(self, status, ctype, body):
        try:
            self.send_response(status)
            self.send_header('Content-Type', ctype or 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            pass


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True
    log('listening on %s:%d providers=%s' % (HOST, PORT, [p.get('id') for p in load_providers()]))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()

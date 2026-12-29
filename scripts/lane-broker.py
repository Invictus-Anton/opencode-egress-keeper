"""lane-broker - local multi-lane HTTP proxy + control API for the Anton Code
desktop app.

The app engine is pointed at this proxy (http://127.0.0.1:25888). Each request
is carried by the first *fresh* lane in priority order; lanes that hit the
free-tier 429 are parked until their reset window passes. When every lane is
parked the broker answers a synthetic 429 locally so the app's retry never
touches the gateway (touching a limited exit re-stamps its cooldown).

Lane kinds (lanes.json):
  bind     {"kind":"bind","bind_ip":"192.168.100.3"}        direct, source-bound
  socks5   {"kind":"socks5","url":"socks5://host:port"}     (no-auth)
  http     {"kind":"http","url":"http://host:port"}         CONNECT proxy

Control API on 127.0.0.1:25889:
  GET  /status
  POST /park    {"lane": "home"|null, "seconds": 4020}   null = lane last used
  POST /unpark  {"lane": "home"}
  POST /probe   {"lane": "home"}   one gateway POST through that lane only
  POST /reload

Files: ~/.local/share/opencode/lanes.json (config)
       ~/.local/share/opencode/lane-broker-state.json (runtime)
       ~/.local/share/opencode/log/lane-broker.log
"""
import json
import os
import select
import socket
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

HOME = os.path.expanduser('~')
ROOT = os.path.join(HOME, '.local', 'share', 'opencode')
CONFIG_FILE = os.path.join(ROOT, 'lanes.json')
STATE_FILE = os.path.join(ROOT, 'lane-broker-state.json')
LOG_FILE = os.path.join(ROOT, 'log', 'lane-broker.log')
GATE_URL = 'https://opencode.ai/inference/openai/v1/chat/completions'
GATE_BODY = json.dumps({'model': 'deepseek-v4.1-flash-free', 'messages': [{'role': 'user', 'content': 'hi'}], 'max_tokens': 1, 'stream': False}).encode()
DEFAULT_PARK_S = 4020  # 67 min

DEFAULT_CONFIG = {
    'listen': {'proxy_port': 25888, 'control_port': 25889},
    'lanes': [
        {'id': 'home', 'kind': 'bind', 'bind_ip': '192.168.100.3', 'priority': 10, 'enabled': True},
    ],
}

LOCK = threading.RLock()
CONFIG = {}
RUNTIME = {}


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write('%s %s\n' % (time.strftime('%H:%M:%SZ', time.gmtime()), msg))
    except Exception:
        pass


def load_config():
    global CONFIG
    if os.path.exists(CONFIG_FILE):
        try:
            CONFIG = json.load(open(CONFIG_FILE, encoding='utf-8'))
        except Exception as e:
            log('config parse error %r; using defaults' % (e,))
            CONFIG = json.loads(json.dumps(DEFAULT_CONFIG))
    else:
        CONFIG = json.loads(json.dumps(DEFAULT_CONFIG))
        save_config()
    return CONFIG


def save_config():
    try:
        tmp = CONFIG_FILE + '.tmp'
        open(tmp, 'w', encoding='utf-8').write(json.dumps(CONFIG, indent=1))
        os.replace(tmp, CONFIG_FILE)
    except Exception as e:
        log('config save error %r' % (e,))


def load_runtime():
    global RUNTIME
    if os.path.exists(STATE_FILE):
        try:
            RUNTIME = json.load(open(STATE_FILE, encoding='utf-8'))
        except Exception:
            RUNTIME = {}
    for lane in CONFIG.get('lanes', []):
        RUNTIME.setdefault(lane['id'], {})
    return RUNTIME


def save_runtime():
    try:
        tmp = STATE_FILE + '.tmp'
        open(tmp, 'w', encoding='utf-8').write(json.dumps(RUNTIME, indent=1))
        os.replace(tmp, STATE_FILE)
    except Exception as e:
        log('state save error %r' % (e,))


def lane_rt(lid):
    return RUNTIME.setdefault(lid, {})


def enabled_lanes():
    return sorted([l for l in CONFIG.get('lanes', []) if l.get('enabled', True)], key=lambda l: l.get('priority', 100))


def lane_parked_left(lid, now=None):
    now = now or time.time()
    until = float(lane_rt(lid).get('parked_until') or 0)
    return max(0.0, until - now)


def parse_url(url):
    u = urlsplit(url)
    return u.hostname, u.port or (1080 if u.scheme.startswith('socks') else 8080)


def _tcp_to(host, port, timeout=10, bind_ip=None):
    last = None
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    for fam, typ, proto, _, sa in infos:
        s = socket.socket(fam, typ, proto)
        s.settimeout(timeout)
        try:
            if bind_ip:
                s.bind((bind_ip, 0))
            s.connect(sa)
            return s
        except Exception as e:
            last = e
            s.close()
    raise last or OSError('no address for %s' % host)


def _recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError('short read')
        buf += chunk
    return buf


def open_via_lane(lane, host, port, timeout=12):
    """Return a connected socket to host:port carried by this lane."""
    kind = lane.get('kind')
    if kind == 'default':
        return _tcp_to(host, port, timeout=timeout)
    if kind == 'bind':
        return _tcp_to(host, port, timeout=timeout, bind_ip=lane.get('bind_ip'))
    if kind == 'socks5':
        ph, pp = parse_url(lane['url'])
        s = _tcp_to(ph, pp, timeout=timeout)
        try:
            s.settimeout(timeout)
            s.sendall(b'\x05\x01\x00')
            r = _recv_exact(s, 2)
            if r != b'\x05\x00':
                raise OSError('socks5 auth reject')
            hb = host.encode('idna') if not _is_ip(host) else host.encode()
            req = b'\x05\x01\x00\x03' + bytes([len(hb)]) + hb + struct.pack('>H', port)
            s.sendall(req)
            head = _recv_exact(s, 4)
            if head[1] != 0:
                raise OSError('socks5 connect rc=%d' % head[1])
            atyp = head[3]
            if atyp == 1:
                _recv_exact(s, 4 + 2)
            elif atyp == 3:
                n = _recv_exact(s, 1)[0]
                _recv_exact(s, n + 2)
            elif atyp == 4:
                _recv_exact(s, 16 + 2)
            s.settimeout(None)
            return s
        except Exception:
            s.close()
            raise
    if kind == 'http':
        ph, pp = parse_url(lane['url'])
        s = _tcp_to(ph, pp, timeout=timeout)
        try:
            s.settimeout(timeout)
            s.sendall(('CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n' % (host, port, host, port)).encode())
            buf = b''
            while b'\r\n\r\n' not in buf:
                chunk = s.recv(4096)
                if not chunk:
                    raise OSError('http proxy closed')
                buf += chunk
                if len(buf) > 65536:
                    raise OSError('http proxy header too big')
            line = buf.split(b'\r\n', 1)[0]
            if b' 200' not in line:
                raise OSError('http proxy refused: %s' % line[:60])
            s.settimeout(None)
            return s
        except Exception:
            s.close()
            raise
    raise OSError('unknown lane kind %r' % kind)


def _is_ip(h):
    try:
        socket.inet_aton(h)
        return True
    except Exception:
        return False


def pick_lane():
    """Pick first unparked enabled lane. Returns (lane or None, max_wait_seconds)."""
    now = time.time()
    best_wait = None
    for lane in enabled_lanes():
        lid = lane['id']
        left = lane_parked_left(lid, now)
        if left > 0:
            best_wait = left if best_wait is None else min(best_wait, left)
            continue
        return lane, 0.0
    return None, best_wait or DEFAULT_PARK_S


def pump(a, b):
    socks = [a, b]
    idle = 0
    try:
        while True:
            r, _, _ = select.select(socks, [], [], 5)
            if not r:
                idle += 1
                if idle > 240:
                    return
                continue
            idle = 0
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except Exception:
        pass


def read_request(conn, timeout=30):
    """Read one HTTP request head from a raw socket without losing pipelined
    bytes (TLS ClientHello often arrives in the same packet as CONNECT head).
    Returns (first_line, header_lines, leftover) or None."""
    conn.settimeout(timeout)
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = conn.recv(65536)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > 131072:
            break
    if b'\r\n\r\n' not in buf:
        return None
    head, leftover = buf.split(b'\r\n\r\n', 1)
    lines = head.split(b'\r\n')
    return lines[0].decode('latin-1'), lines[1:], leftover


def open_when_free(timeout_s, client_conn=None):
    """Wait for an unparked lane (up to timeout_s); return (lane, socket) or (None, None).
    While waiting, stop early if the client has gone away."""
    deadline = time.time() + timeout_s
    while True:
        lane, _wait = pick_lane()
        if lane is not None:
            return lane, None
        if time.time() >= deadline:
            return None, None
        if client_conn is not None:
            try:
                r, _, _ = select.select([client_conn], [], [], 1.0)
                if r:
                    peek = client_conn.recv(1, socket.MSG_PEEK)
                    if not peek:
                        return None, None
            except Exception:
                return None, None
        else:
            time.sleep(1.0)


def handle_client(conn):
    out = None
    try:
        req = read_request(conn)
        if req is None:
            return
        first_line, header_lines, leftover = req
        parts = first_line.split()
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        if method == 'CONNECT':
            host, _, port = target.rpartition(':')
            port = int(port or 443)
            if host.startswith('['):
                host = host.strip('[]')
            # send the tunnel-established answer straight away so TLS-capable
            # clients start their handshake; hold the ClientHello until a lane frees
            conn.settimeout(None)
            conn.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            with LOCK:
                RUNTIME['_connects'] = int(RUNTIME.get('_connects') or 0) + 1
            # When every lane is parked, do NOT hold the CONNECT: the engine's
            # header timeout fires and the app looks dead. Fall through to the
            # default route (Privado) so the gateway's own FreeUsageLimitError
            # reaches the app and its normal limit UI / cooldown takes over.
            lane, _wait = pick_lane()
            if lane is None:
                try:
                    out = _tcp_to(host, port, timeout=12)
                except Exception:
                    return
                with LOCK:
                    RUNTIME['_fallbacks'] = int(RUNTIME.get('_fallbacks') or 0) + 1
                    RUNTIME['_last_route'] = 'fallback'
                    RUNTIME['_last_route_at'] = time.time()
                    last_fb = float(RUNTIME.get('_last_fallback_log') or 0)
                    announce = time.time() - last_fb > 30
                    if announce:
                        RUNTIME['_last_fallback_log'] = time.time()
                if announce:
                    log('all lanes parked -> default route for %s:%d (gateway 429 passes through)' % (host, port))
                if leftover:
                    out.sendall(leftover)
                pump(conn, out)
                return
            # connect upstream through the first lane that actually opens a
            # socket; a lane whose bind is blocked (e.g. Wi-Fi bind while
            # TunnelBear's filter is up) is skipped instead of failing the request
            used = None
            now_t = time.time()
            for cand in sorted(enabled_lanes(), key=lambda l: l.get('priority', 100)):
                if lane_parked_left(cand['id'], now_t) > 0:
                    continue
                try:
                    out = open_via_lane(cand, host, port, timeout=10)
                    used = cand['id']
                    break
                except Exception as e:
                    with LOCK:
                        rt = lane_rt(cand['id'])
                        rt['fails'] = int(rt.get('fails') or 0) + 1
                        rt['last_err'] = str(e)[:160]
                        rt['last_fail_at'] = time.time()
            if used is None:
                # every lane refused at socket level -> default route so the
                # gateway answers normally instead of a dead chat
                try:
                    out = _tcp_to(host, port, timeout=12)
                except Exception:
                    return
                with LOCK:
                    RUNTIME['_fallbacks'] = int(RUNTIME.get('_fallbacks') or 0) + 1
                    RUNTIME['_last_route'] = 'fallback'
                    RUNTIME['_last_route_at'] = time.time()
            else:
                with LOCK:
                    rt = lane_rt(used)
                    rt['hits'] = int(rt.get('hits') or 0) + 1
                    rt['last_used'] = time.time()
                    rt['last_ok_at'] = time.time()
                    RUNTIME['_last_used'] = used
                    RUNTIME['_last_route'] = used
                    RUNTIME['_last_route_at'] = time.time()
            if leftover:
                out.sendall(leftover)
            pump(conn, out)
            return

        # plain HTTP proxy request (non-CONNECT)
        u = urlsplit(target if '://' in target else 'http://' + target)
        host = u.hostname or ''
        port = u.port or 80
        path = (u.path or '/') + (('?' + u.query) if u.query else '')
        clen = 0
        for h in header_lines:
            if h.lower().startswith(b'content-length:'):
                try:
                    clen = int(h.split(b':', 1)[1].strip())
                except Exception:
                    clen = 0
        body = leftover
        conn.settimeout(30)
        while len(body) < clen and clen:
            c = conn.recv(65536)
            if not c:
                break
            body += c
        conn.settimeout(None)
        upstream = ('%s %s HTTP/1.1\r\n' % (parts[0], path)).encode('latin-1') + b'\r\n'.join(
            h for h in header_lines if not h.lower().startswith(b'proxy-connection:')) + b'\r\n\r\n' + body[:clen] if clen else (
            ('%s %s HTTP/1.1\r\n' % (parts[0], path)).encode('latin-1') + b'\r\n'.join(
                h for h in header_lines if not h.lower().startswith(b'proxy-connection:')) + b'\r\n\r\n' + body)
        lane, _wait = pick_lane()
        if lane is None:
            try:
                out = _tcp_to(host, port, timeout=12)
            except Exception:
                conn.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                return
            with LOCK:
                RUNTIME['_last_route'] = 'fallback'
                RUNTIME['_last_route_at'] = time.time()
            out.sendall(upstream)
            pump(conn, out)
            return
        out = None
        for cand in sorted(enabled_lanes(), key=lambda l: l.get('priority', 100)):
            if lane_parked_left(cand['id']) > 0:
                continue
            try:
                out = open_via_lane(cand, host, port, timeout=10)
            except Exception as e:
                with LOCK:
                    rt = lane_rt(cand['id'])
                    rt['fails'] = int(rt.get('fails') or 0) + 1
                    rt['last_err'] = str(e)[:160]
                continue
            with LOCK:
                rt = lane_rt(cand['id'])
                rt['hits'] = int(rt.get('hits') or 0) + 1
                rt['last_used'] = time.time()
                rt['last_ok_at'] = time.time()
                RUNTIME['_last_used'] = cand['id']
                RUNTIME['_last_route'] = cand['id']
                RUNTIME['_last_route_at'] = time.time()
            break
        if out is None:
            try:
                out = _tcp_to(host, port, timeout=12)
            except Exception:
                conn.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                return
            with LOCK:
                RUNTIME['_last_route'] = 'fallback'
                RUNTIME['_last_route_at'] = time.time()
        out.sendall(upstream)
        pump(conn, out)
    except Exception:
        pass
    finally:
        for s in (out, conn):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def gate_probe_lane(lane):
    """One POST to the free-model gateway through a specific lane. Returns dict."""
    host, port = 'opencode.ai', 443
    t0 = time.time()
    try:
        raw = open_via_lane(lane, host, port, timeout=12)
    except Exception as e:
        return {'ok': False, 'error': 'dial: %s' % str(e)[:120]}
    try:
        ctx = ssl.create_default_context()
        raw.settimeout(25)
        tls = ctx.wrap_socket(raw, server_hostname=host)
        req = ('POST /inference/openai/v1/chat/completions HTTP/1.1\r\nHost: opencode.ai\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: %d\r\nConnection: close\r\nUser-Agent: opencode/2.4.5\r\nx-opencode-client: opencode/2.4.5\r\nx-opencode-session: ses_000000000000000000000000000000000000000000000000\r\nx-opencode-project: 000000000000000000000000\r\n\r\n' % len(GATE_BODY)).encode() + GATE_BODY
        tls.sendall(req)
        buf = b''
        while b'\r\n\r\n' not in buf and len(buf) < 65536:
            chunk = tls.recv(4096)
            if not chunk:
                break
            buf += chunk
        tls.close()
        head = buf.split(b'\r\n\r\n', 1)[0].decode('latin-1', 'replace')
        lines = head.split('\r\n')
        code = 0
        try:
            code = int(lines[0].split()[1])
        except Exception:
            pass
        retry = None
        for l in lines[1:]:
            if l.lower().startswith('retry-after:'):
                try:
                    retry = int(float(l.split(':', 1)[1].strip()))
                except Exception:
                    retry = None
        return {'ok': True, 'code': code, 'retry_after': retry, 'latency_ms': int((time.time() - t0) * 1000)}
    except Exception as e:
        return {'ok': False, 'error': str(e)[:120]}
    finally:
        try:
            raw.close()
        except Exception:
            pass


def exit_ip_lane(lane):
    raw = None
    try:
        raw = open_via_lane(lane, 'api.ipify.org', 443, timeout=10)
        ctx = ssl.create_default_context()
        raw.settimeout(12)
        tls = ctx.wrap_socket(raw, server_hostname='api.ipify.org')
        tls.sendall(b'GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\nUser-Agent: curl/8.5.0\r\n\r\n')
        data = b''
        while True:
            c = tls.recv(4096)
            if not c:
                break
            data += c
        tls.close()
        body = data.split(b'\r\n\r\n', 1)[-1].decode('utf-8', 'replace').strip()
        return body[:60]
    except Exception:
        return ''
    finally:
        if raw is not None:
            try:
                raw.close()
            except Exception:
                pass


def find_lane(lid):
    for l in CONFIG.get('lanes', []):
        if l['id'] == lid:
            return l
    return None


def status_obj():
    now = time.time()
    lanes = []
    active = None
    for lane in enabled_lanes():
        lid = lane['id']
        rt = lane_rt(lid)
        left = lane_parked_left(lid, now)
        ok = int(rt.get('hits') or 0) > 0
        state = 'parked' if left > 0 else ('fresh' if ok or rt.get('last_ok_at') else 'ready')
        if left <= 0 and active is None:
            active = lid
        lanes.append({
            'id': lid, 'kind': lane.get('kind'), 'priority': lane.get('priority'),
            'state': state, 'parked_left_s': int(left), 'parked_until': rt.get('parked_until'),
            'hits': rt.get('hits', 0), 'fails': rt.get('fails', 0),
            'last_used': rt.get('last_used'), 'last_ok_at': rt.get('last_ok_at'),
            'last_err': rt.get('last_err'), 'last_limit_at': rt.get('last_limit_at'),
            'exit_ip': rt.get('exit_ip'),
        })
    return {'now': now, 'active': active, 'last_used': RUNTIME.get('_last_used'), 'connects': RUNTIME.get('_connects', 0),
            'fallbacks': RUNTIME.get('_fallbacks', 0), 'last_route': RUNTIME.get('_last_route'),
            'last_route_at': RUNTIME.get('_last_route_at'), 'lanes': lanes}


class Control(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
            return json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            return {}

    def do_GET(self):
        if self.path.startswith('/status'):
            with LOCK:
                self._send(200, status_obj())
        else:
            self._send(404, {'error': 'not found'})

    def do_POST(self):
        body = self._body()
        path = self.path.split('?')[0]
        if path == '/park':
            now = time.time()
            with LOCK:
                lid = body.get('lane') or RUNTIME.get('_last_used')
                if not lid:
                    # park the first lane that is not parked
                    for l in enabled_lanes():
                        if lane_parked_left(l['id'], now) <= 0:
                            lid = l['id']
                            break
                if not lid or find_lane(lid) is None:
                    self._send(400, {'ok': False, 'error': 'no lane to park'})
                    return
                sec = float(body.get('seconds') or DEFAULT_PARK_S)
                rt = lane_rt(lid)
                new_until = now + sec
                # never shorten an existing longer park
                rt['parked_until'] = max(float(rt.get('parked_until') or 0), new_until)
                rt['last_limit_at'] = now
                if body.get('exit_ip'):
                    rt['exit_ip'] = body['exit_ip']
                save_runtime()
                log('park %s for %ds (until %s)' % (lid, int(sec), time.strftime('%H:%M:%SZ', time.gmtime(rt['parked_until']))))
                self._send(200, {'ok': True, 'lane': lid, 'parked_until': rt['parked_until'], 'status': status_obj()})
            return
        if path == '/unpark':
            with LOCK:
                lid = body.get('lane') or RUNTIME.get('_last_used')
                if not lid or find_lane(lid) is None:
                    self._send(400, {'ok': False, 'error': 'no lane'})
                    return
                rt = lane_rt(lid)
                rt['parked_until'] = 0
                rt.pop('last_err', None)
                save_runtime()
                log('unpark %s' % lid)
                self._send(200, {'ok': True, 'lane': lid, 'status': status_obj()})
            return
        if path == '/probe':
            lid = body.get('lane')
            lane = find_lane(lid)
            if not lane:
                self._send(400, {'ok': False, 'error': 'unknown lane'})
                return
            res = gate_probe_lane(lane)
            ip = exit_ip_lane(lane) if res.get('ok') else ''
            res['lane'] = lid
            res['exit_ip'] = ip
            with LOCK:
                rt = lane_rt(lid)
                if ip:
                    rt['exit_ip'] = ip
                rt['last_probe_at'] = time.time()
                rt['last_probe_code'] = res.get('code')
                save_runtime()
            log('probe %s -> %s' % (lid, json.dumps(res)))
            self._send(200, res)
            return
        if path == '/reload':
            with LOCK:
                load_config()
                load_runtime()
            log('config reloaded')
            self._send(200, {'ok': True, **status_obj()})
            return
        self._send(404, {'error': 'not found'})


def main():
    load_config()
    load_runtime()
    pp = int(CONFIG.get('listen', {}).get('proxy_port', 25888))
    cp = int(CONFIG.get('listen', {}).get('control_port', 25889))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', pp))
    srv.listen(256)
    ctl = ThreadingHTTPServer(('127.0.0.1', cp), Control)
    threading.Thread(target=ctl.serve_forever, daemon=True).start()
    log('lane-broker listening proxy=127.0.0.1:%d control=127.0.0.1:%d lanes=%s' % (pp, cp, [l['id'] for l in enabled_lanes()]))
    while True:
        try:
            conn, _ = srv.accept()
            threading.Thread(target=handle_client, args=(conn,), daemon=True).start()
        except Exception as e:
            log('accept error %r' % (e,))
            time.sleep(0.5)


if __name__ == '__main__':
    main()

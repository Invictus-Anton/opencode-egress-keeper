"""Fresh-exit hunter: test free Clash-format proxy nodes against the
free-model gateway and record the ones whose exit IP is NOT rate-limited.

For each node: route one raw POST through a local mihomo (Clash Meta) instance
with GLOBAL mode pointed at that node. The gateway answers 429
FreeUsageLimitError when the exit IP is burned, and 400 (or 200) when the exit
IP passes its rate gate (measured 2026-12-28).

Usage: python fresh-exit-hunter.py [--limit N] [--shards K] [--fresh-only]
Output: %TEMP%/opencode/hunter/passes.jsonl  (one JSON per passing node)
"""
import argparse
import concurrent.futures as cf
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import glob

import yaml

NO_WINDOW = 0x08000000
HOME = os.path.expanduser('~')
MIHOMO = os.path.join(HOME, '.local', 'share', 'opencode', 'mihomo', 'mihomo.exe')
WORK = os.path.join(os.environ['TEMP'], 'opencode', 'hunter')
LISTS = os.path.join(os.environ['TEMP'], 'opencode', 'clash-lists')
OUT = os.path.join(WORK, 'passes.jsonl')
BODY = os.path.join(WORK, 'body.json')
GATE = 'https://opencode.ai/inference/openai/v1/chat/completions'
ALLOWED_TYPES = {'ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'http', 'socks5', 'anytls', 'wireguard', 'snell'}


def load_nodes():
    seen = set()
    nodes = []
    for f in sorted(glob.glob(os.path.join(LISTS, '*.yaml'))):
        try:
            y = yaml.safe_load(open(f, encoding='utf-8')) or {}
        except Exception:
            continue
        if not isinstance(y, dict):
            continue
        for p in (y.get('proxies') or []):
            if not isinstance(p, dict):
                continue
            t = str(p.get('type', '')).lower()
            if t not in ALLOWED_TYPES:
                continue
            if not p.get('server') or not p.get('port'):
                continue
            srv = str(p.get('server')).strip().lower()
            if srv in ('localhost', '127.0.0.1', '0.0.0.0', '::1', '') or srv.startswith(('127.', '10.', '192.168.', '169.254.', '0.')):
                continue
            try:
                if srv.startswith('172.'):
                    second = int(srv.split('.')[1])
                    if 16 <= second <= 31:
                        continue
            except Exception:
                pass
            key = json.dumps({k: v for k, v in p.items() if k != 'name'}, sort_keys=True, ensure_ascii=False)
            if key in seen:
                continue
            seen.add(key)
            q = copy.deepcopy(p)
            q.pop('dialer-proxy', None)
            q['name'] = 'n%04d' % len(nodes)
            q['_src'] = os.path.basename(f)
            nodes.append(q)
    return nodes


def write_config(k, port, ctl, nodes):
    cfg = {
        'mixed-port': port,
        'bind-address': '127.0.0.1',
        'allow-lan': False,
        'mode': 'global',
        'log-level': 'warning',
        'ipv6': False,
        'geodata-mode': False,
        'geo-auto-update': False,
        'dns': {'enable': True, 'ipv6': False, 'listen': '127.0.0.1:%d' % (ctl + 3000),
                'nameserver': ['1.1.1.1', '8.8.8.8', '9.9.9.9'],
                'fallback-filter': {'geoip': False, 'ipcidr': []}},
        'hosts': {'opencode.ai': ['104.18.10.66', '104.18.11.66']},
        'domain': [''],
        'external-controller': '127.0.0.1:%d' % ctl,
        'proxies': [{kk: vv for kk, vv in n.items() if kk != '_src'} for n in nodes],
        'proxy-groups': [{'name': 'GLOBAL', 'type': 'select', 'proxies': [n['name'] for n in nodes] + ['DIRECT']}],
        'rules': ['MATCH,DIRECT'],
    }
    path = os.path.join(WORK, 'hunter-%02d.yaml' % k)
    yaml.safe_dump(cfg, open(path, 'w', encoding='utf-8'), allow_unicode=True, sort_keys=False)
    return path


def ctl_set(ctl, name, timeout=5):
    req = urllib.request.Request('http://127.0.0.1:%d/proxies/GLOBAL' % ctl, data=json.dumps({'name': name}).encode(),
                                 headers={'content-type': 'application/json'}, method='PUT')
    try:
        urllib.request.urlopen(req, timeout=timeout).read()
        return True
    except Exception:
        return False


def probe(port, timeout=9):
    try:
        r = subprocess.run(['curl.exe', '-s', '-S', '--max-time', str(timeout), '--proxy', 'http://127.0.0.1:%d' % port,
                            '-D', '-', '-o', 'NUL', '-w', '\nCODE=%{http_code}', '-X', 'POST', GATE,
                            '-H', 'content-type: application/json', '--data-binary', '@' + BODY],
                           capture_output=True, text=True, timeout=timeout + 6, creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)
        out = r.stdout or ''
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        code = next((l.split('=')[-1] for l in reversed(lines) if l.startswith('CODE=')), '')
        ra = next((l for l in lines if l.lower().startswith('retry-after')), '')
        return code, ra
    except Exception as e:
        return 'ERR', str(e)[:30]


def exit_ip(port):
    try:
        r = subprocess.run(['curl.exe', '-s', '--max-time', '10', '--proxy', 'http://127.0.0.1:%d' % port, 'https://api.ipify.org'],
                           capture_output=True, text=True, timeout=15, creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)
        return (r.stdout or '').strip()[:40]
    except Exception:
        return ''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--shards', type=int, default=10)
    ap.add_argument('--timeout', type=float, default=10)
    ap.add_argument('--offset', type=int, default=0)
    args = ap.parse_args()

    os.makedirs(WORK, exist_ok=True)
    open(BODY, 'w').write(json.dumps({'model': 'deepseek-v4.1-flash-free', 'messages': [{'role': 'user', 'content': 'hi'}], 'max_tokens': 1, 'stream': False}))
    nodes = load_nodes()
    if args.limit:
        nodes = nodes[args.offset:args.offset + args.limit]
    print('nodes to test: %d, shards %d' % (len(nodes), args.shards), flush=True)
    if not nodes:
        return
    shards = [[] for _ in range(args.shards)]
    for i, n in enumerate(nodes):
        shards[i % args.shards].append(n)

    procs = []
    for k, group in enumerate(shards):
        if not group:
            continue
        port, ctl = 17910 + k, 19110 + k
        cfg = write_config(k, port, ctl, group)
        logf = open(os.path.join(WORK, 'hunter-%02d.log' % k), 'w')
        p = subprocess.Popen([MIHOMO, '-d', WORK, '-f', cfg], stdout=logf, stderr=subprocess.STDOUT, cwd=WORK,
                             creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)
        procs.append((p, port, ctl, k, len(group), logf))
    time.sleep(4)
    for p, port, ctl, k, cnt, logf in procs:
        if p.poll() is not None:
            logf.flush()
            tail = open(os.path.join(WORK, 'hunter-%02d.log' % k), encoding='utf-8', errors='replace').read()[-300:]
            print('shard %d mihomo exited rc=%s: %s' % (k, p.returncode, ' '.join(tail.split())[:220]), flush=True)

    # self-test: shard 0 pointed at DIRECT must answer via the local machine's
    # current egress (whatever status, not 000). Proves mihomo + probe work.
    if procs:
        p0, port0, ctl0, k0, cnt0, logf0 = procs[0]
        ok0 = ctl_set(ctl0, 'DIRECT')
        code0, ra0 = probe(port0, 15)
        print('self-test shard0 ctl_set=%s DIRECT -> code=%s %s ip=%s' % (ok0, code0, ra0, exit_ip(port0)), flush=True)

    lock = threading.Lock()
    done = [0]
    passes = [0]
    total = sum(len(g) for g in shards)

    def work(item):
        p, port, ctl, k, cnt, group = item
        for n in group:
            if not ctl_set(ctl, n['name']):
                code, ra = 'SETFAIL', ''
            else:
                code, ra = probe(port, args.timeout)
            with lock:
                done[0] += 1
                if done[0] % 25 == 0 or code in ('200', '400', '401', '403'):
                    print('[%d/%d] %s %s %s %s' % (done[0], total, n['name'], n['type'], code, ra), flush=True)
            if code in ('200', '400', '401', '403'):
                ip = exit_ip(port)
                with lock:
                    passes[0] += 1
                    rec = {'name': n['name'], 'src': n.get('_src'), 'type': n['type'], 'code': code, 'exit_ip': ip,
                           'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'proxy': {kk: vv for kk, vv in n.items() if kk not in ('_src', 'name')}}
                    with open(OUT, 'a', encoding='utf-8') as f:
                        f.write(json.dumps(rec, ensure_ascii=False) + '\n')
                    print('  PASS %s type=%s code=%s exit=%s' % (n['name'], n['type'], code, ip), flush=True)

    try:
        with cf.ThreadPoolExecutor(max_workers=args.shards) as ex:
            list(ex.map(work, [(p, port, ctl, k, cnt, g) for (p, port, ctl, k, cnt, logf), g in zip(procs, shards) if g]))
    finally:
        for p, *_ in procs:
            try:
                p.terminate()
            except Exception:
                pass
    print('DONE tested=%d passes=%d out=%s' % (done[0], passes[0], OUT), flush=True)


if __name__ == '__main__':
    main()

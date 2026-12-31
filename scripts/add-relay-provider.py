import json, os, shutil, time

p = os.path.expandvars(r'%USERPROFILE%\.config\opencode\opencode.json')
bak = p + '.bak-20261231-relay'
if not os.path.exists(bak):
    shutil.copy2(p, bak)
    print('backup', bak)
d = json.load(open(p, encoding='utf-8'))
provs = d.setdefault('providers', {})

models = {
    'deepseek-v4.1-flash-free': ('opencode/deepseek-v4.1-flash-free', 'DeepSeek V4.1 Flash (Anton Relay)', 200000, True),
    'big-pickle': ('opencode/big-pickle', 'Big Pickle (Anton Relay)', 200000, False),
    'crux-alpha-free': ('opencode/crux-alpha-free', 'Crux-Alpha Free (Anton Relay)', 1048576, True),
    'hy4-flash-free': ('opencode/hy4-flash-free', 'Hy4.1 Flash Free (Anton Relay)', 1048576, True),
    'mimo-v2.6-flash-free': ('opencode/mimo-v2.6-flash-free', 'MiMo-V2.6-Flash Free (Anton Relay)', 200000, True),
    'nemotron-3.5-super-vl-free': ('opencode/nemotron-3.5-super-vl-free', 'Nemotron 3.5 Super VL (Anton Relay)', 1048576, False),
}
mout = {}
for k, (mid, name, ctx, vision) in models.items():
    mout[k] = {
        'modelID': mid,
        'name': name,
        'limit': {'context': ctx, 'output': 32000},
        'capabilities': {
            'tools': True,
            'reasoning': {'supported': False},
            'input': ['text', 'image'] if vision else ['text'],
            'output': ['text'],
        },
    }
provs['anton'] = {
    'name': 'Anton Relay (auto-failover, no VPN needed)',
    'package': '@opencode/ai/providers/openai-compatible',
    'settings': {
        'baseURL': 'http://127.0.0.1:25900/v1',
        'headerTimeout': 300000,
        'chunkTimeout': 600000,
    },
    'models': mout,
}
d['providers'] = provs
tmp = p + '.tmp'
with open(tmp, 'w', encoding='utf-8') as f:
    json.dump(d, f, indent=2, ensure_ascii=False)
os.replace(tmp, p)
print('providers now:', list(provs.keys()))

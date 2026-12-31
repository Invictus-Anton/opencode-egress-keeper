# FocusCode keyless launcher — starts the real app binary with a debugging WebView2 and injects the auth bypass.
# usage: pythonw fc_launch.py   (or via fc_launch.cmd)
import os
import shutil
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(os.environ['LOCALAPPDATA'], 'FocusCodeKeyless')
EXE = os.path.join(DATA, 'focuscode.exe')
PROFILE = os.path.join(DATA, 'profile')
PORT = 9333
INJECT = os.path.join(HERE, 'fc_keyless_inject.js')

# Where to pick up the real binary if we haven't stashed it yet.
SOURCES = [
    EXE,
    os.path.join(os.environ.get('TEMP', ''), 'opencode', 'fc', 'focuscode_app.bin'),
]
for extra in [os.path.join(os.environ.get('TEMP', ''), n) for n in os.listdir(os.environ.get('TEMP', '.')) if n.startswith('fc_') and n.endswith('.tmp')]:
    SOURCES.append(extra)


def ensure_binary():
    if os.path.exists(EXE) and os.path.getsize(EXE) > 15_000_000:
        return
    os.makedirs(DATA, exist_ok=True)
    for src in SOURCES[1:]:
        try:
            if os.path.exists(src) and os.path.getsize(src) > 15_000_000:
                shutil.copy2(src, EXE)
                return
        except OSError:
            pass
    raise SystemExit('FocusCode binary not found — run FocusCode.exe once so it drops the binary, then retry.')


def main():
    ensure_binary()
    os.makedirs(PROFILE, exist_ok=True)
    env = os.environ.copy()
    env['WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS'] = '--remote-debugging-port=%d' % PORT
    env['WEBVIEW2_USER_DATA_FOLDER'] = PROFILE
    creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
    node = shutil.which('node') or shutil.which('node.exe')
    if not node:
        raise SystemExit('node.exe not found in PATH')
    app = subprocess.Popen([EXE], cwd=DATA, env=env)
    injector = subprocess.Popen([node, INJECT, str(PORT)], cwd=HERE, creationflags=creationflags,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        app.wait()
    finally:
        try:
            injector.terminate()
        except Exception:
            pass


if __name__ == '__main__':
    main()

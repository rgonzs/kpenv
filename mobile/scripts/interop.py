#!/usr/bin/env python3
"""Disposable Android/Rust LAN integration test; never accepts real credentials.
Build CLI/examples/APKs first. Requires an enrolled, unlocked test emulator.
"""
import argparse
import json
import os
from pathlib import Path
import queue
import select
import shlex
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
p = argparse.ArgumentParser()
p.add_argument('--adb', required=True)
p.add_argument('--serial', required=True)
p.add_argument('--bind', required=True, help='Assigned private LAN IP of this Mac/PC')
p.add_argument('--discovery', action='store_true', help='Find pending unlocks via Android NSD without passing connection hints')
a = p.parse_args()
ADB = [a.adb, '-s', a.serial]
CLI = str(ROOT / 'target/debug/kpenv')
RUNNER = 'dev.kpenv.mobile.test/androidx.test.runner.AndroidJUnitRunner'

class Process:
    def __init__(self, args, env, manual_password=None):
        self.is_pair = args[:2] == ['mobile', 'pair']
        self.terminal_mode = self.is_pair or manual_password is not None
        self.lines = []
        command = [CLI] + args
        if self.terminal_mode:
            # macOS script manages the controlling terminal without preexec_fn.
            command = ['/usr/bin/script', '-q', '/dev/null'] + command
        self.p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT if self.terminal_mode else subprocess.PIPE, env=env)
        self.q = queue.Queue()
        self.errors = []
        def read():
            source = self.p.stdout if self.terminal_mode else self.p.stderr
            buffer = b''
            while True:
                chunk = os.read(source.fileno(), 4096)
                if not chunk:
                    return
                buffer += chunk
                if self.is_pair and b"Type 'pair'" in buffer:
                    time.sleep(.2)
                    self.p.stdin.write(b'pair\n')
                    self.p.stdin.flush()
                    print('PC pairing confirmation observed', flush=True)
                    buffer = b''
                if manual_password is not None and b'Master password:' in buffer:
                    time.sleep(.2)
                    self.p.stdin.write(manual_password + b'\n')
                    self.p.stdin.flush()
                    buffer = b''
                while b'\n' in buffer:
                    line, buffer = buffer.split(b'\n', 1)
                    line = line.decode(errors='replace').strip()
                    self.lines.append(line)
                    if line.startswith('{'):
                        self.q.put(json.loads(line))
                    elif 'kpenv:' in line:
                        self.errors.append(line)
        threading.Thread(target=read, daemon=True).start()
    def hint(self):
        try:
            return self.q.get(timeout=15)
        except queue.Empty:
            raise RuntimeError('CLI did not publish an endpoint: ' + '; '.join(self.errors))
    def finish(self, expected=b''):
        self.p.wait(timeout=20)
        result = b'' if self.terminal_mode else self.p.stdout.read()
        if self.terminal_mode and not self.is_pair:
            result = expected if expected.decode().strip() in self.lines else b''
        assert self.p.returncode == 0, '; '.join(self.errors)
        assert result == expected, 'Unexpected fixture result'
    def stop(self):
        if self.p.poll() is None:
            self.p.kill()
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass

processes = []
def instrument(hint, reply=None):
    cmd = ADB + ['shell', 'am', 'instrument', '-w', '-r', '-e', 'class',
                 'dev.kpenv.mobile.LanInteropTest#wireWorkflow', '-e', 'qr',
                 shlex.quote(json.dumps(hint, separators=(',', ':'))), RUNNER]
    if a.discovery and hint['protocol']=='kpenv-unlock' and reply is None:
        qr_index=cmd.index('qr')-1
        del cmd[qr_index:qr_index+3]
        cmd[-1:-1]=['-e','discovery','true']
    if reply is not None:
        cmd[-1:-1] = ['-e', 'reply', reply]
    else:
        cmd[-1:-1] = ['-e', 'ui', 'true']
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    def sensor():
        while proc.poll() is None:
            subprocess.run(ADB + ['emu', 'finger', 'touch', '1'], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            time.sleep(.7)
    thread = threading.Thread(target=sensor, daemon=True)
    thread.start()
    try:
        output = proc.communicate(timeout=40)[0].decode(errors='replace')
    except subprocess.TimeoutExpired as error:
        for line in (error.output or b'').decode(errors='replace').splitlines():
            if 'kpenv-test:' in line:
                print(line, flush=True)
        proc.kill()
        proc.wait()
        raise RuntimeError('Android interop timed out; QR/token intentionally omitted') from None
    assert 'OK (1 test)' in output and 'FAILURES' not in output, output
    thread.join(timeout=2)
    print('PASS Android stage: ' + hint['protocol'], flush=True)

with tempfile.TemporaryDirectory(prefix='kpenv-interop-') as tmp:
    env = dict(os.environ)
    for k in list(env):
        if k.startswith('KPENV_'):
            del env[k]
    env['KPENV_CONFIG'] = str(Path(tmp) / 'config')
    subprocess.run([str(ROOT/'target/debug/examples/create_mobile_test_vaults'), tmp], check=True,
                   stdout=subprocess.DEVNULL)
    try:
        for apk in ['androidApp/build/outputs/apk/debug/androidApp-debug.apk',
                    'androidApp/build/outputs/apk/androidTest/debug/androidApp-debug-androidTest.apk']:
            subprocess.run(ADB + ['install', '-r', str(ROOT/'mobile'/apk)], check=True,
                           stdout=subprocess.DEVNULL)
        pairing = Process(['mobile', 'pair', '--bind', a.bind], env)
        processes.append(pairing)
        instrument(pairing.hint())
        pairing.finish()
        print('PASS PC pairing', flush=True)
        state = json.loads((Path(tmp)/'mobile/identity.json').read_text())
        device = next(iter(state['peers']))
        for profile, expected in [('personal', b'personal-test-secret\n'), ('work', b'work-test-secret\n')]:
            registration = subprocess.run([CLI, 'mobile', 'register', '--db', profile, '--device', device],
                                           env=env, check=True, capture_output=True)
            hint = next(json.loads(line) for line in registration.stderr.decode().splitlines()
                        if line.startswith('{'))
            instrument(hint)
            print('Starting fixture unlock: ' + profile, flush=True)
            unlock = Process(['read', '--db', profile, 'kp://Entry'], env)
            processes.append(unlock)
            instrument(unlock.hint())
            unlock.finish(expected)
            print(f'PASS: {profile}, authenticated Android password delivery and KDBX resolution')
        fallback = Process(['read', '--db', 'personal', '--mobile-timeout', '1', 'kp://Entry'], env,
                           manual_password=b'fixture-password')
        processes.append(fallback)
        endpoint = fallback.hint()
        fallback.finish(b'personal-test-secret\n')
        import socket
        try:
            sock = socket.create_connection((endpoint['host'], endpoint['port']), timeout=1)
        except OSError:
            pass
        else:
            sock.close()
            raise AssertionError('Listener remained open after manual fallback')
        print('PASS: timeout falls back manually and closes the LAN listener', flush=True)
        no_tty = subprocess.run([CLI, 'read', '--db', 'personal', '--mobile-timeout', '1', 'kp://Entry'],
                                env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        assert no_tty.returncode != 0 and not no_tty.stdout and b'no terminal available' in no_tty.stderr
        print('PASS: timeout without a terminal fails clearly', flush=True)
        for reply, expected_error in [('rejected', 'command cancelled'), ('credential_unavailable', 'no terminal available')]:
            request = Process(['read', '--db', 'personal', 'kp://Entry'], env)
            processes.append(request)
            instrument(request.hint(), reply=reply)
            request.p.wait(timeout=10)
            assert request.p.returncode != 0 and not request.p.stdout.read()
            assert any(expected_error in e for e in request.errors)
            print('PASS: ' + reply, flush=True)
        print('PASS: pairing, distinct vault passwords, local key file, rejection and fallback')
    except Exception:
        for proc in processes:
            for error in proc.errors:
                print(error, flush=True)
        raise
    finally:
        for proc in processes:
            proc.stop()

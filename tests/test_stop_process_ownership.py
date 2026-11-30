import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'stop.sh'


class StopProcessOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = (Path(self.tmp.name) / 'checkout').resolve()
        self.root.mkdir()
        (self.root / 'configs').mkdir()
        (self.root / 'configs' / 'config.yaml').write_text('port: 12800\n', encoding='utf-8')
        shutil.copy2(SCRIPT, self.root / 'stop.sh')
        self.bin = Path(self.tmp.name) / 'bin'
        self.bin.mkdir()
        self.write_stub('lsof', r'''#!/bin/bash
for arg in "$@"; do
  case "$arg" in -iTCP:*) port="${arg#-iTCP:}" ;; esac
done
if [[ " $* " == *" -a -p "* ]]; then
  pid=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "-p" ]; then pid="$2"; break; fi
    shift
  done
  if [ "$pid" = "${LISTENER_PID:-}" ]; then
    printf 'p%s\nn%s\n' "$pid" "$(cat "$IDENTITY_CWD")"
    exit 0
  fi
  exit 1
fi
if [ "$port" = "5433" ] || [ "$port" != "${LISTENER_PORT:-12800}" ]; then exit 1; fi
if [ "$(cat "$LISTENER_ACTIVE")" != "1" ]; then exit 1; fi
if [[ " $* " == *" -t "* ]]; then printf '%s\n' "$LISTENER_PID"; fi
exit 0
''')
        self.write_stub('ps', r'''#!/bin/bash
cat "$IDENTITY_ARGS"
''')
        self.write_stub('kill', r'''#!/bin/bash
if [ "$1" = "-0" ]; then exit 0; fi
sig=TERM
if [ "$1" = "-9" ]; then sig=KILL; shift; fi
printf '%s %s\n' "$sig" "$1" >> "$KILL_LOG"
if [ "$sig" = "TERM" ] && [ "${STUBBORN:-0}" != "1" ]; then
  printf '0\n' > "$LISTENER_ACTIVE"
fi
if [ "$sig" = "TERM" ] && [ "${RECYCLE_AFTER_TERM:-0}" = "1" ]; then
  printf '/unrelated\n' > "$IDENTITY_CWD"
  printf 'unrelated-service\n' > "$IDENTITY_ARGS"
fi
''')
        self.write_stub('sleep', '#!/bin/bash\nexit 0\n')
        self.identity_cwd = Path(self.tmp.name) / 'cwd'
        self.identity_args = Path(self.tmp.name) / 'args'
        self.kill_log = Path(self.tmp.name) / 'kills'
        self.kill_log.write_text('', encoding='utf-8')
        self.listener_active = Path(self.tmp.name) / 'listener-active'
        self.listener_active.write_text('1\n', encoding='utf-8')

    def write_stub(self, name, content):
        path = self.bin / name
        path.write_text(content, encoding='utf-8')
        path.chmod(0o755)

    def run_stop(self, cwd, args, **overrides):
        env = os.environ.copy()
        env.update({
            'PATH': str(self.bin) + os.pathsep + env['PATH'],
            'LISTENER_PID': '4321',
            'LISTENER_PORT': '12800',
            'IDENTITY_CWD': str(self.identity_cwd),
            'IDENTITY_ARGS': str(self.identity_args),
            'KILL_LOG': str(self.kill_log),
            'LISTENER_ACTIVE': str(self.listener_active),
        })
        env.update(overrides)
        self.identity_cwd.write_text(cwd + '\n', encoding='utf-8')
        self.identity_args.write_text(args + '\n', encoding='utf-8')
        self.kill_log.write_text('', encoding='utf-8')
        self.listener_active.write_text('1\n', encoding='utf-8')
        return subprocess.run(['bash', '-c', 'enable -n kill; . ./stop.sh'], cwd=self.root, env=env,
                              capture_output=True, text=True, check=False)

    def test_unrelated_listener_is_not_signalled(self):
        result = self.run_stop('/unrelated', 'unrelated-service')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('拒绝停止非本仓库进程', result.stdout)
        self.assertEqual(self.kill_log.read_text(encoding='utf-8'), '')

    def test_owned_main_service_receives_sigterm(self):
        result = self.run_stop(str(self.root), './lingops-server')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('已停止 (PID 4321)', result.stdout)
        self.assertEqual(self.kill_log.read_text(encoding='utf-8'), 'TERM 4321\n')

    def test_stubborn_owned_service_receives_sigkill(self):
        result = self.run_stop(str(self.root), './lingops-server', STUBBORN='1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('已强制停止 (PID 4321)', result.stdout)
        self.assertEqual(self.kill_log.read_text(encoding='utf-8'), 'TERM 4321\nKILL 4321\n')

    def test_recycled_pid_is_not_force_killed(self):
        result = self.run_stop(str(self.root), './lingops-server', RECYCLE_AFTER_TERM='1', STUBBORN='1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('原进程已退出，端口仍被占用', result.stdout)
        self.assertEqual(self.kill_log.read_text(encoding='utf-8'), 'TERM 4321\n')

    def test_owned_extension_service_is_stopped(self):
        result = self.run_stop(str(self.root), 'python3 ./ext/lp_scan_server.py --port 12801',
                               LISTENER_PORT='12801')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('[扩展服务] 已停止', result.stdout)
        self.assertEqual(self.kill_log.read_text(encoding='utf-8'), 'TERM 4321\n')

    def test_owned_artex_service_is_stopped(self):
        result = self.run_stop(str(self.root / 'artex'), './artex -addr 127.0.0.1:8787',
                               LISTENER_PORT='8787')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('[ARTEX] 已停止', result.stdout)
        self.assertEqual(self.kill_log.read_text(encoding='utf-8'), 'TERM 4321\n')

    def test_same_directory_with_wrong_executable_is_rejected(self):
        result = self.run_stop(str(self.root), 'unrelated-service')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('拒绝停止非本仓库进程', result.stdout)
        self.assertEqual(self.kill_log.read_text(encoding='utf-8'), '')


if __name__ == '__main__':
    unittest.main()

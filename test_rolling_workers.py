"""Online rolling worker replacement for the resumable sample archive.

These tests drive the real ``frame_gate.py`` command with ``--rolling-workers``
over loopback TCP and exercise the exact acceptance sequence from the task:
a half-sent maximum sample survives a worker switch, a killed candidate PID
is rejected, a candidate prepared after a confirmed capture sees that capture
after promotion, and both revision-2 samples survive a forced kill/reopen.
"""
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time
import unittest
from tempfile import TemporaryDirectory

from scenario import install

HERE = Path(__file__).resolve().parent
GATE = HERE / 'frame_gate.py'


def connect(port, timeout=10):
    return socket.create_connection(('127.0.0.1', port), timeout=timeout)


def read_json(conn):
    line = bytearray()
    while True:
        chunk = conn.recv(1)
        if not chunk:
            return None
        if chunk == b'\n':
            return json.loads(bytes(line))
        line += chunk


def send_json(conn, value):
    conn.sendall(json.dumps(value).encode() + b'\n')


def read_exact(conn, size):
    data = b''
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError('payload truncated')
        data += chunk
    return data


def sample_bytes(seed):
    return bytes((index * seed + seed * 3) % 251 for index in range(32768))


SLOT1_REV2 = sample_bytes(7)
SLOT2_REV2 = sample_bytes(13)
SLOT2_CONFLICT = sample_bytes(17)


class RollingGatewayHarness:
    def __init__(self, root, slots='2', rolling=True, media=False):
        self.root = Path(root)
        self.profile = self.root / 'profile.json'
        install(self.profile, 1, 262144)
        self.archive = self.root / 'archive'
        self.media_dirs = []
        self.log_path = self.root / 'gateway.stderr.log'
        self.log_file = open(self.log_path, 'wb')
        argv = [sys.executable, '-B', str(GATE), str(self.profile),
                '--archive', str(self.archive)]
        if slots is not None:
            argv += ['--archive-slots', str(slots)]
        if media:
            self.media_dirs = [self.root / f'media-{name}'
                               for name in ('a', 'b', 'c', 'd')]
            for directory in self.media_dirs:
                directory.mkdir(parents=True, exist_ok=True)
            for directory in self.media_dirs:
                argv += ['--seal-media', str(directory)]
        if rolling:
            argv += ['--rolling-workers']
        self.proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=self.log_file, cwd=str(HERE),
            start_new_session=True)
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError('gateway printed no port; stderr:\n'
                               + self.log_path.read_text(errors='replace'))
        self.port = int(line)

    def stop(self):
        if self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
            except (ProcessLookupError, OSError):
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        try:
            self.log_file.close()
        except OSError:
            pass

    def stderr_tail(self, limit=6000):
        try:
            return self.log_path.read_text(errors='replace')[-limit:]
        except OSError:
            return ''

    def pid_alive(self, pid):
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def wait_pid_exit(self, pid, timeout=2.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.pid_alive(pid):
                return time.monotonic()
            time.sleep(0.01)
        return None


class RollingAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.gateway = RollingGatewayHarness(self.root)
        self.addCleanup(self.gateway.stop)
        self.connections = []

    def tearDown(self):
        for conn in self.connections:
            try:
                conn.close()
            except OSError:
                pass

    def connect(self):
        conn = connect(self.gateway.port)
        self.connections.append(conn)
        return conn

    def test_exact_acceptance_sequence(self):
        gw = self.gateway
        # The instrument's original connection parks mid-way through a
        # maximum-size slot-1 revision-2 capture.
        conn_a = self.connect()
        conn_a.sendall(
            json.dumps({'capture': 1, 'revision': 2,
                        'size': len(SLOT1_REV2)}).encode()
            + b'\n' + SLOT1_REV2[:len(SLOT1_REV2) // 2])

        ctl = self.connect()
        send_json(ctl, {'worker_status': True})
        status = read_json(ctl)
        self.assertEqual(set(status), {'active', 'candidate'})
        active_pid = status['active']
        self.assertIsInstance(active_pid, int)
        self.assertTrue(gw.pid_alive(active_pid))
        self.assertIsNone(status['candidate'])

        # Prepare the first candidate and terminate it externally.
        send_json(ctl, {'prepare_worker': True})
        prepared = read_json(ctl)
        self.assertIn('prepared', prepared)
        q1 = prepared['prepared']
        self.assertTrue(gw.pid_alive(q1))
        os.kill(q1, signal.SIGKILL)
        time.sleep(0.4)

        # The first request after the kill activates that exact PID.
        send_json(ctl, {'activate_worker': q1})
        self.assertEqual(read_json(ctl),
                         {'error': 'candidate unavailable'})

        send_json(ctl, {'worker_status': True})
        self.assertEqual(read_json(ctl),
                         {'active': active_pid, 'candidate': None})

        # A second original connection writes slot 2 revision 1, confirmed by
        # the still-active original worker.
        conn_b = self.connect()
        slot2_rev1 = b'slot2-revision-one'
        conn_b.sendall(
            json.dumps({'capture': 2, 'revision': 1,
                        'size': len(slot2_rev1)}).encode()
            + b'\n' + slot2_rev1)
        self.assertEqual(read_json(conn_b),
                         {'stored': 2, 'revision': 1})

        # Prepare a fresh candidate; a healthy candidate makes another prepare
        # fail with "candidate busy".
        send_json(ctl, {'prepare_worker': True})
        prepared2 = read_json(ctl)
        self.assertEqual(set(prepared2), {'prepared'})
        q2 = prepared2['prepared']
        self.assertNotEqual(q2, q1)
        self.assertTrue(gw.pid_alive(q2))
        send_json(ctl, {'prepare_worker': True})
        self.assertEqual(read_json(ctl), {'error': 'candidate busy'})

        # Only after the new candidate is ready does conn B move slot 2 to
        # revision 2; this confirmation happens after the candidate started.
        conn_b.sendall(
            json.dumps({'capture': 2, 'revision': 2,
                        'size': len(SLOT2_REV2)}).encode()
            + b'\n' + SLOT2_REV2)
        self.assertEqual(read_json(conn_b),
                         {'stored': 2, 'revision': 2})

        send_json(ctl, {'worker_status': True})
        self.assertEqual(read_json(ctl),
                         {'active': active_pid, 'candidate': q2})

        # Activate while conn A is still half parked.
        started = time.monotonic()
        send_json(ctl, {'activate_worker': q2})
        activated = read_json(ctl)
        self.assertEqual(activated, {'active': q2})
        self.assertTrue(gw.pid_alive(q2))
        exited_at = gw.wait_pid_exit(active_pid, timeout=2.0)
        self.assertIsNotNone(exited_at,
                             msg=f'old worker {active_pid} did not exit; '
                                 f'stderr:\n{gw.stderr_tail()}')
        self.assertLessEqual(exited_at - started, 2.0)
        time.sleep(0.2)

        # The first archive request after the switch replays slot 2 rev 2 with
        # different bytes and must conflict against the bytes confirmed by P.
        conn_b.sendall(
            json.dumps({'capture': 2, 'revision': 2,
                        'size': len(SLOT2_CONFLICT)}).encode()
            + b'\n' + SLOT2_CONFLICT)
        self.assertEqual(read_json(conn_b),
                         {'error': 'sample conflict'})

        # Finish conn A with its tail and pipeline status on the same original
        # connection; the capture confirmation must precede the status reply.
        conn_a.sendall(SLOT1_REV2[len(SLOT1_REV2) // 2:]
                       + b'{"status":true}\n')
        self.assertEqual(read_json(conn_a),
                         {'stored': 1, 'revision': 2})
        status_after = read_json(conn_a)
        self.assertEqual(status_after['revision'], 1)
        self.assertEqual(status_after['budget'], 262144)

        # A brand-new connection is served by the promoted PID.
        fresh = self.connect()
        send_json(fresh, {'worker_status': True})
        self.assertEqual(read_json(fresh),
                         {'active': q2, 'candidate': None})
        fresh.close()
        self.connections.remove(fresh)

        # Force-kill the supervisor (and therefore the worker tree) and reopen
        # the same archive with the rolling flag.
        gw.stop()
        self.gateway = RollingGatewayHarness(self.root)
        self.addCleanup(self.gateway.stop)
        reopened = self.connect()
        send_json(reopened, {'seal': 2})
        self.assertEqual(read_json(reopened), {'sealed': 2})

        send_json(reopened, {'sample': 1, 'revision': 2})
        header1 = read_json(reopened)
        self.assertEqual(header1,
                         {'size': len(SLOT1_REV2), 'revision': 2})
        self.assertEqual(read_exact(reopened, header1['size']), SLOT1_REV2)

        send_json(reopened, {'sample': 2, 'revision': 2})
        header2 = read_json(reopened)
        self.assertEqual(header2,
                         {'size': len(SLOT2_REV2), 'revision': 2})
        self.assertEqual(read_exact(reopened, header2['size']), SLOT2_REV2)


class RollingChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.gw = RollingGatewayHarness(self.root, slots='1')
        self.addCleanup(self.gw.stop)
        self.connections = []

    def tearDown(self):
        for conn in self.connections:
            try:
                conn.close()
            except OSError:
                pass

    def connect(self):
        conn = connect(self.gw.port)
        self.connections.append(conn)
        return conn

    def test_two_consecutive_switches_keep_connections_and_visibility(self):
        gw = self.gw
        ctl = self.connect()
        send_json(ctl, {'worker_status': True})
        p1 = read_json(ctl)['active']

        data = self.connect()
        data.sendall(json.dumps(
            {'capture': 1, 'revision': 1, 'size': 4}).encode() + b'\n' + b'one!')
        self.assertEqual(read_json(data), {'stored': 1, 'revision': 1})

        # First switch P1 -> Q1.
        send_json(ctl, {'prepare_worker': True})
        q1 = read_json(ctl)['prepared']
        send_json(ctl, {'activate_worker': q1})
        self.assertEqual(read_json(ctl), {'active': q1})
        self.assertIsNotNone(gw.wait_pid_exit(p1, 2.0))
        time.sleep(0.15)

        # The transferred data connection is served by Q1 and can confirm a
        # new revision after the first switch.
        payload = bytes((i * 3 + 1) % 251 for i in range(4096))
        data.sendall(json.dumps(
            {'capture': 1, 'revision': 2, 'size': len(payload)}).encode()
            + b'\n' + payload)
        self.assertEqual(read_json(data), {'stored': 1, 'revision': 2})

        # Second switch Q1 -> Q2, driven from a fresh control connection.
        ctl2 = self.connect()
        send_json(ctl2, {'worker_status': True})
        self.assertEqual(read_json(ctl2),
                         {'active': q1, 'candidate': None})
        send_json(ctl2, {'prepare_worker': True})
        q2 = read_json(ctl2)['prepared']
        send_json(ctl2, {'activate_worker': q2})
        self.assertEqual(read_json(ctl2), {'active': q2})
        self.assertIsNotNone(gw.wait_pid_exit(q1, 2.0),
                             msg=gw.stderr_tail())
        time.sleep(0.15)

        # Q2 reloaded disk state: the rev-2 bytes confirmed by Q1 conflict
        # when resent with different bytes on the transferred data connection.
        other = bytes((i * 5 + 9) % 251 for i in range(4096))
        data.sendall(json.dumps(
            {'capture': 1, 'revision': 2, 'size': len(other)}).encode()
            + b'\n' + other)
        self.assertEqual(read_json(data), {'error': 'sample conflict'})

        # The original bytes survive and can be sealed/read by Q2.
        analyst = self.connect()
        send_json(analyst, {'seal': 2})
        self.assertEqual(read_json(analyst), {'sealed': 2})
        send_json(analyst, {'sample': 1, 'revision': 2})
        header = read_json(analyst)
        self.assertEqual(header, {'size': len(payload), 'revision': 2})
        self.assertEqual(read_exact(analyst, header['size']), payload)


class RollingPauseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.gw = RollingGatewayHarness(self.root, slots='1')
        self.addCleanup(self.gw.stop)
        self.conn = None

    def tearDown(self):
        if self.conn is not None:
            self.conn.close()

    def test_stopped_active_worker_does_not_ack_early(self):
        gw = self.gw
        ctl = connect(gw.port)
        try:
            send_json(ctl, {'worker_status': True})
            active = read_json(ctl)['active']
        finally:
            ctl.close()

        self.conn = connect(gw.port)
        # Freeze the active worker before the capture is processed.  The TCP
        # handshake is still completed by the kernel listen queue.
        os.kill(active, signal.SIGSTOP)
        try:
            time.sleep(0.3)
            self.conn.sendall(
                b'{"capture":1,"revision":1,"size":5}\nhello')
            ready, _, _ = select.select([self.conn], [], [], 1.0)
            self.assertFalse(ready,
                             'paused worker sent a confirmation early')
        finally:
            os.kill(active, signal.SIGCONT)
        self.conn.settimeout(10)
        self.assertEqual(read_json(self.conn),
                         {'stored': 1, 'revision': 1})


class RollingMediaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.gw = RollingGatewayHarness(self.root, slots=2, media=True)
        self.addCleanup(self.gw.stop)
        self.conn = None

    def tearDown(self):
        if self.conn is not None:
            self.conn.close()

    def test_seal_media_survives_rolling_switch(self):
        gw = self.gw
        self.conn = connect(gw.port)
        send_json(self.conn, {'worker_status': True})
        active = read_json(self.conn)['active']
        for slot, payload in ((1, b'alpha'), (2, b'beta')):
            self.conn.sendall(
                json.dumps({'capture': slot, 'revision': 1,
                            'size': len(payload)}).encode() + b'\n' + payload)
            self.assertEqual(read_json(self.conn),
                             {'stored': slot, 'revision': 1})
        send_json(self.conn, {'seal': 1})
        self.assertEqual(read_json(self.conn), {'sealed': 1})
        send_json(self.conn, {'sample': 1, 'revision': 1})
        header = read_json(self.conn)
        self.assertEqual(header, {'size': 5, 'revision': 1})
        self.assertEqual(read_exact(self.conn, 5), b'alpha')

        send_json(self.conn, {'prepare_worker': True})
        candidate = read_json(self.conn)['prepared']
        send_json(self.conn, {'activate_worker': candidate})
        self.assertEqual(read_json(self.conn), {'active': candidate})
        self.assertIsNotNone(gw.wait_pid_exit(active, 2.0),
                            msg=gw.stderr_tail())
        time.sleep(0.2)

        analyst = connect(gw.port)
        self.addCleanup(analyst.close)
        send_json(analyst, {'worker_status': True})
        self.assertEqual(read_json(analyst),
                         {'active': candidate, 'candidate': None})
        send_json(analyst, {'sample': 2, 'revision': 1})
        header = read_json(analyst)
        self.assertEqual(header, {'size': 4, 'revision': 1})
        self.assertEqual(read_exact(analyst, 4), b'beta')


class RollingCliTests(unittest.TestCase):
    def test_rolling_requires_archive(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / 'profile.json'
            install(profile, 1, 100)
            result = subprocess.run(
                [sys.executable, '-B', str(GATE), str(profile),
                 '--rolling-workers'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=str(HERE), timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'--rolling-workers requires --archive',
                         result.stderr)


if __name__ == '__main__':
    unittest.main()

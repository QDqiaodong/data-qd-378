"""Archive capture, sealing, durability and space-bound tests."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest

from frame_gate import Archive, Gateway, MAX_ARCHIVE_BYTES
from scenario import install

HERE = Path(__file__).resolve().parent


def connect(port):
    return socket.create_connection(('127.0.0.1', port), timeout=10)


def read_json(conn):
    line = bytearray()
    while True:
        chunk = conn.recv(1)
        if not chunk:
            return None
        if chunk == b'\n':
            return json.loads(bytes(line))
        line += chunk


def read_exact(conn, size):
    data = b''
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError('payload truncated')
        data += chunk
    return data


def install_profile(path):
    install(path, 1, 100)


def payload_for(tag, size):
    seed = sum(tag.encode()) % 251
    return bytes((index + seed) % 251 for index in range(size))


def send_capture(conn, slot, revision, payload):
    conn.sendall(json.dumps(
        {'capture': slot, 'revision': revision, 'size': len(payload)}
    ).encode() + b'\n' + payload)
    return read_json(conn)


def request(conn, value, body=False):
    conn.sendall(json.dumps(value).encode() + b'\n')
    event = read_json(conn)
    if body and event is not None and 'size' in event:
        return event, read_exact(conn, event['size'])
    return event


def read_sample(conn, slot, revision):
    conn.sendall(json.dumps({'sample': slot, 'revision': revision}).encode() + b'\n')
    event = read_json(conn)
    if event is None or 'size' not in event:
        return event
    return event, read_exact(conn, event['size'])


def start_gateway(path, archive_dir=None, slots=None):
    server = Gateway(path, archive=archive_dir, archive_slots=slots)
    thread = Thread(target=server.serve_forever,
                    kwargs={'poll_interval': 0.01}, daemon=True)
    thread.start()
    return server, server.server_address[1], thread


def dir_bytes(directory):
    total = 0
    for entry in Path(directory).iterdir():
        if entry.is_file():
            total += entry.stat().st_size
    return total


class ArchiveProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.profile = self.dir / 'profile.json'
        install(self.profile, 1, 100)

    def serve(self, slots=4):
        server, port, thread = start_gateway(
            self.profile, self.dir / 'archive', slots)
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)
        return server, port

    def test_capture_retry_conflict_stale_and_bounds(self):
        server, port = self.serve(slots=3)
        with connect(port) as conn:
            self.assertEqual(send_capture(conn, 1, 5, b'abc'),
                             {'stored': 1, 'revision': 5})
            self.assertEqual(send_capture(conn, 1, 5, b'abc'),
                             {'stored': 1, 'revision': 5})
            self.assertEqual(send_capture(conn, 1, 5, b'abd'),
                             {'error': 'sample conflict'})
            # A conflict leaves the stored bytes untouched.
            self.assertEqual(send_capture(conn, 1, 4, b'zzz'),
                             {'error': 'stale sample'})
            self.assertEqual(send_capture(conn, 1, 6, b'new'),
                             {'stored': 1, 'revision': 6})
            self.assertEqual(send_capture(conn, 4, 6, b'x'),
                             {'error': 'frame size must be 1–32768 '
                                       'or a status/reload request'})
            # An out-of-range slot still has its body consumed, so the next
            # command on the same connection is interpreted correctly.
            self.assertEqual(request(conn, {'status': True}),
                             {'revision': 1, 'budget': 100, 'inflight': 0})

    def test_seal_requires_every_slot_at_revision(self):
        server, port = self.serve(slots=3)
        with connect(port) as conn, connect(port) as analyst:
            for slot in (1, 2):
                self.assertEqual(send_capture(conn, slot, 7, b'xy'),
                                 {'stored': slot, 'revision': 7})
            self.assertEqual(send_capture(conn, 3, 6, b'old'),
                             {'stored': 3, 'revision': 6})
            self.assertEqual(request(analyst, {'seal': 7}),
                             {'error': 'incomplete revision'})
            # Updating the lagging slot completes revision 7.
            self.assertEqual(send_capture(conn, 3, 7, b'nn'),
                             {'stored': 3, 'revision': 7})
            self.assertEqual(request(analyst, {'seal': 7}), {'sealed': 7})
            for slot in (1, 2, 3):
                header, payload = read_sample(analyst, slot, 7)
                self.assertEqual(header, {'size': 2, 'revision': 7})
            self.assertEqual(request(analyst, {'seal': 7}), {'sealed': 7})
            self.assertEqual(request(analyst, {'seal': 8}),
                             {'error': 'seal busy'})
            self.assertEqual(read_sample(analyst, 1, 8),
                             {'error': 'no such seal'})
            self.assertEqual(request(analyst, {'drop_seal': 8}),
                             {'error': 'no such seal'})

    def test_active_slots_overwrite_while_seal_stays_frozen(self):
        server, port = self.serve(slots=2)
        with connect(port) as conn, connect(port) as analyst:
            self.assertEqual(send_capture(conn, 1, 2, b'aa'),
                             {'stored': 1, 'revision': 2})
            self.assertEqual(send_capture(conn, 2, 2, b'bb'),
                             {'stored': 2, 'revision': 2})
            self.assertEqual(request(analyst, {'seal': 2}), {'sealed': 2})
            # Captures keep succeeding while the seal holds earlier bytes.
            self.assertEqual(send_capture(conn, 1, 3, b'cc'),
                             {'stored': 1, 'revision': 3})
            self.assertEqual(send_capture(conn, 2, 3, b'dd'),
                             {'stored': 2, 'revision': 3})
            self.assertEqual(read_sample(analyst, 1, 2),
                             ({'size': 2, 'revision': 2}, b'aa'))
            self.assertEqual(request(analyst, {'drop_seal': 2}),
                             {'dropped': 2})
            self.assertEqual(read_sample(analyst, 1, 2),
                             {'error': 'no such seal'})
            self.assertEqual(request(analyst, {'drop_seal': 2}),
                             {'error': 'no such seal'})
            self.assertEqual(request(analyst, {'seal': 3}), {'sealed': 3})
            self.assertEqual(read_sample(analyst, 2, 3),
                             ({'size': 2, 'revision': 3}, b'dd'))

    def test_abandoned_capture_body_does_not_change_slot(self):
        server, port = self.serve(slots=1)
        with connect(port) as conn:
            self.assertEqual(send_capture(conn, 1, 1, b'ok'),
                             {'stored': 1, 'revision': 1})
            self.assertEqual(request(conn, {'seal': 1}), {'sealed': 1})
        partial = connect(port)
        partial.sendall(b'{"capture":1,"revision":2,"size":8}\n' + b'half')
        partial.close()
        time.sleep(0.2)
        with connect(port) as conn, connect(port) as reader:
            self.assertEqual(send_capture(conn, 1, 3, b'next'),
                             {'stored': 1, 'revision': 3})
            # Only one seal may be held; the abandoned capture created none.
            self.assertEqual(request(reader, {'seal': 2}),
                             {'error': 'seal busy'})
            # The old seal survives an abandoned capture on its active slot.
            self.assertEqual(read_sample(reader, 1, 1),
                             ({'size': 2, 'revision': 1}, b'ok'))
            self.assertEqual(request(reader, {'drop_seal': 1}),
                             {'dropped': 1})
            self.assertEqual(request(reader, {'seal': 3}), {'sealed': 3})

    def test_capture_and_frame_traffic_share_the_gateway(self):
        server, port = self.serve(slots=1)
        with connect(port) as conn, connect(port) as operator:
            self.assertEqual(request(operator, {'frame': 4}, body=True),
                             ({'size': 4, 'revision': 1}, bytes(range(4))))
            self.assertEqual(send_capture(conn, 1, 9, b'zz'),
                             {'stored': 1, 'revision': 9})
            self.assertEqual(request(operator, {'seal': 9}), {'sealed': 9})
            self.assertEqual(operator_query(operator)['revision'], 1)


def operator_query(conn):
    conn.sendall(b'{"status":true}\n')
    return read_json(conn)


class ArchiveRestartTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.profile = self.dir / 'profile.json'
        install(self.profile, 1, 100)
        self.archive = self.dir / 'archive'

    def test_archive_survives_normal_reopen_and_drop(self):
        server, port, _ = start_gateway(self.profile, self.archive, 3)
        with connect(port) as conn:
            for slot in (1, 2, 3):
                self.assertEqual(
                    send_capture(conn, slot, 4, payload_for(str(slot), 16)),
                    {'stored': slot, 'revision': 4})
            self.assertEqual(request(conn, {'seal': 4}), {'sealed': 4})
        server.shutdown()
        server.server_close()

        server, port, _ = start_gateway(self.profile, self.archive, None)
        try:
            with connect(port) as conn:
                self.assertEqual(request(conn, {'seal': 4}), {'sealed': 4})
                for slot in (1, 2, 3):
                    self.assertEqual(
                        read_sample(conn, slot, 4),
                        ({'size': 16, 'revision': 4},
                         payload_for(str(slot), 16)))
                self.assertEqual(request(conn, {'drop_seal': 4}),
                                 {'dropped': 4})
        finally:
            server.shutdown()
            server.server_close()

        server, port, _ = start_gateway(self.profile, self.archive, None)
        try:
            with connect(port) as conn:
                self.assertEqual(read_sample(conn, 1, 4),
                                 {'error': 'no such seal'})
                self.assertEqual(send_capture(conn, 1, 5, payload_for('1', 16)),
                                 {'stored': 1, 'revision': 5})
                self.assertEqual(request(conn, {'seal': 4}),
                                 {'error': 'incomplete revision'})
        finally:
            server.shutdown()
            server.server_close()

    def test_half_frame_while_other_connection_completes_then_restart(self):
        server, port, _ = start_gateway(self.profile, self.archive, 3)
        try:
            with connect(port) as conn:
                for slot in (1, 2, 3):
                    self.assertEqual(
                        send_capture(conn, slot, 2, payload_for(str(slot), 4)),
                        {'stored': slot, 'revision': 2})
                self.assertEqual(request(conn, {'seal': 2}), {'sealed': 2})
            half = connect(port)
            with connect(port) as other:
                half.sendall(b'{"capture":2,"revision":3,"size":32768}\n'
                             + payload_for('half', 16384))
                # The other connection still finishes a whole capture.
                self.assertEqual(
                    send_capture(other, 1, 3, payload_for('whole', 4)),
                    {'stored': 1, 'revision': 3})
            half.close()
            time.sleep(0.2)
            with connect(port) as analyst:
                # The abandoned slot 2 capture leaves the seal untouched.
                self.assertEqual(
                    read_sample(analyst, 2, 2),
                    ({'size': 4, 'revision': 2}, payload_for('2', 4)))
                self.assertEqual(request(analyst, {'seal': 3}),
                                 {'error': 'seal busy'})
        finally:
            server.shutdown()
            server.server_close()

        server, port, _ = start_gateway(self.profile, self.archive, None)
        try:
            with connect(port) as analyst:
                self.assertEqual(request(analyst, {'seal': 2}), {'sealed': 2})
                for slot in (1, 2, 3):
                    self.assertEqual(
                        read_sample(analyst, slot, 2),
                        ({'size': 4, 'revision': 2},
                         payload_for(str(slot), 4)))
                self.assertEqual(request(analyst, {'seal': 3}),
                                 {'error': 'seal busy'})
                self.assertEqual(request(analyst, {'drop_seal': 3}),
                                 {'error': 'no such seal'})
                self.assertEqual(request(analyst, {'drop_seal': 2}),
                                 {'dropped': 2})
                # Revision 3 is still missing slot 2. Only slot 1 was stored.
                self.assertEqual(request(analyst, {'seal': 3}),
                                 {'error': 'incomplete revision'})
        finally:
            server.shutdown()
            server.server_close()

        server, port, _ = start_gateway(self.profile, self.archive, None)
        try:
            self.assertEqual(server.archive.seal_revision, None)
            with connect(port) as conn:
                for slot in (2, 3):
                    self.assertEqual(
                        send_capture(conn, slot, 3, payload_for(f'c{slot}', 4)),
                        {'stored': slot, 'revision': 3})
                self.assertEqual(request(conn, {'seal': 3}), {'sealed': 3})
                for slot in range(1, 4):
                    self.assertEqual(
                        read_sample(conn, slot, 3),
                        ({'size': 4, 'revision': 3},
                         payload_for('whole' if slot == 1 else f'c{slot}', 4)))
        finally:
            server.shutdown()
            server.server_close()

    def test_slot_count_is_reused_on_reopen(self):
        server, port, _ = start_gateway(self.profile, self.archive, 5)
        server.shutdown()
        server.server_close()
        server, port, _ = start_gateway(self.profile, self.archive, None)
        try:
            self.assertEqual(server.archive.slots, 5)
            with connect(port) as conn:
                self.assertEqual(send_capture(conn, 5, 1, b'z'),
                                 {'stored': 5, 'revision': 1})
        finally:
            server.shutdown()
            server.server_close()
        with self.assertRaisesRegex(ValueError, 'slot count mismatch'):
            Gateway(self.profile, archive=self.archive, archive_slots=4).server_close()

    def test_force_kill_keeps_seal_and_slots(self):
        profile = self.dir / 'kill-profile.json'
        install(profile, 1, 100)
        archive = self.dir / 'kill-archive'
        process = subprocess.Popen(
            [sys.executable, '-B', str(HERE / 'frame_gate.py'), str(profile),
             '--archive', str(archive), '--archive-slots', '3'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            port = int(process.stdout.readline())
            with connect(port) as conn:
                for slot in (1, 2, 3):
                    payload = payload_for(f'kill-{slot}', 32768)
                    self.assertEqual(
                        send_capture(conn, slot, 11, payload),
                        {'stored': slot, 'revision': 11})
                self.assertEqual(request(conn, {'seal': 11}), {'sealed': 11})
                self.assertEqual(read_sample(conn, 2, 11),
                                 ({'size': 32768, 'revision': 11},
                                  payload_for('kill-2', 32768)))
            # Hard stop: no shutdown hooks, no clean close of the server.
            process.kill()
            process.wait(timeout=5)

            process = subprocess.Popen(
                [sys.executable, '-B', str(HERE / 'frame_gate.py'), str(profile),
                 '--archive', str(archive)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            port = int(process.stdout.readline())
            with connect(port) as conn:
                self.assertEqual(request(conn, {'seal': 11}), {'sealed': 11})
                for slot in (1, 2, 3):
                    self.assertEqual(
                        read_sample(conn, slot, 11),
                        ({'size': 32768, 'revision': 11},
                         payload_for(f'kill-{slot}', 32768)))
                self.assertEqual(request(conn, {'drop_seal': 11}),
                                 {'dropped': 11})
            process.kill()
            process.wait(timeout=5)

            process = subprocess.Popen(
                [sys.executable, '-B', str(HERE / 'frame_gate.py'), str(profile),
                 '--archive', str(archive)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            port = int(process.stdout.readline())
            with connect(port) as conn:
                self.assertEqual(read_sample(conn, 3, 11),
                                 {'error': 'no such seal'})
                # The live slot survived the drop and still admits retries.
                self.assertEqual(send_capture(conn, 3, 11,
                                              payload_for('kill-3', 32768)),
                                 {'stored': 3, 'revision': 11})
        finally:
            process.kill()
            process.wait(timeout=5)


class ArchiveSpaceTests(unittest.TestCase):
    def test_eight_full_rounds_under_seal_stay_bounded(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        profile = root / 'profile.json'
        install(profile, 1, 100)
        archive = root / 'archive'
        slots = 64
        server, port, _ = start_gateway(profile, archive, slots)
        try:
            with (connect(port) as first_capture,
                  connect(port) as second_capture,
                  connect(port) as analyst):
                first = 1
                for slot in range(1, slots + 1):
                    conn = first_capture if slot % 2 else second_capture
                    self.assertEqual(
                        send_capture(conn, slot, first,
                                     payload_for(f'{first}-{slot}', 32768)),
                        {'stored': slot, 'revision': first})
                self.assertEqual(request(analyst, {'seal': first}),
                                 {'sealed': first})
                self.assertLessEqual(dir_bytes(archive), MAX_ARCHIVE_BYTES)
                for round_index in range(8):
                    revision = first + 1 + round_index
                    for slot in range(1, slots + 1):
                        conn = first_capture if slot % 2 else second_capture
                        payload = payload_for(f'{revision}-{slot}', 32768)
                        self.assertEqual(
                            send_capture(conn, slot, revision, payload),
                            {'stored': slot, 'revision': revision})
                        self.assertLessEqual(dir_bytes(archive),
                                             MAX_ARCHIVE_BYTES)
                        # The sealed bytes do not change as live slots are
                        # replaced by distinct full samples.
                        self.assertEqual(
                            read_sample(analyst, slot, first),
                            ({'size': 32768, 'revision': first},
                             payload_for(f'{first}-{slot}', 32768)))
                self.assertLessEqual(dir_bytes(archive), MAX_ARCHIVE_BYTES)
        finally:
            server.shutdown()
            server.server_close()


class ArchiveUnitTests(unittest.TestCase):
    def test_atomic_slot_replacement_ignores_truncated_file(self):
        with TemporaryDirectory() as tmp:
            archive = Archive(tmp, 2)
            archive.capture(0, 1, b'good')
            # A torn replacement must not be mistaken for a whole sample.
            path = archive._slot_path(1)
            path.write_bytes(b'SLOT1' + b'\x00' * 9)
            reopened = Archive(tmp, 2)
            self.assertIsNone(reopened.samples[1])
            self.assertEqual(reopened.samples[0], (1, b'good'))

    def test_temporary_replacements_are_removed_on_reopen(self):
        with TemporaryDirectory() as tmp:
            stale = Path(tmp) / '.tmp-leftover'
            stale.write_bytes(b'x' * 4096)
            Archive(tmp, 1)
            self.assertFalse(stale.exists())


if __name__ == '__main__':
    unittest.main()

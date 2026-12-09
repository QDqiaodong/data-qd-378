"""Resumable single-sample checkout, resume and acknowledgment tests."""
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

from frame_gate import Gateway, MAX_ARCHIVE_BYTES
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
        line.extend(chunk)


def read_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError('payload truncated')
        data.extend(chunk)
    return bytes(data)


def send_json(conn, value):
    conn.sendall(json.dumps(value, separators=(',', ':')).encode() + b'\n')


def call_json(conn, value):
    send_json(conn, value)
    return read_json(conn)


def capture(conn, slot, revision, payload):
    conn.sendall(json.dumps(
        {'capture': slot, 'revision': revision, 'size': len(payload)}
    ).encode() + b'\n' + payload)
    return read_json(conn)


def checkout(conn, delivery, slot, revision):
    return call_json(conn, {
        'checkout': delivery, 'sample': slot, 'revision': revision})


def resume(conn, delivery, size):
    send_json(conn, {'resume': delivery, 'size': size})
    header = read_json(conn)
    if header is None or 'size' not in header or header.get('error'):
        return header, b''
    return header, read_exact(conn, header['size'])


def ack(conn, delivery, offset):
    return call_json(conn, {'ack_delivery': delivery, 'offset': offset})


def payload_for(revision, slot, size=32768):
    seed = (revision * 131 + slot * 17) % 251
    return bytes((index + seed) % 251 for index in range(size))


def frame_payload(size):
    return bytes(index % 251 for index in range(size))


def directory_bytes(root):
    root = Path(root)
    return sum(path.stat().st_size for path in root.rglob('*')
               if path.is_file())


def start_gateway(profile, archive=None, slots=None):
    server = Gateway(profile, archive=archive, archive_slots=slots)
    thread = Thread(target=server.serve_forever,
                    kwargs={'poll_interval': 0.01}, daemon=True)
    thread.start()
    return server, server.server_address[1], thread


class DeliveryProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.profile = self.root / 'profile.json'
        self.archive = self.root / 'archive'
        install(self.profile, 1, 262144)

    def start(self, slots=2, budget=262144, revision=1):
        install(self.profile, revision, budget)
        server, port, thread = start_gateway(self.profile, self.archive, slots)
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)
        return server, port

    def seal_sample(self, conn, slots, revision, payloads=None):
        for slot in range(1, slots + 1):
            payload = payloads[slot - 1] if payloads else payload_for(
                revision, slot, 16)
            self.assertEqual(capture(conn, slot, revision, payload),
                             {'stored': slot, 'revision': revision})
        with connect(self.port) as analyst:
            self.assertEqual(call_json(analyst, {'seal': revision}),
                             {'sealed': revision})

    def test_checkout_resume_ack_retry_conflict_and_seal_drop(self):
        server, self.port = self.start(slots=2)
        with connect(self.port) as writer, connect(self.port) as analyst:
            payload1 = bytes(range(8))
            payload2 = b'abcdefgh'
            self.assertEqual(capture(writer, 1, 1, payload1),
                             {'stored': 1, 'revision': 1})
            self.assertEqual(capture(writer, 2, 1, payload2),
                             {'stored': 2, 'revision': 1})
            self.assertEqual(call_json(analyst, {'seal': 1}), {'sealed': 1})

            self.assertEqual(checkout(analyst, 1, 1, 1),
                             {'delivery': 1, 'revision': 1,
                              'size': 8, 'offset': 0})
            self.assertEqual(call_json(analyst, {'status': True}),
                             {'revision': 1, 'budget': 262144,
                              'inflight': 8})

            header, chunk = resume(analyst, 1, 3)
            self.assertEqual(header, {'delivery': 1, 'revision': 1,
                                      'offset': 0, 'size': 3})
            self.assertEqual(chunk, payload1[:3])

            # A large resume returns only the bytes from the confirmed point
            # and does not advance acknowledgment.
            header, chunk = resume(analyst, 1, 32768)
            self.assertEqual(header, {'delivery': 1, 'revision': 1,
                                      'offset': 0, 'size': 8})
            self.assertEqual(chunk, payload1)

            self.assertEqual(ack(analyst, 1, 4),
                             {'delivery': 1, 'offset': 4})
            self.assertEqual(call_json(analyst, {'status': True})['inflight'],
                             4)
            # A lower/equal retry preserves the higher cumulative position.
            self.assertEqual(ack(analyst, 1, 2),
                             {'delivery': 1, 'offset': 4})
            self.assertEqual(checkout(analyst, 1, 1, 1),
                             {'delivery': 1, 'revision': 1,
                              'size': 8, 'offset': 4})

            # Same D with another slot/revision is a conflict, even though
            # there is still capacity and the original seal exists.
            self.assertEqual(checkout(analyst, 1, 2, 1),
                             {'error': 'delivery conflict'})
            self.assertEqual(checkout(analyst, 1, 1, 2),
                             {'error': 'delivery conflict'})

            self.assertEqual(call_json(analyst, {'drop_seal': 1}),
                             {'dropped': 1})
            # The delivery owns its bytes and progress after seal release.
            self.assertEqual(checkout(analyst, 1, 1, 1),
                             {'delivery': 1, 'revision': 1,
                              'size': 8, 'offset': 4})
            header, chunk = resume(analyst, 1, 32768)
            self.assertEqual(header, {'delivery': 1, 'revision': 1,
                                      'offset': 4, 'size': 4})
            self.assertEqual(chunk, payload1[4:])

            self.assertEqual(ack(analyst, 1, 9),
                             {'error': 'invalid offset'})
            self.assertEqual(ack(analyst, 1, 8),
                             {'delivery': 1, 'offset': 8})
            self.assertEqual(call_json(analyst, {'status': True})['inflight'],
                             0)
            self.assertFalse((self.archive / 'delivery-1').exists())

            self.assertEqual(resume(analyst, 1, 1)[0],
                             {'error': 'no such delivery'})
            self.assertEqual(ack(analyst, 1, 0),
                             {'error': 'no such delivery'})

    def test_first_checkout_error_order_and_no_occupancy(self):
        server, port = self.start(slots=1, budget=262144)
        with connect(port) as conn:
            self.assertEqual(checkout(conn, 1, 1, 9),
                             {'error': 'no such seal'})
            self.assertFalse(list(self.archive.glob('delivery-*')))

            payload = payload_for(1, 1, 32768)
            self.assertEqual(capture(conn, 1, 1, payload),
                             {'stored': 1, 'revision': 1})
            self.assertEqual(call_json(conn, {'seal': 1}), {'sealed': 1})

            # Eight distinct deliveries are the active limit.
            for delivery_id in range(1, 9):
                self.assertEqual(checkout(conn, delivery_id, 1, 1),
                                 {'delivery': delivery_id, 'revision': 1,
                                  'size': 32768, 'offset': 0})
            self.assertEqual(checkout(conn, 9, 1, 1),
                             {'error': 'delivery full'})
            self.assertFalse((self.archive / 'delivery-9').exists())

            # A missing seal is checked before the full-delivery count.
            self.assertEqual(checkout(conn, 9, 1, 2),
                             {'error': 'no such seal'})
            state = call_json(conn, {'status': True})
            self.assertEqual(state['inflight'], 8 * 32768)

    def test_budget_failure_creates_nothing(self):
        install(self.profile, 1, 5)
        server, port, server_thread = start_gateway(self.profile, self.archive, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server_thread.join, 3)
        self.addCleanup(server.shutdown)
        with connect(port) as conn:
            self.assertEqual(capture(conn, 1, 1, b'x' * 8),
                             {'stored': 1, 'revision': 1})
            self.assertEqual(capture(conn, 2, 1, b'y' * 8),
                             {'stored': 2, 'revision': 1})
            self.assertEqual(call_json(conn, {'seal': 1}), {'sealed': 1})
            self.assertEqual(checkout(conn, 1, 1, 1),
                             {'error': 'byte budget exhausted'})
            self.assertFalse(list(self.archive.glob('delivery-*')))
            self.assertEqual(call_json(conn, {'status': True})['inflight'], 0)

    def test_delivery_progress_is_recovered_after_restart(self):
        install(self.profile, 1, 100)
        server, port, thread = start_gateway(self.profile, self.archive, 1)
        try:
            with connect(port) as conn:
                payload = payload_for(7, 1, 100)
                self.assertEqual(capture(conn, 1, 7, payload),
                                 {'stored': 1, 'revision': 7})
                self.assertEqual(call_json(conn, {'seal': 7}), {'sealed': 7})
                self.assertEqual(checkout(conn, 42, 1, 7),
                                 {'delivery': 42, 'revision': 7,
                                  'size': 100, 'offset': 0})
                self.assertEqual(ack(conn, 42, 40),
                                 {'delivery': 42, 'offset': 40})
        finally:
            server.shutdown()
            thread.join(3)
            server.server_close()

        server, port, thread = start_gateway(self.profile, self.archive)
        try:
            self.assertEqual(server.budget.state()['inflight'], 60)
            self.assertEqual(server.deliveries.deliveries[42].ack, 40)
            with connect(port) as conn:
                self.assertEqual(checkout(conn, 42, 1, 7),
                                 {'delivery': 42, 'revision': 7,
                                  'size': 100, 'offset': 40})
                header, chunk = resume(conn, 42, 32768)
                self.assertEqual(header, {'delivery': 42, 'revision': 7,
                                          'offset': 40, 'size': 60})
                self.assertEqual(chunk, payload_for(7, 1, 100)[40:])
                self.assertEqual(ack(conn, 42, 100),
                                 {'delivery': 42, 'offset': 100})
            self.assertEqual(server.budget.state()['inflight'], 0)
            self.assertFalse((self.archive / 'delivery-42').exists())
        finally:
            server.shutdown()
            thread.join(3)
            server.server_close()

        server, port, thread = start_gateway(self.profile, self.archive)
        try:
            self.assertEqual(server.budget.state()['inflight'], 0)
            self.assertEqual(server.deliveries.deliveries, {})
        finally:
            server.shutdown()
            thread.join(3)
            server.server_close()

    def test_max_delivery_id_survives_restart_and_conflicts(self):
        max_id = (1 << 63) - 1
        install(self.profile, 1, 100)
        server, port, thread = start_gateway(self.profile, self.archive, 1)
        try:
            with connect(port) as conn:
                self.assertEqual(capture(conn, 1, 1, b'abc'),
                                 {'stored': 1, 'revision': 1})
                self.assertEqual(call_json(conn, {'seal': 1}), {'sealed': 1})
                self.assertEqual(checkout(conn, max_id, 1, 1),
                                 {'delivery': max_id, 'revision': 1,
                                  'size': 3, 'offset': 0})
                self.assertEqual(ack(conn, max_id, 2),
                                 {'delivery': max_id, 'offset': 2})
                self.assertTrue((self.archive / f'delivery-{max_id}').is_file())
                too_large = call_json(
                    conn, {'checkout': 1 << 63, 'sample': 1, 'revision': 1})
                self.assertIn('error', too_large)
        finally:
            server.shutdown()
            thread.join(3)
            server.server_close()

        server, port, thread = start_gateway(self.profile, self.archive)
        try:
            self.assertEqual(server.budget.state()['inflight'], 1)
            with connect(port) as conn:
                self.assertEqual(checkout(conn, max_id, 1, 1),
                                 {'delivery': max_id, 'revision': 1,
                                  'size': 3, 'offset': 2})
                # Existing-id identity is checked before the new-claim seal
                # order, so revision 2 need not have a seal.
                self.assertEqual(checkout(conn, max_id, 1, 2),
                                 {'error': 'delivery conflict'})
                header, chunk = resume(conn, max_id, 10)
                self.assertEqual(header, {'delivery': max_id, 'revision': 1,
                                          'offset': 2, 'size': 1})
                self.assertEqual(chunk, b'c')
                self.assertEqual(ack(conn, max_id, 3),
                                 {'delivery': max_id, 'offset': 3})
            self.assertEqual(list(self.archive.glob('delivery-*')), [])
            self.assertEqual(server.budget.state()['inflight'], 0)
        finally:
            server.shutdown()
            thread.join(3)
            server.server_close()

    def test_concurrent_acks_have_one_serial_order(self):
        server, port = self.start(slots=1, budget=262144)
        with connect(port) as conn:
            payload = payload_for(1, 1, 32768)
            self.assertEqual(capture(conn, 1, 1, payload),
                             {'stored': 1, 'revision': 1})
            self.assertEqual(call_json(conn, {'seal': 1}), {'sealed': 1})
            self.assertEqual(checkout(conn, 7, 1, 1)['offset'], 0)

        errors = []

        def ack_worker(offset):
            try:
                with connect(port) as worker:
                    ack(worker, 7, offset)
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)

        threads = [Thread(target=ack_worker, args=(offset,))
                   for offset in (4096, 8192, 12288, 16384)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        self.assertFalse(errors)
        with connect(port) as conn:
            final = ack(conn, 7, 32768)
            self.assertEqual(final, {'delivery': 7, 'offset': 32768})
            self.assertEqual(call_json(conn, {'status': True})['inflight'], 0)


class FullAcceptanceKillTest(unittest.TestCase):
    def test_eight_revisions_kill_resume_and_waiting_frame(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / 'profile.json'
            archive = root / 'archive'
            install(profile, 1, 262144)

            proc = subprocess.Popen(
                [sys.executable, '-B', str(HERE / 'frame_gate.py'),
                 str(profile), '--archive', str(archive),
                 '--archive-slots', '64'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            connections = []
            try:
                port = int(proc.stdout.readline())
                cap1 = connect(port)
                cap2 = connect(port)
                analyst = connect(port)
                connections.extend((cap1, cap2, analyst))

                for revision in range(1, 9):
                    for slot in range(1, 65):
                        conn = cap1 if slot % 2 else cap2
                        payload = payload_for(revision, slot)
                        self.assertEqual(
                            capture(conn, slot, revision, payload),
                            {'stored': slot, 'revision': revision})
                        self.assertLessEqual(directory_bytes(archive),
                                             MAX_ARCHIVE_BYTES)

                    self.assertEqual(call_json(analyst, {'seal': revision}),
                                     {'sealed': revision})
                    slot = revision
                    self.assertEqual(
                        checkout(analyst, revision, slot, revision),
                        {'delivery': revision, 'revision': revision,
                         'size': 32768, 'offset': 0})
                    self.assertLessEqual(directory_bytes(archive),
                                         MAX_ARCHIVE_BYTES)
                    if revision < 8:
                        self.assertEqual(
                            call_json(analyst, {'drop_seal': revision}),
                            {'dropped': revision})
                        self.assertLessEqual(directory_bytes(archive),
                                             MAX_ARCHIVE_BYTES)

                header, first_bytes = resume(analyst, 1, 8192)
                self.assertEqual(header, {'delivery': 1, 'revision': 1,
                                           'offset': 0, 'size': 8192})
                self.assertEqual(first_bytes, payload_for(1, 1)[:8192])
                self.assertEqual(ack(analyst, 1, 4096),
                                 {'delivery': 1, 'offset': 4096})

                state = call_json(analyst, {'status': True})
                self.assertEqual(state['inflight'], 8 * 32768 - 4096)
                new_budget = state['inflight'] - 4096
                install(profile, 2, new_budget)
                reloaded = call_json(analyst, {'reload': True})
                self.assertEqual(reloaded,
                                 {'revision': 2, 'budget': new_budget,
                                  'inflight': state['inflight']})
                self.assertLessEqual(directory_bytes(archive),
                                      MAX_ARCHIVE_BYTES)

                for conn in connections:
                    conn.close()
                connections.clear()
                proc.kill()
                self.assertEqual(proc.wait(timeout=5), -9)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                for conn in connections:
                    try:
                        conn.close()
                    except OSError:
                        pass

            # Reopen without repeating --archive-slots; metadata is reused.
            proc = subprocess.Popen(
                [sys.executable, '-B', str(HERE / 'frame_gate.py'),
                 str(profile), '--archive', str(archive)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                port = int(proc.stdout.readline())
                probe = connect(port)
                waiter = connect(port)
                analyst = connect(port)
                try:
                    self.assertEqual(call_json(probe, {'frame': 1}),
                                     {'error': 'byte budget exhausted'})

                    send_json(waiter, {'frame': 4096, 'wait': True})
                    header, old_tail = resume(analyst, 1, 32768)
                    self.assertEqual(header, {'delivery': 1, 'revision': 1,
                                               'offset': 4096,
                                               'size': 28672})
                    self.assertEqual(old_tail,
                                     payload_for(1, 1)[4096:])

                    self.assertEqual(ack(analyst, 1, 12288),
                                     {'delivery': 1, 'offset': 12288})

                    frame_header = read_json(waiter)
                    self.assertEqual(frame_header,
                                     {'size': 4096, 'revision': 2})
                    self.assertEqual(read_exact(waiter, 4096),
                                     frame_payload(4096))

                    for delivery_id in range(2, 9):
                        header, sample = resume(analyst, delivery_id, 32768)
                        self.assertEqual(header, {
                            'delivery': delivery_id,
                            'revision': delivery_id,
                            'offset': 0,
                            'size': 32768})
                        self.assertEqual(sample,
                                         payload_for(delivery_id, delivery_id))
                        self.assertEqual(ack(analyst, delivery_id, 32768),
                                         {'delivery': delivery_id,
                                          'offset': 32768})

                    self.assertEqual(ack(analyst, 1, 32768),
                                     {'delivery': 1, 'offset': 32768})
                    state = call_json(probe, {'status': True})
                    self.assertEqual(state, {'revision': 2,
                                             'budget': new_budget,
                                             'inflight': 0})
                    self.assertLessEqual(directory_bytes(archive),
                                        MAX_ARCHIVE_BYTES)
                    self.assertEqual(list(archive.glob('delivery-*')), [])
                finally:
                    for conn in (probe, waiter, analyst):
                        conn.close()
                proc.kill()
                self.assertEqual(proc.wait(timeout=5), -9)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()

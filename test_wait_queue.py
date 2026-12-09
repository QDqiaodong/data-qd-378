"""End-to-end and unit tests for waiting frame requests."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
import json
import socket
import time
import unittest

from frame_gate import Budget, Gateway, WaitCancelled
from scenario import install


def connect(port):
    conn = socket.create_connection(('127.0.0.1', port), timeout=5)
    return conn


def readline(conn):
    # Read only the JSON header line; never let a frame payload byte such as
    # 0x0a be mistaken for the terminating newline.
    line = bytearray()
    while True:
        chunk = conn.recv(1)
        if not chunk:
            return None if not line else _json(bytes(line))
        if chunk == b'\n':
            return _json(bytes(line))
        line += chunk


def _json(raw):
    return json.loads(raw)


def read_frame(conn, header):
    payload = b''
    while len(payload) < header['size']:
        chunk = conn.recv(header['size'] - len(payload))
        if not chunk:
            raise ConnectionError('frame payload truncated')
        payload += chunk
    return payload


def request(conn, payload):
    conn.sendall(json.dumps(payload).encode() + b'\n')
    event = readline(conn)
    if event is not None and 'size' in event:
        return event, read_frame(conn, event)
    return event


def wait_for_state(port, **expected):
    deadline = time.monotonic() + 2
    with connect(port) as probe:
        while True:
            probe.sendall(b'{"status":true,"waiting":true}\n')
            state = readline(probe)
            if all(state.get(key) == value for key, value in expected.items()):
                return state
            if time.monotonic() > deadline:
                raise AssertionError(f'state never reached {expected}: {state}')
            time.sleep(0.02)


def start_gateway(path, hold=None):
    server = Gateway(path, hold=hold)
    thread = Thread(target=server.serve_forever,
                    kwargs={'poll_interval': 0.02}, daemon=True)
    thread.start()
    return server, thread


class WaitAcceptanceTests(unittest.TestCase):
    def test_full_waiting_frame_acceptance_scenario(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 16)
            old_admitted, old_resume = Event(), Event()
            six_admitted, six_resume = Event(), Event()

            def fixture(size):
                # Block inside the server worker until the test releases the
                # frame; a long timeout only guards against a hung test.
                if size == 12:
                    old_admitted.set()
                    if not old_resume.wait(30):
                        raise TimeoutError('old frame never released')
                elif size == 6:
                    six_admitted.set()
                    if not six_resume.wait(30):
                        raise TimeoutError('six-byte frame never released')

            server, thread = start_gateway(path, fixture)
            port = server.server_address[1]
            sockets = []
            try:
                # A 12-byte frame stays in flight against the budget of 16.
                # The hold blocks the response until old_resume is set later,
                # so its bytes are only read after that point.
                transfer = connect(port)
                sockets.append(transfer)
                transfer.sendall(b'{"frame":12}\n')
                self.assertTrue(old_admitted.wait(2))
                self.assertEqual(wait_for_state(port, inflight=12)['inflight'], 12)

                # Two connections wait for 7 and 6 bytes; neither fits.
                c1 = connect(port)
                c2 = connect(port)
                sockets.extend((c1, c2))
                c1.sendall(b'{"frame":7,"wait":true}\n')
                c2.sendall(b'{"frame":6,"wait":true}\n')
                wait_for_state(port, waiting=2)

                # A third waiter is rejected immediately, still on a live connection.
                c3 = connect(port)
                sockets.append(c3)
                self.assertEqual(request(c3, {'frame': 8, 'wait': True}),
                                 {'error': 'wait queue full'})

                # Both waiting connections pipeline further legal commands.
                c1.sendall(b'{"status":true,"waiting":true}\n{"frame":1}\n')
                c2.sendall(b'{"status":true,"waiting":true}\n{"frame":1}\n')

                # Closing c1's write side cancels its 7-byte wait, drops the two
                # pipelined commands and closes the response side.
                c1.shutdown(socket.SHUT_WR)
                started = time.monotonic()
                self.assertIsNone(readline(c1))
                c1.close()

                # The freed slot must be observable within a second while the
                # old frame still occupies the budget.
                state = wait_for_state(port, inflight=12, waiting=1)
                self.assertLess(time.monotonic() - started, 1.0)
                self.assertEqual(state['inflight'], 12)

                # A new connection may now take the released waiting slot.
                c4 = connect(port)
                sockets.append(c4)
                c4.sendall(b'{"frame":8,"wait":true}\n')
                wait_for_state(port, waiting=2)

                # An invalid reload changes neither the budget nor wait eligibility.
                install(path, 2, 0)
                self.assertEqual(request(c3, {'reload': True}),
                                 {'error': 'invalid budget profile'})
                self.assertEqual(
                    wait_for_state(port, revision=1, waiting=2)['revision'], 1)

                # Lower the valid budget to 6, then complete the old frame.
                install(path, 2, 6)
                self.assertEqual(request(c3, {'reload': True}),
                                 {'revision': 2, 'budget': 6, 'inflight': 12})
                old_resume.set()
                header = readline(transfer)
                self.assertEqual(header, {'size': 12, 'revision': 1})
                old_payload = read_frame(transfer, header)
                self.assertEqual(old_payload, bytes(range(12)))

                # The 6-byte waiter is admitted under revision 2 and held.
                self.assertTrue(six_admitted.wait(2))
                wait_for_state(port, revision=2, inflight=6, waiting=1)

                # While the 6-byte frame is in flight, an old connection
                # submits an explicit 5-byte wait on a fresh connection so the
                # operator connection stays usable. Both 8 and 5 remain waiting.
                c5 = connect(port)
                sockets.append(c5)
                c5.sendall(b'{"frame":5,"wait":true}\n')
                wait_for_state(port, inflight=6, waiting=2)
                # c4's own status would queue behind its pending 8-byte wait,
                # so the independent operator connection c3 observes the state.
                self.assertEqual(request(c3, {'status': True, 'waiting': True}),
                                 {'revision': 2, 'budget': 6,
                                  'inflight': 6, 'waiting': 2})

                # Releasing the 6-byte frame admits the fitting 5-byte waiter
                # while the head 8-byte waiter keeps waiting.
                six_resume.set()
                five_header = readline(c5)
                five_payload = read_frame(c5, five_header)
                self.assertEqual(five_header, {'size': 5, 'revision': 2})
                self.assertEqual(five_payload, bytes(range(5)))
                wait_for_state(port, waiting=1)

                # c2 receives its queued responses strictly in order after the
                # admitted 6-byte frame completes.
                c2_six = readline(c2)
                self.assertEqual(c2_six, {'size': 6, 'revision': 2})
                self.assertEqual(read_frame(c2, c2_six), bytes(range(6)))
                c2_status = readline(c2)
                self.assertEqual(c2_status['revision'], 2)
                self.assertEqual(c2_status['budget'], 6)
                self.assertEqual(c2_status['waiting'], 1)
                c2_one = readline(c2)
                self.assertEqual(c2_one, {'size': 1, 'revision': 2})
                self.assertEqual(read_frame(c2, c2_one), b'\x00')

                # Raising the budget admits the 8-byte waiter under revision 3.
                install(path, 3, 20)
                reload_event = request(c3, {'reload': True})
                self.assertEqual(reload_event['revision'], 3)
                self.assertEqual(reload_event['budget'], 20)
                c4_eight = readline(c4)
                self.assertEqual(c4_eight, {'size': 8, 'revision': 3})
                self.assertEqual(read_frame(c4, c4_eight), bytes(range(8)))
                final = wait_for_state(port, waiting=0)
                self.assertEqual(final['waiting'], 0)

                # The old operator connection can still query status.
                status = request(c3, {'status': True, 'waiting': True})
                self.assertEqual(status['revision'], 3)
                self.assertEqual(status['budget'], 20)
                self.assertEqual(status['waiting'], 0)
            finally:
                for conn in sockets:
                    try:
                        conn.close()
                    except OSError:
                        pass
                server.shutdown()
                thread.join(timeout=3)

    def test_waiting_frame_is_admitted_immediately_when_budget_fits(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 16)
            server, thread = start_gateway(path)
            try:
                with connect(server.server_address[1]) as conn:
                    event = request(conn, {'frame': 4, 'wait': True})
                    self.assertEqual(event,
                                     ({'size': 4, 'revision': 1}, bytes(range(4))))
                    self.assertEqual(
                        request(conn, {'status': True, 'waiting': True}),
                        {'revision': 1, 'budget': 16, 'inflight': 0, 'waiting': 0})
                    # Immediate requests keep their original reject behavior.
                    self.assertEqual(request(conn, {'frame': 17}),
                                     {'error': 'byte budget exhausted'})
            finally:
                server.shutdown()
                thread.join(timeout=3)

    def test_waiting_frame_not_counted_as_inflight(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 10)
            admitted, resume = Event(), Event()

            def hold(size):
                if size == 8:
                    admitted.set()
                    if not resume.wait(30):
                        raise TimeoutError('held frame never released')

            server, thread = start_gateway(path, hold)
            port = server.server_address[1]
            try:
                held = connect(port)
                held.sendall(b'{"frame":8}\n')
                self.assertTrue(admitted.wait(2))
                waiter = connect(port)
                waiter.sendall(b'{"frame":5,"wait":true}\n')
                state = wait_for_state(port, inflight=8, waiting=1)
                self.assertEqual(state,
                                 {'revision': 1, 'budget': 10,
                                  'inflight': 8, 'waiting': 1})
                resume.set()
                held_header = readline(held)
                self.assertEqual(read_frame(held, held_header), bytes(range(8)))
                header = readline(waiter)
                self.assertEqual(header, {'size': 5, 'revision': 1})
                self.assertEqual(read_frame(waiter, header), bytes(range(5)))
                held.close()
                waiter.close()
            finally:
                server.shutdown()
                thread.join(timeout=3)

    def test_half_close_frees_waiting_slot_while_budget_stays_full(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 16)
            admitted, resume = Event(), Event()

            def hold(size):
                if size == 16:
                    admitted.set()
                    if not resume.wait(30):
                        raise TimeoutError('held frame never released')

            server, thread = start_gateway(path, hold)
            port = server.server_address[1]
            sockets = []
            try:
                old = connect(port)
                sockets.append(old)
                old.sendall(b'{"frame":16}\n')
                self.assertTrue(admitted.wait(2))
                first, second = connect(port), connect(port)
                sockets.extend((first, second))
                first.sendall(b'{"frame":7,"wait":true}\n')
                second.sendall(b'{"frame":6,"wait":true}\n')
                wait_for_state(port, inflight=16, waiting=2)
                # Extra sessions keep several connections active concurrently.
                sockets.extend(connect(port) for _ in range(2))

                started = time.monotonic()
                first.shutdown(socket.SHUT_WR)
                state = wait_for_state(port, inflight=16, waiting=1)
                self.assertLess(time.monotonic() - started, 1.0)
                self.assertEqual(state['inflight'], 16)
                self.assertIsNone(readline(first))

                resume.set()
                header = readline(old)
                self.assertEqual(header, {'size': 16, 'revision': 1})
                self.assertEqual(read_frame(old, header), bytes(range(16)))
            finally:
                for conn in sockets:
                    conn.close()
                server.shutdown()
                thread.join(timeout=3)

    def test_granted_frame_completes_after_write_half_close(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 100)
            admitted, resume = Event(), Event()

            def hold(size):
                if size == 10:
                    admitted.set()
                    if not resume.wait(30):
                        raise TimeoutError('held frame never released')

            server, thread = start_gateway(path, hold)
            port = server.server_address[1]
            try:
                conn = connect(port)
                conn.sendall(b'{"frame":10}\n')
                self.assertTrue(admitted.wait(2))
                # The write half closes after admission, while the frame is
                # still held in flight; the granted frame must still complete.
                conn.shutdown(socket.SHUT_WR)
                resume.set()
                header = readline(conn)
                self.assertEqual(header, {'size': 10, 'revision': 1})
                self.assertEqual(read_frame(conn, header), bytes(range(10)))
                # The response side closes after the fully delivered frame.
                self.assertEqual(conn.recv(64), b'')
            finally:
                conn.close()
                server.shutdown()
                thread.join(timeout=3)

    def test_pre_admission_half_close_discards_pipeline_and_closes(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 16)
            admitted, resume = Event(), Event()

            def hold(size):
                if size == 16:
                    admitted.set()
                    if not resume.wait(30):
                        raise TimeoutError('held frame never released')

            server, thread = start_gateway(path, hold)
            port = server.server_address[1]
            try:
                old = connect(port)
                old.sendall(b'{"frame":16}\n')
                self.assertTrue(admitted.wait(2))
                waiter = connect(port)
                # The wait cannot start yet; pipeline commands behind it.
                waiter.sendall(
                    b'{"frame":7,"wait":true}\n'
                    b'{"status":true,"waiting":true}\n{"frame":1}\n')
                wait_for_state(port, inflight=16, waiting=1)
                waiter.shutdown(socket.SHUT_WR)
                # The wait is cancelled, every pipelined command is dropped and
                # the response side is closed without any JSON answer.
                self.assertEqual(waiter.recv(64), b'')
                wait_for_state(port, inflight=16, waiting=0)
                resume.set()
                header = readline(old)
                self.assertEqual(read_frame(old, header), bytes(range(16)))
            finally:
                waiter.close()
                old.close()
                server.shutdown()
                thread.join(timeout=3)

    def test_other_connections_are_not_blocked_by_a_waiting_frame(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 5)
            server, thread = start_gateway(path)
            port = server.server_address[1]
            try:
                waiter = connect(port)
                waiter.sendall(b'{"frame":9,"wait":true}\n')
                wait_for_state(port, waiting=1)
                probe = connect(port)
                try:
                    self.assertEqual(
                        request(probe, {'status': True, 'waiting': True}),
                        {'revision': 1, 'budget': 5, 'inflight': 0, 'waiting': 1})
                    install(path, 2, 5)
                    self.assertEqual(request(probe, {'reload': True}),
                                     {'revision': 2, 'budget': 5, 'inflight': 0})
                    install(path, 3, 12)
                    self.assertEqual(request(probe, {'reload': True}),
                                     {'revision': 3, 'budget': 12, 'inflight': 9})
                    header = readline(waiter)
                    self.assertEqual(header, {'size': 9, 'revision': 3})
                    self.assertEqual(read_frame(waiter, header), bytes(range(9)))
                finally:
                    probe.close()
                    waiter.close()
            finally:
                server.shutdown()
                thread.join(timeout=3)


class BudgetWaitTests(unittest.TestCase):
    def test_wait_queue_limited_to_two_and_cancel_frees_slot(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 10)
            budget = Budget(path)
            first = budget.register_wait(20)
            second = budget.register_wait(21)
            self.assertEqual(budget.waiting_count(), 2)
            with self.assertRaisesRegex(ValueError, 'wait queue full'):
                budget.register_wait(22)
            budget.cancel_wait(first)
            self.assertEqual(budget.waiting_count(), 1)
            third = budget.register_wait(23)
            self.assertEqual(budget.waiting_count(), 2)
            budget.cancel_wait(second)
            budget.cancel_wait(third)
            self.assertEqual(budget.waiting_count(), 0)

    def test_granted_waiter_is_released_exactly_once_after_close_race(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 10)
            budget = Budget(path)
            # A waiter that fits on registration is admitted at once, modelling
            # the race where the write side closes between register and await.
            waiter = budget.register_wait(4)
            self.assertTrue(waiter.granted)
            self.assertEqual(budget.waiting_count(), 0)
            self.assertEqual(budget.state()['inflight'], 4)
            # cancel_wait is a no-op once granted, so the reservation is only
            # ever returned by a single explicit release.
            budget.cancel_wait(waiter)
            self.assertEqual(budget.state()['inflight'], 4)
            budget.release(4)
            self.assertEqual(budget.state()['inflight'], 0)
            self.assertFalse(budget.state()['inflight'] < 0)

    def test_release_and_reload_admit_waiters_with_current_revision(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 10)
            budget = Budget(path)

            # Cancellation while blocked wakes the waiter and frees the slot.
            with budget.reserve(8):
                waiter = budget.register_wait(5)
                self.assertEqual(budget.waiting_count(), 1)
                budget.cancel_wait(waiter)
                with self.assertRaises(WaitCancelled):
                    budget.await_wait(waiter)
                self.assertEqual(budget.waiting_count(), 0)

            # Releasing an in-flight frame admits a waiting one at revision 1.
            with budget.reserve(8):
                waiter = budget.register_wait(5)
                self.assertEqual(budget.waiting_count(), 1)
            self.assertEqual(budget.await_wait(waiter), 1)
            self.assertEqual(budget.state()['inflight'], 5)
            budget.release(5)

            # A later fitting waiter overtakes a blocked head waiter; an
            # effective reload then admits the head under the new revision.
            with budget.reserve(6):
                big = budget.register_wait(8)
                small = budget.register_wait(3)
                # The small waiter overtakes the blocked head waiter.
                self.assertEqual(budget.await_wait(small), 1)
                self.assertEqual(budget.state()['inflight'], 9)
                budget.release(3)
                self.assertEqual(budget.state()['inflight'], 6)
                install(path, 2, 20)
                self.assertEqual(budget.reload(),
                                 {'revision': 2, 'budget': 20, 'inflight': 14})
                self.assertEqual(budget.await_wait(big), 2)
                budget.release(8)
            self.assertEqual(budget.state()['inflight'], 0)

    def test_bad_reload_preserves_waiters_and_active_state(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 10)
            budget = Budget(path)
            with budget.reserve(8):
                waiter = budget.register_wait(5)
                install(path, 2, 0)
                with self.assertRaisesRegex(ValueError, 'invalid budget profile'):
                    budget.reload()
                self.assertEqual(budget.state(),
                                 {'revision': 1, 'budget': 10, 'inflight': 8})
                self.assertEqual(budget.waiting_count(), 1)
                install(path, 2, 4)
                budget.reload()
                self.assertEqual(budget.state(),
                                 {'revision': 2, 'budget': 4, 'inflight': 8})
                install(path, 2, 9)
                with self.assertRaisesRegex(ValueError, 'revision must increase'):
                    budget.reload()
                install(path, 3, 20)
                budget.reload()
                self.assertEqual(budget.await_wait(waiter), 3)
                budget.release(5)


class WaitProtocolTests(unittest.TestCase):
    def start_server(self, revision=1, budget=10):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / 'profile.json'
        install(path, revision, budget)
        server, thread = start_gateway(path)
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def test_frame_bounds_and_unknown_wait_shapes_are_rejected(self):
        port = self.start_server()
        with connect(port) as conn:
            message = ('frame size must be 1–32768 '
                       'or a status/reload request')
            for bad in (0, 32769, -1, '6'):
                self.assertEqual(
                    request(conn, {'frame': bad, 'wait': True}),
                    {'error': message})
            self.assertEqual(request(conn, {'frame': 6, 'wait': 'yes'}),
                             {'error': message})
            self.assertEqual(
                request(conn, {'frame': 6, 'wait': True, 'extra': 1}),
                {'error': message})

    def test_waiting_status_requires_booleans_and_plain_status_unchanged(self):
        port = self.start_server(budget=100)
        with connect(port) as conn:
            self.assertEqual(request(conn, {'status': True}),
                             {'revision': 1, 'budget': 100, 'inflight': 0})
            state = request(conn, {'status': True, 'waiting': True})
            self.assertEqual(state,
                             {'revision': 1, 'budget': 100,
                              'inflight': 0, 'waiting': 0})
            self.assertIsInstance(state['waiting'], int)
            self.assertEqual(
                request(conn, {'status': True, 'waiting': 1}),
                {'error': 'frame size must be 1–32768 '
                          'or a status/reload request'})

    def test_pipeline_overflow_and_malformed_lines_are_safe(self):
        port = self.start_server()
        with connect(port) as conn:
            conn.sendall(b'{"frame":50,"wait":true}\n')
            wait_for_state(port, waiting=1)
            conn.sendall(b'{"status":true}\n' * 200)
            self.assertIsNone(readline(conn))
        with connect(port) as conn:
            conn.sendall(b'not-json\n')
            event = readline(conn)
            self.assertTrue(event['error'].startswith('Expecting value'))

    def test_full_disconnect_cancels_waiting_frame(self):
        port = self.start_server(budget=5)
        conn = connect(port)
        try:
            conn.sendall(b'{"frame":9,"wait":true}\n')
            wait_for_state(port, waiting=1)
        finally:
            conn.close()
        wait_for_state(port, waiting=0)


if __name__ == '__main__':
    unittest.main()

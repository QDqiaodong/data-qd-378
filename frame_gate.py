"""Apply a reloadable byte budget to concurrent laboratory frame transfers."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
from queue import Queue
from socketserver import StreamRequestHandler, ThreadingTCPServer
from threading import BoundedSemaphore, Condition, Lock, Thread

MAX_FRAME = 32768
MAX_LINE = 512
MAX_WAITING = 2
MAX_PIPELINE = 1024


class Unavailable(ValueError):
    pass


class WaitQueueFull(ValueError):
    pass


class WaitCancelled(Exception):
    pass


class Waiter:
    """A frame request waiting for enough room in the byte budget."""

    __slots__ = ('size', 'granted', 'cancelled', 'revision')

    def __init__(self, size):
        self.size = size
        self.granted = False
        self.cancelled = False
        self.revision = None


def profile(path):
    with path.open('rb') as stream:
        raw = stream.read(513)
    if len(raw) > 512:
        raise ValueError('profile too long')
    data = json.loads(raw)
    if (type(data) is not dict or data.keys() != {'revision', 'budget'}
            or type(data['revision']) is not int or data['revision'] < 1
            or type(data['budget']) is not int or not 1 <= data['budget'] <= 262144):
        raise ValueError('invalid budget profile')
    return data['revision'], data['budget']


class Budget:
    def __init__(self, path):
        self.path = path
        self.revision, self.limit = profile(path)
        self.inflight = 0
        self.lock = Lock()
        self.cond = Condition(self.lock)
        self.waiters = []

    def state(self):
        with self.lock:
            return {'revision': self.revision, 'budget': self.limit, 'inflight': self.inflight}

    def waiting_count(self):
        with self.lock:
            return len(self.waiters)

    def reload(self):
        revision, limit = profile(self.path)
        with self.cond:
            if revision <= self.revision:
                raise ValueError('revision must increase')
            self.revision, self.limit = revision, limit
            self._admit_locked()
        return self.state()

    @contextmanager
    def reserve(self, size):
        with self.lock:
            if self.inflight + size > self.limit:
                raise Unavailable('byte budget exhausted')
            self.inflight += size
            revision = self.revision
        try:
            yield revision
        finally:
            self.release(size)

    def register_wait(self, size):
        """Queue a waiting frame; admit it immediately when it already fits."""
        with self.cond:
            if len(self.waiters) >= MAX_WAITING:
                raise WaitQueueFull('wait queue full')
            waiter = Waiter(size)
            self.waiters.append(waiter)
            self._admit_locked()
            return waiter

    def await_wait(self, waiter):
        """Block until the waiter is admitted or cancelled."""
        with self.cond:
            while not waiter.granted and not waiter.cancelled:
                self.cond.wait()
            if waiter.cancelled:
                raise WaitCancelled()
            return waiter.revision

    def cancel_wait(self, waiter):
        """Remove a waiter that has not been admitted yet. No-op once granted."""
        with self.cond:
            if waiter in self.waiters:
                self.waiters.remove(waiter)
                waiter.cancelled = True
                self.cond.notify_all()

    def release(self, size):
        with self.cond:
            self.inflight -= size
            self._admit_locked()

    def _admit_locked(self):
        # A waiter that does not fit must not block later waiters that do.
        index = 0
        while index < len(self.waiters):
            waiter = self.waiters[index]
            if self.inflight + waiter.size <= self.limit:
                del self.waiters[index]
                waiter.granted = True
                waiter.revision = self.revision
                self.inflight += waiter.size
                self.cond.notify_all()
            else:
                index += 1


class Gateway(ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, path, port=0, hold=None):
        self.budget = Budget(path)
        self.hold = hold
        self.slots = BoundedSemaphore(16)
        super().__init__(('127.0.0.1', port), Session)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


_EOF = object()


class Session(StreamRequestHandler):
    # Waiting sessions may stay idle for longer than a fixed read timeout;
    # write-half closure and connection loss still terminate the session.
    timeout = None

    def setup(self):
        super().setup()
        self._commands = Queue()
        self._guard = Lock()
        self._pipeline_bytes = 0
        self._active_wait = None
        self._write_closed = False

    def send(self, value):
        self.wfile.write(json.dumps(value).encode() + b'\n')
        self.wfile.flush()

    def handle(self):
        worker = Thread(target=self._serve, daemon=True)
        worker.start()
        try:
            self._read_requests()
        finally:
            with self._guard:
                self._write_closed = True
                token = self._active_wait
            if token is not None:
                self.server.budget.cancel_wait(token)
            self._commands.put(_EOF)
            # A granted frame must finish being sent before the socket closes.
            worker.join(10)

    def _read_requests(self):
        while True:
            try:
                raw = self.rfile.readline(MAX_LINE + 1)
            except OSError:
                return
            if not raw or len(raw) > MAX_LINE or not raw.endswith(b'\n'):
                return
            try:
                request = json.loads(raw)
            except (ValueError, RecursionError) as exc:
                if not self._enqueue(('error', str(exc), 0)):
                    return
                continue
            if not self._enqueue(('request', request, len(raw))):
                return

    def _enqueue(self, item):
        with self._guard:
            if self._write_closed:
                return False
            size = item[2]
            if self._pipeline_bytes + size > MAX_PIPELINE:
                self._write_closed = True
                return False
            self._pipeline_bytes += size
        self._commands.put(item)
        return True

    def _serve(self):
        while True:
            item = self._commands.get()
            if item is _EOF:
                return
            kind, payload, size = item
            with self._guard:
                self._pipeline_bytes -= size
                closed = self._write_closed
            if closed:
                # Write side is gone: discard every command not yet processed.
                return
            if kind == 'error':
                try:
                    self.send({'error': payload})
                except OSError:
                    return
                continue
            try:
                self._dispatch(payload)
            except WaitCancelled:
                return
            except (ValueError, RecursionError) as exc:
                try:
                    self.send({'error': str(exc)})
                except OSError:
                    return
            except OSError:
                return

    def _dispatch(self, request):
        store = self.server.budget
        if (type(request) is dict and request == {'status': True}
                and type(request['status']) is bool):
            self.send(store.state())
        elif (type(request) is dict and request == {'status': True, 'waiting': True}
                and type(request['status']) is bool
                and type(request['waiting']) is bool):
            state = store.state()
            state['waiting'] = store.waiting_count()
            self.send(state)
        elif (type(request) is dict and request == {'reload': True}
                and type(request['reload']) is bool):
            try:
                self.send(store.reload())
            except OSError as exc:
                raise ValueError('profile unavailable') from exc
        elif (type(request) is dict and 'frame' in request
                and set(request) <= {'frame', 'wait'}
                and type(request['frame']) is int
                and 1 <= request['frame'] <= MAX_FRAME
                and type(request.get('wait', False)) is bool):
            size = request['frame']
            if request.get('wait'):
                self._wait_frame(store, size)
            else:
                self._immediate_frame(store, size)
        else:
            raise ValueError('frame size must be 1–32768 or a status/reload request')

    def _immediate_frame(self, store, size):
        try:
            with store.reserve(size) as revision:
                self._transmit(size, revision)
        except Unavailable as exc:
            self.send({'error': str(exc)})

    def _wait_frame(self, store, size):
        waiter = store.register_wait(size)
        with self._guard:
            closed = self._write_closed
            if not closed:
                self._active_wait = waiter
        if closed:
            # The write side went away before this command was reached. A
            # granted reservation is released by the finally block below; a
            # not-yet-admitted waiter is simply removed from the queue.
            if not waiter.granted:
                store.cancel_wait(waiter)
            raise WaitCancelled()
        granted = False
        try:
            revision = store.await_wait(waiter)
            granted = True
            self._transmit(size, revision)
        finally:
            with self._guard:
                self._active_wait = None
            if waiter.granted:
                store.release(size)

    def _transmit(self, size, revision):
        if self.server.hold is not None:
            self.server.hold(size)
        self.send({'size': size, 'revision': revision})
        self.wfile.write(bytes(index % 251 for index in range(size)))
        self.wfile.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', type=Path)
    parser.add_argument('--port', type=int, default=0)
    args = parser.parse_args()
    with Gateway(args.profile, args.port) as server:
        print(server.server_address[1], flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()

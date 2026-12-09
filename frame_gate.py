"""Apply a reloadable byte budget to concurrent laboratory frame transfers."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
from socketserver import StreamRequestHandler, ThreadingTCPServer
from threading import BoundedSemaphore, Lock

MAX_FRAME = 32768
MAX_LINE = 512


class Unavailable(ValueError):
    pass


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

    def state(self):
        with self.lock:
            return {'revision': self.revision, 'budget': self.limit, 'inflight': self.inflight}

    def reload(self):
        revision, limit = profile(self.path)
        with self.lock:
            if revision <= self.revision:
                raise ValueError('revision must increase')
            self.revision, self.limit = revision, limit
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
            with self.lock:
                self.inflight -= size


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


class Session(StreamRequestHandler):
    timeout = 6

    def send(self, value):
        self.wfile.write(json.dumps(value).encode() + b'\n')

    def handle(self):
        while True:
            try:
                raw = self.rfile.readline(MAX_LINE + 1)
                if not raw or len(raw) > MAX_LINE or not raw.endswith(b'\n'):
                    return
                try:
                    self.respond(json.loads(raw))
                except (ValueError, RecursionError) as exc:
                    self.send({'error': str(exc)})
            except OSError:
                return

    def respond(self, request):
        store = self.server.budget
        if request == {'status': True} and type(request['status']) is bool:
            self.send(store.state())
        elif request == {'reload': True} and type(request['reload']) is bool:
            try:
                self.send(store.reload())
            except OSError as exc:
                raise ValueError('profile unavailable') from exc
        elif type(request) is dict and request.keys() == {'frame'} and type(request['frame']) is int and 1 <= request['frame'] <= MAX_FRAME:
            size = request['frame']
            with store.reserve(size) as revision:
                if self.server.hold is not None:
                    self.server.hold(size)
                self.send({'size': size, 'revision': revision})
                self.wfile.write(bytes(index % 251 for index in range(size)))
        else:
            raise ValueError('frame size must be 1–32768 or a status/reload request')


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

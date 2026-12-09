"""Run a real loopback transfer with a frozen admitted request."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

from frame_gate import Gateway


def install(path, revision, budget):
    next_file = path.with_suffix('.next')
    next_file.write_text(json.dumps({'revision': revision, 'budget': budget}))
    next_file.replace(path)


@contextmanager
def client(port):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as conn, conn.makefile('rwb') as stream:
        yield stream


def query(stream, request):
    stream.write(json.dumps(request).encode() + b'\n')
    stream.flush()
    event = json.loads(stream.readline())
    if 'size' in event:
        return event, stream.read(event['size'])
    return event


def exercise():
    admitted, resume = Event(), Event()

    def hold(size):
        if size == 12 and not admitted.is_set():
            admitted.set()
            if not resume.wait(4):
                raise TimeoutError('transfer fixture did not release')

    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'frame-limit.json'
        install(path, 1, 16)
        with Gateway(path, hold=hold) as server:
            thread = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02})
            thread.start()
            port = server.server_address[1]
            try:
                with client(port) as transfer, client(port) as operator, ThreadPoolExecutor(1) as workers:
                    future = workers.submit(query, transfer, {'frame': 12})
                    try:
                        assert admitted.wait(2)
                        install(path, 2, 0)
                        bad = query(operator, {'reload': True})
                        prior = query(operator, {'status': True})
                        assert prior == {'revision': 1, 'budget': 16, 'inflight': 12}
                        install(path, 2, 6)
                        current = query(operator, {'reload': True})
                        rejected = query(operator, {'frame': 1})
                    finally:
                        resume.set()
                    old = future.result(timeout=3)
                    # The payload may arrive before the server releases its reservation.
                    deadline = time.monotonic() + 2
                    while query(transfer, {'status': True})['inflight']:
                        if time.monotonic() >= deadline:
                            raise TimeoutError('reservation did not release')
                    fresh = query(transfer, {'frame': 6})
                    return bad, current, rejected, old, fresh
            finally:
                server.shutdown()
                thread.join(timeout=3)

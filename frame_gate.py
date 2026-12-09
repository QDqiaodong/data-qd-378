"""Apply a reloadable byte budget to concurrent laboratory frame transfers."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
from queue import Queue
from socketserver import StreamRequestHandler, ThreadingTCPServer
import struct
import tempfile
from threading import BoundedSemaphore, Condition, Lock, Thread

MAX_FRAME = 32768
MAX_LINE = 512
MAX_WAITING = 2
MAX_PIPELINE = 1024
MAX_SLOTS = 64
MAX_CAPTURE_PENDING = 8 * MAX_FRAME
MAX_ARCHIVE_BYTES = 12 * 1024 * 1024
MAX_DELIVERIES = 8
MAX_DELIVERY_ID = (1 << 63) - 1
_ARCHIVE_VERSION = 1
_SLOT_MAGIC = b'SLOT1'
_SEAL_MAGIC = b'SEAL1'
_DELIVERY_MAGIC = b'DLV1'
_DELIVERY_HEADER = struct.Struct('<QQIII')
_DELIVERY_FIXED_SIZE = len(_DELIVERY_MAGIC) + _DELIVERY_HEADER.size


class Unavailable(ValueError):
    pass


class Archive:
    """Durable per-slot samples plus at most one sealed revision.

    Each slot file holds one complete sample and is replaced atomically, so an
    interrupted capture never changes the stored slot.  A seal is one manifest
    file that already contains every sealed payload; it stays readable while
    capture connections overwrite the live slots.

    Memory use is one payload per live slot plus one manifest copy while
    writing the seal.  On disk, live slots and the seal hold at most two full
    archives, so K=64 full-size slots use about 8 MiB plus metadata.
    """

    def __init__(self, directory, slots=None):
        if slots is not None and (
                type(slots) is not int or not 1 <= slots <= MAX_SLOTS):
            raise ValueError('archive slots must be 1–64')
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = Lock()
        self.slots = 1 if slots is None else slots
        self.samples = None
        self.seal_revision = None
        self.seal_samples = None
        self._remove_stale_temps()
        self._load_meta(slots)
        self.samples = [None] * self.slots
        self._load_slots()
        self._load_seal()

    # -- durable file helpers ------------------------------------------------

    def _slot_path(self, index):
        return self.dir / f'slot-{index + 1:02d}'

    def _fsync_dir(self):
        try:
            dir_fd = os.open(self.dir, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)

    def _write_atomic(self, name, data):
        fd, temp = tempfile.mkstemp(prefix='.tmp-', dir=self.dir)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, self.dir / name)
            self._fsync_dir()
        except BaseException:
            try:
                os.unlink(temp)
            except OSError:
                pass
            raise

    def _remove_stale_temps(self):
        # A forced stop may leave an unreferenced replacement file behind.
        for entry in self.dir.iterdir():
            if entry.is_file() and entry.name.startswith('.tmp-'):
                try:
                    entry.unlink()
                except OSError:
                    pass

    def _load_meta(self, requested):
        path = self.dir / 'meta'
        if path.exists():
            try:
                data = json.loads(path.read_bytes())
                if (type(data) is not dict
                        or data.keys() != {'version', 'slots'}
                        or data['version'] != _ARCHIVE_VERSION
                        or type(data['slots']) is not int
                        or not 1 <= data['slots'] <= MAX_SLOTS):
                    raise ValueError('bad metadata')
            except (OSError, ValueError, RecursionError) as exc:
                raise ValueError('invalid archive metadata') from exc
            if requested is not None and requested != data['slots']:
                raise ValueError('archive slot count mismatch')
            self.slots = data['slots']
        else:
            if requested is None:
                requested = 1
            self.slots = requested
            self._write_atomic('meta', json.dumps(
                {'version': _ARCHIVE_VERSION, 'slots': self.slots}).encode())

    def _load_slots(self):
        for index in range(self.slots):
            try:
                raw = self._slot_path(index).read_bytes()
            except FileNotFoundError:
                continue
            except OSError:
                continue
            if len(raw) < len(_SLOT_MAGIC) + 12 \
                    or not raw.startswith(_SLOT_MAGIC):
                continue
            revision, size = struct.unpack_from('<QI', raw, len(_SLOT_MAGIC))
            start = len(_SLOT_MAGIC) + 12
            if revision < 1 or not 1 <= size <= MAX_FRAME:
                continue
            if len(raw) != start + size:
                continue
            self.samples[index] = (revision, raw[start:])

    def _seal_path(self):
        return self.dir / 'seal'

    def _load_seal(self):
        try:
            raw = self._seal_path().read_bytes()
        except (FileNotFoundError, OSError):
            return
        head = len(_SEAL_MAGIC) + 12
        if len(raw) < head or not raw.startswith(_SEAL_MAGIC):
            return
        revision, count = struct.unpack_from('<QI', raw, len(_SEAL_MAGIC))
        if revision < 1 or count != self.slots:
            return
        offset = head
        payloads = []
        for _ in range(count):
            if len(raw) < offset + 4:
                return
            (size,) = struct.unpack_from('<I', raw, offset)
            offset += 4
            if not 1 <= size <= MAX_FRAME or len(raw) < offset + size:
                return
            payloads.append(raw[offset:offset + size])
            offset += size
        if offset != len(raw):
            return
        self.seal_revision = revision
        self.seal_samples = payloads

    def _write_slot(self, index, revision, payload):
        raw = (_SLOT_MAGIC + struct.pack('<QI', revision, len(payload))
               + payload)
        self._write_atomic(self._slot_path(index).name, raw)
        self.samples[index] = (revision, payload)

    def _write_seal(self, revision, payloads):
        chunks = [_SEAL_MAGIC, struct.pack('<QI', revision, len(payloads))]
        for payload in payloads:
            chunks.append(struct.pack('<I', len(payload)))
            chunks.append(payload)
        raw = b''.join(chunks)
        self._write_atomic('seal', raw)
        self.seal_revision = revision
        self.seal_samples = [bytes(payload) for payload in payloads]

    # -- protocol operations -------------------------------------------------

    def capture(self, index, revision, payload):
        """Store a fully received sample, returning the JSON confirmation."""
        with self.lock:
            current = self.samples[index]
            if current is not None:
                old_revision, old_payload = current
                if revision < old_revision:
                    raise ValueError('stale sample')
                if revision == old_revision:
                    if payload != old_payload:
                        raise ValueError('sample conflict')
                    return {'stored': index + 1, 'revision': revision}
            self._write_slot(index, revision, bytes(payload))
            return {'stored': index + 1, 'revision': revision}

    def seal(self, revision):
        with self.lock:
            if self.seal_revision is not None:
                if self.seal_revision == revision:
                    return {'sealed': revision}
                raise ValueError('seal busy')
            if any(sample is None or sample[0] != revision
                   for sample in self.samples):
                raise ValueError('incomplete revision')
            payloads = [sample[1] for sample in self.samples]
            self._write_seal(revision, payloads)
            return {'sealed': revision}

    def has_seal(self, revision):
        with self.lock:
            return self.seal_revision == revision

    def sample(self, index, revision):
        """Return (size, payload) from the matching seal, or raise.

        The payload is a bytes copy, so the archive lock is not held while a
        reading connection streams it back.
        """
        with self.lock:
            if self.seal_revision != revision:
                raise ValueError('no such seal')
            payload = self.seal_samples[index]
            return len(payload), bytes(payload)

    def drop_seal(self, revision):
        with self.lock:
            if self.seal_revision != revision:
                raise ValueError('no such seal')
            try:
                self._seal_path().unlink()
                self._fsync_dir()
            except FileNotFoundError:
                pass
            self.seal_revision = None
            self.seal_samples = None
            return {'dropped': revision}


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

    def restore_inflight(self, size):
        """Restore delivery occupancy while reopening a durable archive."""
        with self.lock:
            self.inflight += size

    def reserve_delivery(self, size):
        """Reserve a whole sample for a new resumable delivery."""
        with self.lock:
            if self.inflight + size > self.limit:
                raise Unavailable('byte budget exhausted')
            self.inflight += size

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


class Delivery:
    """One immutable sample owned by a caller-allocated delivery id."""

    __slots__ = ('delivery_id', 'revision', 'slot', 'ack', 'payload')

    def __init__(self, delivery_id, revision, slot, ack, payload):
        self.delivery_id = delivery_id
        self.revision = revision
        self.slot = slot
        self.ack = ack
        self.payload = payload


class DeliveryManager:
    """Durable, resumable sample deliveries shared with the byte budget.

    Each active delivery has one compact file containing its immutable bytes
    and its last durably acknowledged offset.  The file is replaced atomically
    when progress advances.  A completed delivery is removed, and a record
    found fully acknowledged during recovery is reclaimed without occupying
    the budget.
    """

    def __init__(self, archive, budget):
        self.archive = archive
        self.dir = archive.dir
        self.budget = budget
        self.lock = Lock()
        self.deliveries = {}
        self._remove_stale_temps()
        self._recover()

    def _path(self, delivery_id):
        return self.dir / f'delivery-{delivery_id}'

    def _fsync_dir(self):
        try:
            dir_fd = os.open(self.dir, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)

    def _remove_stale_temps(self):
        for entry in self.dir.iterdir():
            if entry.is_file() and entry.name.startswith('.tmp-'):
                try:
                    entry.unlink()
                except OSError:
                    pass

    def _encode(self, delivery):
        header = _DELIVERY_HEADER.pack(
            delivery.delivery_id, delivery.revision, delivery.slot,
            delivery.ack, len(delivery.payload))
        return _DELIVERY_MAGIC + header + delivery.payload

    def _decode(self, path, expected_id):
        try:
            raw = path.read_bytes()
        except OSError:
            return None
        if (len(raw) < _DELIVERY_FIXED_SIZE
                or not raw.startswith(_DELIVERY_MAGIC)):
            return None
        (delivery_id, revision, slot, ack, size) = _DELIVERY_HEADER.unpack_from(
            raw, len(_DELIVERY_MAGIC))
        if delivery_id != expected_id:
            return None
        if (not 1 <= delivery_id <= MAX_DELIVERY_ID
                or revision < 1 or not 1 <= slot <= MAX_SLOTS
                or not 1 <= size <= MAX_FRAME
                or not 0 <= ack <= size
                or len(raw) != _DELIVERY_FIXED_SIZE + size):
            return None
        return Delivery(delivery_id, revision, slot, ack,
                        raw[_DELIVERY_FIXED_SIZE:])

    def _write_atomic(self, delivery):
        name = f'delivery-{delivery.delivery_id}'
        fd, temp = tempfile.mkstemp(prefix='.tmp-delivery-', dir=self.dir)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(self._encode(delivery))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, self._path(delivery.delivery_id))
            self._fsync_dir()
        except BaseException:
            try:
                os.unlink(temp)
            except OSError:
                pass
            raise

    def _delete(self, delivery_id):
        try:
            self._path(delivery_id).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            # Recovery reclaims a complete record if deletion is impossible.
            pass
        self._fsync_dir()

    def _recover(self):
        for entry in sorted(self.dir.iterdir(), key=lambda p: p.name):
            if not entry.is_file() or not entry.name.startswith('delivery-'):
                continue
            try:
                delivery_id = int(entry.name[len('delivery-'):])
            except ValueError:
                continue
            if not 1 <= delivery_id <= MAX_DELIVERY_ID:
                continue
            delivery = self._decode(entry, delivery_id)
            if delivery is None:
                continue
            if delivery.ack >= len(delivery.payload):
                self._delete(delivery_id)
                continue
            self.deliveries[delivery_id] = delivery
            self.budget.restore_inflight(
                len(delivery.payload) - delivery.ack)

    @staticmethod
    def header(delivery):
        return {
            'delivery': delivery.delivery_id,
            'revision': delivery.revision,
            'size': len(delivery.payload),
            'offset': delivery.ack,
        }

    def checkout(self, delivery_id, slot, revision):
        with self.lock:
            current = self.deliveries.get(delivery_id)
            if current is not None:
                # An existing id is immutable in its slot/revision identity.
                # Its stored bytes and progress remain available even after the
                # source seal is dropped or the budget limit is lowered.
                if current.slot != slot or current.revision != revision:
                    raise ValueError('delivery conflict')
                return self.header(current)

            # This is a first claim for a new D.  The required failure order is
            # matching seal, active-delivery count, then available budget.
            archive = self.archive
            if not archive.has_seal(revision):
                raise ValueError('no such seal')
            if not 1 <= slot <= archive.slots:
                raise ValueError('frame size must be 1–32768 '
                                 'or a status/reload request')
            size, payload = archive.sample(slot - 1, revision)

            if len(self.deliveries) >= MAX_DELIVERIES:
                raise ValueError('delivery full')

            # Check the budget before creating any durable or in-memory slot.
            self.budget.reserve_delivery(size)
            delivery = Delivery(delivery_id, revision, slot, 0, bytes(payload))
            try:
                self._write_atomic(delivery)
            except BaseException:
                self.budget.release(size)
                raise
            self.deliveries[delivery_id] = delivery
            return self.header(delivery)

    def resume(self, delivery_id, limit):
        with self.lock:
            delivery = self.deliveries.get(delivery_id)
            if delivery is None:
                raise ValueError('no such delivery')
            start = delivery.ack
            total = len(delivery.payload)
            count = min(limit, total - start)
            if count < 0:
                count = 0
            chunk = bytes(delivery.payload[start:start + count])
            header = {
                'delivery': delivery_id,
                'revision': delivery.revision,
                'offset': start,
                'size': count,
            }
        return header, chunk

    def acknowledge(self, delivery_id, offset):
        with self.lock:
            delivery = self.deliveries.get(delivery_id)
            if delivery is None:
                raise ValueError('no such delivery')
            total = len(delivery.payload)
            if type(offset) is not int or offset < 0 or offset > total:
                raise ValueError('invalid offset')

            current_offset = delivery.ack
            if offset <= current_offset:
                return {'delivery': delivery_id, 'offset': current_offset}

            # Persist the new cumulative position before exposing or releasing
            # the corresponding budget reservation.
            updated = Delivery(delivery_id, delivery.revision, delivery.slot,
                               offset, delivery.payload)
            self._write_atomic(updated)
            delivery.ack = offset
            self.budget.release(offset - current_offset)

            if offset == total:
                del self.deliveries[delivery_id]
                self._delete(delivery_id)

            return {'delivery': delivery_id, 'offset': offset}


def _archive_limit(server):
    return server.archive.slots if server.archive is not None else 0


class Gateway(ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, path, port=0, hold=None, archive=None, archive_slots=None):
        self.budget = Budget(path)
        self.hold = hold
        self.archive = (Archive(archive, archive_slots)
                        if archive is not None else None)
        self.deliveries = (
            DeliveryManager(self.archive, self.budget)
            if self.archive is not None else None)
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
        self._queued_capture_bytes = 0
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
            body = None
            if self._capture_header(request) is not None:
                body = self._read_body(request['size'])
                if body is None:
                    # An incomplete sample body leaves the slot untouched.
                    return
                if not self._enqueue(('capture', (request, body), len(raw))):
                    return
            elif not self._enqueue(('request', request, len(raw))):
                return

    def _capture_header(self, request):
        # The sample body has to be consumed whenever the declared length is
        # trustworthy, even if the slot number or revision is invalid, so the
        # following commands on this connection stay aligned.
        if (type(request) is dict
                and set(request) == {'capture', 'revision', 'size'}
                and type(request['size']) is int
                and 1 <= request['size'] <= MAX_FRAME):
            return request
        return None

    def _read_body(self, size):
        chunks = []
        remaining = size
        while remaining:
            try:
                chunk = self.rfile.read(remaining)
            except OSError:
                return None
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b''.join(chunks)

    def _enqueue(self, item):
        with self._guard:
            if self._write_closed:
                return False
            line_bytes = item[2]
            capture_bytes = len(item[1][1]) if item[0] == 'capture' else 0
            if self._pipeline_bytes + line_bytes > MAX_PIPELINE:
                self._write_closed = True
                return False
            if (self._queued_capture_bytes + capture_bytes
                    > MAX_CAPTURE_PENDING):
                self._write_closed = True
                return False
            self._pipeline_bytes += line_bytes
            self._queued_capture_bytes += capture_bytes
        self._commands.put(item)
        return True

    def _serve(self):
        while True:
            item = self._commands.get()
            if item is _EOF:
                return
            kind, payload, size = item
            capture_bytes = len(payload[1]) if kind == 'capture' else 0
            with self._guard:
                self._pipeline_bytes -= size
                self._queued_capture_bytes -= capture_bytes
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
                if kind == 'capture':
                    self._handle_capture(*payload)
                else:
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

    def _require_archive(self):
        if self.server.archive is None:
            raise ValueError('archive not configured')
        return self.server.archive

    def _handle_capture(self, request, body):
        archive = self.server.archive
        if archive is None:
            raise ValueError('archive not configured')
        if (type(request['capture']) is not int
                or not 1 <= request['capture'] <= archive.slots):
            raise ValueError('frame size must be 1–32768 '
                             'or a status/reload request')
        if type(request['revision']) is not int or request['revision'] < 1:
            raise ValueError('revision must be a positive integer')
        try:
            result = archive.capture(request['capture'] - 1,
                                     request['revision'], body)
        except ValueError as exc:
            self.send({'error': str(exc)})
            return
        self.send(result)

    def _delivery_manager(self):
        self._require_archive()
        manager = self.server.deliveries
        if manager is None:
            raise ValueError('archive not configured')
        return manager

    def _checkout_delivery(self, request):
        manager = self._delivery_manager()
        self.send(manager.checkout(
            request['checkout'], request['sample'], request['revision']))

    def _resume_delivery(self, request):
        manager = self._delivery_manager()
        header, payload = manager.resume(request['resume'], request['size'])
        self.send(header)
        self.wfile.write(payload)
        self.wfile.flush()

    def _ack_delivery(self, request):
        manager = self._delivery_manager()
        self.send(manager.acknowledge(
            request['ack_delivery'], request['offset']))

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
        elif (type(request) is dict and 'capture' in request
                and set(request) == {'capture', 'revision', 'size'}
                and type(request['capture']) is int
                and type(request['revision']) is int
                and request['revision'] >= 1
                and type(request['size']) is int
                and 1 <= request['size'] <= MAX_FRAME):
            # The body was consumed while reading; reject the header itself.
            if not 1 <= request['capture'] <= _archive_limit(self.server):
                raise ValueError('frame size must be 1–32768 '
                                 'or a status/reload request')
            raise ValueError('capture body missing')
        elif (type(request) is dict and 'seal' in request
                and set(request) == {'seal'}
                and type(request['seal']) is int
                and request['seal'] >= 1):
            self._require_archive().seal(request['seal'])
            self.send({'sealed': request['seal']})
        elif (type(request) is dict and 'checkout' in request
                and set(request) == {'checkout', 'sample', 'revision'}
                and type(request['checkout']) is int
                and 1 <= request['checkout'] <= MAX_DELIVERY_ID
                and type(request['sample']) is int
                and type(request['revision']) is int
                and request['revision'] >= 1):
            self._checkout_delivery(request)
        elif (type(request) is dict and 'sample' in request
                and set(request) == {'sample', 'revision'}
                and type(request['sample']) is int
                and type(request['revision']) is int
                and request['revision'] >= 1):
            archive = self._require_archive()
            # A mismatching revision has no seal no matter which slot is
            # named, so it always reports "no such seal".
            if not archive.has_seal(request['revision']):
                raise ValueError('no such seal')
            if not 1 <= request['sample'] <= archive.slots:
                raise ValueError('frame size must be 1–32768 '
                                 'or a status/reload request')
            size, payload = archive.sample(
                request['sample'] - 1, request['revision'])
            self.send({'size': size, 'revision': request['revision']})
            self.wfile.write(payload)
            self.wfile.flush()
        elif (type(request) is dict
                and set(request) == {'resume', 'size'}
                and type(request['resume']) is int
                and 1 <= request['resume'] <= MAX_DELIVERY_ID
                and type(request['size']) is int
                and 1 <= request['size'] <= MAX_FRAME):
            self._resume_delivery(request)
        elif (type(request) is dict
                and set(request) == {'ack_delivery', 'offset'}
                and type(request['ack_delivery']) is int
                and 1 <= request['ack_delivery'] <= MAX_DELIVERY_ID
                and type(request['offset']) is int):
            self._ack_delivery(request)
        elif (type(request) is dict and 'drop_seal' in request
                and set(request) == {'drop_seal'}
                and type(request['drop_seal']) is int
                and request['drop_seal'] >= 1):
            self.send(self._require_archive().drop_seal(request['drop_seal']))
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
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--archive-slots', type=int)
    args = parser.parse_args()
    if args.archive is None and args.archive_slots is not None:
        parser.error('--archive-slots requires --archive')
    if args.archive_slots is not None and not 1 <= args.archive_slots <= MAX_SLOTS:
        parser.error('--archive-slots must be 1–64')
    with Gateway(args.profile, args.port,
                 archive=args.archive, archive_slots=args.archive_slots) as server:
        print(server.server_address[1], flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()

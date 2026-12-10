"""Apply a reloadable byte budget to concurrent laboratory frame transfers."""
import argparse
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
from queue import Queue
import signal
import socket
import socketserver
import subprocess
import sys
from socketserver import StreamRequestHandler, ThreadingTCPServer
import struct
import tempfile
import threading
import time
import traceback
from threading import BoundedSemaphore, Condition, Event, Lock, Thread
from types import SimpleNamespace

MAX_FRAME = 32768
MAX_LINE = 512
MAX_WAITING = 2
MAX_PIPELINE = 1024
MAX_SLOTS = 64
MAX_CAPTURE_PENDING = 8 * MAX_FRAME
MAX_ARCHIVE_BYTES = 12 * 1024 * 1024
MAX_DELIVERIES = 8
MAX_DELIVERY_ID = (1 << 63) - 1
MAX_CORRECTION_BODY = 8192
MAX_CORRECTION_ID = MAX_DELIVERY_ID
MAX_CORRECTION_ITEMS = 64
MAX_CORRECTION_PATCH = 32
MAX_REFERENCE_LENGTH = 32
MAX_CORRECTION_BATCHES = 128
MAX_STAMP_LENGTH = 64
MAX_QUEUED_BODY_BYTES = MAX_CAPTURE_PENDING + 8 * MAX_CORRECTION_BODY
_CORRECTION_VERSION = 1
_CORRECTION_DIR = 'correction'
_CORRECTION_META = 'meta.json'
_CORRECTION_BATCHES_DIR = 'batches'
_CORRECTION_REVIEWS_DIR = 'reviews'
_ARCHIVE_VERSION = 1
_MEDIA_VERSION = 1
_MEDIA_STATE = 'media.json'
_MEDIA_NAMES = ('a', 'b', 'c', 'd')
_MEDIA_COUNT = 4
_SHARD_MAGIC = b'MEDSHD1'
_SHARD_HEADER = struct.Struct('<QQIIQQ')
_SHARD_FIXED_SIZE = len(_SHARD_MAGIC) + _SHARD_HEADER.size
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

    def __init__(self, directory, slots=None, seal_media=None,
                 cleanup_stale=True):
        if slots is not None and (
                type(slots) is not int or not 1 <= slots <= MAX_SLOTS):
            raise ValueError('archive slots must be 1–64')
        if seal_media is not None:
            if (type(seal_media) is not list or len(seal_media) != _MEDIA_COUNT
                    or any(type(item) is not str or not item
                           for item in seal_media)
                    or len(set(seal_media)) != _MEDIA_COUNT):
                raise ValueError('seal media must be four distinct directories')
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = Lock()
        self.correction_store = None
        self.slots = 1 if slots is None else slots
        self.samples = None
        self.seal_revision = None
        self.seal_samples = None
        self.media = None
        if cleanup_stale:
            self._remove_stale_temps()
        self._load_meta(slots)
        self.samples = [None] * self.slots
        self._load_slots()
        if seal_media is not None:
            self.media = SealMedia(self, seal_media)
            self._load_seal_from_media()
        else:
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

    def _load_seal_from_media(self):
        # SealMedia recovery already probed the directories once; try to
        # reconstruct the formal seal straight away.  A later sample request
        # retries when a medium has since been reattached.
        self.seal_revision = self.media.state['revision']
        self.seal_samples = None
        if self.seal_revision is not None:
            try:
                self.media.ensure_cached_locked()
            except ValueError:
                pass

    def _write_slot(self, index, revision, payload):
        raw = (_SLOT_MAGIC + struct.pack('<QI', revision, len(payload))
               + payload)
        self._write_atomic(self._slot_path(index).name, raw)
        self.samples[index] = (revision, payload)

    @staticmethod
    def _encode_seal_blob(revision, payloads):
        chunks = [_SEAL_MAGIC, struct.pack('<QI', revision, len(payloads))]
        for payload in payloads:
            chunks.append(struct.pack('<I', len(payload)))
            chunks.append(payload)
        return b''.join(chunks)

    def _decode_seal_blob(self, raw):
        head = len(_SEAL_MAGIC) + 12
        if len(raw) < head or not raw.startswith(_SEAL_MAGIC):
            return None
        revision, count = struct.unpack_from('<QI', raw, len(_SEAL_MAGIC))
        if revision < 1 or count != self.slots:
            return None
        offset = head
        payloads = []
        for _ in range(count):
            if len(raw) < offset + 4:
                return None
            (size,) = struct.unpack_from('<I', raw, offset)
            offset += 4
            if not 1 <= size <= MAX_FRAME or len(raw) < offset + size:
                return None
            payloads.append(raw[offset:offset + size])
            offset += size
        if offset != len(raw):
            return None
        return revision, payloads

    def _write_seal(self, revision, payloads):
        raw = self._encode_seal_blob(revision, payloads)
        if self.media is not None:
            # Raises "media degraded" without touching the old seal when the
            # active set cannot guarantee single-medium-offline durability.
            self.media.write_seal_locked(revision, raw)
        else:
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
            # The single-medium-offline guarantee is checked first: when the
            # active media cannot provide it every new seal request fails
            # with "media degraded" and the existing seal stays untouched.
            if self.media is not None:
                self.media.probe_locked()
                if not all(self.media.online[name]
                           for name in self.media.state['active']):
                    raise ValueError('media degraded')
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
            if self.media is not None:
                # Re-probe the directories in case a medium came back since
                # the last attempt and reconstruct the seal from any pair.
                self.media.ensure_cached_locked()
            if self.seal_samples is None:
                raise ValueError('media degraded')
            payload = self.seal_samples[index]
            return len(payload), bytes(payload)

    def drop_seal(self, revision):
        with self.lock:
            if self.seal_revision != revision:
                raise ValueError('no such seal')
            if self.media is None:
                try:
                    self._seal_path().unlink()
                    self._fsync_dir()
                except FileNotFoundError:
                    pass
            else:
                # The new generation invalidates every shard of the released
                # seal, including shards on media that are currently off-line
                # and reattached later.
                self.media.drop_seal_locked()
            self.seal_revision = None
            self.seal_samples = None
            if self.correction_store is not None:
                # Dropping the only seal also abandons every candidate based
                # on it.  This runs while Archive.lock is held.
                self.correction_store.abandon_locked()
            return {'dropped': revision}


class SealMedia:
    """Redundant seal storage spread over four named media directories.

    A formal seal is encoded as three shards of which any two reconstruct the
    whole archive: the blob is split into two equal data pieces and the third
    shard is their XOR parity.  Three active media each hold one shard, so the
    seal survives one medium being removed; the fourth medium is the spare.

    ``prepare_media`` copies a freshly generated shard onto the spare without
    changing the active set; ``retire_media`` swames an active medium for a
    prepared spare and re-encodes onto the new three-medium set.  Every shard
    carries a monotonic generation, so shards of a released seal that come
    back with a reattached directory can never resurrect it.

    Every method here is called while Archive.lock is held, which gives seal
    publication, preparation, retirement and release a single linear order.
    """

    def __init__(self, archive, paths):
        self.archive = archive
        self.home = archive.dir
        self.paths = {name: Path(value) for name, value in zip(
            _MEDIA_NAMES, paths)}
        self.state = None
        self.online = {}
        self._load_or_init()
        self.probe_locked()
        self._cleanup_locked()

    # -- durable state -------------------------------------------------------

    def _state_path(self):
        return self.home / _MEDIA_STATE

    def _write_state_locked(self):
        value = {
            'version': _MEDIA_VERSION,
            'paths': {name: str(self.paths[name]) for name in _MEDIA_NAMES},
            'gen': self.state['gen'],
            'revision': self.state['revision'],
            'active': list(self.state['active']),
            'prepared': dict(self.state['prepared']),
            'last_switch': self.state['last_switch'],
        }
        fd, temp = tempfile.mkstemp(prefix='.tmp-media-', dir=self.home)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(json.dumps(
                    value, separators=(',', ':')).encode('utf-8'))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, self._state_path())
            self.archive._fsync_dir()
        except BaseException:
            try:
                os.unlink(temp)
            except OSError:
                pass
            raise

    def _load_or_init(self):
        path = self._state_path()
        expected = {name: str(self.paths[name]) for name in _MEDIA_NAMES}
        if path.exists():
            try:
                data = json.loads(path.read_bytes())
                revision_ok = (data.get('revision') is None
                               or (type(data.get('revision')) is int
                                   and data['revision'] >= 1))
                if (type(data) is not dict
                        or data.get('version') != _MEDIA_VERSION
                        or type(data.get('gen')) is not int
                        or data['gen'] < 1
                        or not revision_ok):
                    raise ValueError('bad media state')
                active = list(data['active'])
                if (sorted(active) != active
                        or len(active) != 3
                        or any(name not in _MEDIA_NAMES for name in active)
                        or len(set(active)) != 3):
                    raise ValueError('bad media state')
                prepared = data.get('prepared')
                if type(prepared) is not dict or any(
                        type(name) is not str or name not in _MEDIA_NAMES
                        or type(index) is not int or not 0 <= index <= 2
                        for name, index in prepared.items()):
                    raise ValueError('bad media state')
                saved_paths = data.get('paths')
                # The four positional names identify the media; the whole
                # archive (home plus the four media directories) may be moved
                # together and reopened at new locations, so a path change is
                # adopted and persisted rather than rejected.  A malformed
                # saved mapping is still refused.
                if (saved_paths is not None
                        and (type(saved_paths) is not dict
                             or set(saved_paths) != set(_MEDIA_NAMES)
                             or any(type(value) is not str
                                    for value in saved_paths.values()))):
                    raise ValueError('bad media state')
                last_switch = data.get('last_switch')
                if last_switch is not None:
                    if (type(last_switch) is not dict
                            or set(last_switch) != {
                                'retired', 'replacement', 'active',
                                'revision'}
                            or last_switch['retired'] not in _MEDIA_NAMES
                            or last_switch['replacement'] not in _MEDIA_NAMES
                            or type(last_switch['active']) is not list
                            or sorted(last_switch['active']) != last_switch[
                                'active']
                            or type(last_switch['revision']) is not int):
                        raise ValueError('bad media state')
            except (OSError, ValueError, TypeError, KeyError,
                    json.JSONDecodeError) as exc:
                raise ValueError('invalid seal media state') from exc
            self.state = {
                'gen': data['gen'],
                'revision': data['revision'],
                'active': active,
                'prepared': dict(prepared),
                'last_switch': last_switch,
            }
            if saved_paths != expected:
                # Re-home the recorded locations after a directory move.
                self._write_state_locked()
            return

        # First configuration: create the four media directories once.  If a
        # directory later disappears the gateway never recreates it.
        for name in _MEDIA_NAMES:
            self.paths[name].mkdir(parents=True, exist_ok=True)
        self.state = {
            'gen': 1,
            'revision': None,
            'active': ['a', 'b', 'c'],
            'prepared': {},
            'last_switch': None,
        }
        self._write_state_locked()

    # -- medium presence and cleanup ----------------------------------------

    def _probe_locked(self, name):
        directory = self.paths[name]
        probe = directory / '.tmp-probe'
        try:
            fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, b'x')
                os.fsync(fd)
            finally:
                os.close(fd)
            os.unlink(probe)
            descriptor = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError:
            try:
                os.unlink(probe)
            except OSError:
                pass
            return False
        return True

    def probe_locked(self):
        self.online = {name: self._probe_locked(name)
                       for name in _MEDIA_NAMES}
        return self.online

    def _shard_path(self, name, gen):
        return self.paths[name] / f'shard-{gen:020d}'

    def _retainable_shards_locked(self):
        """Map medium name -> shard index it is allowed to keep right now."""
        retained = {}
        for position, name in enumerate(self.state['active']):
            retained[name] = position
        for name, index in self.state['prepared'].items():
            retained[name] = index
        return retained

    def _cleanup_locked(self):
        # Every .tmp-* file (including a torn probe or replacement) and every
        # shard that is neither an active shard nor a prepared spare shard is
        # reclaimed so each attached medium stays at one shard.  Shard index
        # labels are fixed coding positions, not positions in the current
        # active list, so they are not re-checked here.
        keep = self._retainable_shards_locked()
        gen = self.state['gen']
        current = f'shard-{gen:020d}'
        for name in _MEDIA_NAMES:
            directory = self.paths[name]
            if not directory.is_dir():
                continue
            for entry in directory.iterdir():
                try:
                    if entry.name.startswith('.tmp-'):
                        entry.unlink()
                        continue
                    if entry.name == current and name in keep:
                        header = self._read_shard_locked(name)
                        if (header is not None
                                and header[0] == self.state['revision']):
                            continue
                    if entry.is_file():
                        entry.unlink()
                except OSError:
                    pass

    # -- 2-of-3 shard coding -------------------------------------------------

    @staticmethod
    def split_blob(blob):
        half = (len(blob) + 1) // 2
        first = blob[:half]
        second = blob[half:]
        if len(second) < len(first):
            second = second + b'\x00' * (len(first) - len(second))
        parity = bytes(a ^ b for a, b in zip(first, second))
        return first, second, parity, half

    @staticmethod
    def _xor(left, right):
        return bytes(a ^ b for a, b in zip(left, right))

    def _write_shard_locked(self, name, gen, revision, index, length,
                            shard_length, piece):
        directory = self.paths[name]
        raw = (_SHARD_MAGIC
               + _SHARD_HEADER.pack(gen, revision, index, length,
                                    shard_length, 0) + piece)
        target = self._shard_path(name, gen)
        fd, temp = tempfile.mkstemp(prefix='.tmp-shard-', dir=directory)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, target)
            descriptor = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except BaseException:
            try:
                os.unlink(temp)
            except OSError:
                pass
            raise

    def _read_shard_locked(self, name):
        try:
            raw = self._shard_path(name, self.state['gen']).read_bytes()
        except OSError:
            return None
        if len(raw) < _SHARD_FIXED_SIZE or not raw.startswith(_SHARD_MAGIC):
            return None
        gen, revision, index, length, shard_length, _reserved = (
            _SHARD_HEADER.unpack_from(raw, len(_SHARD_MAGIC)))
        piece = raw[_SHARD_FIXED_SIZE:]
        if (gen != self.state['gen']
                or revision != self.state['revision']
                or not 0 <= index <= 2
                or len(piece) != shard_length or shard_length < 1):
            return None
        return revision, gen, index, length, shard_length, piece

    def _collect_pieces_locked(self):
        pieces = {}
        for name in _MEDIA_NAMES:
            if not self.online.get(name):
                continue
            header = self._read_shard_locked(name)
            if header is None:
                continue
            revision, _gen, index, length, shard_length, piece = header
            pieces[index] = (piece, length, shard_length)
        return pieces

    def reconstruct_locked(self):
        """Reconstruct the seal blob from any two current-generation shards."""
        pieces = self._collect_pieces_locked()
        if len(pieces) < 2:
            raise ValueError('media degraded')
        indices = sorted(pieces)[:2]
        left, length, shard_length = pieces[indices[0]]
        right, other_length, other_shard = pieces[indices[1]]
        if (length != other_length or shard_length != other_shard
                or len(left) != shard_length or len(right) != shard_length):
            raise ValueError('media degraded')
        i, j = indices
        if i == 0 and j == 1:
            first, second = left, right
        elif i == 0 and j == 2:
            first, second = left, self._xor(left, right)
        elif i == 1 and j == 2:
            second = left
            first = self._xor(left, right)
        else:  # pragma: no cover - indices come from a three-element range
            raise ValueError('media degraded')
        blob = first + second
        if length < 0 or length > len(blob):
            raise ValueError('media degraded')
        return blob[:length]

    def ensure_cached_locked(self):
        if (self.archive.seal_samples is not None
                and self.archive.seal_revision is not None):
            return
        self.probe_locked()
        if self.state['revision'] is None:
            raise ValueError('no such seal')
        blob = self.reconstruct_locked()
        decoded = self.archive._decode_seal_blob(blob)
        if decoded is None or decoded[0] != self.state['revision']:
            raise ValueError('media degraded')
        self.archive.seal_revision = decoded[0]
        self.archive.seal_samples = decoded[1]

    # -- seal publication ----------------------------------------------------

    def write_seal_locked(self, revision, blob):
        # Durability means the seal still reads when any one active medium is
        # removed afterwards, so every active medium must accept its shard now.
        self.probe_locked()
        if not all(self.online[name] for name in self.state['active']):
            raise ValueError('media degraded')
        first, second, parity, half = self.split_blob(blob)
        shards = (first, second, parity)
        gen = self.state['gen'] + 1
        for index, name in enumerate(self.state['active']):
            try:
                self._write_shard_locked(
                    name, gen, revision, index, len(blob),
                    len(shards[index]), shards[index])
            except OSError as exc:
                raise ValueError('media degraded') from exc
        # The home commit is the linearization point: nothing changes if a
        # shard write above fails, and the new generation hides every shard
        # of the previous seal.
        self.state['gen'] = gen
        self.state['revision'] = revision
        self.state['prepared'] = {}
        self.state['last_switch'] = None
        self._write_state_locked()
        self.online = {name: self._probe_locked(name)
                       for name in _MEDIA_NAMES}
        self._cleanup_locked()

    def drop_seal_locked(self):
        gen = self.state['gen'] + 1
        self.state['gen'] = gen
        self.state['revision'] = None
        self.state['prepared'] = {}
        self.state['last_switch'] = None
        self._write_state_locked()
        # Off-line media keep their stale bytes physically, but the bumped
        # generation rejects them the moment the directory comes back.
        self.probe_locked()
        self._cleanup_locked()

    # -- spare preparation and active-set replacement -----------------------

    def prepare_locked(self, spare, replaced):
        if (spare not in _MEDIA_NAMES or replaced not in _MEDIA_NAMES
                or spare == replaced
                or replaced not in self.state['active']
                or spare in self.state['active']):
            raise ValueError('invalid media')
        if self.state['revision'] is None:
            raise ValueError('no such seal')

        index = self.state['active'].index(replaced)
        prepared = self.state.get('prepared', {})
        if prepared.get(spare) == index and self._probe_locked(spare):
            header = self._read_shard_locked(spare)
            if (header is not None and header[0] == self.state['revision']
                    and header[2] == index):
                return {'prepared': spare,
                        'revision': self.state['revision']}

        # The spare must be writable and the three active media must still
        # contain any two current shards, including when one went off-line
        # while this preparation was in flight.
        self.probe_locked()
        if not self.online[spare]:
            raise ValueError('media degraded')
        active_online = [name for name in self.state['active']
                         if self.online[name]]
        if len(active_online) < 2:
            raise ValueError('media degraded')
        blob = self.reconstruct_locked()
        decoded = self.archive._decode_seal_blob(blob)
        if decoded is None or decoded[0] != self.state['revision']:
            raise ValueError('media degraded')
        first, second, parity, _half = self.split_blob(blob)
        piece = (first, second, parity)[index]
        try:
            self._write_shard_locked(
                spare, self.state['gen'], self.state['revision'], index,
                len(blob), len(piece), piece)
        except OSError as exc:
            raise ValueError('media degraded') from exc

        self.state['prepared'] = {spare: index}
        self._write_state_locked()
        self.probe_locked()
        self._cleanup_locked()
        return {'prepared': spare, 'revision': self.state['revision']}

    def retire_locked(self, retired, replacement):
        # The most recent successful switch is retryable verbatim, even after
        # the retired medium left the active set or after a restart; check it
        # before the active/spare name validation.
        last = self.state['last_switch']
        if (last is not None and last['retired'] == retired
                and last['replacement'] == replacement
                and last['revision'] == self.state['revision']):
            return {'retired': retired,
                    'active': sorted(last['active'])}

        if (retired not in _MEDIA_NAMES or replacement not in _MEDIA_NAMES
                or retired == replacement
                or retired not in self.state['active']
                or replacement in self.state['active']):
            raise ValueError('invalid media')

        if self.state['revision'] is None:
            raise ValueError('no such seal')
        index = self.state['active'].index(retired)
        if self.state['prepared'].get(replacement) != index:
            raise ValueError('replacement stale')

        self.probe_locked()
        if not self.online[replacement]:
            raise ValueError('replacement stale')
        header = self._read_shard_locked(replacement)
        if (header is None or header[0] != self.state['revision']
                or header[2] != index):
            raise ValueError('replacement stale')

        candidate = sorted(name for name in self.state['active']
                           if name != retired) + [replacement]
        candidate.sort()
        # The replacement must seal the same guarantee: every one of the
        # three remaining media has to be reachable so any one of them can
        # subsequently disappear.
        if not all(self.online[name] for name in candidate):
            raise ValueError('media degraded')
        for name in candidate:
            shard = self._read_shard_locked(name)
            if shard is None or shard[0] != self.state['revision']:
                raise ValueError('media degraded')

        # Re-encode the seal onto the new three-medium set.  The surviving
        # active media plus the prepared spare together hold a reconstructable
        # pair; rebuild the whole blob and split it again so each member of
        # the new set carries its correct logical shard.
        blob = self.reconstruct_locked()
        decoded = self.archive._decode_seal_blob(blob)
        if decoded is None or decoded[0] != self.state['revision']:
            raise ValueError('media degraded')
        first, second, parity, _half = self.split_blob(blob)
        shards = (first, second, parity)
        gen = self.state['gen'] + 1
        try:
            for position, name in enumerate(candidate):
                self._write_shard_locked(
                    name, gen, self.state['revision'], position,
                    len(blob), len(shards[position]), shards[position])
        except OSError as exc:
            raise ValueError('media degraded') from exc

        self.state['gen'] = gen
        self.state['active'] = candidate
        self.state['prepared'] = {}
        self.state['last_switch'] = {
            'retired': retired,
            'replacement': replacement,
            'active': list(candidate),
            'revision': self.state['revision'],
        }
        self._write_state_locked()
        self.probe_locked()
        self._cleanup_locked()
        return {'retired': retired, 'active': list(candidate)}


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

    def __init__(self, archive, budget, cleanup_stale=True):
        self.archive = archive
        self.dir = archive.dir
        self.budget = budget
        self.lock = Lock()
        self.deliveries = {}
        if cleanup_stale:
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


class CorrectionBatch:
    """One durably confirmed sparse correction batch."""

    __slots__ = ('batch_id', 'body', 'rotations', 'sequence')

    def __init__(self, batch_id, body, rotations, sequence):
        self.batch_id = batch_id
        self.body = body
        self.rotations = rotations
        self.sequence = sequence


class CorrectionCandidate:
    """A sparse overlay candidate attached to the current formal seal."""

    __slots__ = (
        'revision', 'base', 'offset', 'length', 'directory', 'samples',
        'stamps', 'approved', 'approval_stamps', 'used_stamps',
        'batches', 'next_sequence')

    def __init__(self, revision, base, offset, length, directory, samples,
                 stamps, used_stamps):
        self.revision = revision
        self.base = base
        self.offset = offset
        self.length = length
        self.directory = directory
        self.samples = samples
        self.stamps = stamps
        self.approved = [False] * len(stamps)
        self.approval_stamps = [None] * len(stamps)
        self.used_stamps = used_stamps
        self.batches = {}
        self.next_sequence = 1


class CorrectionStore:
    """Durable sparse corrections, per-slot review markers and publication.

    Confirmed batches are individual atomically replaced JSON records.  The
    request body is stored verbatim (base64-wrapped only inside JSON), so a
    repeated B can be compared byte-for-byte.  Candidate bytes are reconstructed
    by replaying those records after a forced restart.  Review approvals are
    small atomic records and are valid only for the marker currently held by
    their slot.
    """

    def __init__(self, archive, cleanup_stale=True):
        self.archive = archive
        self.directory = archive.dir / _CORRECTION_DIR
        self.current = None
        if cleanup_stale:
            self._remove_stale_temps()
        self._recover()

    # -- durable file helpers ------------------------------------------------

    def _fsync_directory(self, path):
        try:
            descriptor = os.open(path, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)

    def _write_json_atomic(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            prefix='.tmp-', suffix='.json', dir=path.parent)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                data = json.dumps(
                    value, separators=(',', ':'), ensure_ascii=False).encode(
                    'utf-8')
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            self._fsync_directory(path.parent)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def _remove_stale_temps(self):
        if not self.directory.exists():
            return
        for path in self.directory.rglob('.tmp-*'):
            try:
                if path.is_file():
                    path.unlink()
            except OSError:
                pass

    def _delete_root_locked(self):
        if self.directory.exists():
            shutil.rmtree(self.directory)
        self._fsync_directory(self.archive.dir)

    def abandon_locked(self):
        """Abandon the candidate when its base seal is dropped."""
        self.current = None
        self._delete_root_locked()

    @staticmethod
    def _fresh_stamp(used):
        while True:
            stamp = secrets.token_hex(24)
            if stamp not in used:
                used.add(stamp)
                return stamp

    @staticmethod
    def _hex_bytes(value):
        invalid = ValueError('invalid correction')
        if type(value) is not str or not 1 <= len(value) <= 64 or len(value) % 2:
            raise invalid
        if any(character not in '0123456789abcdefABCDEF'
               for character in value):
            raise invalid
        try:
            raw = bytes.fromhex(value)
        except ValueError as exc:
            raise invalid from exc
        if not 1 <= len(raw) <= MAX_CORRECTION_PATCH:
            raise invalid
        return raw

    # -- recovery ------------------------------------------------------------

    def _recover(self):
        meta_path = self.directory / _CORRECTION_META
        if not meta_path.is_file():
            return
        try:
            meta = json.loads(meta_path.read_bytes())
            if (type(meta) is not dict
                    or meta.get('version') != _CORRECTION_VERSION
                    or type(meta.get('t')) is not int
                    or type(meta.get('base')) is not int
                    or type(meta.get('offset')) is not int
                    or type(meta.get('length')) is not int
                    or type(meta.get('slots')) is not int
                    or meta['slots'] != self.archive.slots
                    or type(meta.get('stamps')) is not list
                    or len(meta['stamps']) != self.archive.slots
                    or any(type(stamp) is not str
                           or not 1 <= len(stamp) <= MAX_STAMP_LENGTH
                           for stamp in meta['stamps'])):
                raise ValueError('bad correction metadata')
            revision = meta['t']
            base = meta['base']
            stamps = list(meta['stamps'])
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
            # An unfinished replacement or a foreign/partial directory is
            # not a confirmed candidate.
            try:
                shutil.rmtree(self.directory)
                self._fsync_directory(self.archive.dir)
            except OSError:
                pass
            return

        # A publish replaces the formal seal before the small candidate
        # directory is removed.  A kill in that tiny window is reconciled by
        # treating the now-formal revision as the completed publication.
        if self.archive.seal_revision == revision:
            try:
                shutil.rmtree(self.directory)
                self._fsync_directory(self.archive.dir)
            except OSError:
                pass
            return

        if (self.archive.seal_revision != base
                or self.archive.seal_samples is None):
            try:
                shutil.rmtree(self.directory)
                self._fsync_directory(self.archive.dir)
            except OSError:
                pass
            return

        candidate = CorrectionCandidate(
            revision, base, meta['offset'], meta['length'], self.directory,
            [bytearray(payload) for payload in self.archive.seal_samples],
            stamps, [{stamp} for stamp in stamps])
        candidate.next_sequence = max(1, type(meta.get('next_sequence')) is int
                                      and meta['next_sequence'] or 1)

        batch_directory = self.directory / _CORRECTION_BATCHES_DIR
        if batch_directory.is_dir():
            batch_paths = []
            for path in batch_directory.glob('batch-*.json'):
                try:
                    sequence = int(path.name[len('batch-'):-len('.json')])
                except ValueError:
                    continue
                batch_paths.append((sequence, path))
            for sequence, path in sorted(batch_paths, key=lambda item: item[0]):
                record = json.loads(path.read_bytes())
                if (type(record) is not dict
                        or record.get('version') != _CORRECTION_VERSION
                        or type(record.get('b')) is not int
                        or type(record.get('body_b64')) is not str):
                    raise ValueError('bad correction batch record')
                body = base64.b64decode(record['body_b64'], validate=True)
                parsed = self._parse_body(body, candidate.samples,
                                          check_old=True)
                rotations = {}
                raw_rotations = record.get('rotations')
                if type(raw_rotations) is dict:
                    for slot_text, stamp in raw_rotations.items():
                        slot_index = int(slot_text) - 1
                        if (0 <= slot_index < self.archive.slots
                                and type(stamp) is str
                                and 1 <= len(stamp) <= MAX_STAMP_LENGTH):
                            rotations[slot_index] = stamp
                candidate.batches[record['b']] = CorrectionBatch(
                    record['b'], body, rotations, sequence)
                candidate.next_sequence = max(candidate.next_sequence,
                                              sequence + 1)
                for slot_index, start, _old, new in parsed:
                    candidate.samples[slot_index][
                        start:start + len(new)] = new
                for slot_index, stamp in rotations.items():
                    candidate.stamps[slot_index] = stamp
                    candidate.approved[slot_index] = False
                    candidate.approval_stamps[slot_index] = None
                    candidate.used_stamps[slot_index].add(stamp)

        review_directory = self.directory / _CORRECTION_REVIEWS_DIR
        if review_directory.is_dir():
            for path in review_directory.glob('slot-*.json'):
                try:
                    review = json.loads(path.read_bytes())
                    slot = review['slot']
                    stamp = review['stamp']
                except (OSError, ValueError, KeyError, TypeError):
                    continue
                if (type(slot) is int and 1 <= slot <= self.archive.slots
                        and type(stamp) is str
                        and stamp == candidate.stamps[slot - 1]):
                    candidate.approved[slot - 1] = True
                    candidate.approval_stamps[slot - 1] = stamp

        self.current = candidate

    # -- protocol operations -------------------------------------------------

    @staticmethod
    def _validate_begin(revision, base, offset, length):
        if not all(type(value) is int
                   for value in (revision, base, offset, length)):
            raise ValueError('invalid correction')
        if not 1 <= revision <= MAX_CORRECTION_ID:
            raise ValueError('invalid correction')
        if offset < 0 or not 1 <= length <= MAX_REFERENCE_LENGTH:
            raise ValueError('invalid correction')

    def begin(self, revision, base, offset, length):
        with self.archive.lock:
            self._validate_begin(revision, base, offset, length)
            if (self.archive.seal_revision != base
                    or self.archive.seal_samples is None):
                if self.archive.media is not None:
                    self.archive.media.ensure_cached_locked()
            if (self.archive.seal_revision != base
                    or self.archive.seal_samples is None):
                raise ValueError('no such seal')
            if revision <= base:
                raise ValueError('invalid correction')

            # The small common interval must be addressable in every slot,
            # even when slots have different sample lengths.
            shortest = min(len(payload)
                           for payload in self.archive.seal_samples)
            if offset + length > shortest:
                raise ValueError('invalid correction')

            if self.current is not None:
                raise ValueError('correction busy')

            if self.directory.exists():
                shutil.rmtree(self.directory)
            batches_dir = self.directory / _CORRECTION_BATCHES_DIR
            reviews_dir = self.directory / _CORRECTION_REVIEWS_DIR
            batches_dir.mkdir(parents=True, exist_ok=True)
            reviews_dir.mkdir(parents=True, exist_ok=True)
            self._fsync_directory(self.archive.dir)

            stamps = []
            used_stamps = []
            for _ in range(self.archive.slots):
                used = set()
                stamps.append(self._fresh_stamp(used))
                used_stamps.append(used)

            meta = {
                'version': _CORRECTION_VERSION,
                't': revision,
                'base': base,
                'offset': offset,
                'length': length,
                'slots': self.archive.slots,
                'stamps': stamps,
                'next_sequence': 1,
            }
            self._write_json_atomic(self.directory / _CORRECTION_META, meta)
            self.current = CorrectionCandidate(
                revision, base, offset, length, self.directory,
                [bytearray(payload) for payload in self.archive.seal_samples],
                stamps, used_stamps)
            return {'correction': revision}

    def _parse_body(self, body, samples, check_old):
        invalid = ValueError('invalid correction')
        if type(body) is not bytes or not 1 <= len(body) <= MAX_CORRECTION_BODY:
            raise invalid
        try:
            text = body.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise invalid from exc
        try:
            records = json.loads(text)
        except json.JSONDecodeError as exc:
            raise invalid from exc

        if type(records) is not list or not 1 <= len(records) <= MAX_CORRECTION_ITEMS:
            raise invalid

        parsed = []
        intervals = [[] for _ in samples]
        for record in records:
            if type(record) is not list or len(record) != 4:
                raise invalid
            slot, offset, old_hex, new_hex = record
            if type(slot) is not int or type(offset) is not int:
                raise invalid
            if not 1 <= slot <= len(samples) or offset < 0:
                raise invalid
            old_bytes = self._hex_bytes(old_hex)
            new_bytes = self._hex_bytes(new_hex)
            if len(old_bytes) != len(new_bytes):
                raise invalid

            start = offset
            end = start + len(old_bytes)
            sample = samples[slot - 1]
            if end > len(sample):
                raise invalid

            for previous_start, previous_end in intervals[slot - 1]:
                if start < previous_end and previous_start < end:
                    raise invalid
            intervals[slot - 1].append((start, end))

            if check_old and bytes(sample[start:end]) != old_bytes:
                raise ValueError('stale correction')
            parsed.append((slot - 1, start, old_bytes, new_bytes))
        return parsed

    @staticmethod
    def _check_old_bytes(candidate, parsed):
        for slot_index, start, old_bytes, _new_bytes in parsed:
            current = candidate.samples[slot_index]
            if bytes(current[start:start + len(old_bytes)]) != old_bytes:
                raise ValueError('stale correction')

    def _rotations_for(self, candidate, parsed):
        rotations = {}
        reference_end = candidate.offset + candidate.length
        for slot_index, start, old_bytes, new_bytes in parsed:
            if slot_index in rotations:
                continue
            for byte_offset, (old_byte, new_byte) in enumerate(
                    zip(old_bytes, new_bytes)):
                position = start + byte_offset
                if (candidate.offset <= position < reference_end
                        and old_byte != new_byte):
                    rotations[slot_index] = self._fresh_stamp(
                        candidate.used_stamps[slot_index])
                    break
        return rotations

    def submit_batch(self, batch_id, revision, body):
        with self.archive.lock:
            if (type(batch_id) is not int
                    or not 1 <= batch_id <= MAX_CORRECTION_ID
                    or type(revision) is not int
                    or not 1 <= revision <= MAX_CORRECTION_ID):
                raise ValueError('invalid correction')

            candidate = self.current
            if candidate is None or candidate.revision != revision:
                raise ValueError('no such correction')

            previous = candidate.batches.get(batch_id)
            if previous is not None:
                # Idempotent replay wins over all later validation and quota.
                if previous.body == body:
                    return {'corrected': batch_id}
                raise ValueError('correction conflict')

            # Structural/body validation is atomic; no candidate state is
            # touched until every record has been accepted.
            parsed = self._parse_body(body, candidate.samples, check_old=False)

            if len(candidate.batches) >= MAX_CORRECTION_BATCHES:
                raise ValueError('correction full')

            self._check_old_bytes(candidate, parsed)
            rotations = self._rotations_for(candidate, parsed)

            sequence = candidate.next_sequence
            record = {
                'version': _CORRECTION_VERSION,
                'seq': sequence,
                'b': batch_id,
                'body_b64': base64.b64encode(body).decode('ascii'),
                'rotations': {
                    str(slot_index + 1): stamp
                    for slot_index, stamp in rotations.items()
                },
            }
            batch_path = (
                candidate.directory / _CORRECTION_BATCHES_DIR
                / f'batch-{sequence:012d}.json')
            self._write_json_atomic(batch_path, record)

            # The batch record and its fsync are durable before memory and
            # confirmation change.
            for slot_index, start, _old, new_bytes in parsed:
                candidate.samples[slot_index][
                    start:start + len(new_bytes)] = new_bytes

            candidate.batches[batch_id] = CorrectionBatch(
                batch_id, body, rotations, sequence)
            candidate.next_sequence = sequence + 1
            for slot_index, stamp in rotations.items():
                candidate.stamps[slot_index] = stamp
                candidate.approved[slot_index] = False
                candidate.approval_stamps[slot_index] = None
                candidate.used_stamps[slot_index].add(stamp)

            return {'corrected': batch_id}

    def review(self, slot, revision):
        with self.archive.lock:
            if type(revision) is not int or not 1 <= revision <= MAX_CORRECTION_ID:
                raise ValueError('invalid correction')
            candidate = self.current
            if candidate is None or candidate.revision != revision:
                raise ValueError('no such correction')
            if type(slot) is not int or not 1 <= slot <= self.archive.slots:
                raise ValueError('invalid correction')

            slot_index = slot - 1
            header = {
                'revision': revision,
                'size': len(candidate.samples[slot_index]),
                'stamp': candidate.stamps[slot_index],
            }
            payload = bytes(candidate.samples[slot_index])
            return header, payload

    def approve(self, slot, revision, stamp):
        with self.archive.lock:
            if (type(slot) is not int
                    or not 1 <= slot <= self.archive.slots
                    or type(revision) is not int
                    or not 1 <= revision <= MAX_CORRECTION_ID
                    or type(stamp) is not str
                    or not 1 <= len(stamp) <= MAX_STAMP_LENGTH):
                raise ValueError('invalid correction')
            try:
                stamp.encode('ascii')
            except UnicodeEncodeError as exc:
                raise ValueError('invalid correction') from exc

            candidate = self.current
            if candidate is None or candidate.revision != revision:
                raise ValueError('no such correction')

            slot_index = slot - 1
            current_stamp = candidate.stamps[slot_index]
            if stamp != current_stamp:
                raise ValueError('stale review')

            if not candidate.approved[slot_index]:
                review_path = (
                    candidate.directory / _CORRECTION_REVIEWS_DIR
                    / f'slot-{slot:02d}.json')
                self._write_json_atomic(review_path, {
                    'version': _CORRECTION_VERSION,
                    'slot': slot,
                    'stamp': stamp,
                })
                candidate.approved[slot_index] = True
                candidate.approval_stamps[slot_index] = stamp

            return {'approved': slot}

    def publish(self, revision):
        with self.archive.lock:
            if type(revision) is not int or not 1 <= revision <= MAX_CORRECTION_ID:
                raise ValueError('invalid correction')

            if (self.archive.seal_revision == revision
                    and self.archive.seal_samples is None
                    and self.archive.media is not None):
                self.archive.media.ensure_cached_locked()

            # Publication is naturally retryable once the replacement seal is
            # the current formal archive revision.
            if (self.archive.seal_revision == revision
                    and self.archive.seal_samples is not None):
                if (self.current is not None
                        and self.current.revision == revision):
                    self._delete_root_locked()
                    self.current = None
                return {'sealed': revision}

            candidate = self.current
            if candidate is None or candidate.revision != revision:
                raise ValueError('no such correction')
            if not all(candidate.approved):
                raise ValueError('review incomplete')

            payloads = [bytes(sample) for sample in candidate.samples]
            # Archive._write_seal is private but assumes the caller already
            # holds Archive.lock, which this method does through the shared
            # lock object.
            self.archive._write_seal(revision, payloads)
            self._delete_root_locked()
            self.current = None
            return {'sealed': revision}


def _archive_limit(server):
    return server.archive.slots if server.archive is not None else 0


def _build_services(path, archive=None, archive_slots=None, seal_media=None,
                    cleanup_stale=True):
    """Construct the budget plus durable archive services for one worker."""
    budget = Budget(path)
    archive_obj = (Archive(archive, archive_slots, seal_media=seal_media,
                           cleanup_stale=cleanup_stale)
                   if archive is not None else None)
    corrections = (CorrectionStore(archive_obj, cleanup_stale=cleanup_stale)
                   if archive_obj is not None else None)
    if archive_obj is not None:
        archive_obj.correction_store = corrections
    deliveries = (DeliveryManager(archive_obj, budget,
                                   cleanup_stale=cleanup_stale)
                  if archive_obj is not None else None)
    return SimpleNamespace(budget=budget, archive=archive_obj,
                           corrections=corrections, deliveries=deliveries)


class Gateway(ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, path, port=0, hold=None, archive=None, archive_slots=None,
                 seal_media=None, listen_fd=None, services=None, rolling=None):
        if services is None:
            services = _build_services(
                path, archive, archive_slots, seal_media)
        self.budget = services.budget
        self.hold = hold
        self.archive = services.archive
        self.corrections = services.corrections
        self.deliveries = services.deliveries
        self.rolling = rolling
        self.sessions = set()
        self.sessions_lock = Lock()
        self.slots = BoundedSemaphore(16)
        if rolling is not None:
            rolling.server = self
        if listen_fd is not None:
            # Adopt a listening socket created by the rolling supervisor and
            # previously handed over from the retiring worker.  The socket is
            # already bound and listening, so skip bind(); calling listen()
            # again only refreshes the backlog.
            socketserver.BaseServer.__init__(
                self, ('127.0.0.1', port), Session)
            self.address_family = socket.AF_INET
            self.socket = socket.socket(fileno=listen_fd)
            self.server_address = self.socket.getsockname()
            self.socket.listen(self.request_queue_size)
        else:
            super().__init__(('127.0.0.1', port), Session)

    def register_session(self, session):
        with self.sessions_lock:
            self.sessions.add(session)

    def unregister_session(self, session):
        with self.sessions_lock:
            self.sessions.discard(session)

    def snapshot_sessions(self):
        with self.sessions_lock:
            return list(self.sessions)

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
        self._state_lock = Lock()
        self._pipeline_bytes = 0
        self._queued_body_bytes = 0
        self._active_wait = None
        self._write_closed = False
        self._pending_body = None
        self._resume_pending = None
        self.server.register_session(self)

    def send(self, value):
        self.wfile.write(json.dumps(value).encode() + b'\n')
        self.wfile.flush()

    def handle(self):
        worker = Thread(target=self._serve, daemon=True)
        worker.start()
        try:
            self._read_requests()
        finally:
            self.server.unregister_session(self)
            with self._guard:
                self._write_closed = True
                token = self._active_wait
            if token is not None:
                self.server.budget.cancel_wait(token)
            self._commands.put(_EOF)
            # A granted frame must finish being sent before the socket closes.
            worker.join(10)

    def _read_requests(self):
        if self._resume_pending is not None:
            pending = self._resume_pending
            self._resume_pending = None
            if not self._resume_pending_body(pending):
                return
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
                body = self._read_tracked_body('capture', request,
                                               request['size'], len(raw))
                if body is None:
                    # An incomplete sample body leaves the slot untouched.
                    return
                if not self._enqueue(('capture', (request, body), len(raw))):
                    return
            elif self._correction_header(request) is not None:
                body = self._read_correction_body(request['size'])
                if body is None:
                    # A truncated correction body closes the connection; no
                    # candidate batch can have been committed.
                    return
                if not self._enqueue(('correction', (request, body), len(raw))):
                    return
            elif not self._enqueue(('request', request, len(raw))):
                return

    def _resume_pending_body(self, pending):
        """Continue a capture/correction body transferred at a worker switch."""
        kind = pending['kind']
        request = pending['request']
        size = request['size']
        data = bytearray(base64.b64decode(pending['prefix_b64']))
        state = {'kind': kind, 'request': request, 'data': data}
        with self._state_lock:
            self._pending_body = state
        try:
            while len(data) < size:
                try:
                    chunk = self.rfile.read1(size - len(data))
                except OSError:
                    return False
                if not chunk:
                    return False
                with self._state_lock:
                    data.extend(chunk)
            body = bytes(data)
        finally:
            with self._state_lock:
                if self._pending_body is state:
                    self._pending_body = None
        line_len = pending.get('line_len') or (
            len(json.dumps(request).encode('utf-8')) + 1)
        return self._enqueue((kind, (request, body), line_len))

    def _read_tracked_body(self, kind, request, size, line_len):
        """Read exactly size body bytes incrementally, recording progress.

        ``read1`` returns chunks as they arrive instead of blocking until the
        whole declared length is available, so a worker switch can snapshot the
        prefix already received and transfer it with the connection.
        """
        state = {'kind': kind, 'request': request, 'data': bytearray(),
                 'line_len': line_len}
        with self._state_lock:
            self._pending_body = state
        try:
            while len(state['data']) < size:
                try:
                    chunk = self.rfile.read1(size - len(state['data']))
                except OSError:
                    return None
                if not chunk:
                    return None
                with self._state_lock:
                    state['data'].extend(chunk)
            return bytes(state['data'])
        finally:
            with self._state_lock:
                if self._pending_body is state:
                    self._pending_body = None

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

    def _correction_header(self, request):
        # Consume the framed correction body for any structurally exact
        # header with a non-negative integer size.  Semantic range checks are
        # performed after the complete body has been read.
        if (type(request) is dict
                and set(request) == {'correct', 'revision', 'size'}
                and type(request['size']) is int
                and request['size'] >= 0):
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

    def _read_discard_body(self, size):
        remaining = size
        while remaining:
            try:
                chunk = self.rfile.read(min(remaining, 65536))
            except OSError:
                return None
            if not chunk:
                return None
            remaining -= len(chunk)
        return b''

    def _read_correction_body(self, size):
        if size <= MAX_CORRECTION_BODY:
            return self._read_body(size)
        # A declared body above the protocol maximum is invalid.  Drain exactly
        # those bytes in bounded chunks so the connection remains aligned and
        # the handler can still return "invalid correction".
        return self._read_discard_body(size)

    def _enqueue(self, item):
        with self._guard:
            if self._write_closed:
                return False
            line_bytes = item[2]
            body_bytes = 0
            if item[0] in ('capture', 'correction'):
                body_bytes = len(item[1][1])
            if self._pipeline_bytes + line_bytes > MAX_PIPELINE:
                self._write_closed = True
                return False
            if self._queued_body_bytes + body_bytes > MAX_QUEUED_BODY_BYTES:
                self._write_closed = True
                return False
            self._pipeline_bytes += line_bytes
            self._queued_body_bytes += body_bytes
        self._commands.put(item)
        return True

    # -- rolling worker handoff ---------------------------------------------

    def handoff_snapshot(self, encode_item):
        """Capture everything needed to continue this session in another PID."""
        with self._guard:
            pipeline = self._pipeline_bytes
            queued_body = self._queued_body_bytes
            write_closed = self._write_closed
        with self._commands.mutex:
            queued = [encode_item(item)
                      for item in list(self._commands.queue)
                      if item is not _EOF]
        pending = None
        with self._state_lock:
            state = self._pending_body
            if state is not None:
                pending = {
                    'kind': state['kind'],
                    'request': state['request'],
                    'line_len': state.get('line_len'),
                    'prefix_b64': base64.b64encode(
                        bytes(state['data'])).decode('ascii'),
                }
        return {'pipeline': pipeline, 'queued_body': queued_body,
                'write_closed': write_closed, 'pending': pending,
                'items': queued}

    def apply_handoff_snapshot(self, snapshot, decode_item):
        with self._guard:
            self._pipeline_bytes = snapshot.get('pipeline', 0)
            self._queued_body_bytes = snapshot.get('queued_body', 0)
            self._write_closed = snapshot.get('write_closed', False)
        for encoded in snapshot.get('items', ()):
            self._commands.put(decode_item(encoded))
        pending = snapshot.get('pending')
        if pending:
            self._resume_pending = pending

    def _serve(self):
        rolling = getattr(self.server, 'rolling', None)
        gate = rolling.gate if rolling is not None else None
        while True:
            item = self._commands.get()
            if item is _EOF:
                return
            if gate is not None:
                admitted = gate.admit()
                if not admitted:
                    # A switch is handing this connection to the new worker.
                    # Return the unprocessed item to the queue; the adopted
                    # session replays every queued item in order.
                    with self._commands.mutex:
                        self._commands.queue.appendleft(item)
                    return
            try:
                kind, payload, size = item
                body_bytes = len(payload[1]) if kind in ('capture', 'correction') else 0
                with self._guard:
                    self._pipeline_bytes -= size
                    self._queued_body_bytes -= body_bytes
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
                    elif kind == 'correction':
                        self._handle_correction(*payload)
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
            finally:
                if gate is not None:
                    gate.leave()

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

    def _correction_store(self):
        self._require_archive()
        store = self.server.corrections
        if store is None:
            raise ValueError('archive not configured')
        return store

    def _handle_correction(self, request, body):
        store = self._correction_store()
        batch_id = request['correct']
        revision = request['revision']
        if (type(batch_id) is not int
                or not 1 <= batch_id <= MAX_CORRECTION_ID
                or type(revision) is not int
                or not 1 <= revision <= MAX_CORRECTION_ID):
            raise ValueError('invalid correction')
        self.send(store.submit_batch(batch_id, revision, body))

    def _review_correction(self, request):
        store = self._correction_store()
        header, payload = store.review(
            request['review_sample'], request['revision'])
        self.send(header)
        self.wfile.write(payload)
        self.wfile.flush()

    def _approve_correction(self, request):
        store = self._correction_store()
        self.send(store.approve(
            request['approve'], request['revision'], request['stamp']))

    def _publish_correction(self, request):
        store = self._correction_store()
        self.send(store.publish(request['publish_correction']))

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
        elif (type(request) is dict and request == {'worker_status': True}
                and type(request['worker_status']) is bool
                and self.server.rolling is not None):
            self.send(self.server.rolling.status())
        elif (type(request) is dict and request == {'prepare_worker': True}
                and type(request['prepare_worker']) is bool
                and self.server.rolling is not None):
            self.send(self.server.rolling.prepare())
        elif (type(request) is dict
                and set(request) == {'activate_worker'}
                and type(request['activate_worker']) is int
                and self.server.rolling is not None):
            result = self.server.rolling.activate(request['activate_worker'])
            self.send(result)
            # The new worker has already adopted every connection and is
            # serving; the success reply is in the kernel send buffer, so the
            # retiring process can exit immediately to meet the switch bound.
            os._exit(0)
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
        elif (type(request) is dict
                and set(request) == {
                    'begin_correction', 'base', 'offset', 'length'}):
            store = self._correction_store()
            self.send(store.begin(
                request['begin_correction'], request['base'],
                request['offset'], request['length']))
        elif (type(request) is dict
                and set(request) == {'review_sample', 'revision'}):
            self._review_correction(request)
        elif (type(request) is dict
                and set(request) == {'approve', 'revision', 'stamp'}):
            self._approve_correction(request)
        elif (type(request) is dict
                and set(request) == {'publish_correction'}):
            self._publish_correction(request)
        elif (type(request) is dict
                and any(key in request for key in (
                    'begin_correction', 'review_sample', 'approve',
                    'publish_correction', 'correct'))):
            # Malformed correction envelopes or unknown correction shapes.
            raise ValueError('invalid correction')
        elif (type(request) is dict and 'drop_seal' in request
                and set(request) == {'drop_seal'}
                and type(request['drop_seal']) is int
                and request['drop_seal'] >= 1):
            self.send(self._require_archive().drop_seal(request['drop_seal']))
        elif (type(request) is dict
                and set(request) == {'prepare_media', 'replace'}):
            self._prepare_media(request)
        elif (type(request) is dict
                and set(request) == {'retire_media', 'replacement'}):
            self._retire_media(request)
        else:
            raise ValueError('frame size must be 1–32768 or a status/reload request')

    def _prepare_media(self, request):
        archive = self._require_archive()
        spare = request['prepare_media']
        replaced = request['replace']
        if type(spare) is not str or type(replaced) is not str:
            raise ValueError('invalid media')
        if archive.media is None:
            raise ValueError('invalid media')
        with archive.lock:
            self.send(archive.media.prepare_locked(replaced=replaced,
                                                   spare=spare))

    def _retire_media(self, request):
        archive = self._require_archive()
        retired = request['retire_media']
        replacement = request['replacement']
        if type(retired) is not str or type(replacement) is not str:
            raise ValueError('invalid media')
        if archive.media is None:
            raise ValueError('invalid media')
        with archive.lock:
            self.send(archive.media.retire_locked(
                retired=retired, replacement=replacement))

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


# ---------------------------------------------------------------------------
# Rolling worker replacement
#
# With --rolling-workers the launched process is a small supervisor that owns
# the public listening socket and spawns real worker processes.  The active
# worker runs the unchanged Gateway/Session protocol.  A prepared candidate is
# a second worker that has opened the same archive but serves no connection.
# At activation the retiring worker passes the listening socket and every
# established client socket (plus per-connection protocol state for a capture
# stuck mid-body) to the candidate over an SCM_RIGHTS handoff channel; the
# candidate reloads durable state from disk at the switch point, adopts the
# connections, and the old worker exits.  Client TCP connections therefore stay
# on the same port and survive the process replacement.
# ---------------------------------------------------------------------------

def _handoff_recvn(sock, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError('rolling handoff channel closed')
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def handoff_send(sock, meta, fds=()):
    body = json.dumps(meta, separators=(',', ':')).encode('utf-8')
    frame = struct.pack('>I', len(body)) + body
    if fds:
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                       b''.join(struct.pack('i', int(fd)) for fd in fds))]
        sock.sendmsg([frame], ancillary)
    else:
        sock.sendall(frame)


def handoff_recv(sock):
    """Receive one framed JSON message and any passed file descriptors."""
    msg, ancillary, _flags, _addr = sock.recvmsg(
        4, socket.CMSG_SPACE(16 * struct.calcsize('i')))
    fds = []
    for level, typ, data in ancillary:
        if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            count = len(data) // struct.calcsize('i')
            fds.extend(struct.unpack('i' * count, data))
    if len(msg) < 4:
        msg += _handoff_recvn(sock, 4 - len(msg))
    (length,) = struct.unpack('>I', msg)
    raw = _handoff_recvn(sock, length)
    return json.loads(raw.decode('utf-8')), fds


def encode_queue_item(item):
    kind, payload, line_bytes = item
    if kind == 'request':
        return {'k': 'request', 'line': line_bytes, 'request': payload}
    if kind == 'error':
        return {'k': 'error', 'line': line_bytes, 'error': payload}
    request, body = payload
    return {'k': kind, 'line': line_bytes, 'request': request,
            'body_b64': base64.b64encode(bytes(body)).decode('ascii')}


def decode_queue_item(encoded):
    kind = encoded['k']
    line_bytes = encoded.get('line', 0)
    if kind == 'request':
        return ('request', encoded['request'], line_bytes)
    if kind == 'error':
        return ('error', encoded['error'], line_bytes)
    body = base64.b64decode(encoded['body_b64'])
    return (kind, (encoded['request'], body), line_bytes)


class RollingGate:
    """Admission barrier making a switch one ordered point in request flow."""

    def __init__(self):
        self._lock = Lock()
        self._cond = Condition(self._lock)
        self.closing = False
        self.inflight = 0

    def admit(self):
        with self._lock:
            if self.closing:
                return False
            self.inflight += 1
            return True

    def leave(self):
        with self._cond:
            self.inflight -= 1
            self._cond.notify_all()

    def begin_close(self):
        # The switcher itself counts as one in-flight dispatch, so drain until
        # only it remains.  The bound keeps the advertised two-second exit
        # budget even if some unrelated request is slow.
        with self._cond:
            self.closing = True
            deadline = time.monotonic() + 2.0
            while self.inflight > 1 and time.monotonic() < deadline:
                self._cond.wait(timeout=0.1)

    def abort_close(self):
        with self._cond:
            self.closing = False
            self._cond.notify_all()


class ControlLink:
    """Newline-JSON control connection from a worker to the supervisor."""

    def __init__(self, path, on_notification=None):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(str(path))
        self._write_lock = Lock()
        self._waiters = {}
        self._waiters_lock = Lock()
        self._next_id = 0
        self.on_notification = on_notification
        Thread(target=self._reader, daemon=True).start()

    def send_raw(self, message):
        data = (json.dumps(message, separators=(',', ':')) + '\n').encode(
            'utf-8')
        with self._write_lock:
            self.sock.sendall(data)

    def call(self, message, timeout=20.0):
        with self._waiters_lock:
            self._next_id += 1
            mid = self._next_id
            event = Event()
            box = {}
            self._waiters[mid] = (event, box)
        outgoing = dict(message)
        outgoing['id'] = mid
        self.send_raw(outgoing)
        if not event.wait(timeout):
            with self._waiters_lock:
                self._waiters.pop(mid, None)
            raise TimeoutError('rolling control response timeout')
        return box['message']

    def _reader(self):
        stream = self.sock.makefile('rb')
        try:
            for raw in stream:
                try:
                    message = json.loads(raw)
                except ValueError:
                    continue
                mid = message.get('id')
                waiter = None
                if type(mid) is int:
                    with self._waiters_lock:
                        waiter = self._waiters.pop(mid, None)
                if waiter is not None:
                    event, box = waiter
                    box['message'] = message
                    event.set()
                elif self.on_notification is not None:
                    try:
                        self.on_notification(message)
                    except Exception:
                        _roll_debug('control notification raised',
                                    traceback.format_exc())
        except OSError:
            _roll_debug('control reader OSError', traceback.format_exc())


class WorkerCoordinator:
    """Rolling control protocol as seen by the active worker's sessions."""

    def __init__(self, control, pid):
        self.control = control
        self.pid = pid
        self.gate = RollingGate()
        self._lock = Lock()
        self.candidate_pid = None
        self.server = None

    def status(self):
        return {'active': self.pid, 'candidate': self.candidate_pid}

    def _candidate_alive_ready(self, pid):
        try:
            reply = self.control.call(
                {'t': 'candidate_check', 'pid': pid}, timeout=5)
        except (OSError, TimeoutError, ValueError):
            return False
        return bool(reply.get('alive')) and bool(reply.get('ready'))

    def prepare(self):
        with self._lock:
            if self.candidate_pid is not None:
                if self._candidate_alive_ready(self.candidate_pid):
                    raise ValueError('candidate busy')
                # The previous candidate exited and can be replaced.
                self.candidate_pid = None
            try:
                reply = self.control.call({'t': 'prepare'}, timeout=30)
            except (OSError, TimeoutError):
                raise ValueError('candidate unavailable')
            if not reply.get('ok'):
                raise ValueError('candidate unavailable')
            q = reply.get('pid')
            if type(q) is not int or not self._candidate_alive_ready(q):
                raise ValueError('candidate unavailable')
            self.candidate_pid = q
            return {'prepared': q}

    def activate(self, q):
        with self._lock:
            if type(q) is not int or q <= 0 or q != self.candidate_pid:
                raise ValueError('candidate unavailable')
            if not self._candidate_alive_ready(q):
                self.candidate_pid = None
                raise ValueError('candidate unavailable')
            server = self.server
            self.gate.begin_close()
            try:
                self._handoff(server, q)
            except BaseException:
                # The candidate could not take over; the old worker stays in
                # service and the caller receives candidate unavailable.
                self.gate.abort_close()
                raise ValueError('candidate unavailable')
            self.candidate_pid = None
            return {'active': q}

    def _handoff(self, server, qpid):
        runtime_dir = getattr(self.control, 'runtime_dir', None)
        if runtime_dir is None:
            raise RuntimeError('rolling runtime directory unknown')
        path = Path(runtime_dir) / (
            f'handoff-{self.pid}-{secrets.token_hex(6)}.sock')
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(str(path))
            listener.listen(1)
            listener.settimeout(10)
            relayed = self.control.call(
                {'t': 'relay_takeover', 'candidate_pid': qpid,
                 'handoff_path': str(path)}, timeout=5)
            if not relayed.get('ok'):
                raise RuntimeError('supervisor refused takeover relay')
            hc, _peer = listener.accept()
            hc.settimeout(10)
            try:
                sessions = server.snapshot_sessions()
                for index, session in enumerate(sessions):
                    snapshot = session.handoff_snapshot(encode_queue_item)
                    handoff_send(
                        hc, {'h': 'session', 'id': index, **snapshot},
                        fds=[session.connection.fileno()])
                # The listening socket goes last: the candidate rebuilds its
                # durable services from disk only after the old worker has
                # quiesced, so every confirmed change is visible.
                handoff_send(hc, {'h': 'listen'},
                             fds=[server.socket.fileno()])
                handoff_send(hc, {'h': 'done'})
                ack, _fds = handoff_recv(hc)
                if ack.get('h') != 'attached':
                    raise RuntimeError('candidate did not attach')
            finally:
                hc.close()
        finally:
            listener.close()
            try:
                path.unlink()
            except OSError:
                pass


class ParentWatchdog:
    """Exit a worker once its supervisor parent is gone.

    The launcher is the process the operator's test harness kills with
    SIGKILL at teardown; a killed supervisor cannot run cleanup, so each worker
    watches its parent PID in userspace and exits as soon as it is reparented.
    A rolling switch replaces only the active sibling worker while the
    supervisor stays alive, so the promoted candidate's watchdog is unaffected.
    """

    def __init__(self, interval=0.2):
        self.parent_pid = os.getppid()
        self.interval = interval
        self._stop = Event()
        Thread(target=self._run, daemon=True).start()

    def stop(self):
        self._stop.set()

    def _run(self):
        while not self._stop.wait(self.interval):
            if os.getppid() != self.parent_pid:
                _roll_debug('parent supervisor gone; worker exiting',
                           os.getpid(), 'original parent', self.parent_pid)
                os._exit(0)


def _roll_debug(*args):
    path = os.environ.get('ROLLING_DEBUG_LOG')
    if not path:
        return
    try:
        with open(path, 'a', encoding='utf-8') as fh:
            fh.write(f'{time.monotonic():.3f} pid={os.getpid()} '
                     f'ppid={os.getppid()} '
                     + ' '.join(str(a) for a in args) + '\n')
    except OSError:
        pass


class WorkerRuntime:
    """Process-wide rolling state for an active or candidate worker."""

    def __init__(self, control_path, profile, archive, slots, seal_media):
        self.control_path = Path(control_path)
        self.runtime_dir = self.control_path.parent
        self.profile = Path(profile)
        self.archive = Path(archive) if archive is not None else None
        self.slots = slots
        self.seal_media = seal_media
        self.takeover_handler = None
        self.control = ControlLink(
            control_path, on_notification=self._on_control)
        self.control.runtime_dir = str(self.runtime_dir)

    def _on_control(self, message):
        if message.get('t') == 'takeover' and self.takeover_handler is not None:
            self.takeover_handler(message)


def candidate_takeover(runtime, message):
    """Candidate side of a switch: adopt fds, reload state, serve."""
    _roll_debug('takeover start', message)
    path = message['handoff_path']
    hc = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connected = False
    for _ in range(100):
        try:
            hc.connect(path)
            connected = True
            break
        except OSError:
            time.sleep(0.05)
    if not connected:
        _roll_debug('takeover cannot connect handoff')
        return
    hc.settimeout(15)
    snapshots = []
    listen_fd = None
    try:
        while True:
            meta, fds = handoff_recv(hc)
            kind = meta.get('h')
            _roll_debug('takeover frame', kind, 'fds', fds,
                        'sessions_so_far', len(snapshots))
            if kind == 'session':
                snapshots.append((fds[0], meta))
            elif kind == 'listen':
                listen_fd = fds[0]
            elif kind == 'done':
                break
        if listen_fd is None:
            raise RuntimeError('handoff carried no listen socket')
        _roll_debug('takeover building fresh services')
        services = _build_services(
            runtime.profile, runtime.archive, runtime.slots,
            runtime.seal_media, cleanup_stale=True)
        coordinator = WorkerCoordinator(runtime.control, os.getpid())
        server = Gateway(runtime.profile, listen_fd=listen_fd,
                        services=services, rolling=coordinator)
        _roll_debug('takeover gateway adopted; sessions', len(snapshots))
        for client_fd, snapshot in snapshots:
            conn = socket.socket(fileno=client_fd)
            handler = Session.__new__(Session)
            handler.request = conn
            handler.client_address = conn.getpeername()
            handler.server = server
            handler.setup()
            handler.apply_handoff_snapshot(snapshot, decode_queue_item)
            Thread(target=handler.handle, daemon=True).start()
        handoff_send(hc, {'h': 'attached'})
        _roll_debug('takeover attached sent')
    finally:
        hc.close()
    runtime.control.send_raw({'t': 'became_active', 'pid': os.getpid()})
    Thread(target=server.serve_forever,
           kwargs={'poll_interval': 0.05}, daemon=True).start()
    _roll_debug('takeover complete; serve thread started')


def run_rolling_worker(args):
    watchdog = ParentWatchdog()
    if os.environ.get('ROLLING_DEBUG_LOG'):
        try:
            import faulthandler
            _dbg_fh = open(os.environ['ROLLING_DEBUG_LOG'], 'a',
                           encoding='utf-8')
            faulthandler.enable(file=_dbg_fh)
        except Exception:
            pass
    _roll_debug('worker entry', args.rolling_worker_mode,
                'listen_fd', args.rolling_listen_fd,
                'parent', watchdog.parent_pid)
    runtime = WorkerRuntime(
        args.rolling_control_sock, args.profile, args.archive,
        args.archive_slots, args.seal_media)
    if args.rolling_worker_mode == 'active':
        coordinator = WorkerCoordinator(runtime.control, os.getpid())
        server = Gateway(
            args.profile, archive=args.archive,
            archive_slots=args.archive_slots,
            seal_media=args.seal_media,
            listen_fd=args.rolling_listen_fd, rolling=coordinator)
        runtime.control.send_raw(
            {'t': 'hello', 'role': 'active', 'pid': os.getpid()})
        server.serve_forever(poll_interval=0.05)
    elif args.rolling_worker_mode == 'candidate':
        # Open and recover the archive exactly as an active worker would, so
        # readiness means the candidate can actually take over.  The standby
        # core never serves requests and its maintenance cleanup is skipped.
        _build_services(args.profile, args.archive, args.archive_slots,
                       args.seal_media, cleanup_stale=False)
        runtime.control.send_raw({'t': 'candidate_hello',
                                  'pid': os.getpid()})
        runtime.control.send_raw({'t': 'candidate_ready',
                                  'pid': os.getpid()})
        runtime.takeover_handler = lambda message: candidate_takeover(
            runtime, message)
        Event().wait()
    else:
        raise SystemExit('unknown rolling worker mode')


class RollingSupervisor:
    """Long-lived launcher: public port owner and worker process supervisor."""

    def __init__(self, args):
        self.args = args
        self.runtime_dir = Path(tempfile.mkdtemp(prefix='rolling-gate-'))
        self.control_path = self.runtime_dir / 'control.sock'
        self.stop_event = Event()
        self._lock = Lock()
        self.active_proc = None
        self.active_conn = None
        self.candidates = {}
        self._control_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._control_server.bind(str(self.control_path))
        self._control_server.listen(16)
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listen_sock.bind(('127.0.0.1', args.port))
        self.listen_sock.listen(128)
        self.port = self.listen_sock.getsockname()[1]
        self._base_argv = self._worker_argv_base()

    def _worker_argv_base(self):
        argv = [sys.executable, '-B', str(Path(__file__).resolve()),
                str(self.args.profile)]
        if self.args.archive is not None:
            argv += ['--archive', str(self.args.archive)]
        if self.args.archive_slots is not None:
            argv += ['--archive-slots', str(self.args.archive_slots)]
        for media in self.args.seal_media or []:
            argv += ['--seal-media', str(media)]
        argv += ['--rolling-control-sock', str(self.control_path)]
        return argv

    def spawn_worker(self, mode, listen_fd=None):
        argv = list(self._base_argv) + ['--rolling-worker-mode', mode]
        pass_fds = ()
        if listen_fd is not None:
            argv += ['--rolling-listen-fd', str(listen_fd)]
            pass_fds = (listen_fd,)
        proc = subprocess.Popen(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            pass_fds=pass_fds)
        Thread(target=self._drain_stderr, args=(proc,), daemon=True).start()
        Thread(target=self._reap_worker, args=(proc,), daemon=True).start()
        return proc

    @staticmethod
    def _drain_stderr(proc):
        try:
            for raw in proc.stderr:
                try:
                    sys.stderr.buffer.write(raw)
                    sys.stderr.buffer.flush()
                except OSError:
                    pass
        except Exception:
            pass

    def _reap_worker(self, proc):
        rc = proc.wait()
        _roll_debug('supervisor reaped worker pid', proc.pid, 'rc', rc)
        with self._lock:
            for candidate in self.candidates.values():
                if candidate['proc'] is proc:
                    candidate['ready'] = False
                    candidate['ready_event'].set()

    def serve(self):
        print(self.port, flush=True)
        Thread(target=self._accept_controls, daemon=True).start()
        self.active_proc = self.spawn_worker(
            'active', self.listen_sock.fileno())
        signal.signal(signal.SIGTERM, self._on_signal)
        signal.signal(signal.SIGINT, self._on_signal)
        while not self.stop_event.wait(0.5):
            pass
        self._shutdown()

    def _on_signal(self, _signum, _frame):
        self.stop_event.set()

    def _all_worker_procs(self):
        with self._lock:
            procs = [self.active_proc]
            procs.extend(candidate['proc']
                         for candidate in self.candidates.values())
        return [proc for proc in procs if proc is not None]

    def _shutdown(self):
        for proc in self._all_worker_procs():
            try:
                proc.kill()
            except OSError:
                pass
        for proc in self._all_worker_procs():
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
        shutil.rmtree(self.runtime_dir, ignore_errors=True)

    def _accept_controls(self):
        while not self.stop_event.is_set():
            try:
                conn, _address = self._control_server.accept()
            except OSError:
                return
            Thread(target=self._control_reader, args=(conn,),
                   daemon=True).start()

    def _control_reader(self, conn):
        stream = conn.makefile('rb')
        try:
            for raw in stream:
                try:
                    message = json.loads(raw)
                except ValueError:
                    continue
                self._handle_control(conn, message)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _send_control(conn, message):
        conn.sendall(
            (json.dumps(message, separators=(',', ':')) + '\n').encode('utf-8'))

    def _handle_control(self, conn, message):
        kind = message.get('t')
        if kind == 'hello' and message.get('role') == 'active':
            with self._lock:
                self.active_conn = conn
            return
        if kind in ('candidate_hello', 'candidate_ready'):
            pid = message.get('pid')
            with self._lock:
                candidate = self.candidates.get(pid)
                if candidate is None:
                    candidate = {'proc': None, 'conn': conn, 'ready': False,
                                 'ready_event': Event()}
                    self.candidates[pid] = candidate
                candidate['conn'] = conn
                if kind == 'candidate_ready':
                    candidate['ready'] = True
                    candidate['ready_event'].set()
            return
        if kind == 'became_active':
            with self._lock:
                self.active_conn = conn
                self.active_pid = message.get('pid')
            return
        mid = message.get('id')
        if kind == 'prepare':
            self._handle_prepare(conn, mid)
        elif kind == 'candidate_check':
            self._handle_candidate_check(conn, message, mid)
        elif kind == 'relay_takeover':
            self._handle_relay_takeover(conn, message, mid)

    def _handle_prepare(self, conn, mid):
        proc = self.spawn_worker('candidate')
        candidate = {'proc': proc, 'conn': None, 'ready': False,
                     'ready_event': Event()}
        with self._lock:
            self.candidates[proc.pid] = candidate
        if not candidate['ready_event'].wait(30):
            try:
                proc.kill()
            except OSError:
                pass
            self._send_control(conn, {'id': mid, 'ok': False})
            return
        if proc.poll() is not None or not candidate['ready']:
            self._send_control(conn, {'id': mid, 'ok': False})
            return
        self._send_control(conn, {'id': mid, 'ok': True, 'pid': proc.pid})

    def _handle_candidate_check(self, conn, message, mid):
        pid = message.get('pid')
        with self._lock:
            candidate = self.candidates.get(pid)
            proc = candidate['proc'] if candidate else None
            ready = bool(candidate and candidate['ready'])
        alive = proc is not None and proc.poll() is None
        self._send_control(conn, {
            'id': mid, 'alive': alive, 'ready': ready and alive})

    def _handle_relay_takeover(self, conn, message, mid):
        pid = message.get('candidate_pid')
        with self._lock:
            candidate = self.candidates.get(pid)
            candidate_conn = candidate['conn'] if candidate else None
        if candidate_conn is None:
            self._send_control(conn, {'id': mid, 'ok': False})
            return
        try:
            self._send_control(candidate_conn, {
                't': 'takeover',
                'handoff_path': message.get('handoff_path')})
        except OSError:
            self._send_control(conn, {'id': mid, 'ok': False})
            return
        self._send_control(conn, {'id': mid, 'ok': True})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', type=Path)
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--archive-slots', type=int)
    parser.add_argument('--seal-media', type=Path, action='append',
                        default=None, metavar='DIR',
                        help='redundant seal medium directory; pass four times '
                             '(a/b/c/d), the fourth is the spare')
    parser.add_argument('--rolling-workers', action='store_true',
                        help='enable online replacement of the active archive '
                             'worker while keeping client connections')
    parser.add_argument('--rolling-worker-mode',
                        choices=('active', 'candidate'), default=None,
                        help=argparse.SUPPRESS)
    parser.add_argument('--rolling-control-sock', type=Path, default=None,
                        help=argparse.SUPPRESS)
    parser.add_argument('--rolling-listen-fd', type=int, default=None,
                        help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.archive is None and args.archive_slots is not None:
        parser.error('--archive-slots requires --archive')
    if args.seal_media is not None and args.archive is None:
        parser.error('--seal-media requires --archive')
    if args.seal_media is not None and len(args.seal_media) != _MEDIA_COUNT:
        parser.error('exactly four --seal-media directories are required')
    seal_media = ([str(path) for path in args.seal_media]
                  if args.seal_media is not None else None)
    if seal_media is not None and len(set(seal_media)) != _MEDIA_COUNT:
        parser.error('--seal-media directories must be distinct')
    if args.archive_slots is not None and not 1 <= args.archive_slots <= MAX_SLOTS:
        parser.error('--archive-slots must be 1–64')
    if args.rolling_workers and args.archive is None:
        parser.error('--rolling-workers requires --archive')
    if args.rolling_worker_mode is not None:
        if args.rolling_control_sock is None:
            parser.error('rolling worker mode requires --rolling-control-sock')
        # The supervisor passes seal media as path strings on the command
        # line; argparse gives Path objects here, so normalize for Archive.
        args.seal_media = seal_media
        run_rolling_worker(args)
        return
    if args.rolling_workers:
        RollingSupervisor(args).serve()
        return
    with Gateway(args.profile, args.port,
                 archive=args.archive, archive_slots=args.archive_slots,
                 seal_media=seal_media) as server:
        print(server.server_address[1], flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()

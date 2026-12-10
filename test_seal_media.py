"""Redundant seal media: 2-of-3 sharding, spare preparation and retirement."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Thread
import unittest

from frame_gate import Gateway, Archive
from scenario import install

HERE = Path(__file__).resolve().parent
KIB = 1024
SLOTS = 64
SIZE = 32768
HOME_CAP = 2176 * KIB
MEDIA_CAP = 1536 * KIB


def payload(rev, slot, size=SIZE):
    seed = (rev * 131 + slot * 17) % 251
    return bytes((index + seed) % 251 for index in range(size))


def expected_rev2(slot):
    base = payload(1, slot)
    if slot == 1:
        return b'\xfe\xed' + base[2:]
    return base


class MediaClient:
    def __init__(self, port, timeout=120):
        self.conn = socket.create_connection(('127.0.0.1', port), timeout)
        self.conn.settimeout(timeout)
        self._buffer = bytearray()

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def read_json(self):
        while True:
            newline = self._buffer.find(b'\n')
            if newline >= 0:
                line = bytes(self._buffer[:newline])
                del self._buffer[:newline + 1]
                return json.loads(line)
            chunk = self.conn.recv(8192)
            if not chunk:
                raise ConnectionError('connection closed')
            self._buffer += chunk

    def read_exact(self, count):
        while len(self._buffer) < count:
            chunk = self.conn.recv(min(65536, count - len(self._buffer)))
            if not chunk:
                raise ConnectionError('payload truncated')
            self._buffer += chunk
        data = bytes(self._buffer[:count])
        del self._buffer[:count]
        return data

    def call(self, request):
        self.conn.sendall(json.dumps(request).encode() + b'\n')
        return self.read_json()

    def capture(self, slot, rev, body):
        self.conn.sendall(json.dumps(
            {'capture': slot, 'revision': rev, 'size': len(body)}
        ).encode() + b'\n' + body)
        return self.read_json()

    def capture_all(self, rev):
        for slot in range(1, SLOTS + 1):
            self.capture(slot, rev, payload(rev, slot))

    def sample(self, slot, rev):
        header = self.call({'sample': slot, 'revision': rev})
        if 'size' not in header:
            return header, None
        return header, self.read_exact(header['size'])

    def review_approve_all(self, rev):
        for slot in range(1, SLOTS + 1):
            header = self.call({'review_sample': slot, 'revision': rev})
            self.read_exact(header['size'])
            self.call({'approve': slot, 'revision': rev,
                       'stamp': header['stamp']})


def start_gateway(profile, home, media, slots=SLOTS):
    server = Gateway(profile, archive=home, archive_slots=slots,
                     seal_media=[str(path) for path in media])
    thread = Thread(target=server.serve_forever,
                    kwargs={'poll_interval': 0.01}, daemon=True)
    thread.start()
    return server, server.server_address[1], thread


def stop_gateway(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(3)


def take_offline(path):
    shutil.move(str(path), str(path) + '.off')


def bring_online(path):
    shutil.move(str(path) + '.off', str(path))


def directory_bytes(path):
    return sum(item.stat().st_size for item in Path(path).rglob('*')
               if item.is_file())


class ShardCodingTests(unittest.TestCase):
    def test_any_two_of_three_shards_reconstruct(self):
        from frame_gate import SealMedia
        blob = os.urandom(2097425)
        first, second, parity, half = SealMedia.split_blob(blob)
        xor = SealMedia._xor
        self.assertEqual((first + second)[:len(blob)], blob)
        self.assertEqual((first + xor(first, parity))[:len(blob)], blob)
        self.assertEqual((xor(second, parity) + second)[:len(blob)], blob)

    def test_odd_length_blob_is_padded_and_recovered(self):
        from frame_gate import SealMedia
        blob = os.urandom(70001)
        first, second, parity, half = SealMedia.split_blob(blob)
        self.assertEqual(len(first), len(second))
        rebuilt = (first + SealMedia._xor(first, parity))[:len(blob)]
        self.assertEqual(rebuilt, blob)


class SealMediaProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.profile = root / 'profile.json'
        install(self.profile, 1, 262144)
        self.home = root / 'archive'
        self.media = [root / f'media-{name}' for name in 'abcd']

    def start(self, slots=SLOTS):
        self.server, self.port, self.thread = start_gateway(
            self.profile, self.home, self.media, slots)
        self.addCleanup(stop_gateway, self.server, self.thread)
        return self.port

    def seal_revision_one(self, cap, analyst):
        cap.capture_all(1)
        self.assertEqual(analyst.call({'seal': 1}), {'sealed': 1})

    def test_seal_reads_with_any_single_active_medium_offline(self):
        port = self.start(slots=4)
        with MediaClient(port) as cap, MediaClient(port) as analyst:
            for slot in range(1, 5):
                self.assertEqual(
                    cap.capture(slot, 1, payload(1, slot, 256)),
                    {'stored': slot, 'revision': 1})
            self.assertEqual(analyst.call({'seal': 1}), {'sealed': 1})
            for index in range(3):
                take_offline(self.media[index])
                header, body = analyst.sample(1, 1)
                self.assertEqual(header, {'size': 256, 'revision': 1})
                self.assertEqual(body, payload(1, 1, 256))
                bring_online(self.media[index])

    def test_prepare_retire_and_retry_semantics(self):
        port = self.start(slots=4)
        with MediaClient(port) as cap, MediaClient(port) as analyst:
            for slot in range(1, 5):
                self.assertEqual(
                    cap.capture(slot, 1, payload(1, slot, 256)),
                    {'stored': slot, 'revision': 1})
            analyst.call({'seal': 1})
            # Name validation: prepare needs a spare and an active medium.
            self.assertEqual(
                analyst.call({'prepare_media': 'a', 'replace': 'b'}),
                {'error': 'invalid media'})
            self.assertEqual(
                analyst.call({'prepare_media': 'd', 'replace': 'd'}),
                {'error': 'invalid media'})
            self.assertEqual(
                analyst.call({'prepare_media': 'd', 'replace': 'a'}),
                {'prepared': 'd', 'revision': 1})
            # Identical preparation is retryable.
            self.assertEqual(
                analyst.call({'prepare_media': 'd', 'replace': 'a'}),
                {'prepared': 'd', 'revision': 1})
            # Retirement name roles are checked.
            self.assertEqual(
                analyst.call({'retire_media': 'd', 'replacement': 'a'}),
                {'error': 'invalid media'})
            reply = analyst.call({'retire_media': 'a', 'replacement': 'd'})
            self.assertEqual(reply,
                             {'retired': 'a', 'active': ['b', 'c', 'd']})
            # The completed switch is replayable verbatim.
            self.assertEqual(
                analyst.call({'retire_media': 'a', 'replacement': 'd'}),
                {'retired': 'a', 'active': ['b', 'c', 'd']})
            # a is now the spare; swapping it back the same way is invalid.
            self.assertEqual(
                analyst.call({'retire_media': 'b', 'replacement': 'a'}),
                {'error': 'replacement stale'})

    def test_prepare_without_seal_and_media_errors(self):
        port = self.start(slots=2)
        with MediaClient(port) as client:
            self.assertEqual(
                client.call({'prepare_media': 'd', 'replace': 'a'}),
                {'error': 'no such seal'})
            self.assertEqual(
                client.call({'retire_media': 'a', 'replacement': 'd'}),
                {'error': 'no such seal'})

    def test_seal_refused_when_active_medium_offline(self):
        port = self.start(slots=2)
        with MediaClient(port) as cap, MediaClient(port) as analyst:
            for slot in range(1, 3):
                cap.capture(slot, 1, payload(1, slot, 64))
            analyst.call({'seal': 1})
            take_offline(self.media[1])
            for slot in range(1, 3):
                cap.capture(slot, 2, payload(2, slot, 64))
            self.assertEqual(analyst.call({'seal': 2}),
                             {'error': 'media degraded'})
            # The original seal and its bytes are untouched.
            header, body = analyst.sample(1, 1)
            self.assertEqual(header['revision'], 1)
            self.assertEqual(body, payload(1, 1, 64))
            bring_online(self.media[1])

    def test_capture_continues_with_one_disk_offline(self):
        port = self.start(slots=2)
        with MediaClient(port) as cap, MediaClient(port) as analyst:
            for slot in range(1, 3):
                cap.capture(slot, 1, payload(1, slot, 64))
            analyst.call({'seal': 1})
            take_offline(self.media[0])
            self.assertEqual(cap.capture(1, 3, b'fresh-bytes'),
                             {'stored': 1, 'revision': 3})
            bring_online(self.media[0])

    def test_drop_bumps_generation_and_stale_shards_do_not_resurrect(self):
        port = self.start(slots=2)
        with MediaClient(port) as cap, MediaClient(port) as analyst:
            for slot in range(1, 3):
                cap.capture(slot, 1, payload(1, slot, 64))
            analyst.call({'seal': 1})
            # Keep a snapshot of an old-generation shard, then drop.
            take_offline(self.media[2])
            self.assertEqual(analyst.call({'drop_seal': 1}),
                             {'dropped': 1})
            bring_online(self.media[2])
            self.assertEqual(analyst.sample(1, 1)[0],
                             {'error': 'no such seal'})
            # A fresh seal after reattach must not read the stale shard.
            for slot in range(1, 3):
                cap.capture(slot, 2, payload(2, slot, 64))
            self.assertEqual(analyst.call({'seal': 2}), {'sealed': 2})
            header, body = analyst.sample(1, 2)
            self.assertEqual(body, payload(2, 1, 64))

    def test_prepare_succeeds_while_another_active_medium_offline(self):
        port = self.start(slots=4)
        with MediaClient(port) as cap, MediaClient(port) as analyst:
            for slot in range(1, 5):
                cap.capture(slot, 1, payload(1, slot, 256))
            analyst.call({'seal': 1})
            # b is off-line while d is prepared: a and c still reconstruct.
            take_offline(self.media[1])
            self.assertEqual(
                analyst.call({'prepare_media': 'd', 'replace': 'a'}),
                {'prepared': 'd', 'revision': 1})
            bring_online(self.media[1])
            # The active set is unchanged by preparation.
            self.assertEqual(
                analyst.call({'retire_media': 'a', 'replacement': 'd'}),
                {'retired': 'a', 'active': ['b', 'c', 'd']})

    def test_prepare_fails_when_two_active_media_are_offline(self):
        port = self.start(slots=4)
        with MediaClient(port) as cap, MediaClient(port) as analyst:
            for slot in range(1, 5):
                cap.capture(slot, 1, payload(1, slot, 256))
            analyst.call({'seal': 1})
            take_offline(self.media[0])
            take_offline(self.media[1])
            self.assertEqual(
                analyst.call({'prepare_media': 'd', 'replace': 'c'}),
                {'error': 'media degraded'})
            bring_online(self.media[0])
            bring_online(self.media[1])

    def test_checkout_reads_through_single_offline_and_degrades_after_restart(self):
        # A checkout must survive one active medium being off-line.  Once two
        # are gone the 2-of-3 guarantee no longer holds: after a cold reopen
        # (no in-memory copy) neither sample nor checkout can reconstruct.
        server, port, thread = start_gateway(
            self.profile, self.home, self.media, slots=2)
        try:
            with MediaClient(port) as cap, MediaClient(port) as analyst:
                for slot in range(1, 3):
                    cap.capture(slot, 1, payload(1, slot, 64))
                analyst.call({'seal': 1})
                take_offline(self.media[0])
                self.assertEqual(
                    analyst.call({'checkout': 1, 'sample': 1,
                                  'revision': 1}),
                    {'delivery': 1, 'revision': 1, 'size': 64, 'offset': 0})
                bring_online(self.media[0])
        finally:
            stop_gateway(server, thread)

        # Two active media missing at reopen: reconstruction is impossible.
        take_offline(self.media[0])
        take_offline(self.media[1])
        reopened = Archive(
            self.home, None,
            seal_media=[str(path) for path in self.media])
        with self.assertRaisesRegex(ValueError, 'media degraded'):
            reopened.sample(0, 1)
        bring_online(self.media[0])
        bring_online(self.media[1])


class LegacyNoMediaTests(unittest.TestCase):
    """Without --seal-media the original single-file seal behavior holds."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.profile = root / 'profile.json'
        install(self.profile, 1, 262144)
        self.home = root / 'archive'

    def test_single_file_seal_when_media_unconfigured(self):
        server = Gateway(self.profile, archive=self.home, archive_slots=2)
        thread = Thread(target=server.serve_forever,
                        kwargs={'poll_interval': 0.01}, daemon=True)
        thread.start()
        try:
            self.assertIsNone(server.archive.media)
            port = server.server_address[1]
            with MediaClient(port) as client:
                client.capture(1, 1, b'ab')
                client.capture(2, 1, b'cd')
                self.assertEqual(client.call({'seal': 1}), {'sealed': 1})
                self.assertEqual(client.sample(1, 1)[1], b'ab')
                self.assertEqual(client.call({'drop_seal': 1}),
                                 {'dropped': 1})
            # The dropped legacy seal leaves no seal file and never creates
            # any redundant-media state.
            self.assertFalse((self.home / 'seal').exists())
            self.assertFalse((self.home / 'media.json').exists())
        finally:
            stop_gateway(server, thread)


class SealMediaRestartTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.profile = root / 'profile.json'
        install(self.profile, 1, 262144)
        self.home = root / 'archive'
        self.media = [root / f'media-{name}' for name in 'abcd']

    def test_reopen_reconstructs_after_each_single_offline(self):
        server, port, thread = start_gateway(
            self.profile, self.home, self.media)
        try:
            with MediaClient(port) as cap, MediaClient(port) as analyst:
                cap.capture_all(1)
                analyst.call({'seal': 1})
                analyst.call({'prepare_media': 'd', 'replace': 'a'})
                analyst.call({'retire_media': 'a', 'replacement': 'd'})
        finally:
            stop_gateway(server, thread)

        # a is removed permanently; each remaining medium is then pulled in
        # turn and a fresh process must still serve every sealed slot.
        shutil.rmtree(self.media[0])
        for victim in (1, 2, 3):
            take_offline(self.media[victim])
            try:
                reopened = Archive(
                    self.home, None,
                    seal_media=[str(path) for path in self.media])
                for slot in range(SLOTS):
                    _size, body = reopened.sample(slot, 1)
                    self.assertEqual(body, payload(1, slot + 1))
            finally:
                bring_online(self.media[victim])

    def test_archive_relocates_with_home_and_media_directories(self):
        server, port, thread = start_gateway(
            self.profile, self.home, self.media, slots=4)
        try:
            with MediaClient(port) as cap, MediaClient(port) as analyst:
                for slot in range(1, 5):
                    cap.capture(slot, 1, payload(1, slot, 256))
                analyst.call({'seal': 1})
        finally:
            stop_gateway(server, thread)

        # Move the home directory and all four media trees together.
        new_home = self.home.parent / 'moved-archive'
        new_media = [self.home.parent / f'moved-media-{n}' for n in 'abcd']
        shutil.move(str(self.home), str(new_home))
        for old, new in zip(self.media, new_media):
            shutil.move(str(old), str(new))
        reopened = Archive(
            new_home, None, seal_media=[str(path) for path in new_media])
        for slot in range(4):
            _size, body = reopened.sample(slot, 1)
            self.assertEqual(body, payload(1, slot + 1, 256))
        # The adopted locations are now the persisted paths.
        saved = json.loads((new_home / 'media.json').read_bytes())
        self.assertEqual(saved['paths'],
                         {n: str(new_media[i])
                          for i, n in enumerate('abcd')})

    def test_offline_medium_directory_is_never_recreated(self):
        server, port, thread = start_gateway(
            self.profile, self.home, self.media, slots=2)
        try:
            with MediaClient(port) as cap, MediaClient(port) as analyst:
                cap.capture(1, 1, b'ab')
                cap.capture(2, 1, b'cd')
                analyst.call({'seal': 1})
        finally:
            stop_gateway(server, thread)
        take_offline(self.media[2])
        try:
            reopened = Archive(
                self.home, None,
                seal_media=[str(path) for path in self.media])
            # The seal stays readable from the other two active media.
            _size, body = reopened.sample(0, 1)
            self.assertEqual(body, b'ab')
            # The gateway must not have rebuilt the missing directory.
            self.assertFalse(self.media[2].exists())
            self.assertFalse(Path(str(self.media[2]) + '.off').is_file())
        finally:
            bring_online(self.media[2])


class SealMediaAcceptanceTests(unittest.TestCase):
    """The full operator acceptance scenario, including cold subprocesses."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.profile = root / 'profile.json'
        install(self.profile, 1, 262144)
        self.profile2 = root / 'profile2.json'
        install(self.profile2, 1, 262144)
        self.home = root / 'archive'
        self.media = [root / f'media-{name}' for name in 'abcd']

    def cold_start(self, expected_revision):
        args = [sys.executable, '-B', str(HERE / 'frame_gate.py'),
                str(self.profile2), '--archive', str(self.home)]
        for path in self.media:
            args += ['--seal-media', str(path)]
        process = subprocess.Popen(args, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        try:
            line = process.stdout.readline()
            # Only drain stderr when the child actually failed to announce a
            # port; reading it unconditionally blocks until the child exits.
            if not line.strip():
                self.fail('cold gateway did not start: '
                          + process.stderr.read().decode()[:2000])
            # A brand-new connection for every cold process.
            with MediaClient(int(line), timeout=30) as client:
                for slot in (1, 17, 64):
                    header, body = client.sample(slot, expected_revision)
                    self.assertEqual(header['revision'], expected_revision)
                    self.assertEqual(body, expected_rev2(slot))
                client.conn.sendall(b'{"frame":10}\n')
                frame_header = client.read_json()
                self.assertEqual(frame_header['size'], 10)
                self.assertEqual(client.read_exact(10),
                                 bytes(index % 251 for index in range(10)))
        finally:
            process.kill()
            process.wait(timeout=5)
            process.stdout.close()
            process.stderr.close()

    def test_full_media_replacement_acceptance(self):
        server, port, thread = start_gateway(
            self.profile, self.home, self.media)
        try:
            with MediaClient(port) as cap, MediaClient(port) as analyst:
                # Revision 1 sealed and prepared on spare d.
                cap.capture_all(1)
                analyst.call({'seal': 1})
                self.assertEqual(
                    analyst.call({'prepare_media': 'd', 'replace': 'a'}),
                    {'prepared': 'd', 'revision': 1})

                # d is removed while correction revision 2 is published.
                take_offline(self.media[3])
                self.assertEqual(
                    analyst.call({'begin_correction': 2, 'base': 1,
                                  'offset': 0, 'length': 4}),
                    {'correction': 2})
                body = json.dumps([[1, 0, payload(1, 1)[:2].hex(),
                                    b'\xfe\xed'.hex()]]).encode()
                analyst.conn.sendall(json.dumps(
                    {'correct': 1, 'revision': 2,
                     'size': len(body)}).encode() + b'\n' + body)
                self.assertEqual(analyst.read_json(), {'corrected': 1})
                analyst.review_approve_all(2)
                self.assertEqual(
                    analyst.call({'publish_correction': 2}),
                    {'sealed': 2})

                # A new seal cannot be guaranteed while b is off-line.
                take_offline(self.media[1])
                cap.capture_all(3)
                self.assertEqual(analyst.call({'seal': 3}),
                                 {'error': 'media degraded'})
                bring_online(self.media[1])
                bring_online(self.media[3])

                # d only carries a revision-1 shard: retirement is stale.
                self.assertEqual(
                    analyst.call({'retire_media': 'a', 'replacement': 'd'}),
                    {'error': 'replacement stale'})

                # With b off-line, a and c still read revision 2 and d can be
                # prepared; retirement stays degraded until b returns.
                take_offline(self.media[1])
                _header, body7 = analyst.sample(7, 2)
                self.assertEqual(body7, expected_rev2(7))
                self.assertEqual(cap.capture(1, 4, b'x' * 8),
                                 {'stored': 1, 'revision': 4})
                self.assertEqual(
                    analyst.call({'prepare_media': 'd', 'replace': 'a'}),
                    {'prepared': 'd', 'revision': 2})
                self.assertEqual(
                    analyst.call({'retire_media': 'a', 'replacement': 'd'}),
                    {'error': 'media degraded'})
                bring_online(self.media[1])
                self.assertEqual(
                    analyst.call({'retire_media': 'a', 'replacement': 'd'}),
                    {'retired': 'a', 'active': ['b', 'c', 'd']})

                # Space bounds with no candidate, delivery or spare shard.
                self.assertLessEqual(directory_bytes(self.home), HOME_CAP)
                for path in self.media:
                    self.assertLessEqual(directory_bytes(path), MEDIA_CAP)
        finally:
            stop_gateway(server, thread)

        # Hard removal of a and a cold start under each single offline.
        shutil.rmtree(self.media[0])
        for victim in (1, 2, 3):
            take_offline(self.media[victim])
            try:
                self.cold_start(2)
            finally:
                bring_online(self.media[victim])


if __name__ == '__main__':
    unittest.main()

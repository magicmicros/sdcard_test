#!/usr/bin/env python3
"""
Unit tests for sdtest.py — exercise the write/verify/probe engine against a
simulated disk so we never need the real card (or sudo). Run:

    python3 test_sdtest.py
"""
import os
import unittest
from unittest import mock

import sdtest

BLOCK = sdtest.BLOCK
NONCE = 0x0123456789ABCDEF


class FakeDisk:
    """
    In-memory stand-in for a raw disk device, driven through os.pread/pwrite.

    Failure modes for modelling bad cards:
      max_xfer      - reject any single pread/pwrite larger than this (like the
                      macOS raw device that times out on oversized transfers).
      capacity      - real flash size in bytes. With wrap=False (discard fake)
                      writes at/above it are dropped and read back as zeros.
                      With wrap=True (aliasing fake) every offset is taken
                      modulo capacity, so high addresses overwrite low data.
      read_fail_at  - any read at offset >= this raises ETIMEDOUT (dead card).
    """
    def __init__(self, size, *, max_xfer=None, capacity=None,
                 read_fail_at=None, wrap=False):
        self.data = bytearray(size)
        self.size = size
        self.max_xfer = max_xfer
        self.capacity = capacity if capacity is not None else size
        self.read_fail_at = read_fail_at
        self.wrap = wrap
        self.max_write_seen = 0
        self.max_read_seen = 0
        self.block_writes = 0            # count of 4 MiB-block writes started

    def pwrite(self, fd, data, offset):
        if offset % BLOCK == 0:          # first chunk of a block write
            self.block_writes += 1
        self.max_write_seen = max(self.max_write_seen, len(data))
        if self.max_xfer is not None and len(data) > self.max_xfer:
            raise OSError(60, "Operation timed out")
        data = bytes(data)
        if self.wrap:
            phys = offset % self.capacity
            self.data[phys:phys + len(data)] = data
        else:
            end = min(offset + len(data), self.capacity)
            if end > offset:
                self.data[offset:end] = data[:end - offset]
        return len(data)

    def pread(self, fd, length, offset):
        self.max_read_seen = max(self.max_read_seen, length)
        if self.read_fail_at is not None and offset >= self.read_fail_at:
            raise OSError(60, "Operation timed out")
        if self.max_xfer is not None and length > self.max_xfer:
            raise OSError(60, "Operation timed out")
        if self.wrap:
            phys = offset % self.capacity
            return bytes(self.data[phys:phys + length])
        end = min(offset + length, self.size)
        return bytes(self.data[offset:end])


def patch(disk):
    return mock.patch.multiple(
        "sdtest.os",
        pread=disk.pread,
        pwrite=disk.pwrite,
        fsync=lambda fd: None,
    )


SIZE = 256 * BLOCK               # 1 GiB simulated card -> nblocks = 256
NBLOCKS = SIZE // BLOCK
BASE = bytearray(os.urandom(BLOCK))
FD = 3                           # dummy fd; FakeDisk ignores it


# --------------------------------------------------------------------------- #
# Raw chunked I/O (the macOS transfer-size fix)
# --------------------------------------------------------------------------- #
class TestRawIO(unittest.TestCase):
    def test_chunks_never_exceed_io_chunk(self):
        disk = FakeDisk(SIZE, max_xfer=sdtest.IO_CHUNK)   # bigger -> ETIMEDOUT
        with patch(disk):
            sdtest.raw_write(FD, 0, BASE)                 # raises if too big
            data = sdtest.raw_read(FD, 0, BLOCK)
        self.assertEqual(len(data), BLOCK)
        self.assertLessEqual(disk.max_write_seen, sdtest.IO_CHUNK)
        self.assertLessEqual(disk.max_read_seen, sdtest.IO_CHUNK)

    def test_roundtrip_value(self):
        disk = FakeDisk(SIZE)
        with patch(disk):
            sdtest.raw_write(FD, BLOCK, BASE)
            self.assertEqual(sdtest.raw_read(FD, BLOCK, BLOCK), bytes(BASE))


# --------------------------------------------------------------------------- #
# Capacity probe (the fast fake-detection engine)
# --------------------------------------------------------------------------- #
class TestProbe(unittest.TestCase):
    def probe(self, disk):
        with patch(disk):
            return sdtest.probe_capacity(FD, NBLOCKS, BASE, NONCE)

    def test_genuine(self):
        r = self.probe(FakeDisk(SIZE))
        self.assertEqual(r.kind, "genuine")
        self.assertEqual(r.real_blocks, NBLOCKS)

    def test_discard_fake_exact_boundary(self):
        real = 37                                # 37 real blocks of 256
        r = self.probe(FakeDisk(SIZE, capacity=real * BLOCK))
        self.assertEqual(r.kind, "discard")
        self.assertEqual(r.real_blocks, real)    # pinpointed exactly
        self.assertTrue(r.exact)

    def test_discard_fake_tiny(self):
        r = self.probe(FakeDisk(SIZE, capacity=1 * BLOCK))
        self.assertEqual(r.kind, "discard")
        self.assertEqual(r.real_blocks, 1)

    def test_wrap_fake_detected(self):
        r = self.probe(FakeDisk(SIZE, capacity=8 * BLOCK, wrap=True))
        self.assertEqual(r.kind, "wrap")         # aliasing flagged

    def test_wrap_fake_nonpoweroftwo_detected(self):
        r = self.probe(FakeDisk(SIZE, capacity=5 * BLOCK, wrap=True))
        self.assertEqual(r.kind, "wrap")

    def test_dead_card(self):
        r = self.probe(FakeDisk(SIZE, read_fail_at=0))
        self.assertEqual(r.kind, "dead")

    def test_probe_is_logarithmic(self):
        """A genuine 256-block probe must write far fewer than 256 blocks."""
        disk = FakeDisk(SIZE)
        with patch(disk):
            sdtest.probe_capacity(FD, NBLOCKS, BASE, NONCE)
        self.assertLess(disk.block_writes, 40)   # ~log2(256), not 256


# --------------------------------------------------------------------------- #
# Full / burst passes (gold-standard verify + speed)
# --------------------------------------------------------------------------- #
class TestPasses(unittest.TestCase):
    def test_full_genuine_verifies(self):
        disk = FakeDisk(SIZE, max_xfer=sdtest.IO_CHUNK)
        idx = list(range(NBLOCKS))
        with patch(disk):
            sdtest.write_pass(FD, idx, BASE, NONCE, "W")
            _, _, first_bad = sdtest.read_pass(FD, idx, BASE, NONCE, "R")
        self.assertIsNone(first_bad)

    def test_full_fake_capacity_detected(self):
        real = SIZE // 2
        disk = FakeDisk(SIZE, capacity=real)
        idx = list(range(NBLOCKS))
        with patch(disk):
            sdtest.write_pass(FD, idx, BASE, NONCE, "W")
            _, _, first_bad = sdtest.read_pass(FD, idx, BASE, NONCE, "R")
        self.assertEqual(first_bad, real)

    def test_read_timeout_is_not_a_crash(self):
        disk = FakeDisk(SIZE, read_fail_at=0)
        idx = list(range(NBLOCKS))
        with patch(disk):
            sdtest.write_pass(FD, idx, BASE, NONCE, "W")
            _, _, first_bad = sdtest.read_pass(FD, idx, BASE, NONCE, "R")
        self.assertEqual(first_bad, 0)

    def test_nonce_isolation(self):
        """Data written with a different nonce must not verify (stale data)."""
        disk = FakeDisk(SIZE)
        idx = list(range(4))
        with patch(disk):
            sdtest.write_pass(FD, idx, BASE, NONCE, "W")
            _, _, bad_same = sdtest.read_pass(FD, idx, BASE, NONCE, "R")
            _, _, bad_other = sdtest.read_pass(FD, idx, BASE, NONCE + 1, "R")
        self.assertIsNone(bad_same)
        self.assertEqual(bad_other, 0)           # nonce mismatch -> first block


if __name__ == "__main__":
    unittest.main(verbosity=2)

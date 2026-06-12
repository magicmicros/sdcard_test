#!/usr/bin/env python3
"""
sdtest.py — Test an SD card / removable disk on macOS for:
  * true usable capacity (detects fake / counterfeit cards), and
  * approximate sequential write and read speed.

DESTRUCTIVE: this overwrites the ENTIRE target disk. All data is lost.

Method
------
Default mode is a fast capacity *probe*: it writes 4 MiB blocks, each stamped
with its own offset and a per-run nonce, at a logarithmic set of addresses and
reads them back. From that it classifies the card and finds the REAL capacity:
  * genuine  — every probe verifies; real == advertised.
  * discard  — writes past the real size vanish (read back wrong); a binary
               search pins the real-capacity boundary exactly in ~log2(N)
               writes (seconds, not minutes).
  * wrap     — high addresses alias onto low storage, corrupting data; the
               card returns blocks stamped for a different offset. Flagged as a
               counterfeit; its data is untrustworthy even below the real size.
The report shows REAL vs advertised capacity. `--full` additionally writes and
verifies every byte of the card (the slow, exhaustive gold standard).

Usage
-----
    sudo ./sdtest.py disk6            # fast capacity probe + speed
    sudo ./sdtest.py disk6 --full     # exhaustive every-byte verify
    sudo ./sdtest.py /dev/disk6 --yes

Run with sudo: opening the raw device requires root.
"""

import argparse
import os
import plistlib
import struct
import subprocess
import sys
import time
from collections import namedtuple

BLOCK = 4 * 1024 * 1024          # 4 MiB verify/stamp unit
IO_CHUNK = 128 * 1024            # max bytes per raw os.pread/os.pwrite call.
# The macOS raw device (/dev/rdiskN) passes each request straight to the driver
# without splitting it. Many SD readers have a max *read* transfer below 1 MiB
# (and it can differ from the max write), so an oversized read hangs and the
# driver returns ETIMEDOUT. 128 KiB is the classic MAXPHYS value and is safely
# below every limit we've seen, so we issue all raw I/O in chunks this size.
SPEED_BURST_BLOCKS = 64          # 256 MiB contiguous burst -> speed numbers
MAGIC = b"SDTEST01"              # 8 bytes
HEADER = struct.Struct("<8sQQ")  # magic + uint64 offset + uint64 nonce -> 24 B
HEADER_LEN = HEADER.size
# Each block's header stamps its own byte offset plus a per-run random nonce.
# Verifying both means a block only "reads back correctly" if WE wrote it this
# run at that exact offset — leftover data, zeros, or a block the card aliased
# in from a different address all fail, which is what makes fake detection sound.

Probe = namedtuple("Probe", "kind real_blocks exact evidence")
# kind: 'genuine' | 'discard' | 'wrap' | 'dead'
#   real_blocks : usable blocks from offset 0 (None when unknowable, e.g. wrap)
#   exact       : True if real_blocks is pinned to the block (binary search)
#   evidence    : optional (read_offset, got_offset) showing aliasing, or None


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def fail(msg):
    print(f"\nERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def human(n):
    """Human-readable size (decimal GB/MB, the way cards are marketed)."""
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if abs(n) < 1000 or unit == "TB":
            return f"{n:.2f} {unit}" if unit != "B" else f"{n} B"
        n /= 1000.0


def human_rate(bytes_per_s):
    return f"{bytes_per_s / 1_000_000:.1f} MB/s"


def fmt_secs(s):
    """Show sub-10s durations with a decimal so fast passes don't read '0s'."""
    return f"{s:.1f}s" if s < 10 else f"{s:.0f}s"


def normalize_identifier(arg):
    """Accept 'disk6' or '/dev/disk6' or '/dev/rdisk6' -> 'disk6'."""
    ident = arg
    for prefix in ("/dev/r", "/dev/"):
        if ident.startswith(prefix):
            ident = ident[len(prefix):]
            break
    if ident.startswith("rdisk"):
        ident = ident[1:]
    return ident


def diskutil_info(target):
    """Return the diskutil info plist dict for a device or path."""
    try:
        out = subprocess.run(
            ["diskutil", "info", "-plist", target],
            capture_output=True, check=True,
        ).stdout
    except FileNotFoundError:
        fail("`diskutil` not found — this tool is macOS-only.")
    except subprocess.CalledProcessError as e:
        msg = e.stderr.decode(errors="replace").strip() or "diskutil failed"
        fail(f"{msg} (is {target} a real disk?)")
    return plistlib.loads(out)


# --------------------------------------------------------------------------- #
# Safety: confirm the target really is a removable card and not a system disk
# --------------------------------------------------------------------------- #
def verify_is_removable_card(ident):
    info = diskutil_info(f"/dev/{ident}")

    if not info.get("WholeDisk", False):
        whole = info.get("ParentWholeDisk", "the whole disk")
        fail(f"/dev/{ident} is a partition, not a whole disk. "
             f"Pass the whole disk instead (e.g. {whole}).")

    if ident == "disk0":
        fail("Refusing to touch disk0 (the primary internal disk).")

    # Refuse the disk that backs the root filesystem "/".
    root_whole = diskutil_info("/").get("ParentWholeDisk")
    if root_whole and root_whole == ident:
        fail(f"/dev/{ident} backs the root filesystem '/'. Refusing.")

    bus = info.get("BusProtocol", "")
    internal = info.get("Internal", False)
    ejectable = info.get("Ejectable", False)
    removable = info.get("RemovableMedia", False)

    # The built-in Mac SD reader reports Internal=True, so a Secure Digital
    # bus or an ejectable/removable flag is what actually clears it.
    looks_removable = (
        bus == "Secure Digital"
        or ejectable
        or removable
        or not internal
    )
    if not looks_removable:
        fail(f"/dev/{ident} does not look like a removable card "
             f"(bus={bus or 'unknown'}, internal={internal}, "
             f"ejectable={ejectable}). Refusing for safety.")

    return info


# --------------------------------------------------------------------------- #
# Confirmation
# --------------------------------------------------------------------------- #
def describe_and_confirm(ident, info, assume_yes):
    name = (info.get("MediaName") or info.get("IORegistryEntryName")
            or info.get("VolumeName") or "Unknown")
    size = info.get("TotalSize") or info.get("Size") or 0
    bus = info.get("BusProtocol", "unknown")
    fs = info.get("FilesystemName") or info.get("Content") or "—"

    print("=" * 60)
    print("  TARGET DISK")
    print("=" * 60)
    print(f"  Device      : /dev/{ident}  (raw: /dev/r{ident})")
    print(f"  Media name  : {name}")
    print(f"  Bus         : {bus}")
    print(f"  Filesystem  : {fs}")
    print(f"  Capacity    : {human(size)}  ({size:,} bytes)")
    print("=" * 60)
    print("\n  *** THIS WILL ERASE EVERYTHING ON THE DISK ABOVE ***\n")

    if not assume_yes:
        ans = input(f'  Type "ERASE {ident}" to continue: ').strip()
        if ans != f"ERASE {ident}":
            fail("Not confirmed. Aborting (no data was touched).")
    return size


# --------------------------------------------------------------------------- #
# Write / read passes
# --------------------------------------------------------------------------- #
def make_block(base_block, offset, nonce):
    """A 4 MiB block: header (magic|offset|nonce) over the fixed random body."""
    buf = bytearray(base_block)
    HEADER.pack_into(buf, 0, MAGIC, offset, nonce)
    return buf


def geometric_indices(nblocks):
    """Block indices 0,1,2,4,8,... up to the last block (~log2 N of them)."""
    idx = {0, nblocks - 1}
    v = 1
    while v < nblocks - 1:
        idx.add(v)
        v *= 2
    return sorted(idx)


def progress(prefix, done, total, start):
    elapsed = time.monotonic() - start
    rate = done / elapsed if elapsed > 0 else 0
    pct = (done / total * 100) if total else 0
    eta = (total - done) / rate if rate > 0 else 0
    bar_w = 28
    filled = int(bar_w * done / total) if total else 0
    bar = "#" * filled + "-" * (bar_w - filled)
    sys.stdout.write(
        f"\r  {prefix} [{bar}] {pct:5.1f}%  "
        f"{human(done)}/{human(total)}  "
        f"{human_rate(rate)}  ETA {int(eta // 60):d}m{int(eta % 60):02d}s   "
    )
    sys.stdout.flush()


def raw_write(fd, offset, data):
    """Write all of `data` at `offset`, in <= IO_CHUNK pieces (positioned I/O)."""
    mv = memoryview(data)
    pos = 0
    while pos < len(mv):
        end = min(pos + IO_CHUNK, len(mv))
        n = os.pwrite(fd, mv[pos:end], offset + pos)
        if n == 0:
            raise OSError(f"short write at offset {offset + pos}")
        pos += n


def raw_read(fd, offset, length):
    """
    Read up to `length` bytes from `offset`, in <= IO_CHUNK pieces.
    Returns what was read (may be shorter than `length` at end-of-device).
    """
    out = bytearray()
    pos = 0
    while pos < length:
        end = min(pos + IO_CHUNK, length)
        chunk = os.pread(fd, end - pos, offset + pos)
        if not chunk:
            break                       # short read / end of device
        out += chunk
        pos += len(chunk)
    return bytes(out)


def write_pass(fd, indices, base_block, nonce, label="WRITE"):
    """Write the given block indices; return (bytes_written, seconds)."""
    buf = bytearray(base_block)          # reused; only the header changes
    total = len(indices) * BLOCK
    start = time.monotonic()
    last_print = 0.0
    written = 0
    for i in indices:
        offset = i * BLOCK
        HEADER.pack_into(buf, 0, MAGIC, offset, nonce)
        raw_write(fd, offset, buf)
        written += BLOCK
        now = time.monotonic()
        if now - last_print >= 0.5:
            progress(label, written, total, start)
            last_print = now
    os.fsync(fd)
    elapsed = time.monotonic() - start
    progress(label, written, total, start)
    print()
    return written, elapsed


def read_pass(fd, indices, base_block, nonce, label="READ ", verify_bytes=BLOCK):
    """
    Read & verify the given block indices (in the order supplied).

    verify_bytes controls how much of each block is read back: BLOCK (default)
    verifies the whole block; a smaller value (e.g. IO_CHUNK) reads only the
    leading region containing the offset stamp.

    Return (bytes_read, seconds, first_bad_offset_or_None). A device timeout or
    I/O error at a block is treated as the first failing offset, not a crash.
    """
    expected_body = bytes(base_block[HEADER_LEN:verify_bytes])
    total = len(indices) * verify_bytes
    start = time.monotonic()
    last_print = 0.0
    read = 0
    first_bad = None
    for i in indices:
        offset = i * BLOCK
        try:
            chunk = raw_read(fd, offset, verify_bytes)
        except OSError:
            first_bad = offset          # device stopped responding here
            break
        if len(chunk) < verify_bytes:
            first_bad = offset
            break
        magic, stamp, nn = HEADER.unpack_from(chunk, 0)
        if (magic != MAGIC or stamp != offset or nn != nonce
                or chunk[HEADER_LEN:] != expected_body):
            first_bad = offset
            break
        read += verify_bytes
        now = time.monotonic()
        if now - last_print >= 0.5:
            progress(label, read, total, start)
            last_print = now
    elapsed = time.monotonic() - start
    progress(label, read, total, start)
    print()
    return read, elapsed, first_bad


# --------------------------------------------------------------------------- #
# Fast capacity probe
# --------------------------------------------------------------------------- #
def _read_block(fd, i, nonce, expected_body):
    """
    Read block i's header region. Return (ok, stored_offset):
      ok            - True iff this is OUR block for offset i (this run).
      stored_offset - the offset stamped in the data if it is ours-but-from-a-
                      different-address (the aliasing signature), else None.
    """
    try:
        chunk = raw_read(fd, i * BLOCK, IO_CHUNK)
    except OSError:
        return False, None
    if len(chunk) < IO_CHUNK:
        return False, None
    magic, stamp, nn = HEADER.unpack_from(chunk, 0)
    ours = magic == MAGIC and nn == nonce and chunk[HEADER_LEN:] == expected_body
    if not ours:
        return False, None              # zeros / leftover / foreign data
    return (stamp == i * BLOCK), stamp   # ours; ok only if at the right offset


def _persists(fd, i, base_block, nonce, expected_body):
    """Write a stamped block at i and confirm it reads back as ours-at-i."""
    try:
        raw_write(fd, i * BLOCK, make_block(base_block, i * BLOCK, nonce))
    except OSError:
        return False
    ok, _ = _read_block(fd, i, nonce, expected_body)
    return ok


def probe_capacity(fd, nblocks, base_block, nonce):
    """
    Determine a card's real capacity with ~log2(nblocks) small writes.
    Returns a Probe(kind, real_blocks, exact, evidence).
    """
    expected_body = bytes(base_block[HEADER_LEN:IO_CHUNK])

    # Sanity: block 0 must be writable and read back. If not, the card is dead,
    # write-protected, or unreadable — no capacity can be measured.
    if not _persists(fd, 0, base_block, nonce, expected_body):
        return Probe("dead", 0, True, None)

    # Phase A — write a logarithmic set of probes, then read them all back.
    probes = geometric_indices(nblocks)
    for i in probes:
        try:
            raw_write(fd, i * BLOCK, make_block(base_block, i * BLOCK, nonce))
        except OSError:
            pass                        # shows up as a failed read below
    results = [(i, *_read_block(fd, i, nonce, expected_body)) for i in probes]

    fails = [(i, stored) for (i, ok, stored) in results if not ok]
    if not fails:
        return Probe("genuine", nblocks, True, None)

    # Aliasing: a probe read back OUR data stamped for a *different* offset.
    for i, stored in fails:
        if stored is not None and stored != i * BLOCK:
            return Probe("wrap", None, False, (i * BLOCK, stored))

    # Discard: writes above the real size vanish (read back as zeros/leftover).
    # The pass/fail pattern is a clean prefix; binary-search the exact boundary.
    passes = [i for (i, ok, _) in results if ok]
    lo = max(passes)                    # known good (block 0 at minimum)
    hi = min(i for (i, _) in fails)     # known bad
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if _persists(fd, mid, base_block, nonce, expected_body):
            lo = mid
        else:
            hi = mid
    return Probe("discard", lo + 1, True, None)


# --------------------------------------------------------------------------- #
# Results reporting
# --------------------------------------------------------------------------- #
def print_results(mode_label, advertised, kind, real_bytes, exact,
                  evidence, w_rate, r_rate):
    """Print the REAL-vs-advertised verdict; return the process exit code."""
    print("\n" + "=" * 60)
    print(f"  RESULTS  ({mode_label})")
    print("=" * 60)
    print(f"  Advertised capacity : {human(advertised)}")

    if kind == "genuine":
        print(f"  REAL capacity       : {human(real_bytes)}   "
              f"(100% of advertised)")
        verdict = f"PASS — genuine: full {human(advertised)} verified."
        code = 0
    elif kind == "discard":
        pct = real_bytes / advertised * 100 if advertised else 0
        approx = "" if exact else "~"
        print(f"  REAL capacity       : {approx}{human(real_bytes)}   "
              f"({pct:.0f}% of advertised)")
        print(f"  >>> COUNTERFEIT (discard): writes above {approx}"
              f"{human(real_bytes)} are silently lost.")
        print(f"      {human(advertised - real_bytes)} of the advertised "
              f"size is fake.")
        verdict = (f"FAIL — counterfeit: real {human(real_bytes)} vs "
                   f"{human(advertised)} advertised.")
        code = 2
    elif kind == "wrap":
        print("  REAL capacity       : indeterminate (address aliasing)")
        if evidence:
            ro, go = evidence
            print(f"  >>> COUNTERFEIT (wrap/aliasing): reading offset "
                  f"{ro:,} returned data written to offset {go:,}.")
        else:
            print("  >>> COUNTERFEIT (wrap/aliasing) detected.")
        print("      High addresses overwrite low storage — data is corrupted "
              "even\n      within the real size. Treat the card as unusable.")
        verdict = "FAIL — counterfeit: address aliasing (wrap), card is unsafe."
        code = 2
    else:  # dead
        print("  REAL capacity       : unreadable")
        print("  >>> Card did not store/return data at block 0 — dead, "
              "write-protected,\n      or unreadable.")
        verdict = "FAIL — card is dead / write-protected / unreadable."
        code = 1

    if kind != "dead":
        print(f"  Write / Read speed  : {human_rate(w_rate)} / "
              f"{human_rate(r_rate)}")
    print("=" * 60)
    print(f"\n  {verdict}")
    print("  Note: the card now contains test data — reformat before use.\n")
    return code


def speed_burst(fd, region_blocks, base_block, nonce):
    """Time a small contiguous write+read burst inside the usable region."""
    n = min(SPEED_BURST_BLOCKS, region_blocks)
    if n <= 0:
        return 0.0, 0.0
    idx = list(range(n))
    w_bytes, w_secs = write_pass(fd, idx, base_block, nonce, "WRITE speed ")
    r_bytes, r_secs, _ = read_pass(fd, idx, base_block, nonce, "READ  speed ")
    return (w_bytes / w_secs if w_secs else 0.0,
            r_bytes / r_secs if r_secs else 0.0)


# --------------------------------------------------------------------------- #
# Modes
# --------------------------------------------------------------------------- #
def run_probe(fd, raw, total, nblocks, base_block, nonce):
    print(f"  CAPACITY PROBE on {raw}  (advertised {human(total)})\n")
    p = probe_capacity(fd, nblocks, base_block, nonce)

    if p.kind == "genuine":
        real_bytes = total
    elif p.kind == "discard":
        real_bytes = p.real_blocks * BLOCK
    else:
        real_bytes = 0

    w_rate = r_rate = 0.0
    if p.kind != "dead":
        # Measure speed inside the known-good low region (nblocks for wrap,
        # where the real size is unknown but the low blocks are writable).
        region = p.real_blocks if p.real_blocks else nblocks
        w_rate, r_rate = speed_burst(fd, region, base_block, nonce)

    return print_results("fast capacity probe", total, p.kind, real_bytes,
                         p.exact, p.evidence, w_rate, r_rate)


def run_full(fd, raw, total, nblocks, base_block, nonce):
    idx = list(range(nblocks))
    print(f"  FULL test: {human(nblocks * BLOCK)} in {nblocks:,} "
          f"x 4 MiB blocks on {raw}\n")
    w_bytes, w_secs = write_pass(fd, idx, base_block, nonce)
    r_bytes, r_secs, first_bad = read_pass(fd, idx, base_block, nonce, "READ ")
    w_rate = w_bytes / w_secs if w_secs else 0.0
    r_rate = r_bytes / r_secs if r_secs else 0.0

    if first_bad is None:
        kind, real_bytes = "genuine", total
    else:
        kind, real_bytes = "discard", first_bad   # first bad offset = boundary
    return print_results("full verify", total, kind, real_bytes, True,
                         None, w_rate, r_rate)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(
        description="Test an SD card's real capacity and speed (macOS). "
                    "DESTRUCTIVE — erases the target disk.")
    ap.add_argument("disk", help="Disk identifier, e.g. disk6 or /dev/disk6")
    ap.add_argument("-y", "--yes", action="store_true",
                    help="Skip the interactive confirmation prompt.")
    ap.add_argument("--full", action="store_true",
                    help="Exhaustive test: write and verify every byte of the "
                         "whole card (slow gold standard). Default is the fast "
                         "logarithmic capacity probe.")
    args = ap.parse_args()

    if sys.platform != "darwin":
        fail("This tool targets macOS (uses diskutil and /dev/rdiskN).")
    if os.geteuid() != 0:
        fail("Must run as root to access the raw device. Re-run with sudo.")

    ident = normalize_identifier(args.disk)
    info = verify_is_removable_card(ident)
    total = describe_and_confirm(ident, info, args.yes)
    if total < BLOCK:
        fail("Reported capacity is too small to test.")

    # Unmount so we can write the raw device.
    print(f"\n  Unmounting /dev/{ident} ...")
    rc = subprocess.run(["diskutil", "unmountDisk", f"/dev/{ident}"])
    if rc.returncode != 0:
        fail("Could not unmount the disk. Close anything using it and retry.")

    raw = f"/dev/r{ident}"
    base_block = bytearray(os.urandom(BLOCK))             # fixed random body
    nonce = struct.unpack("<Q", os.urandom(8))[0]         # per-run stamp nonce
    nblocks = total // BLOCK

    try:
        fd = os.open(raw, os.O_RDWR)
    except PermissionError:
        fail(f"Permission denied opening {raw} (run with sudo).")
    except OSError as e:
        fail(f"Could not open {raw}: {e}")

    try:
        if args.full:
            code = run_full(fd, raw, total, nblocks, base_block, nonce)
        else:
            code = run_probe(fd, raw, total, nblocks, base_block, nonce)
    except OSError as e:
        fail(f"\nI/O error on {raw}: {e}\n"
             f"  The card stopped responding mid-test. This usually means a "
             f"failing or counterfeit card.")
    finally:
        os.close(fd)

    sys.exit(code)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        fail("Interrupted. The disk is in an unknown state — reformat it.")

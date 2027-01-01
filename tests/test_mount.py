"""Run from the VaultFS root with a disposable vault already mounted.
Usage: python3 test_mount.py ./encrypted_vault ./mount
"""
import errno
import os
from pathlib import Path
import subprocess
import sys
import uuid

if len(sys.argv) != 3:
    sys.exit(__doc__)
if not __debug__:
    sys.exit("Run without -O to enable checks.")
vault, mount = (Path(p).resolve(strict=True) for p in sys.argv[1:])
fstype = subprocess.check_output(
    ["findmnt", "-rn", "-M", str(mount), "-o", "FSTYPE"], text=True
).strip()
if fstype != "fuse.vaultfs":
    sys.exit(f"Expected fuse.vaultfs at {mount}, found {fstype!r}")

folder = "test-" + uuid.uuid4().hex
directory = mount / folder
back = vault / "data" / folder
directory.mkdir()
assert back.is_dir(), "Mount and backing vault do not match"
long_name = directory / ("x" * min(255, os.pathconf(back, "PC_NAME_MAX")))
long_name.write_bytes(b"A")
assert long_name.read_bytes() == b"A"
long_name.unlink()
print("PASS long filename")

note = directory / "note.txt"
raw = back / note.name
note.touch()
assert note.stat().st_size == 0 and raw.stat().st_size == 36
note.write_bytes(b"Hello Mark")
first = raw.read_bytes()
assert len(first) == 46 and first[:8] == b"VFIL\0\0\0\1"
assert b"Hello Mark" not in first and note.read_bytes() == b"Hello Mark"
assert note.stat().st_size == 10
print("PASS empty file, header, plaintext size and readback")

with note.open("r+b", buffering=0) as f:
    f.seek(6)
    f.write(b"Mark")
    assert raw.read_bytes()[8:20] != first[8:20]
    f.seek(1)
    f.write(b"X")
    f.seek(0)
    assert f.read() == b"HXllo Mark"
    f.truncate(2)
    f.seek(5)
    f.write(b"Z")
with note.open("ab") as f:
    f.write(b"!")
assert note.read_bytes() == b"HX\0\0\0Z!"
print("PASS fresh nonce, offset write, truncate, zero-fill and append")

moved = directory / "moved.txt"
note.rename(moved)
assert moved.read_bytes() == b"HX\0\0\0Z!"
raw = back / moved.name
original = raw.read_bytes()
# Deliberately modify only this new disposable test file.
with raw.open("r+b", buffering=0) as f:
    f.seek(36)
    f.write(bytes([original[36] ^ 1]))
    try:
        try:
            moved.read_bytes()
        except OSError as exc:
            assert exc.errno == errno.EIO, exc
        else:
            raise AssertionError("Corrupt ciphertext was accepted")
    finally:
        f.seek(36)
        f.write(original[36:37])
assert moved.read_bytes() == b"HX\0\0\0Z!"
moved.unlink()
directory.rmdir()
print("PASS rename, tamper rejection, restoration and cleanup")


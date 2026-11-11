"""Scan Weixin.exe memory for the WeChat v4 image AES key (read-only).

V2 .dat layout:
    [0:6]   07 08 'V2' 08 07
    [6:10]  u32 aes_len (plaintext bytes covered by AES)
    [10:14] u32 xor_len
    [14]    padding
    [15:]   AES-ECB ciphertext (round_up(aes_len,16) bytes)

The key is normally a 16-byte ASCII string (therefore 32 hex chars when
serialised by chatlog).  We validate candidates by decrypting the first
block of several independent .dat files and matching file signatures.

Read-only: OpenProcess(PROCESS_VM_READ); never writes to the target.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import time

from Crypto.Cipher import AES

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from wxdata.winmem import ProcessMemory, find_pids  # noqa: E402

SIGS = (b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF", b"wxgf")
ASCII16 = re.compile(rb"(?<![A-Za-z0-9])[A-Za-z0-9]{16}(?![A-Za-z0-9])")
ASCII32 = re.compile(rb"(?<![A-Za-z0-9])[A-Za-z0-9]{32}(?![A-Za-z0-9])")
# std::string-like {ptr, 0, len, cap} with len in {16,32}
STUB = re.compile(rb"(?s).{6}\x00{10}(?:\x10|\x20)\x00{7}.{0,16}", re.DOTALL)
CHUNK = 32 * 1024 * 1024
OVERLAP = 4096
LO, HI = 0x10000, 0x7F0000000000


def load_probes(attach_root: str, limit: int = 6) -> list[tuple[str, bytes]]:
    import glob
    files = [f for f in glob.glob(os.path.join(attach_root, "*", "*", "Img", "*.dat"))
             if not f.endswith("_t.dat") and os.path.getsize(f) > 30000]
    files.sort(key=os.path.getmtime, reverse=True)
    probes = []
    for f in files:
        with open(f, "rb") as fp:
            h = fp.read(31)
        if len(h) < 31 or h[:6] != b"\x07\x08V2\x08\x07":
            continue
        probes.append((os.path.basename(f), h[15:31]))
        if len(probes) >= limit:
            break
    return probes


def matches(key: bytes, probes: list[tuple[str, bytes]], need: int = 1) -> int:
    if len(key) not in (16, 24, 32):
        return 0
    try:
        c = AES.new(key, AES.MODE_ECB)
    except ValueError:
        return 0
    hits = 0
    for _, ct in probes:
        if c.decrypt(ct).startswith(SIGS):
            hits += 1
    return hits


def variants(s: bytes):
    yield s
    if len(s) == 32:
        yield s[:16]
        if all(chr(b) in "0123456789abcdefABCDEF" for b in s):
            try:
                yield bytes.fromhex(s.decode())
            except ValueError:
                pass


def scan_strings(pm: ProcessMemory, probes, deadline, seen, label, stats):
    for base, size in pm.readable_regions():
        off = 0
        while off < size:
            if time.time() > deadline:
                return None
            want = min(CHUNK + OVERLAP, size - off)
            data = pm.read(base + off, want)
            if not data:
                break
            for rx in (ASCII16, ASCII32):
                for m in rx.finditer(data):
                    s = m.group()
                    if s in seen:
                        continue
                    seen.add(s)
                    stats[0] += 1
                    for v in variants(s):
                        h = matches(v, probes, 2)
                        if h >= 2:
                            return v, s, h
            # UTF-16LE rendering of the same ASCII keys
            try:
                txt = data.decode("utf-16-le", "ignore").encode("ascii", "ignore")
            except Exception:
                txt = b""
            if len(txt) >= 16:
                for rx in (ASCII16, ASCII32):
                    for m in rx.finditer(txt):
                        s = m.group()
                        if s in seen:
                            continue
                        seen.add(s)
                        stats[0] += 1
                        for v in variants(s):
                            h = matches(v, probes, 2)
                            if h >= 2:
                                return v, s, h
            if want <= OVERLAP:
                break
            off += want - OVERLAP
    return None


def scan_stubs(pm: ProcessMemory, probes, deadline):
    """{ptr, 0, len=16/32, ...} structures pointing at the key string."""
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    buf = ctypes.create_string_buffer(32)
    read = ctypes.c_size_t(0)
    for base, size in pm.regions():
        off = 0
        while off < size:
            if time.time() > deadline:
                return None
            want = min(CHUNK + OVERLAP, size - off)
            data = pm.read(base + off, want)
            if not data:
                break
            for m in STUB.finditer(data):
                ptr = struct.unpack_from("<Q", data, m.start())[0]
                if not (LO < ptr < HI):
                    continue
                ok = k32.ReadProcessMemory(pm.handle, ctypes.c_void_p(ptr), buf, 32,
                                           ctypes.byref(read))
                if not ok or read.value < 16:
                    continue
                raw = buf.raw[:read.value]
                cands = [raw[:16], raw[:32]]
                # SSO: the struct itself may hold the chars
                cands.append(data[m.start():m.start() + 16])
                for c in cands:
                    for v in variants(c):
                        if matches(v, probes, 2) >= 2:
                            return v, c, 2
            if want <= OVERLAP:
                break
            off += want - OVERLAP
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attach", default=r"C:\Users\berry\Documents\Tencent\wechat\xwechat_files\wxid_nw2wl0yt5h2s12_3334\msg\attach")
    ap.add_argument("--out", default=r"C:\Users\berry\.wxdata\imgkey.json")
    ap.add_argument("--seconds", type=int, default=540)
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--stubs-only", action="store_true")
    args = ap.parse_args()

    probes = load_probes(args.attach)
    if not probes:
        print("no v2 probe files")
        return 1
    print(f"probes: {len(probes)}", flush=True)

    pids = [args.pid] if args.pid else [p for p, _ in
                                        sorted(find_pids("Weixin.exe"), key=lambda x: -x[0])]
    # biggest process first: sort by working set via tasklist is slow; try all
    deadline = time.time() + args.seconds
    seen: set[bytes] = set()
    found = None
    for pid in pids:
        if time.time() > deadline:
            break
        try:
            pm = ProcessMemory(pid)
        except OSError:
            continue
        with pm:
            regions = pm.readable_regions()
            total = sum(s for _, s in regions)
            print(f"pid {pid}: {len(regions)} regions, {total/1048576:.0f} MB", flush=True)
            stats = [0]
            if not args.stubs_only:
                r = scan_strings(pm, probes, deadline, seen, str(pid), stats)
                if r:
                    found = (*r, pid)
                    break
            r = scan_stubs(pm, probes, deadline)
            if r:
                found = (*r, pid)
                break
            print(f"pid {pid}: {stats[0]} unique strings tested, no hit", flush=True)

    if not found:
        print("NOT FOUND", flush=True)
        return 2
    key, source, hits, pid = found
    info = {
        "image_aes_key": key.hex(),          # 16 raw bytes -> 32 hex chars
        "image_aes_key_ascii": key.decode("ascii", "replace"),
        "hits": hits,
        "pid": pid,
        "verified_against": [n for n, _ in probes],
        "found_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fp:
        json.dump(info, fp, indent=2)
    print(f"FOUND key_hex={key.hex()} ascii={info['image_aes_key_ascii']!r} "
          f"hits={hits} pid={pid} -> {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

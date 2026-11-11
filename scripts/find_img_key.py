"""Derive the WeChat 4.x image AES/XOR key from local files (read-only).

WeChat 4.x stores per-account media parameters in the kvcomm cache:

    %APPDATA%\\Tencent\\xwechat\\net\\kvcomm\\key_<code>_*.statistic

For every account directory ``<data-root>/wxid_xxx_1234``:

    wxid     = directory name up to the *second* underscore
    xor_key  = code & 0xFF
    aes_key  = MD5(str(code) + wxid).hexdigest()[:16]   # 16 ASCII chars

The AES key is used as 16 raw ASCII bytes (AES-128-ECB).  A .dat V2 file is
validated by decrypting the first ciphertext block at offset 15 and checking
for JPEG/PNG/GIF/RIFF/wxgf signatures.  chatlog expects the same key as a
32-character hex string, i.e. ``aes_key.encode().hex()``.

Usage:
    python find_img_key.py
    python find_img_key.py --account wxid_nw2wl0yt5h2s12 --out D:\\imgkey.json
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from Crypto.Cipher import AES

MAGIC = b"\x07\x08V2\x08\x07"
SIGS = (b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF", b"wxgf")
KVCOMM = Path(os.environ.get("APPDATA", "")) / "Tencent" / "xwechat" / "net" / "kvcomm"
DEFAULT_ROOT = Path.home() / "Documents" / "Tencent" / "wechat" / "xwechat_files"
DEFAULT_OUT = Path.home() / ".wxdata" / "imgkey.json"


def clean_wxid(dirname: str) -> str:
    """wxid_nw2wl0yt5h2s12_3334 -> wxid_nw2wl0yt5h2s12 (same as wx_key)."""
    parts = dirname.split("_")
    return "_".join(parts[:2]) if len(parts) >= 2 else dirname


def derive(code: int, wxid: str) -> tuple[bytes, int]:
    key_ascii = hashlib.md5((str(code) + wxid).encode()).hexdigest()[:16]
    return key_ascii.encode(), code & 0xFF


def probes(account_dir: Path, limit: int = 8) -> list[bytes]:
    """First AES ciphertext blocks from up to `limit` independent V2 .dat files."""
    out: list[bytes] = []
    for f in sorted(glob.glob(str(account_dir / "msg" / "attach" / "*" / "*" / "Img" / "*.dat")),
                    key=os.path.getmtime, reverse=True):
        if f.endswith("_t.dat") or os.path.getsize(f) < 30000:
            continue
        with open(f, "rb") as fp:
            head = fp.read(31)
        if head[:6] == MAGIC and len(head) == 31:
            out.append(head[15:31])
            if len(out) >= limit:
                break
    return out


def validate(key: bytes, blocks: list[bytes]) -> int:
    if len(key) != 16 or not blocks:
        return 0
    cipher = AES.new(key, AES.MODE_ECB)
    return sum(cipher.decrypt(b).startswith(SIGS) for b in blocks)


def kvcomm_codes() -> list[int]:
    codes: list[int] = []
    for f in glob.glob(str(KVCOMM / "key_*.statistic")):
        m = re.match(r"key_(\d+)_.+\.statistic$", os.path.basename(f))
        if m:
            code = int(m.group(1))
            if 0 < code <= 0xFFFFFFFF and code not in codes:
                codes.append(code)
    return codes


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-root", default=str(DEFAULT_ROOT))
    ap.add_argument("--account", default="", help="only this wxid (optional)")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    args = ap.parse_args()

    root = Path(args.data_root)
    accounts = [d for d in root.iterdir() if d.is_dir() and d.name.startswith("wxid_")]
    codes = kvcomm_codes()
    print(f"kvcomm codes: {codes}")
    print(f"accounts: {[clean_wxid(d.name) for d in accounts]}")
    if not codes:
        print("no key_<code>_*.statistic in kvcomm")
        return 1

    found = []
    for d in accounts:
        wxid = clean_wxid(d.name)
        if args.account and args.account not in (wxid, d.name):
            continue
        blocks = probes(d)
        if not blocks:
            print(f"{wxid}: no V2 .dat probes")
            continue
        for code in codes:
            key, xor = derive(code, wxid)
            hits = validate(key, blocks)
            print(f"{wxid}: code={code} xor=0x{xor:02x} key={key.decode()} "
                  f"hits={hits}/{len(blocks)}")
            if hits >= min(2, len(blocks)):
                found.append({
                    "wxid": wxid,
                    "code": code,
                    "image_aes_key_ascii": key.decode(),
                    "image_aes_key_hex": key.hex(),
                    "xor_key": f"0x{xor:02x}",
                    "derivation": "md5(str(code)+wxid).hexdigest()[:16]",
                    "kvcomm_file_code": code,
                    "verified_probes": hits,
                    "probe_total": len(blocks),
                    "account_dir": str(d),
                })

    if not found:
        print("no valid image key found")
        return 2

    # One flat record for the first account; keep any extras under all_accounts.
    info = dict(found[0])
    if len(found) > 1:
        info["all_accounts"] = found
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(info, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"saved -> {args.out}")
    print(f"AES key (ascii) = {info['image_aes_key_ascii']}")
    print(f"AES key (hex)   = {info['image_aes_key_hex']}")
    print(f"XOR key         = {info['xor_key']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

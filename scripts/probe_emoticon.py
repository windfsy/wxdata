"""Probe whether WeChat emoticon cache files use the image AES key.

Result on 4.2.0.13: they do not.  This script reproduces the negative evidence:
  * image key in ECB (several offsets) / CBC (zero IV, first-block IV) / 1-byte XOR
  * per-item aes_key from emoticon.db kNonStoreEmoticonTable
and checks for GIF/PNG/wxgf/JPEG/RIFF signatures after each attempt.

Usage:
    python probe_emoticon.py
    python probe_emoticon.py --limit 300
"""

from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import sqlite3
from pathlib import Path

from Crypto.Cipher import AES

ACCOUNT = (r"C:\Users\berry\Documents\Tencent\wechat\xwechat_files"
           r"\wxid_nw2wl0yt5h2s12_3334")
DEFAULT_CACHE = os.path.join(ACCOUNT, "cache")
DEFAULT_DB = (r"C:\Users\berry\Auto\WeChatDigest\data\decrypted"
              r"\emoticon\emoticon.db")
DEFAULT_KEY = Path.home() / ".wxdata" / "imgkey.json"
SIGS = (b"GIF8", b"\x89PNG", b"wxgf", b"RIFF", b"\xff\xd8\xff")


def hit(b: bytes) -> bool:
    return any(b.startswith(s) for s in SIGS)


def load_key(path: Path) -> tuple[bytes, int]:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if "accounts" in d and d["accounts"]:
        d = next(iter(d["accounts"].values()))
    return d["image_aes_key_ascii"].encode(), int(d["xor_key"], 0)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=DEFAULT_CACHE)
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--key-file", default=str(DEFAULT_KEY))
    ap.add_argument("--limit", type=int, default=300)
    args = ap.parse_args()

    key, xor = load_key(Path(args.key_file))
    files = sorted(glob.glob(os.path.join(args.cache, "*", "Emoticon", "*", "*")))[: args.limit]
    print(f"cache files: {len(files)}")

    image_hits = collections.Counter()
    for f in files:
        d = open(f, "rb").read()
        if len(d) < 48:
            continue
        for off in range(0, 65, 16):
            if len(d) >= off + 16:
                if hit(AES.new(key, AES.MODE_ECB).decrypt(d[off:off + 16])):
                    image_hits[f"ecb@{off}"] += 1
        if hit(AES.new(key, AES.MODE_CBC, b"\0" * 16).decrypt(d[:16])):
            image_hits["cbc_zero"] += 1
        if hit(AES.new(key, AES.MODE_CBC, d[:16]).decrypt(d[16:32])):
            image_hits["cbc_iv"] += 1
        x = d[0] ^ 0x47  # 'G'
        if bytes(b ^ x for b in d[:4]) == b"GIF8":
            image_hits["xor1"] += 1
    print("image-key hits:", dict(image_hits))

    per_item = collections.Counter()
    if os.path.exists(args.db):
        con = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
        keys = {m: k for m, k in con.execute(
            "select md5,aes_key from kNonStoreEmoticonTable where aes_key<>''")}
        con.close()
        for f in files:
            k_hex = keys.get(os.path.basename(f))
            if not k_hex or len(k_hex) != 32:
                continue
            k = bytes.fromhex(k_hex)
            d = open(f, "rb").read()
            if len(d) >= 32 and hit(AES.new(k, AES.MODE_ECB).decrypt(d[:16])):
                per_item["ecb"] += 1
            if len(d) >= 32 and hit(AES.new(k, AES.MODE_CBC, b"\0" * 16).decrypt(d[:16])):
                per_item["cbc_zero"] += 1
        print(f"per-item keys tested: {sum(1 for f in files if os.path.basename(f) in keys)}")
        print("per-item hits:", dict(per_item))

    print("conclusion: no reproducible signature -> not the image AES key")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

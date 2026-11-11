"""Decrypt WeChat 4.x V2 image .dat files (read-only source).

V2 layout:
    [0:6]   07 08 'V2' 08 07
    [6:10]  u32 aes_len   plaintext bytes covered by AES
    [10:14] u32 xor_len
    [14]    padding
    [15:]   AES-ECB ciphertext, PKCS7 padded to aes_len + (16 - aes_len % 16)
    then    raw plaintext (may be empty)
    then    xor_len bytes XORed with a single byte key

Key material comes from find_img_key.py (default ~/.wxdata/imgkey.json).

Usage:
    python decrypt_img.py <file-or-dir> ... --out OUTDIR
    python decrypt_img.py --tree <msg/attach> --out OUTDIR --limit 20
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

MAGIC = b"\x07\x08V2\x08\x07"
DEFAULT_KEY = Path.home() / ".wxdata" / "imgkey.json"

EXT = (
    (b"\xff\xd8\xff", ".jpg"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"GIF8", ".gif"),
    (b"RIFF", ".webp"),
    (b"wxgf", ".wxgf"),
)


def load_key(path: Path = DEFAULT_KEY) -> tuple[bytes, int]:
    info = json.loads(Path(path).read_text(encoding="utf-8"))
    if "accounts" in info and info["accounts"]:
        info = next(iter(info["accounts"].values()))
    ascii_key = info.get("image_aes_key_ascii", "")
    if len(ascii_key) == 16:
        key = ascii_key.encode("ascii")
    else:  # chatlog-style 32-char hex string
        key = bytes.fromhex(info.get("image_aes_key_hex") or ascii_key)
    xor = int(info.get("xor_key", "0x00"), 0)
    return key, xor


def sniff_ext(plain: bytes) -> str:
    for sig, ext in EXT:
        if plain.startswith(sig):
            return ext
    return ".bin"


def decrypt_dat(blob: bytes, key: bytes, xor_key: int) -> tuple[bytes, str]:
    """Return (plaintext, extension). Raises ValueError if not a V2 container."""
    if len(blob) < 31 or blob[:6] != MAGIC:
        raise ValueError("not a V2 dat")
    aes_len, xor_len = struct.unpack_from("<LL", blob, 6)
    body = blob[15:]
    if aes_len <= 0 or xor_len > len(body):
        raise ValueError("bad V2 sizes")

    # PKCS7 always appends 1..16 bytes; aes_len already aligned adds a full block.
    candidates = [aes_len + (16 - aes_len % 16), (aes_len + 15) // 16 * 16]
    plain = None
    for cipher_len in dict.fromkeys(candidates):
        if cipher_len + xor_len > len(body):
            continue
        try:
            dec = AES.new(key, AES.MODE_ECB).decrypt(body[:cipher_len])
            head = unpad(dec, 16)
        except ValueError:
            continue
        if sniff_ext(head) != ".bin":
            raw_end = len(body) - xor_len
            plain = head + body[cipher_len:raw_end] + bytes(b ^ xor_key for b in body[raw_end:])
            break
    if plain is None:
        raise ValueError("AES block did not yield a known image signature")

    # Some SNS containers append up to 32 bytes after the image end marker.
    if plain.startswith(b"\xff\xd8") and not plain.endswith(b"\xff\xd9"):
        i = plain.rfind(b"\xff\xd9")
        if i > 0 and len(plain) - i - 2 <= 32:
            plain = plain[:i + 2]
    return plain, sniff_ext(plain)


def decrypt_file(src: Path, dst: Path, key: bytes, xor_key: int, force: bool = False) -> bool:
    if dst.exists() and not force:
        return False
    plain, ext = decrypt_dat(src.read_bytes(), key, xor_key)
    dst = dst.with_suffix(ext)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(plain)
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--tree", default="", help="msg/attach root to decrypt recursively")
    ap.add_argument("--out", required=True)
    ap.add_argument("--key-file", default=str(DEFAULT_KEY))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    key, xor_key = load_key(Path(args.key_file))
    out = Path(args.out)
    files: list[Path] = []
    for p in args.paths:
        q = Path(p)
        files.extend(sorted(q.rglob("*.dat")) if q.is_dir() else [q])
    if args.tree:
        files.extend(sorted(Path(args.tree).rglob("*.dat")))
    files = [f for f in files if f.is_file() and f.suffix.lower() == ".dat"]
    if args.limit:
        files = files[: args.limit]
    if not files:
        print("no .dat files")
        return 1

    ok = skip = bad = 0
    for f in files:
        try:
            rel = f.name if not args.tree else f.relative_to(args.tree)
            if decrypt_file(f, out / rel, key, xor_key, args.force):
                ok += 1
            else:
                skip += 1
        except Exception as e:
            bad += 1
            print(f"FAIL {f}: {e}", file=sys.stderr)
    print(f"ok={ok} skip={skip} fail={bad} out={out}")
    return 0 if bad == 0 else 2


if __name__ == "__main__":
    sys.exit(main())

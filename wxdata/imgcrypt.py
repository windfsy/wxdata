"""微信 4.x V2 图片 `.dat` 解密（AES-128-ECB 首段 + 单字节 XOR 尾段）。

密钥由 kvcomm 的 code 与 wxid 派生，缓存在 `~/.wxdata/imgkey.json`：
    aesKey = MD5(str(code) + wxid)[:16]（16 个 ASCII 字符）
    xorKey = code & 0xFF
"""

from __future__ import annotations

import json
import struct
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
    key = (ascii_key.encode("ascii") if len(ascii_key) == 16
           else bytes.fromhex(info.get("image_aes_key_hex") or ascii_key))
    return key, int(info.get("xor_key", "0x00"), 0)


def sniff_ext(plain: bytes) -> str:
    for sig, ext in EXT:
        if plain.startswith(sig):
            return ext
    return ".bin"


def decrypt_dat(blob: bytes, key: bytes, xor_key: int) -> tuple[bytes, str]:
    """返回 (明文, 扩展名)。非 V2 或解密失败时抛 ValueError。"""
    if len(blob) < 31 or blob[:6] != MAGIC:
        raise ValueError("not a V2 dat")
    aes_len, xor_len = struct.unpack_from("<LL", blob, 6)
    body = blob[15:]
    if aes_len <= 0 or xor_len > len(body):
        raise ValueError("bad V2 sizes")

    candidates = [aes_len + (16 - aes_len % 16), (aes_len + 15) // 16 * 16]
    for cipher_len in dict.fromkeys(candidates):
        if cipher_len + xor_len > len(body):
            continue
        try:
            head = unpad(AES.new(key, AES.MODE_ECB).decrypt(body[:cipher_len]), 16)
        except ValueError:
            continue
        if sniff_ext(head) == ".bin":
            continue
        raw_end = len(body) - xor_len
        plain = (head + body[cipher_len:raw_end]
                 + bytes(b ^ xor_key for b in body[raw_end:]))
        return plain, sniff_ext(plain)
    raise ValueError("AES block did not yield a known image signature")

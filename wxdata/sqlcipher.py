"""SQLCipher 4 页面解密（微信 4.x 数据库格式）。

参数取自微信 4.x 实际行为：
- 页大小 4096
- 口令经 PBKDF2-HMAC-SHA512 迭代 256000 轮派生加密密钥
- mac_key = PBKDF2(enc_key, salt ^ 0x3a, 2 轮)
- 每页尾部保留区 = IV(16) + HMAC(64)，对齐到 16 字节 => 80
- 第 1 页前 16 字节为 salt，不参与 MAC/加密
"""

from __future__ import annotations

import hmac as hmac_mod
import struct
from hashlib import sha512
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Hash import SHA512
from Crypto.Protocol.KDF import PBKDF2

PAGE_SIZE = 4096
KEY_SIZE = 32
SALT_SIZE = 16
IV_SIZE = 16
HMAC_SIZE = 64
AES_BLOCK = 16
ITER_COUNT = 256000
RESERVE = ((IV_SIZE + HMAC_SIZE + AES_BLOCK - 1) // AES_BLOCK) * AES_BLOCK  # 80
SQLITE_HEADER = b"SQLite format 3\x00"


def derive_keys(passphrase: bytes, salt: bytes) -> tuple[bytes, bytes]:
    enc_key = PBKDF2(passphrase, salt, dkLen=KEY_SIZE, count=ITER_COUNT, hmac_hash_module=SHA512)
    return enc_key, _mac_key(enc_key, salt)


def _mac_key(enc_key: bytes, salt: bytes) -> bytes:
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return PBKDF2(enc_key, mac_salt, dkLen=KEY_SIZE, count=2, hmac_hash_module=SHA512)


def _page_hmac(mac_key: bytes, page: bytes, page_no: int, offset: int) -> bytes:
    # 覆盖 body + IV（不含页尾 HMAC 自身），即 page[offset : page_size - reserve + iv_size]
    mac = hmac_mod.new(mac_key, page[offset:PAGE_SIZE - RESERVE + IV_SIZE], sha512)
    mac.update(struct.pack("<I", page_no))
    return mac.digest()


def is_plaintext_sqlite(path: Path) -> bool:
    with open(path, "rb") as f:
        return f.read(16) == SQLITE_HEADER


def verify_page1(page1: bytes, passphrase: bytes) -> bool:
    """用一页加密数据校验口令是否正确（PBKDF2 口令模式）。"""
    if len(page1) < PAGE_SIZE or len(passphrase) != KEY_SIZE:
        return False
    salt = page1[:SALT_SIZE]
    _, mac_key = derive_keys(passphrase, salt)
    expected = _page_hmac(mac_key, page1, 1, SALT_SIZE)
    start = PAGE_SIZE - RESERVE + IV_SIZE
    return hmac_mod.compare_digest(expected, page1[start:start + HMAC_SIZE])


def verify_page1_raw(page1: bytes, enc_key: bytes) -> bool:
    """校验 32 字节原始 AES 密钥（SQLCipher raw key 模式）。"""
    if len(page1) < PAGE_SIZE or len(enc_key) != KEY_SIZE:
        return False
    mac_key = _mac_key(enc_key, page1[:SALT_SIZE])
    expected = _page_hmac(mac_key, page1, 1, SALT_SIZE)
    start = PAGE_SIZE - RESERVE + IV_SIZE
    return hmac_mod.compare_digest(expected, page1[start:start + HMAC_SIZE])


def decrypt_with_wal(src: Path, dst: Path, passphrase: bytes,
                     raw: bool = False) -> int:
    """解密主文件并叠加 -wal 中的最新页，返回应用的 WAL 帧数。"""
    decrypt_file(src, dst, passphrase, raw=raw)

    wal_path = Path(str(src) + "-wal")
    if not wal_path.exists() or wal_path.stat().st_size <= 32:
        return 0

    salt = src.read_bytes()[:SALT_SIZE]
    if raw:
        enc_key, mac_key = passphrase, _mac_key(passphrase, salt)
    else:
        enc_key, mac_key = derive_keys(passphrase, salt)
    out = bytearray(dst.read_bytes())
    pages = len(out) // PAGE_SIZE

    # 只接受与 WAL 头部盐一致的帧（SQLite 用它区分世代），并额外做 HMAC 校验；
    # 只应用到最后一个 commit 帧。
    frames: list[tuple[int, bytes]] = []
    last_commit = -1
    with open(wal_path, "rb") as f:
        hdr = f.read(32)
        if len(hdr) < 32:
            return 0
        s1, s2 = struct.unpack(">II", hdr[16:24])
        while True:
            fh = f.read(24)
            if len(fh) < 24:
                break
            pgno = struct.unpack(">I", fh[0:4])[0]
            commit = struct.unpack(">I", fh[4:8])[0]
            if struct.unpack(">II", fh[8:16]) != (s1, s2):
                f.seek(PAGE_SIZE, 1)
                continue
            page = f.read(PAGE_SIZE)
            if len(page) < PAGE_SIZE:
                break
            if pgno == 0:
                continue
            frames.append((pgno, page))
            if commit:
                last_commit = len(frames) - 1

    applied = 0
    tail = b"\x00" * RESERVE
    for pgno, page in frames[:last_commit + 1]:
        if not 1 <= pgno <= pages:
            continue
        offset = -1
        for cand in ((SALT_SIZE, 0) if pgno == 1 else (0,)):
            if hmac_mod.compare_digest(
                    _page_hmac(mac_key, page, pgno, cand),
                    page[PAGE_SIZE - HMAC_SIZE:PAGE_SIZE]):
                offset = cand
                break
        if offset < 0:
            continue
        iv = page[PAGE_SIZE - RESERVE:PAGE_SIZE - RESERVE + IV_SIZE]
        dec = AES.new(enc_key, AES.MODE_CBC, iv=iv).decrypt(page[offset:PAGE_SIZE - RESERVE])
        start = (pgno - 1) * PAGE_SIZE
        if pgno == 1 and offset == SALT_SIZE:
            out[start:start + PAGE_SIZE] = SQLITE_HEADER + dec + tail
        else:
            out[start:start + PAGE_SIZE] = dec + tail
        applied += 1

    if applied:
        dst.write_bytes(bytes(out))
    return applied


def decrypt_file(src: Path, dst: Path, secret: bytes, raw: bool = False) -> None:
    """解密整个数据库文件。src 不会被修改。

    raw=True 时 secret 是 32 字节 AES 密钥（SQLCipher raw key 模式），
    否则是口令（经 PBKDF2 256000 轮派生）。
    """
    data = src.read_bytes()
    if len(data) < PAGE_SIZE:
        raise ValueError(f"文件过小，不是有效数据库: {src}")
    if data[:16] == SQLITE_HEADER:
        raise ValueError(f"文件已是明文 SQLite: {src}")

    salt = data[:SALT_SIZE]
    if raw:
        if not verify_page1_raw(data[:PAGE_SIZE], secret):
            raise ValueError(f"密钥校验失败: {src}")
        enc_key, mac_key = secret, _mac_key(secret, salt)
    else:
        if not verify_page1(data[:PAGE_SIZE], secret):
            raise ValueError(f"口令校验失败（密钥不对或数据库版本不匹配）: {src}")
        enc_key, mac_key = derive_keys(secret, salt)

    cipher = AES.new(enc_key, AES.MODE_CBC, iv=b"\x00" * IV_SIZE)  # 占位，每页重新设置 IV

    out = bytearray(SQLITE_HEADER)
    total_pages = (len(data) + PAGE_SIZE - 1) // PAGE_SIZE
    for page_no in range(total_pages):
        page = data[page_no * PAGE_SIZE:(page_no + 1) * PAGE_SIZE]
        if len(page) < PAGE_SIZE:
            page = page + b"\x00" * (PAGE_SIZE - len(page))
        if not any(page):
            out += page
            continue

        offset = SALT_SIZE if page_no == 0 else 0
        expected = _page_hmac(mac_key, page, page_no + 1, offset)
        mac_start = PAGE_SIZE - RESERVE + IV_SIZE
        if not hmac_mod.compare_digest(expected, page[mac_start:mac_start + HMAC_SIZE]):
            raise ValueError(f"第 {page_no + 1} 页 HMAC 校验失败: {src}")

        iv = page[PAGE_SIZE - RESERVE:PAGE_SIZE - RESERVE + IV_SIZE]
        cipher = AES.new(enc_key, AES.MODE_CBC, iv=iv)
        body = page[offset:PAGE_SIZE - RESERVE]
        out += cipher.decrypt(body)
        out += page[PAGE_SIZE - RESERVE:]  # 保留区原样写回

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(bytes(out))

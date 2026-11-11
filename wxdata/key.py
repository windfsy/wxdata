"""从运行中的微信进程内存里取数据库口令。

微信 4.x（Windows）把 SQLCipher 口令以 32 字节 passphrase 放在内存中，
由一个固定结构指向：

    { uint64 key_ptr; 8字节 0; uint64 0x20; uint64 0x2f; }

因此内存特征为 6 字节通配 + 10 个 0 + 0x20 + 7 个 0 + 0x2f + 7 个 0。
校验必须走 SQLCipher 口令模式（PBKDF2-HMAC-SHA512, 256000 轮），
把候选当裸 AES key 校验永远失败。
"""

from __future__ import annotations

import json
import multiprocessing as mp
import re
import struct
import sys
from pathlib import Path

from .paths import weixin_dll
from .sqlcipher import PAGE_SIZE, verify_page1
from .winmem import ProcessMemory, find_pids

STUB = re.compile(rb"(?s).{6}\x00{10}\x20\x00{7}\x2f\x00{7}")
DLL_PAT = re.compile(
    rb"\x48\xBA(.{8}).{3,8}?\x48\xBA(.{8}).{3,8}?"
    rb"\x48\xBA(.{8}).{3,8}?\x48\xBA(.{8}).{3,8}?\x48\x85\xC0", re.DOTALL)
LO, HI = 0x10000000000, 0x7F0000000000
CHUNK = 8 * 1024 * 1024
OVERLAP = 0x100

PROBES: list[tuple[str, bytes]] = []


def load_probes(db_dir: Path, limit: int = 25) -> list[tuple[str, bytes]]:
    """各库第一页，用来校验候选口令。"""
    out: list[tuple[str, bytes]] = []
    for p in sorted(db_dir.rglob("*.db")):
        if p.stat().st_size < PAGE_SIZE:
            continue
        with open(p, "rb") as f:
            page = f.read(PAGE_SIZE)
        if page[:16] == b"SQLite format 3\x00":
            continue
        out.append((str(p.relative_to(db_dir)), page))
        if len(out) >= limit:
            break
    return out


def dll_internal_keys() -> list[bytes]:
    """Weixin.dll 里 4 条连续 XOR 掩码（部分版本口令被掩码异或过）。"""
    try:
        data = weixin_dll().read_bytes()
    except Exception:
        return []
    return [b"".join(m.groups()) for m in DLL_PAT.finditer(data)]


def stub_candidates(pm: ProcessMemory) -> list[bytes]:
    cands: list[bytes] = []
    seen: set[bytes] = set()
    for base, size in pm.regions():
        off = 0
        while off < size:
            want = min(CHUNK + OVERLAP, size - off)
            data = pm.read(base + off, want)
            if not data:
                break
            for m in STUB.finditer(data):
                ptr = struct.unpack_from("<Q", data, m.start())[0]
                if not (LO < ptr < HI):
                    continue
                key = pm.read(ptr, 32)
                if key and len(key) == 32 and key not in seen:
                    seen.add(key)
                    cands.append(key)
            if want <= OVERLAP:
                break
            off += want - OVERLAP
    return cands


def _init(probes, masks):
    global PROBES, MASKS
    PROBES = probes
    MASKS = masks


def _task(cand: bytes):
    variants = [cand] + [bytes(a ^ b for a, b in zip(cand, m)) for m in MASKS]
    for pp in variants:
        for name, page1 in PROBES:
            if verify_page1(page1, pp):
                return pp, name
    return None


def find_key(db_dir: Path) -> dict | None:
    """扫描内存找到口令，返回 {"key": hex, "mode": "passphrase", "db": 命中库}。"""
    pid = next((p for p, _ in find_pids("Weixin.exe")), None)
    if not pid:
        raise RuntimeError("微信未运行（请先登录，保持客户端打开）")
    probes = load_probes(db_dir)
    if not probes:
        raise FileNotFoundError(f"目录下没有加密数据库: {db_dir}")
    with ProcessMemory(pid) as pm:
        cands = stub_candidates(pm)
    masks = dll_internal_keys()
    if not cands:
        raise RuntimeError("内存里没找到口令结构，微信版本可能不兼容")
    print(f"候选 {len(cands)}，掩码 {len(masks)}，数据库样本 {len(probes)}", flush=True)
    with mp.Pool(min(12, mp.cpu_count()), initializer=_init,
                 initargs=(probes, masks)) as pool:
        for r in pool.imap_unordered(_task, cands, chunksize=4):
            if r:
                pp, name = r
                pool.terminate()
                return {"key": pp.hex(), "mode": "passphrase", "db": name}
    return None


DEFAULT_CACHE = Path.home() / ".wxdata" / "key.json"


def save_key(info: dict, cache: Path = DEFAULT_CACHE) -> Path:
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(info), encoding="utf-8")
    try:
        cache.chmod(0o600)
    except OSError:
        pass
    return cache


def load_key(cache: Path = DEFAULT_CACHE) -> bytes | None:
    if not cache.exists():
        return None
    try:
        info = json.loads(cache.read_text(encoding="utf-8"))
        return bytes.fromhex(info["key"])
    except (ValueError, KeyError):
        return None


def get_key(db_dir: Path, cache: Path = DEFAULT_CACHE, refresh: bool = False) -> bytes:
    if not refresh:
        key = load_key(cache)
        if key:
            return key
    print("扫描微信内存获取口令 ...", flush=True)
    info = find_key(db_dir)
    if not info:
        raise RuntimeError("口令扫描失败")
    save_key(info, cache)
    print(f"口令已缓存到 {cache}（注意保密）", flush=True)
    return bytes.fromhex(info["key"])


if __name__ == "__main__":
    sys.exit(0 if get_key(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("."),
                          refresh=True) else 1)

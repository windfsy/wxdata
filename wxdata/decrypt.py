"""批量解密账号下的数据库（保持相对路径，带 WAL 叠加与完整性回退）。"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from .sqlcipher import decrypt_file, decrypt_with_wal

MIN_SIZE = 4096


def integrity_ok(path: Path) -> bool:
    """完整性检查。

    微信的 *_fts.db 在部分 SQLite 版本上跑 integrity_check 会抛
    "SQL logic error"（FTS5 影子表），这类库退化为主表可读即算通过；
    检查真正返回错误信息时仍然判失败。
    """
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            if con.execute("pragma integrity_check").fetchone()[0] == "ok":
                return True
        except sqlite3.Error:
            return con.execute("select count(*) from sqlite_master").fetchone()[0] > 0
        finally:
            con.close()
        return False
    except sqlite3.Error:
        return False


def decrypt_all(db_dir: Path, out_dir: Path, secret: bytes,
                raw: bool = False, verbose: bool = True) -> list[dict]:
    """解密 db_dir 下所有 .db 到 out_dir，返回每个库的结果。"""
    out_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []
    for src in sorted(db_dir.rglob("*.db")):
        if src.stat().st_size < MIN_SIZE:
            continue
        rel = src.relative_to(db_dir)
        dst = out_dir / rel
        t0 = time.time()
        rec = {"db": str(rel), "size": src.stat().st_size, "ok": False,
               "wal": 0, "tables": 0}
        try:
            rec["wal"] = decrypt_with_wal(src, dst, secret, raw=raw)
        except Exception as e:  # 单库失败不影响其他库
            rec["error"] = str(e)
            results.append(rec)
            if verbose:
                print(f"FAIL {rel}: {e}", flush=True)
            continue
        if not integrity_ok(dst) and rec["wal"]:
            decrypt_file(src, dst, secret, raw=raw)  # WAL 帧不可信，回退主文件
            rec["wal"] = 0
        rec["ok"] = integrity_ok(dst)
        if rec["ok"]:
            con = sqlite3.connect(f"file:{dst}?mode=ro", uri=True)
            rec["tables"] = con.execute(
                "select count(*) from sqlite_master where type='table'").fetchone()[0]
            con.close()
        rec["seconds"] = round(time.time() - t0, 1)
        results.append(rec)
        if verbose:
            print(f"{'OK ' if rec['ok'] else 'BAD'} {rel} "
                  f"{rec['size']/1048576:.1f}MB wal={rec['wal']} "
                  f"tables={rec['tables']} {rec['seconds']}s", flush=True)
    return results

"""账号目录下的数据库访问：联系人、会话分片、账号自身 wxid。"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from pathlib import Path

SELF_RE = re.compile(r"^(wxid_[0-9A-Za-z]+)")


def self_wxid(account_dir: Path) -> str:
    """账号目录名 wxid_xxx_3334 -> wxid_xxx。"""
    m = SELF_RE.match(account_dir.name)
    return m.group(1) if m else account_dir.name


def load_contacts(db_dir: Path) -> dict[str, str]:
    """username -> 备注/昵称。db_dir 为解密后的 db_storage。"""
    path = db_dir / "contact" / "contact.db"
    out: dict[str, str] = {}
    if not path.exists():
        return out
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        for username, remark, nick in con.execute(
                "select username, remark, nick_name from contact"):
            out[username] = remark or nick or username
    finally:
        con.close()
    return out


def msg_tables(con: sqlite3.Connection) -> dict[str, str]:
    """Msg_<md5(username)> -> username，仅含本分片存在的表。"""
    tables = {r[0] for r in con.execute(
        "select name from sqlite_master where type='table' and name like 'Msg_%'")}
    out: dict[str, str] = {}
    for (username,) in con.execute("select user_name from Name2Id"):
        h = "Msg_" + hashlib.md5(username.encode()).hexdigest()
        if h in tables:
            out[h] = username
    return out


def senders(con: sqlite3.Connection) -> dict[int, str]:
    """Name2Id.rowid -> username。"""
    return {r[0]: r[1] for r in con.execute("select rowid, user_name from Name2Id")}


def message_dbs(db_dir: Path) -> list[Path]:
    return sorted(p for p in (db_dir / "message").glob("*.db") if p.is_file())

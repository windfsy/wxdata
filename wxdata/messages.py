"""读取消息表，把各类型消息渲染成一行可读文本。

local_type 低 32 位是基础类型，高 32 位是应用消息子类型；
WCDB_CT_message_content == 4 表示内容被 zstd 压缩。
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from datetime import datetime
from pathlib import Path

import zstandard as zstd

from .account import load_contacts, message_dbs, msg_tables, self_wxid, senders
from .media import image_index

BASE_TYPE = "local_type & 4294967295"
GROUP_PREFIX = re.compile(r"^((?:wxid_[0-9A-Za-z]+)|(?:[0-9]+@chatroom)):\n")
TAG = re.compile(r"<[^>]+>")
_DEC = zstd.ZstdDecompressor()

TYPE_NAME = {
    1: "text", 3: "image", 34: "voice", 42: "card", 43: "video",
    47: "sticker", 48: "location", 49: "app", 50: "voip",
    10000: "system", 10002: "system",
}

APP_NAME = {
    5: "链接", 6: "文件", 19: "聊天记录", 33: "小程序", 36: "小程序",
    51: "视频号", 57: "引用", 62: "拍一拍", 63: "视频号直播", 74: "文件",
    87: "群公告", 2000: "转账", 2001: "红包", 2003: "音乐",
}


def decode_content(value, ct: int) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if ct == 4:
        try:
            return _DEC.decompress(value).decode("utf-8", "replace")
        except zstd.ZstdError:
            pass
    return value.decode("utf-8", "replace")


def _tag(text: str, name: str) -> str:
    m = re.search(rf"<{name}>(.*?)</{name}>", text, re.S)
    if not m:
        return ""
    v = m.group(1).strip()
    if v.startswith("<![CDATA[") and v.endswith("]]>"):
        v = v[9:-3]
    return v.strip()


def _attr(text: str, name: str) -> str:
    m = re.search(rf'{name}="([^"]*)"', text)
    return m.group(1) if m else ""


def render(local_type: int, raw: str) -> tuple[str, str]:
    """返回 (kind, 可读文本)。"""
    base, sub = local_type & 0xFFFFFFFF, local_type >> 32
    kind = TYPE_NAME.get(base, f"type{base}")
    if base == 1:
        return "text", raw.strip()
    if base == 3:
        size = _attr(raw, "length")
        kb = int(size) / 1024 if size.isdigit() and int(size) > 0 else 0
        return "image", "[图片]" + (f" {kb:.0f}KB" if kb else "")
    if base == 34:
        ms = _tag(raw, "voicelength") or _attr(raw, "voicelength")
        return "voice", f"[语音 {int(ms)/1000:.0f}s]" if ms.isdigit() else "[语音]"
    if base == 42:
        return "card", "[名片] " + (" ".join(filter(None, [
            _attr(raw, "nickname"), _attr(raw, "alias")])) or "")
    if base == 43:
        play = _attr(raw, "playlength")
        return "video", "[视频" + (f" {int(play)}s]" if play.isdigit() else "]")
    if base == 47:
        return "sticker", "[表情]"
    if base == 48:
        return "location", "[位置] " + (_attr(raw, "poiname") or _attr(raw, "label"))
    if base == 50:
        return "voip", "[通话]"
    if base == 49:
        at = _tag(raw, "type")
        st = int(at) if at.isdigit() else sub
        name = APP_NAME.get(st, f"应用{st}")
        title = _tag(raw, "title")
        if st == 57:
            refer = _tag(raw, "content")
            return "quote", f"[引用] {refer[:80]} ｜ {title}" if refer else f"[引用] {title}"
        if st == 6:
            size = _tag(raw, "totallen")
            extra = f" ({int(size)/1048576:.1f}MB)" if size.isdigit() and int(size) > 0 else ""
            return "file", f"[文件] {title}{extra}"
        if st == 19:
            return "chatrecord", f"[聊天记录] {title}"
        return f"app{st}", f"[{name}] {title}".strip()
    if base == 10000 or base == 10002:
        revoke = _tag(raw, "content") if "revokemsg" in raw else ""
        if revoke:
            return "system", f"[撤回] {TAG.sub('', revoke)}"
        plain = _tag(raw, "plain")
        text = plain or TAG.sub(" ", raw)
        text = re.sub(r"\s+", " ", text).strip()
        return "system", "[系统] " + text[:200]
    return kind, f"[{base}]"


def media_path(account_dir: Path, ts: int, kind: str,
               title: str = "", md5: str = "") -> Path | None:
    """能直接落到明文文件的媒体（视频、文件）返回路径。"""
    month = datetime.fromtimestamp(ts).strftime("%Y-%m")
    msg = account_dir / "msg"
    if kind == "video" and md5:
        p = msg / "video" / month / f"{md5}.mp4"
        if p.exists():
            return p
    if kind == "file" and title:
        p = msg / "file" / month / title
        if p.exists():
            return p
    return None


def image_md5_index(db_dir: Path, account_dir: Path) -> dict[str, Path]:
    """hardlink.image_hardlink_info_v4: 内容 MD5 -> msg/attach 下的 .dat 文件。"""
    hl = db_dir / "hardlink" / "hardlink.db"
    if not hl.exists():
        return {}
    con = sqlite3.connect(f"file:{hl}?mode=ro", uri=True)
    try:
        rows = con.execute(
            "select md5, file_name from image_hardlink_info_v4").fetchall()
    except sqlite3.Error:
        rows = []
    finally:
        con.close()
    if not rows:
        return {}
    files: dict[str, Path] = {}
    for p in (account_dir / "msg" / "attach").glob("*/*/Img/*.dat"):
        files.setdefault(p.name, p)
    return {str(md5): files[Path(str(name)).name] for md5, name in rows
            if str(name) in files}


def video_index(account_dir: Path) -> dict[tuple[str, int], list[Path]]:
    """(月, 字节数) -> mp4 列表。仅在拿不到 hardlink 映射时兜底。"""
    idx: dict[tuple[str, int], list[Path]] = {}
    for p in (account_dir / "msg" / "video").glob("*/*.mp4"):
        try:
            idx.setdefault((p.parent.name, p.stat().st_size), []).append(p)
        except OSError:
            continue
    return idx


def video_md5_index(db_dir: Path, account_dir: Path) -> dict[str, Path]:
    """hardlink.db: 视频文件 opaque 名 -> 内容 MD5；消息 XML 的 md5 即内容 MD5。"""
    hl = db_dir / "hardlink" / "hardlink.db"
    if not hl.exists():
        return {}
    files = {p.name: p for p in (account_dir / "msg" / "video").glob("*/*.mp4")}
    if not files:
        return {}
    out: dict[str, Path] = {}
    con = sqlite3.connect(f"file:{hl}?mode=ro", uri=True)
    try:
        rows = con.execute(
            "select md5, file_name from video_hardlink_info_v4").fetchall()
    except sqlite3.Error:
        rows = []
    finally:
        con.close()
    for md5, name in rows:
        p = files.get(Path(str(name)).name)
        if p and md5:
            out[str(md5)] = p
    return out


def iter_messages(db_dir: Path, account_dir: Path | None = None,
                  since: int = 0):
    """逐条产出消息 dict。"""
    contacts = load_contacts(db_dir)
    me = self_wxid(account_dir) if account_dir else ""
    img_idx = image_index(account_dir) if account_dir else {}
    img_md5 = image_md5_index(db_dir, account_dir) if account_dir else {}
    vid_md5 = video_md5_index(db_dir, account_dir) if account_dir else {}
    vid_idx = video_index(account_dir) if account_dir else {}
    for shard in message_dbs(db_dir):
        con = sqlite3.connect(f"file:{shard}?mode=ro", uri=True)
        try:
            try:
                tables = msg_tables(con)
            except sqlite3.DatabaseError:
                continue
            names = senders(con)
            for table, chat in tables.items():
                try:
                    cur = con.execute(
                        f'select local_id, real_sender_id, create_time, '
                        f'message_content, WCDB_CT_message_content, local_type '
                        f'from "{table}" where create_time>=?', (since,))
                    rows = cur.fetchall()
                except sqlite3.Error:
                    continue
                for local_id, sender_id, ts, content, ct, local_type in rows:
                    raw = decode_content(content, ct)
                    if not raw:
                        continue
                    sender = names.get(sender_id, "")
                    m = GROUP_PREFIX.match(raw)
                    if m:
                        sender = m.group(1)
                        raw = raw[m.end():]
                    kind, text = render(local_type, raw)
                    if not text:
                        continue
                    who = sender or chat
                    md5 = _attr(raw, "md5")
                    title = _tag(raw, "title")
                    mp = (media_path(account_dir, ts, kind, title, md5)
                          if account_dir else None)
                    if mp is None and kind == "image":
                        if md5 and md5 in img_md5:
                            mp = img_md5[md5]
                        elif img_idx:
                            h = hashlib.md5(chat.encode()).hexdigest()
                            mp = img_idx.get((h, local_id))
                    if mp is None and kind == "video":
                        if md5 and md5 in vid_md5:
                            mp = vid_md5[md5]
                        elif vid_idx:
                            size = _attr(raw, "length")
                            month = datetime.fromtimestamp(ts).strftime("%Y-%m")
                            pool = (vid_idx.get((month, int(size)))
                                    if size.isdigit() else None)
                            if pool and len(pool) == 1:
                                mp = pool[0]
                    yield {
                        "chat": chat,
                        "chat_name": contacts.get(chat, chat),
                        "sender": who,
                        "sender_name": contacts.get(who, who),
                        "self": who == me,
                        "ts": ts,
                        "local_id": local_id,
                        "type": local_type & 0xFFFFFFFF,
                        "subtype": local_type >> 32,
                        "kind": kind,
                        "text": text,
                        "media": str(mp) if mp else "",
                        "shard": shard.name,
                    }
        finally:
            con.close()

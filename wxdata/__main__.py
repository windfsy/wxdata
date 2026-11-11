"""命令行入口：python -m wxdata <命令>"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from datetime import datetime
from pathlib import Path

from .account import message_dbs, self_wxid
from .decrypt import decrypt_all
from .key import DEFAULT_CACHE, get_key
from .messages import iter_messages
from .paths import pick_account
from .voice import export_voices


def _account(name: str | None) -> Path:
    return pick_account(name)


def cmd_key(args) -> int:
    acc = _account(args.account)
    key = get_key(acc / "db_storage", DEFAULT_CACHE, refresh=args.refresh)
    print(f"口令 {key.hex()}")
    return 0


def cmd_decrypt(args) -> int:
    acc = _account(args.account)
    db_dir = acc / "db_storage"
    out = Path(args.out) if args.out else Path("data") / "decrypted"
    key = get_key(db_dir)
    results = decrypt_all(db_dir, out, key)
    bad = [r for r in results if not r["ok"]]
    print(f"完成 {len(results)} 个库，失败 {len(bad)}，输出 {out}")
    return 1 if bad else 0


def cmd_export(args) -> int:
    acc = _account(args.account)
    db_dir = Path(args.db) if args.db else Path("data") / "decrypted"
    out = Path(args.out) if args.out else Path("data") / "messages.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    kinds: collections.Counter = collections.Counter()
    with open(out, "w", encoding="utf-8") as f:
        for msg in iter_messages(db_dir, acc, since=args.since):
            if args.kinds and msg["kind"] not in args.kinds.split(","):
                continue
            f.write(json.dumps(msg, ensure_ascii=False) + "\n")
            n += 1
            kinds[msg["kind"]] += 1
            if n % 200000 == 0:
                print(f"  {n}", flush=True)
    print(f"共 {n} 条 -> {out}")
    print("类型分布:", dict(kinds.most_common()))
    return 0


def cmd_chats(args) -> int:
    acc = _account(args.account)
    db_dir = Path(args.db) if args.db else Path("data") / "decrypted"
    counts: collections.Counter = collections.Counter()
    names: dict[str, str] = {}
    last: dict[str, int] = {}
    for msg in iter_messages(db_dir, acc):
        c = msg["chat"]
        counts[c] += 1
        names[c] = msg["chat_name"]
        last[c] = msg["ts"]
    print(f"{len(counts)} 个会话")
    for chat, n in counts.most_common(args.top):
        t = datetime.fromtimestamp(last[chat]).strftime("%Y-%m-%d")
        print(f"{n:>8}  {t}  {names[chat]}  {chat}")
    return 0


def cmd_voices(args) -> int:
    acc = _account(args.account)
    db_dir = Path(args.db) if args.db else Path("data") / "decrypted"
    out = Path(args.out) if args.out else Path("data") / "voices"
    n = export_voices(db_dir, out, limit=args.limit)
    print(f"导出 {n} 条语音 -> {out}")
    return 0


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    p = argparse.ArgumentParser(prog="wxdata", description="微信 4.x 本地数据提取")
    p.add_argument("--account", help="账号目录名或 wxid 前缀，默认取数据库最大的账号")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("key", help="从微信内存取数据库口令并缓存")
    k.add_argument("--refresh", action="store_true", help="忽略缓存重新扫描")
    k.set_defaults(func=cmd_key)

    d = sub.add_parser("decrypt", help="解密 db_storage 下所有数据库")
    d.add_argument("--out", help="输出目录，默认 data/decrypted")
    d.set_defaults(func=cmd_decrypt)

    e = sub.add_parser("export", help="导出消息为 JSONL")
    e.add_argument("--db", help="解密后的数据库目录，默认 data/decrypted")
    e.add_argument("--out", help="输出文件，默认 data/messages.jsonl")
    e.add_argument("--since", type=int, default=0, help="起始时间戳（秒）")
    e.add_argument("--kinds", help="只导出这些类型，逗号分隔，如 text,image")
    e.set_defaults(func=cmd_export)

    c = sub.add_parser("chats", help="列出会话与消息量")
    c.add_argument("--db", help="解密后的数据库目录")
    c.add_argument("--top", type=int, default=30)
    c.set_defaults(func=cmd_chats)

    v = sub.add_parser("voices", help="从媒体库导出语音为 mp3")
    v.add_argument("--db", help="解密后的数据库目录")
    v.add_argument("--out", help="输出目录，默认 data/voices")
    v.add_argument("--limit", type=int, help="最多导出多少条")
    v.set_defaults(func=cmd_voices)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

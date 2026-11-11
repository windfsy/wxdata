"""Match WeChat 4.x local mp4 files to video messages (read-only).

Findings:
  * hardlink.db -> video_hardlink_info_v4 maps
        md5 (content MD5 of the plaintext mp4) <-> file_name (opaque local ID)
    The local filename is NOT the content MD5 and is not derivable from the XML.
  * The message XML <videomsg md5="..."> equals the mp4 content MD5.
    Fallbacks: newmd5, rawmd5.
  * So: hardlink.md5 == XML md5 is an exact join.  Month+size is not needed.

Usage:
    python match_video.py
    python match_video.py --csv video_map.csv
"""

from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import glob
import json
import os
import re
import sqlite3
import sys

try:
    import zstandard
except ImportError:  # message_content may be plain XML
    zstandard = None

DEFAULT_DEC = r"C:\Users\berry\Auto\WeChatDigest\data\decrypted"
DEFAULT_VIDEO = (r"C:\Users\berry\Documents\Tencent\wechat\xwechat_files"
                 r"\wxid_nw2wl0yt5h2s12_3334\msg\video")
ATTRS = re.compile(r'(\w+)="([^"]*)"')


def decompress(blob: bytes) -> bytes:
    if blob[:4] == b"\x28\xb5\x2f\xfd" and zstandard:
        try:
            return zstandard.ZstdDecompressor().decompress(blob)
        except Exception:
            return blob
    return blob


def load_messages(dec_dir: str) -> list[dict]:
    out: list[dict] = []
    for db in sorted(glob.glob(os.path.join(dec_dir, "message", "message_*.db")) +
                     glob.glob(os.path.join(dec_dir, "message", "biz_message_*.db"))):
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        for table, in con.execute(
                "select name from sqlite_master where type='table' and name like 'Msg_%'"):
            try:
                rows = con.execute(
                    f"select local_id,create_time,message_content from '{table}' "
                    "where (local_type & 4294967295)=43").fetchall()
            except sqlite3.Error:
                continue
            for lid, when, content in rows:
                if not content:
                    continue
                text = decompress(content).decode("utf-8", "replace")
                attrs = dict(ATTRS.findall(text))
                if not any(attrs.get(f) for f in ("md5", "newmd5", "rawmd5")):
                    continue
                out.append({
                    "local_id": lid,
                    "create_time": when,
                    "month": dt.datetime.fromtimestamp(when).strftime("%Y-%m"),
                    "table": table,
                    "db": os.path.basename(db),
                    **attrs,
                })
        con.close()
    return out


def load_hardlink(dec_dir: str) -> dict[str, str]:
    path = os.path.join(dec_dir, "hardlink", "hardlink.db")
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    return {os.path.basename(fn): md5 for md5, fn in
            con.execute("select md5,file_name from video_hardlink_info_v4")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--decrypted", default=DEFAULT_DEC)
    ap.add_argument("--video", default=DEFAULT_VIDEO)
    ap.add_argument("--csv", default="")
    ap.add_argument("--verify", action="store_true", help="re-hash files (slow)")
    args = ap.parse_args()

    import hashlib
    hl = load_hardlink(args.decrypted)
    msgs = load_messages(args.decrypted)
    index: dict[str, list[dict]] = collections.defaultdict(list)
    for m in msgs:
        for field in ("md5", "newmd5", "rawmd5"):
            if m.get(field):
                index[m[field]].append(m)

    files = sorted(glob.glob(os.path.join(args.video, "*", "*.mp4")))
    rows = []
    matched = 0
    cross_month = 0
    per_month = collections.Counter()
    for path in files:
        name = os.path.basename(path)
        month = os.path.basename(os.path.dirname(path))
        size = os.path.getsize(path)
        md5 = hl.get(name, "")
        if args.verify:
            md5 = hashlib.md5(open(path, "rb").read()).hexdigest()
        hits = index.get(md5, []) if md5 else []
        m = hits[0] if hits else None
        if m:
            matched += 1
            cross_month += (m["month"] != month)
        per_month[(month, bool(m))] += 1
        rows.append({
            "file": name, "month": month, "size": size, "md5": md5,
            "matched": bool(m),
            "create_time": m["create_time"] if m else "",
            "msg_month": m["month"] if m else "",
            "local_id": m["local_id"] if m else "",
            "db": m["db"] if m else "",
            "fromusername": m.get("fromusername", "") if m else "",
            "playlength": m.get("playlength", "") if m else "",
            "xml_length": m.get("length", "") if m else "",
        })

    file_md5s = {hl[os.path.basename(p)] for p in files if hl.get(os.path.basename(p))}
    msg_has_file = sum(1 for m in msgs if any(m.get(f) in file_md5s
                                             for f in ("md5", "newmd5", "rawmd5")))
    print(f"files={len(files)} matched={matched} unmatched={len(files)-matched} "
          f"cross_month={cross_month} in_hardlink={sum(1 for r in rows if r['md5'])}")
    print(f"video_messages={len(msgs)} messages_with_local_file={msg_has_file}")
    print("month coverage (files, matched):")
    for mo in sorted({k[0] for k in per_month}):
        print(f"  {mo}: {per_month[(mo, False)] + per_month[(mo, True)]:4d} "
              f"{per_month[(mo, True)]:4d}")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8-sig") as fp:
            w = csv.DictWriter(fp, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        print(f"csv -> {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

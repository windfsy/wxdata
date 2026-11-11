"""语音消息：从 media_*.db 的 VoiceInfo 表取出 silk 数据，转成 mp3。

微信 PC 4.x 不把语音落成文件，语音内容存在 SQLite 的 BLOB 里；
播放时解成 PCM 后即丢弃，所以磁盘上找不到 .silk / .amr。
"""

from __future__ import annotations

import hashlib
import multiprocessing as mp
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import pilk


def iter_voices(db_dir: Path):
    """产出 (chat, local_id, create_time, silk_bytes)。"""
    for shard in sorted((db_dir / "message").glob("media_*.db")):
        con = sqlite3.connect(f"file:{shard}?mode=ro", uri=True)
        try:
            names = {rid: u for rid, u in con.execute(
                "select rowid, user_name from Name2Id")}
            for cid, ts, lid, data in con.execute(
                    "select chat_name_id, create_time, local_id, voice_data "
                    "from VoiceInfo"):
                chat = names.get(cid)
                if chat and data:
                    yield chat, lid, ts, data
        finally:
            con.close()


def voice_name(chat: str, ts: int, local_id: int, suffix: str = ".mp3") -> str:
    return f"{hashlib.md5(chat.encode()).hexdigest()[:8]}/{ts}_{local_id}{suffix}"


def _convert(task) -> bool:
    data, dst, bitrate = task
    d = Path(tempfile.mkdtemp(prefix="wxvoice_"))
    silk, wav = d / "v.silk", d / "v.wav"
    try:
        silk.write_bytes(data)
        pilk.silk_to_wav(str(silk), str(wav))
        dst.parent.mkdir(parents=True, exist_ok=True)
        ffmpeg = shutil.which("ffmpeg")
        if ffmpeg:
            subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-i", str(wav),
                            "-ac", "1", "-ar", "24000", "-b:a", bitrate, str(dst)],
                           check=True, capture_output=True)
        else:
            shutil.copyfile(wav, dst.with_suffix(".wav"))
        return True
    except Exception:
        return False
    finally:
        shutil.rmtree(d, ignore_errors=True)


def export_voices(db_dir: Path, out_dir: Path, limit: int | None = None,
                  bitrate: str = "32k", workers: int | None = None) -> int:
    """把语音导出成 mp3（目标已存在则跳过），返回新导出条数。"""
    out_dir.mkdir(parents=True, exist_ok=True)
    workers = workers or min(8, max(1, (os.cpu_count() or 4) - 2))
    todo = []
    for chat, lid, ts, data in iter_voices(db_dir):
        dst = out_dir / voice_name(chat, ts, lid)
        if dst.exists():
            continue
        todo.append((data, dst, bitrate))
        if limit and len(todo) >= limit:
            break
    total, done = len(todo), 0
    if not todo:
        return 0
    with mp.Pool(workers) as pool:
        for ok in pool.imap_unordered(_convert, todo, chunksize=16):
            done += 1
            if done % 500 == 0:
                print(f"  {done}/{total}", file=sys.stderr, flush=True)
    return done

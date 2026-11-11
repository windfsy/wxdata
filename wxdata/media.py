"""本地缓存里的图片与表情。

- `cache/<月>/Message/<md5(chat)>/Thumb/<local_id>_<ts>_thumb.jpg`
  客户端渲染过的缩略图（明文 JPEG，多为链接/视频封面）
- `cache/<月>/Message/<md5(chat)>/ImageTemp/<local_id>_<ts>_mid_temp_convert`
  打开过的图片，wxgf 容器（ffmpeg 可直接解）
- `cache/<月>/Emoticon/<前两位>/<md5>`
  表情包缓存，内容是加密的（与图片同一套密钥，尚未拿到）

注意文件名里的 ts 是客户端渲染时间，不是消息时间；映射用 local_id。
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path


def chat_cache_dirs(account_dir: Path, chat: str) -> list[Path]:
    h = hashlib.md5(chat.encode()).hexdigest()
    return sorted((account_dir / "cache").glob(f"*/Message/{h}"))


def image_index(account_dir: Path) -> dict[tuple[str, int], Path]:
    """一次扫描缓存：((md5(chat), local_id) -> 图片文件)。ImageTemp 优先。"""
    idx: dict[tuple[str, int], Path] = {}
    for mdir in (account_dir / "cache").glob("*/Message/*"):
        if not mdir.is_dir():
            continue
        h = mdir.name
        for p in (mdir / "ImageTemp").glob("*"):
            lid = p.name.split("_")[0]
            if lid.isdigit() and p.is_file():
                idx.setdefault((h, int(lid)), p)
        for p in (mdir / "Thumb").glob("*"):
            lid = p.name.split("_")[0]
            if (lid.isdigit() and p.is_file()
                    and p.suffix.lower() in (".jpg", ".png")):
                idx.setdefault((h, int(lid)), p)
    return idx


def cached_image(account_dir: Path, chat: str, local_id: int) -> Path | None:
    """打开过的图片（wxgf），按 local_id 匹配。"""
    for d in chat_cache_dirs(account_dir, chat):
        for p in (d / "ImageTemp").glob(f"{local_id}_*"):
            if p.is_file():
                return p
    return None


def cached_thumb(account_dir: Path, chat: str, local_id: int) -> Path | None:
    for d in chat_cache_dirs(account_dir, chat):
        for p in (d / "Thumb").glob(f"{local_id}_*"):
            if p.is_file() and p.suffix.lower() in (".jpg", ".png"):
                return p
    return None


def convert_wxgf(src: Path, dst: Path) -> bool:
    """wxgf -> jpg（依赖 ffmpeg）。"""
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(src),
                        "-frames:v", "1", "-q:v", "3", str(dst)],
                       check=True, capture_output=True)
        return dst.exists()
    except Exception:
        return False

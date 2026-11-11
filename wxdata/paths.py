"""微信安装路径与数据目录的自动探测。"""

from __future__ import annotations

import winreg
from pathlib import Path


def install_dir() -> Path:
    """微信安装目录（含 Weixin.exe / Weixin.dll）。"""
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Tencent\Weixin") as key:
        path, _ = winreg.QueryValueEx(key, "InstallPath")
    return Path(path)


def weixin_dll() -> Path:
    """Weixin.dll（位于版本号子目录中，取版本最高的）。"""
    found = [p for p in install_dir().rglob("Weixin.dll") if p.is_file()]
    if not found:
        raise FileNotFoundError(f"安装目录下未找到 Weixin.dll: {install_dir()}")
    return max(found, key=lambda p: p.parent.name)


def data_root() -> Path:
    """微信数据根目录（xwechat_files 所在处）。"""
    candidate = Path.home() / "Documents" / "Tencent" / "wechat" / "xwechat_files"
    if candidate.is_dir():
        return candidate
    # 兜底：递归找一下（用户可能改过保存路径）
    for child in (Path.home() / "Documents").rglob("xwechat_files"):
        return child
    raise FileNotFoundError("未找到 xwechat_files 数据目录")


def accounts() -> list[Path]:
    """所有账号目录（db_storage 存在即为有效账号）。"""
    return [p for p in data_root().iterdir()
            if p.is_dir() and (p / "db_storage").is_dir()]


def pick_account(wxid: str | None = None) -> Path:
    """选择账号目录；默认取数据库最大的那个（通常是主账号）。"""
    found = accounts()
    if not found:
        raise FileNotFoundError("未找到任何微信账号的数据目录")
    if wxid:
        for p in found:
            if p.name.startswith(wxid):
                return p
        raise FileNotFoundError(f"未找到账号: {wxid}")
    return max(found, key=lambda p: sum(f.stat().st_size for f in p.rglob("*.db")))

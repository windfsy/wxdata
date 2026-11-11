"""Windows 进程内存读取（ctypes，无第三方依赖）。"""

from __future__ import annotations

import ctypes
from ctypes import wintypes

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
TH32CS_SNAPPROCESS = 0x00000002
MAX_PATH = 260
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
REGION_CAP = 500 * 1024 * 1024

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * MAX_PATH),
    ]


def find_pids(*exe_names: str) -> list[tuple[int, str]]:
    """按可执行文件名查找进程，返回 [(pid, exe_name), ...]。"""
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == -1:
        return []
    entries: list[tuple[int, str]] = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        wanted = {name.lower() for name in exe_names}
        while ok:
            if entry.szExeFile.lower() in wanted:
                entries.append((int(entry.th32ProcessID), entry.szExeFile))
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return entries


class ProcessMemory:
    """只读访问目标进程内存。"""

    def __init__(self, pid: int):
        self.pid = pid
        self.handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
        if not self.handle:
            raise OSError(f"无法打开进程 {pid}，需要与微信相同的用户权限")

    def close(self) -> None:
        if self.handle:
            kernel32.CloseHandle(self.handle)
            self.handle = 0

    def __enter__(self) -> "ProcessMemory":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def regions(self, types: tuple[int, ...] = (MEM_PRIVATE,)) -> list[tuple[int, int]]:
        """已提交的内存区域 [(基址, 大小), ...]，默认只看私有内存。"""
        result: list[tuple[int, int]] = []
        mbi = _MEMORY_BASIC_INFORMATION()
        address = 0
        while kernel32.VirtualQueryEx(self.handle, ctypes.c_void_p(address),
                                      ctypes.byref(mbi), ctypes.sizeof(mbi)):
            if mbi.State == MEM_COMMIT and mbi.Type in types:
                result.append((int(mbi.BaseAddress), int(mbi.RegionSize)))
            address += mbi.RegionSize
            if address > 0x7FFFFFFFFFFF:
                break
        return result

    def readable_regions(self) -> list[tuple[int, int]]:
        """所有可读的已提交区域（不限内存类型），用于密钥扫描。"""
        result: list[tuple[int, int]] = []
        mbi = _MEMORY_BASIC_INFORMATION()
        address = 0
        while kernel32.VirtualQueryEx(self.handle, ctypes.c_void_p(address),
                                      ctypes.byref(mbi), ctypes.sizeof(mbi)):
            size = int(mbi.RegionSize)
            if (mbi.State == MEM_COMMIT and mbi.Protect in READABLE
                    and 0 < size < REGION_CAP):
                result.append((int(mbi.BaseAddress), size))
            address += size
            if address > 0x7FFFFFFFFFFF:
                break
        return result

    def read(self, address: int, size: int) -> bytes:
        buf = ctypes.create_string_buffer(size)
        read = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(self.handle, ctypes.c_void_p(address), buf,
                                        size, ctypes.byref(read))
        if not ok:
            return b""
        return buf.raw[:read.value]

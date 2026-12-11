"""
Windows 原生鼠标输入与进程完整性级别探测（零第三方依赖）。

为什么不用 pyautogui：
  1. 真解释器未安装该包，coord 模式会因 ImportError 直接失败（实测现场）。
  2. 更关键的是 UIPI：iNode 主进程为 High 完整性级别，Medium 进程用
     SendInput / mouse_event 注入的事件会被内核丢弃，装包也无效。
     本模块用 SendInput 并检查返回值，能在被拦截时给出明确错误。

只提供两个能力：
  - click_at(x, y)：向左键单击屏幕绝对坐标；返回 True 或抛异常。
  - integrity_level(pid) / current_integrity_level()：读令牌完整性级别 RID。
"""

from __future__ import annotations

import contextlib
import ctypes
import time
from ctypes import wintypes

ULONG_PTR = ctypes.c_size_t  # 64 位下指针宽度


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class INPUTUNION(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("u", INPUTUNION)]


INPUT_MOUSE = 0
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004

INTEGRITY_NAMES = {
    0x1000: "Low",
    0x2000: "Medium",
    0x2100: "Medium+",
    0x3000: "High",
    0x4000: "System",
    0x5000: "Protected",
}


def integrity_name(rid: int | None) -> str:
    if rid is None:
        return "未知"
    return INTEGRITY_NAMES.get(rid, "RID=0x%x" % rid)


# --- 完整性级别 ------------------------------------------------------------

_TOKEN_QUERY = 0x0008
_TOKEN_INTEGRITY_LEVEL = 25
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TokenMandatoryLabel(ctypes.Structure):
    _fields_ = [("Label", _SidAndAttributes)]


def _setup_integrity_api() -> None:
    adv = ctypes.windll.advapi32
    k32 = ctypes.windll.kernel32
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                     ctypes.POINTER(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                        ctypes.c_void_p, wintypes.DWORD,
                                        ctypes.POINTER(wintypes.DWORD)]
    adv.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    adv.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    adv.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    adv.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE


def integrity_level(pid: int) -> int | None:
    """返回进程令牌完整性级别 RID；无法读取返回 None。"""
    if not str(sys_platform()).startswith("win"):
        return None
    _setup_integrity_api()
    adv = ctypes.windll.advapi32
    k32 = ctypes.windll.kernel32
    hproc = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not hproc:
        return None
    try:
        htok = wintypes.HANDLE()
        if not adv.OpenProcessToken(hproc, _TOKEN_QUERY, ctypes.byref(htok)):
            return None
        try:
            buf = (ctypes.c_byte * 512)()
            need = wintypes.DWORD()
            if not adv.GetTokenInformation(htok, _TOKEN_INTEGRITY_LEVEL,
                                           buf, len(buf), ctypes.byref(need)):
                return None
            label = ctypes.cast(buf, ctypes.POINTER(_TokenMandatoryLabel)).contents
            sid = label.Label.Sid
            if not sid:
                return None
            count = adv.GetSidSubAuthorityCount(sid)[0]
            if count < 1:
                return None
            return int(adv.GetSidSubAuthority(sid, count - 1)[0])
        finally:
            k32.CloseHandle(htok)
    finally:
        k32.CloseHandle(hproc)


def current_integrity_level() -> int | None:
    import os
    return integrity_level(os.getpid())


def is_admin() -> bool:
    """当前进程是否已提升（UAC 管理员）。"""
    if not str(sys_platform()).startswith("win"):
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def sys_platform() -> str:
    import sys
    return sys.platform


# --- 原生点击 --------------------------------------------------------------

def click_at(x: int, y: int, *, settle: float = 0.10) -> bool:
    """
    向屏幕绝对坐标 (x, y) 发一次左键单击。

    返回 True 表示两个输入事件都被系统接受。
    若被 UIPI 拦截，SendInput 返回 0，抛 PermissionError 并给出提权提示。
    """
    if not str(sys_platform()).startswith("win"):
        raise RuntimeError("click_at 仅支持 Windows")
    user32 = ctypes.windll.user32
    user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
    user32.SetCursorPos.restype = wintypes.BOOL
    user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
    user32.SendInput.restype = wintypes.UINT

    old = wintypes.POINT()
    user32.GetCursorPos(ctypes.byref(old))
    if not user32.SetCursorPos(int(x), int(y)):
        raise OSError(ctypes.get_last_error(), "SetCursorPos 失败")
    try:
        time.sleep(settle)
        events = (INPUT * 2)()
        for idx, flag in enumerate((MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP)):
            events[idx].type = INPUT_MOUSE
            events[idx].u.mi.dwFlags = flag
        sent = user32.SendInput(2, events, ctypes.sizeof(INPUT))
        if sent != 2:
            err = ctypes.get_last_error()
            raise PermissionError(
                err,
                "SendInput 仅注入 %d/2 个事件（错误 %d）。"
                "通常是 UIPI 拦截：请以管理员身份运行本工具。" % (sent, err))
        time.sleep(0.08)  # 给目标窗口处理点击的时间
        return True
    finally:
        # 光标复位，避免干扰用户当前鼠标位置
        with contextlib.suppress(Exception):
            user32.SetCursorPos(old.x, old.y)

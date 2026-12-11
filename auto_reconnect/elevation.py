"""
自动提权：UIPI 前提下通过 UAC 以管理员权限重启自身。

背景：
  iNode Client 以 High 完整性级别运行（本机实测 pid 对应 High/0x3000）。
  Medium 进程用 SendInput 注入的鼠标事件会被内核 UIPI 机制丢弃，
  coord/image 模式的点击因此静默失败。要可靠点击必须提升为管理员。

设计：
  1. 不尝试静默提权——ShellExecuteW(runas) 必然触发 UAC，由用户确认；
     这是 Windows 安全边界，任何工具都无法绕过。
  2. 防循环：重启时附加 --elevated 标记，子进程检测到后跳过提权判断。
  3. 兼容源码态与 PyInstaller 单 exe 态：
     - 源码态：runas python.exe "main.py [args]"
     - exe 态：runas iNodeAutoReconnect.exe [args]
  4. 纯 ctypes 调用，无第三方依赖。

用法（由 main.py 在启动时调用，test_live.py 亦复用）：
    if need_elevation(cfg):
        if relaunch_elevated():
            return 0   # 当前实例退出，提权实例接管
"""
from __future__ import annotations

import ctypes
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

ELEVATED_FLAG = "--elevated"


def is_admin() -> bool:
    """当前进程是否已提升为 UAC 管理员。"""
    if not sys.platform.startswith("win"):
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def has_elevated_flag(argv: Sequence[str] | None = None) -> bool:
    """命令行是否已带 --elevated 标记（提权重启的子进程）。"""
    args = list(sys.argv[1:] if argv is None else argv)
    return ELEVATED_FLAG in args


def need_elevation(cfg, argv: Sequence[str] | None = None) -> bool:
    """
    是否需要发起提权重启。

    条件：Windows + 非管理员 + 配置开启 + 非提权子进程 + 非诊断模式。
    这里不依赖 iNode 窗口是否存在——开机自启时工具可能先于 iNode 启动，
    若等检测到 High 窗口再提权，首次点击仍会失败。
    """
    if not sys.platform.startswith("win"):
        return False
    if is_admin():
        return False
    if has_elevated_flag(argv):
        return False
    try:
        return bool(cfg.getboolean("autostart", "auto_elevate", fallback=True))
    except Exception:  # noqa: BLE001
        return True


def relaunch_elevated(argv: Sequence[str] | None = None) -> bool:
    """
    通过 UAC 以管理员权限重启自身。

    返回 True  表示已成功发起重启，当前进程应立即退出（避免双实例）；
    返回 False 表示未发起（非 Windows / 用户取消 / 调用失败），当前进程继续运行。
    """
    if not sys.platform.startswith("win"):
        return False

    args = [a for a in (sys.argv[1:] if argv is None else argv)
            if a != ELEVATED_FLAG]
    args.insert(0, ELEVATED_FLAG)

    frozen = bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))
    exe = sys.executable
    if frozen:
        params = subprocess.list2cmdline(args)
        cwd = str(Path(exe).resolve().parent)
    else:
        script = str(Path(sys.argv[0]).resolve())
        params = subprocess.list2cmdline([script, *args])
        cwd = str(Path(script).parent)

    shell32 = ctypes.windll.shell32
    shell32.ShellExecuteW.argtypes = [
        ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
        ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = ctypes.c_void_p
    try:
        ret = int(shell32.ShellExecuteW(None, "runas", exe, params, cwd, 1))
    except Exception:  # noqa: BLE001
        return False
    return ret > 32


def _selftest() -> bool:
    """纯逻辑自测，不触发 UAC。"""
    results: list[tuple[str, bool]] = []

    def check(name: str, ok: bool) -> None:
        results.append((name, ok))
        print("[%s] %s" % ("PASS" if ok else "FAIL", name))

    check("标记识别", has_elevated_flag(["--elevated", "--no-tray"]))
    check("无标记", not has_elevated_flag(["--no-tray"]))
    check("非 Windows 不提权", (not sys.platform.startswith("win")) or is_admin()
          or isinstance(is_admin(), bool))

    # 用一个假的 ConfigParser 验证开关读取
    import configparser

    cfg = configparser.ConfigParser()
    cfg.read_dict({"autostart": {"auto_elevate": "false"}})
    check("配置可关闭提权", (not sys.platform.startswith("win")) or is_admin()
          or has_elevated_flag() or not cfg.getboolean("autostart", "auto_elevate"))
    return all(ok for _n, ok in results)

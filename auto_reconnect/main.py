"""
iNode 掉线自动重连托盘工具 —— 主入口。

职责：
  - 主线程运行 pystray 托盘（必须在主线程）；检测/重连在 daemon 线程。
  - 托盘三态：绿=在线，黄=重连中，红=失败/暂停。
  - 右键菜单：立即重连 / 查看日志 / 暂停监测 / 退出。
  - 全程不结束、不重启 iNode 进程。

用法：
  python main.py               启动托盘
  python main.py --no-tray     无托盘运行（调试/服务场景）
  python main.py --selftest    仅运行内置自测，不启动托盘
"""

from __future__ import annotations

import argparse
import configparser
import contextlib
import ctypes
import logging
import os
import re
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from logging.handlers import RotatingFileHandler
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

import daily_stats  # noqa: E402
import elevation  # noqa: E402
import install_autostart  # noqa: E402
import liveness  # noqa: E402
import monitor  # noqa: E402
import nic_control  # noqa: E402
import portal_login  # noqa: E402
import reboot  # noqa: E402
import reconnect  # noqa: E402
import recovery  # noqa: E402
import toast  # noqa: E402
import win_gui  # noqa: E402

LOG = logging.getLogger("inode.main")
STATE = {"icon": None}


def is_frozen() -> bool:
    """是否为 PyInstaller 单文件运行环境。"""
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def app_dir() -> Path:
    """
    可写工作目录：单 exe 时为 exe 所在目录（持久、用户可编辑），
    源码运行时为脚本目录。日志与 config.ini 都落在这里。
    """
    return Path(sys.executable).resolve().parent if is_frozen() else BASE_DIR


# ---------------------------------------------------------------------------
# 配置读取
# ---------------------------------------------------------------------------
def load_config(path: str | None = None) -> configparser.ConfigParser:
    cfg = configparser.ConfigParser()
    if path:
        cfg_path = Path(path)
    else:
        cfg_path = app_dir() / "config.ini"
        # 单 exe 首次运行：从内嵌模板释放可编辑配置与目标池到 exe 同目录
        if not cfg_path.exists():
            tpl = resource_path("config.default.ini")
            if tpl.exists():
                cfg_path.write_bytes(tpl.read_bytes())
                LOG.info("首次运行，已释放默认配置到: %s", cfg_path)
        pool_dst = app_dir() / "target_pools.json"
        if not pool_dst.exists():
            pool_src = resource_path("target_pools.json")
            if pool_src.exists():
                pool_dst.write_bytes(pool_src.read_bytes())
                LOG.info("首次运行，已释放探测目标池到: %s", pool_dst)
    if not cfg_path.exists():
        raise RuntimeError("配置文件不存在: %s" % cfg_path)
    # 配置迁移：单 exe 只在首次运行释放 config.ini，旧部署会永远保留
    # 旧默认值 interval=30。这里检测到旧值时自动升级为 300（5 分钟），
    # 用文本替换保留原文件注释与格式。
    try:
        raw = cfg_path.read_text(encoding="utf-8")
        if re.search(r"(?m)^\s*interval\s*=\s*30\s*$", raw):
            migrated = re.sub(r"(?m)^(\s*interval\s*=\s*)30\s*$", r"\g<1>300", raw)
            cfg_path.write_bytes(migrated.replace("\r\n", "\n").encode("utf-8"))
            LOG.info("配置迁移: probe.interval 30 -> 300 秒（5 分钟）")
    except Exception as exc:  # noqa: BLE001
        LOG.debug("配置迁移跳过: %s", exc)
    cfg.read(cfg_path, encoding="utf-8")
    return cfg


def _csv(value: str) -> list[str]:
    return [x.strip() for x in value.split(",") if x.strip()]


class SessionFormatter(logging.Formatter):
    """带会话字段的日志格式；未携带 session 的记录填 '-'（恢复序列可 grep 关联）。"""

    def format(self, record: logging.LogRecord) -> str:
        record.__dict__.setdefault("session", "-")
        return super().format(record)


def setup_logging(cfg: configparser.ConfigParser) -> Path:
    log_rel = cfg.get("log", "path", fallback="logs/reconnect.log")
    log_path = Path(log_rel)
    if not log_path.is_absolute():
        log_path = app_dir() / log_path
    log_path.parent.mkdir(parents=True, exist_ok=True)

    fmt = SessionFormatter(
        "%(asctime)s [%(levelname)s] [%(session)s] %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    fh = RotatingFileHandler(
        str(log_path),
        maxBytes=cfg.getint("log", "max_bytes", fallback=1048576),
        backupCount=cfg.getint("log", "backup_count", fallback=7),
        encoding="utf-8",
    )
    fh.setFormatter(fmt)
    root.addHandler(fh)
    # 健壮性：windowed（--noconsole）exe 的 sys.stdout 为 None，
    # 直接 StreamHandler(None) 会在每次写日志时抛异常。此时只保留文件日志。
    if sys.stdout is not None:
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        root.addHandler(sh)
    return log_path


def log_startup_banner(cfg: configparser.ConfigParser, dry_run: bool,
                       log_path: Path, nic_name: str,
                       ping_n: int, http_n: int) -> None:
    """启动横幅：一行一个关键配置，排查问题先看这段（环境快照）。"""
    frozen = "单exe" if is_frozen() else "源码"
    admin = "是" if nic_control.is_admin() else "否（coord 点击与 netsh 可能被拦）"
    installed = "已安装" if install_autostart.is_installed() else "未安装"
    lines = [
        "iNode 自动重连启动 | 形态=%s | 管理员=%s | 自启=%s" % (frozen, admin, installed),
        "DRY_RUN=%s（%s）" % (
            dry_run,
            "演练模式：只记日志，不翻转网卡、不真重启" if dry_run
            else "真实执行：网卡翻转与整机重启均生效"),
        "恢复路径: enabled=%s nic=%r countdown=%.0fs idle_gate=%.0fmin"
        " max/day=%d cooldown=%.0fmin"
        % (cfg.getboolean("recovery", "enabled", fallback=True),
           nic_name or "自动选择",
           cfg.getfloat("recovery", "countdown_seconds", fallback=180.0),
           cfg.getfloat("recovery", "idle_gate_minutes", fallback=10.0),
           cfg.getint("recovery", "max_reboots_per_day", fallback=2),
           cfg.getfloat("recovery", "cooldown_minutes", fallback=30.0)),
        "探测: 常规=%.0fs 失败重试=%.0fs 阈值=%d 池 ping=%d http=%d"
        % (cfg.getfloat("probe", "interval", fallback=300.0),
           cfg.getfloat("probe", "retry_interval", fallback=15.0),
           cfg.getint("probe", "threshold", fallback=2),
           ping_n, http_n),
        "日志: %s" % log_path,
    ]
    LOG.info("=" * 74)
    for ln in lines:
        LOG.info(ln)
    LOG.info("=" * 74)


# ---------------------------------------------------------------------------
# GUI 点击实现（延迟导入；不安装依赖时仍能启动并记日志）
# ---------------------------------------------------------------------------
def find_main_window_info(cfg: configparser.ConfigParser):
    """
    返回主窗口 WindowInfo；找不到返回 None。

    关键：必须连隐藏窗口一起枚举——iNode 收在托盘时主窗口可能 IsWindowVisible=False
    或最小化（坐标 -32000），只枚举可见窗或按面积盲选都会错选到工具提示小窗。
    这里优先选 Qt5QWindowIcon 主窗类，其次按正常屏幕面积取最大，排除
    GDI+ Hook / 下拉阴影 / 工具提示等附属窗。
    """
    keyword = cfg.get("gui", "title_keyword", fallback="iNode")
    if sys.platform.startswith("win"):
        import gui_probe
        found = gui_probe.list_windows_ctypes(keyword, include_hidden=True)
        if found:
            main_wins = [w for w in found if w.class_name == "Qt5QWindowIcon"]
            pool = main_wins or found
            main_win = max(pool, key=lambda w: w.area)
            if not main_win.visible or main_win.iconic:
                LOG.info("主窗口当前隐藏/最小化: hwnd=%s visible=%s iconic=%s",
                         main_win.handle, main_win.visible, main_win.iconic)
            return main_win
    return None


def find_inode_window(cfg: configparser.ConfigParser):
    """返回 (hwnd, pid)；找不到返回 (0, 0)。"""
    info = find_main_window_info(cfg)
    return (info.handle, info.pid) if info else (0, 0)


def _force_foreground(hwnd: int) -> bool:
    """
    强制把窗口带到前台，绕过 SetForegroundWindow 的前台锁定限制。

    Windows 只允许「最近获得输入的进程」切换前台，后台进程直接调用
    SetForegroundWindow 会静默失败（返回 0 但窗口仍在后面），导致
    SendInput 全局坐标点击落到别的窗口上。标准解法：临时 AttachThreadInput
    到当前前台线程共享输入状态，配合 BringWindowToTop；仍失败再用
    模拟 ALT 键释放兜底（系统允许响应过 Alt 键的进程切换前台）。
    """
    if not sys.platform.startswith("win"):
        return True
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    fg = user32.GetForegroundWindow()
    fg_tid = user32.GetWindowThreadProcessId(fg, None) if fg else 0
    cur_tid = kernel32.GetCurrentThreadId()
    attached = False
    try:
        if fg_tid and fg_tid != cur_tid:
            attached = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
    finally:
        if attached:
            user32.AttachThreadInput(cur_tid, fg_tid, False)
    if user32.GetForegroundWindow() == hwnd:
        return True
    # ALT 释放兜底：模拟一次 ALT 按下/抬起，解除前台锁定
    user32.keybd_event(0x12, 0, 0, 0)
    user32.keybd_event(0x12, 0, 2, 0)
    user32.SetForegroundWindow(hwnd)
    return user32.GetForegroundWindow() == hwnd


def ensure_window(cfg: configparser.ConfigParser) -> bool:
    """
    确保 iNode 主窗口可见并前置；不启动、不结束客户端进程。

    三种状态分别处理：
      - 最小化（IsIconic）→ SW_RESTORE(9)
      - 隐藏到托盘（IsWindowVisible=False）→ SW_SHOW(5)，再前置
      - 已可见 → 直接前置
    实测多数时刻 iNode 收在托盘，窗口句柄仍存在但不可见；仅靠 IsIconic
    无法恢复，必须补 SW_SHOW，否则点击坐标全部落空。
    """
    hwnd, _pid = find_inode_window(cfg)
    if not hwnd:
        return False
    if not sys.platform.startswith("win"):
        return True
    try:
        user32 = ctypes.windll.user32
        iconic = bool(user32.IsIconic(hwnd))
        visible_before = bool(user32.IsWindowVisible(hwnd))

        if iconic or not visible_before:
            LOG.info("主窗口需从托盘恢复: iconic=%s visible=%s", iconic, visible_before)
            # 实测：iNode 收进托盘后 SW_SHOW/SW_RESTORE 均无效，
            # 只有 WM_SYSCOMMAND + SC_RESTORE 能可靠恢复（不杀进程、不模拟托盘点击）。
            WM_SYSCOMMAND, SC_RESTORE = 0x0112, 0xF120
            user32.PostMessageW(hwnd, WM_SYSCOMMAND, SC_RESTORE, 0)
            time.sleep(0.5)
            if bool(user32.IsIconic(hwnd)) or not bool(user32.IsWindowVisible(hwnd)):
                # 消息无效时的兜底：常规 ShowWindow 组合
                user32.ShowWindow(hwnd, 5)  # SW_SHOW
                user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                time.sleep(0.3)

        if user32.GetForegroundWindow() != hwnd:
            if _force_foreground(hwnd):
                LOG.info("主窗口已强制前置")
            else:
                LOG.warning("主窗口前置失败（前台锁定），点击可能落到其他窗口")
        visible = bool(user32.IsWindowVisible(hwnd))
        iconic_after = bool(user32.IsIconic(hwnd))
        foreground = user32.GetForegroundWindow() == hwnd
        if not visible or iconic_after:
            LOG.warning("窗口恢复后状态异常: visible=%s iconic=%s", visible, iconic_after)
        return visible and not iconic_after and foreground
    except Exception as exc:  # noqa: BLE001
        LOG.warning("窗口前置失败: %s", exc)
        return False


def _click_button(cfg: configparser.ConfigParser, role: str, n: int) -> bool:
    """
    按配置点击主界面按钮。role 取 "connect" 或 "disconnect"。
    两种角色共用定位方式（uia/coord/image），但分别读取各自的配置键；
    coord 模式下断开坐标未配置时回退到连接坐标（同一按钮切换文字的场景）。
    """
    mode = cfg.get("gui", "mode", fallback="coord").strip().lower()
    hwnd, pid = find_inode_window(cfg)
    is_disc = role == "disconnect"

    if mode == "uia":
        try:
            from pywinauto import Application  # type: ignore
        except ImportError:
            LOG.error("uia 模式需要 pywinauto：pip install pywinauto")
            return False
        try:
            app = Application(backend="uia").connect(process=pid)
            win = app.window(handle=hwnd)
            if is_disc:
                title = cfg.get("gui", "disconnect_button_title", fallback="断开")
                aid = cfg.get("gui", "disconnect_button_automation_id", fallback="").strip()
            else:
                title = cfg.get("gui", "button_title", fallback="连接")
                aid = cfg.get("gui", "button_automation_id", fallback="").strip()
            kw = {"title": title, "control_type": "Button"}
            if aid:
                kw["auto_id"] = aid
            win.child_window(**kw).click_input()
            LOG.info("UIA 点击%s按钮成功（第 %d 次）", role, n)
            return True
        except Exception as exc:  # noqa: BLE001
            LOG.error("UIA 点击%s失败: %s", role, exc)
            return False

    if mode == "coord":
        try:
            import win_input
            if not ensure_window(cfg):
                return False
            # 唤起后窗口矩形可能变化，必须重新取，不能直接复用旧句柄的坐标。
            win = find_main_window_info(cfg)
            if win is None:
                LOG.error("坐标点击%s失败：找不到主窗口", role)
                return False
            # 点击前验证前台窗口，避免 SendInput 落到别的窗口（历史 bug：
            # 窗口恢复但未前置，点击物理落到前台窗口，iNode 无感知）
            fg = ctypes.windll.user32.GetForegroundWindow()
            if fg != win.handle:
                LOG.warning("主窗口不在前台（前台=%s），再次强制前置", hex(fg))
                ensure_window(cfg)
                fg = ctypes.windll.user32.GetForegroundWindow()
                if fg != win.handle:
                    LOG.error("主窗口仍不在前台（前台=%s），放弃点击避免误点", hex(fg))
                    return False
            left, top = win.origin
            if win.iconic or left < -1000 or top < -1000:
                LOG.error("坐标点击%s失败：窗口仍最小化（iconic=%s 原点=%s）",
                          role, win.iconic, win.rect)
                return False
            if is_disc:
                dx = cfg.getint("gui", "disconnect_coord_x", fallback=-1)
                dy = cfg.getint("gui", "disconnect_coord_y", fallback=-1)
                if dx < 0 or dy < 0:
                    LOG.warning("未配置断流坐标，回退到连接按钮坐标")
                    dx = cfg.getint("gui", "coord_x", fallback=120)
                    dy = cfg.getint("gui", "coord_y", fallback=80)
            else:
                dx = cfg.getint("gui", "coord_x", fallback=120)
                dy = cfg.getint("gui", "coord_y", fallback=80)
            LOG.info("坐标点击%s: 窗口原点=(%d,%d) offset=(%d,%d) 绝对=(%d,%d)",
                     role, left, top, dx, dy, left + dx, top + dy)
            win_input.click_at(left + dx, top + dy)
            LOG.info("坐标点击%s按钮成功（第 %d 次）", role, n)
            return True
        except PermissionError as exc:
            LOG.error("坐标点击%s被系统拦截: %s", role, exc)
            return False
        except Exception as exc:  # noqa: BLE001
            LOG.error("坐标点击%s失败: %s: %s", role, type(exc).__name__, exc)
            return False

    if mode == "image":
        try:
            import pyautogui  # type: ignore
        except ImportError:
            LOG.error("image 模式需要 pyautogui + opencv：pip install pyautogui opencv-python")
            return False
        key = "disconnect_image" if is_disc else "button_image"
        img = cfg.get("gui", key, fallback="").strip()
        if not img:
            LOG.error("image 模式未配置 %s，无法点击%s按钮", key, role)
            return False
        p = Path(img)
        if not p.is_absolute():
            p = BASE_DIR / p
        try:
            conf = cfg.getfloat("gui", "image_confidence", fallback=0.85)
            box = pyautogui.locateOnScreen(str(p), confidence=conf)
            if box is None:
                LOG.error("未找到%s按钮截图位置，窗口可能移动或被遮挡", role)
                return False
            pyautogui.click(pyautogui.center(box))
            LOG.info("图像点击%s按钮成功（第 %d 次）", role, n)
            return True
        except Exception as exc:  # noqa: BLE001
            LOG.error("图像点击%s失败: %s", role, exc)
            return False

    LOG.error("未知的 gui.mode: %s（应为 uia/coord/image）", mode)
    return False


def click_connect(cfg: configparser.ConfigParser, n: int) -> bool:
    """点击一次"连接"按钮。"""
    return _click_button(cfg, "connect", n)


def click_disconnect(cfg: configparser.ConfigParser, n: int) -> bool:
    """点击一次"断开"按钮，用于断流恢复路径。"""
    return _click_button(cfg, "disconnect", n)


def read_ui_state(cfg: configparser.ConfigParser) -> str:
    """
    只读判定 iNode 主界面当前连接状态，返回 reconnect 的三态常量之一。

    首选 UIA：枚举主窗口 Button 控件文字，出现"断开"类字样视为已连接，
    出现"连接"类字样视为未连接。Qt5 控件常不暴露 UIA，此时返回 unknown，
    由引擎按 unknown_as 兜底（默认走真掉线路径）。
    """
    if cfg.get("gui", "mode", fallback="coord").strip().lower() != "uia":
        return reconnect.UI_UNKNOWN
    try:
        from pywinauto import Application  # type: ignore
    except ImportError:
        LOG.debug("pywinauto 未安装，界面状态判定返回 unknown")
        return reconnect.UI_UNKNOWN

    hwnd, pid = find_inode_window(cfg)
    if not hwnd or not pid:
        return reconnect.UI_UNKNOWN
    try:
        app = Application(backend="uia").connect(process=pid)
        win = app.window(handle=hwnd)
        conn_kw = cfg.get("gui", "state_connected_keyword", fallback="断开").strip()
        disc_kw = cfg.get("gui", "state_disconnected_keyword", fallback="连接").strip()
        names: list[str] = []
        for ctrl in win.descendants(control_type="Button"):
            try:
                names.append(ctrl.window_text())
            except Exception:  # noqa: BLE001
                continue
        joined = "|".join(names)
        if conn_kw and conn_kw in joined:
            return reconnect.UI_CONNECTED
        if disc_kw and disc_kw in joined:
            return reconnect.UI_DISCONNECTED
        LOG.info("UIA 未识别连接状态按钮，控件文字: %s", names[:8])
        return reconnect.UI_UNKNOWN
    except Exception as exc:  # noqa: BLE001
        LOG.warning("UIA 读取界面状态失败: %s", exc)
        return reconnect.UI_UNKNOWN


# ---------------------------------------------------------------------------
# 托盘图标：整图三态（绿=在线 / 黄=重连中 / 红=失败暂停）
# ---------------------------------------------------------------------------
def resource_path(rel: str) -> Path:
    """定位只读资源：源码运行用 BASE_DIR；PyInstaller 单文件用 _MEIPASS。"""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / rel
    return BASE_DIR / rel


# 三种状态各对应一张整图变色图标（同一 nodes+refresh 造型，仅主色不同）
STATE_ICON = {
    "green": "assets/inode_auto_reconnect_green.png",
    "yellow": "assets/inode_auto_reconnect_yellow.png",
    "red": "assets/inode_auto_reconnect_red.png",
}
# 图标文件缺失时的纯色圆点回退色
FALLBACK_COLOR = {"green": (46, 204, 113, 255),
                  "yellow": (241, 196, 15, 255),
                  "red": (231, 76, 60, 255)}


_ICON_CACHE: dict[str, object] = {}


def make_icon_image(state: str):
    """
    按状态加载对应整图（缩放到 64x64）；资源缺失或 PIL 不可用时
    回退到纯色圆点，保证托盘永不因图标失败而崩溃。

    性能优化：三态图标进程内只解码+缩放一次，之后命中缓存直接返回。
    托盘图标变更并非高频，但每次 set_state 都读盘+LANCZOS 缩放是不必要开销。
    """
    cached = _ICON_CACHE.get(state)
    if cached is not None:
        return cached

    from PIL import Image, ImageDraw  # type: ignore

    rel = STATE_ICON.get(state, STATE_ICON["red"])
    p = resource_path(rel)
    img = None
    if p.exists():
        try:
            img = Image.open(p).convert("RGBA").resize((64, 64), Image.LANCZOS)
        except Exception as exc:  # noqa: BLE001
            LOG.debug("读取托盘图标失败: %s", exc)
    if img is None:
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.ellipse((6, 6, 58, 58), fill=FALLBACK_COLOR.get(state, FALLBACK_COLOR["red"]),
                  outline=(255, 255, 255, 255), width=3)
    _ICON_CACHE[state] = img
    return img


class TrayController:
    def __init__(self, engine: reconnect.ReconnectEngine, log_path: Path,
                 on_manual: Callable[[], None], on_toggle: Callable[[], None],
                 on_show: Callable[[], None] | None = None,
                 gui: win_gui.Win32Window | None = None) -> None:
        self.engine = engine
        self.log_path = log_path
        self.on_manual = on_manual
        self.on_toggle = on_toggle
        self.on_show = on_show
        self.on_cancel_reboot = None
        self.gui = gui
        self.icon = None
        self._color = "red"
        # 当天统计展示：run_daemon 启动后注入；菜单项/提示用
        self.stats_fn: Callable[[], str] | None = None  # 今日行
        self.stats_yesterday_fn: Callable[[], str] | None = None  # 昨日行
        self.stats_detail_fn: Callable[[], str] | None = None  # 近 7 天明细

    def set_state(self, color: str) -> None:
        # 状态去重：颜色未变则不重设图标，避免托盘无谓重绘。
        # 原子性：必须先成功更新图标，再提交 _color。否则 _color 先变、
        # 图标更新失败（GDI 句柄失效等）时异常被吞，下次同色调用被去重
        # 跳过，图标永久卡在旧色（初始 red）——即 sticky red 缺陷。
        if color == self._color and self.icon is not None:
            return
        if self.icon is not None:
            try:
                self.icon.icon = make_icon_image(color)
            except Exception as exc:  # noqa: BLE001
                LOG.warning("更新托盘图标失败（保持旧图标 %s，下次重试）: %s",
                            self._color, exc)
                return
        # 图标更新成功（或 icon 尚未创建，由 run() 用 _color 建初始图标）
        self._color = color
        LOG.info("托盘图标状态: %s", color)

    def set_tooltip(self, text: str) -> None:
        """更新托盘悬停提示（pystray title）；icon 未就绪时跳过。"""
        if self.icon is None:
            return
        try:
            self.icon.title = text
        except Exception as exc:  # noqa: BLE001
            LOG.debug("更新托盘提示失败: %s", exc)

    def notify(self, message: str, title: str = "iNode 自动重连",
               duration: str = "short") -> None:
        """
        弹通知：优先 Win10 原生 Toast（PowerShell+WinRT，零依赖），
        发送失败回退 pystray 气泡（Shell_NotifyIcon balloon）。

        仅在状态转换时调用（掉线沿/恢复成功/重启倒计时/取消/暂停），
        退避重试等高频路径不打扰。通知是增益通道，日志才是权威记录，
        不允许因通知异常影响主流程。
        """
        try:
            if toast.notify_native(title, message, duration):
                return
        except Exception as exc:  # noqa: BLE001
            LOG.debug("原生 toast 异常（回退气泡）: %s", exc)
        if self.icon is None:
            return
        try:
            self.icon.notify(message, title)
        except Exception as exc:  # noqa: BLE001
            LOG.debug("气泡通知失败（跳过）: %s", exc)

    def _menu(self):
        import pystray  # type: ignore

        items = []
        # 顶部灰字展示今日/昨日计数（文本为回调，每次开菜单刷新）
        items.append(pystray.MenuItem(
            lambda _item: (self.stats_fn() if self.stats_fn
                           else "今日统计: -"),
            lambda _i, _x: None, enabled=False))
        items.append(pystray.MenuItem(
            lambda _item: (self.stats_yesterday_fn() if self.stats_yesterday_fn
                           else "昨日统计: -"),
            lambda _i, _x: None, enabled=False))
        items.append(pystray.MenuItem(
            "查看近 7 天统计", lambda _i, _x: self._show_stats_detail()))
        if self.on_show is not None:
            # default=True：双击托盘图标即触发显示窗口
            items.append(pystray.MenuItem(
                "显示窗口", lambda _i, _x: self.on_show(), default=True))
        items.append(pystray.MenuItem("立即恢复", lambda _i, _x: self.on_manual()))
        if self.on_cancel_reboot is not None:
            items.append(pystray.MenuItem(
                "取消重启倒计时", lambda _i, _x: self.on_cancel_reboot()))
        items.append(pystray.MenuItem("查看日志", lambda _i, _x: self._open_log()))
        items.append(pystray.MenuItem("暂停/恢复监测", lambda _i, _x: self.on_toggle()))
        items.append(pystray.MenuItem("退出", lambda _i, _x: self._quit()))
        return pystray.Menu(*items)

    def _quit(self) -> None:
        """退出：先刷日志再停托盘，正常退出 + 定时强杀兜底。

        os._exit 会跳过 logging 落盘，故先 logging.shutdown()；
        tray.run() 返回后 main() 自然退出，daemon 线程随之终止。
        """
        LOG.info("托盘退出请求")
        logging.shutdown()
        try:
            if self.icon:
                self.icon.stop()
        except Exception as exc:  # noqa: BLE001
            LOG.debug("托盘停止异常: %s", exc)
        # 兜底：正常退出路径若 1.5 秒内未完成，强杀防残留
        threading.Timer(1.5, os._exit, args=(0,)).start()

    def _show_stats_detail(self) -> None:
        """弹近 7 天统计明细（独立线程 MessageBox，不阻塞托盘/窗口线程）。"""
        fn = self.stats_detail_fn
        if not fn:
            return

        def _run() -> None:
            try:
                # MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST
                ctypes.windll.user32.MessageBoxW(
                    None, fn(), "近 7 天统计", 0x40 | 0x10000 | 0x40000)
            except Exception:
                LOG.debug("统计明细弹窗失败", exc_info=True)

        threading.Thread(target=_run, name="stats-detail",
                         daemon=True).start()

    def _open_log(self) -> None:
        try:
            if sys.platform.startswith("win"):
                os.startfile(str(self.log_path))
            elif sys.platform == "darwin":
                subprocess.run(["open", str(self.log_path)], check=False)
            else:
                subprocess.run(["xdg-open", str(self.log_path)], check=False)
        except Exception as exc:  # noqa: BLE001
            LOG.error("打开日志失败: %s", exc)

    def run(self) -> None:
        import pystray  # type: ignore

        self.icon = pystray.Icon(
            "iNodeAutoReconnect",
            make_icon_image(self._color),
            "iNode 自动重连",
            self._menu(),
        )
        STATE["icon"] = self.icon
        self.icon.run()


# ---------------------------------------------------------------------------
# 主循环
# ---------------------------------------------------------------------------
def resolve_dry_run(cfg: configparser.ConfigParser,
                    override: bool | None = None) -> bool:
    """
    DRY_RUN 解析，优先级：命令行 --dry-run > config.ini > 默认 false。

    默认 false = 真实执行（网卡翻转 + 整机重启生效）；
    config.ini [recovery] dry_run = true 或启动带 --dry-run 时只记日志不执行。
    """
    if override:
        return True
    return cfg.getboolean("recovery", "dry_run", fallback=False)


# ---------------------------------------------------------------------------
# 单实例保护（同类工具 CampusPortal 同款思路）
# ---------------------------------------------------------------------------
_MUTEX_NAME = "Local\\iNodeAutoReconnect_SingleInstance"


def acquire_single_instance(name: str = _MUTEX_NAME):
    """
    命名互斥体单实例保护：已运行实例存在时返回 None（应退出），
    否则返回互斥体句柄（进程存活期间持有，退出自动释放）。

    双实例危害：并发探测双写日志、双份恢复序列（互斥锁只在进程内有效）、
    开机自启 + 手动双击同时发生时尤其容易触发。
    """
    if not sys.platform.startswith("win"):
        return object()  # 非 Windows 无命名互斥体，跳过保护
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = ctypes.c_void_p
    handle = k32.CreateMutexW(None, False, name)
    if not handle or ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        return None
    return handle


def _single_instance_selftest() -> bool:
    """单实例互斥体：独立测试名，首次获取成功、重复获取返回 None。"""
    test_name = "Local\\iNodeAutoReconnect_SelfTest"
    h1 = acquire_single_instance(test_name)
    h2 = acquire_single_instance(test_name)
    ok = h1 is not None and h2 is None
    print("[%s] 单实例互斥体（首获=%s 重复被挡=%s）"
          % ("PASS" if ok else "FAIL", h1 is not None, h2 is None))
    return ok


def _notify_selftest() -> bool:
    """气泡通知：icon 未就绪（None）时不抛异常、静默跳过。"""
    try:
        tc = TrayController(None, Path("x.log"), lambda: None, lambda: None)
        tc.notify("自测消息")
        tc.set_tooltip("自测提示")
        ok = True
    except Exception as exc:  # noqa: BLE001
        print("[FAIL] notify 未就绪时异常: %r" % (exc,))
        return False
    print("[PASS] 气泡/提示未就绪时静默跳过")
    return ok


def run_daemon(cfg: configparser.ConfigParser, tray: TrayController | None,
               stop_event: threading.Event,
               gui: win_gui.Win32Window | None = None,
               dry_run_override: bool | None = None,
               log_path: Path | None = None) -> None:
    gw = cfg.get("probe", "gateway", fallback="").strip()
    urls = _csv(cfg.get("probe", "urls", fallback=""))
    pools_path = cfg.get("probe", "target_pools", fallback="target_pools.json").strip()
    pools_file = Path(pools_path)
    if not pools_file.is_absolute():
        pools_file = app_dir() / pools_file
    pools = monitor.load_target_pools(pools_file)
    ping_pool = pools["ping_ip_pool"] if cfg.getboolean(
        "probe", "use_target_pools", fallback=True) else []
    http_pool = pools["http_url_pool"] if cfg.getboolean(
        "probe", "use_target_pools", fallback=True) else []
    LOG.info("目标池加载: ping=%d http=%d（每次探测随机取一个）",
             len(ping_pool), len(http_pool))
    mon = monitor.NetworkMonitor(
        gateway=gw, urls=urls,
        threshold=cfg.getint("probe", "threshold", fallback=2),
        timeout=cfg.getfloat("probe", "timeout", fallback=3.0),
        ping_pool=ping_pool, http_pool=http_pool,
    )
    # 新自动主路径：网卡翻转 → 重启看门狗（Portal 会话自助）
    recovery_enabled = cfg.getboolean("recovery", "enabled", fallback=True)
    nic_flip_enabled = cfg.getboolean("recovery", "nic_flip_enabled", fallback=True)
    nic_name = cfg.get("recovery", "nic_name", fallback="").strip()
    if not nic_name:
        nic_name = nic_control.choose_interface()
    dry_run = resolve_dry_run(cfg, dry_run_override)
    log_startup_banner(cfg, dry_run, log_path or (app_dir() / "logs/reconnect.log"),
                       nic_name, len(ping_pool), len(http_pool))
    # 当天断网/恢复计数（持久化，跨重启累计；托盘/窗口/菜单三处展示）
    stats_path = ((log_path.parent if log_path else app_dir() / "logs")
                  / "daily_stats.json")
    daily = daily_stats.DailyStats(stats_path)
    LOG.info("今日统计: %s（%s）", daily.line(), stats_path)
    # 存活保障：主循环心跳（供计划任务巡检判死）+ 反向守护（任务被删则告警）
    heartbeat_path = (log_path.parent if log_path
                      else app_dir() / "logs") / "heartbeat"
    hb_stop = threading.Event()
    threading.Thread(target=liveness.heartbeat_writer,
                     args=(hb_stop, heartbeat_path),
                     name="heartbeat", daemon=True).start()
    if not liveness.task_exists():
        LOG.warning("巡检计划任务缺失（%s）——进程被杀/挂起后将无人拉起，"
                    "请重新部署（部署脚本会自动创建）",
                    liveness.WATCHDOG_TASK_NAME)
    if tray:
        tray.stats_fn = daily.line
        tray.stats_yesterday_fn = daily.line_yesterday
        tray.stats_detail_fn = daily.detail_text
        tray.set_tooltip(daily.line())
    if gui:
        # 点击窗口里的今日/昨日统计行 → 弹近 7 天明细（独立线程，不阻塞
        # 窗口消息循环；MessageBox 无 owner 置顶显示）
        def _show_detail() -> None:
            threading.Thread(
                target=lambda: ctypes.windll.user32.MessageBoxW(
                    None, daily.detail_text(), "近 7 天统计",
                    0x40 | 0x10000 | 0x40000),
                name="stats-detail", daemon=True).start()

        gui.on_stats_click = _show_detail
    countdown = cfg.getfloat("recovery", "countdown_seconds", fallback=180.0)
    idle_gate = cfg.getfloat("recovery", "idle_gate_minutes", fallback=10.0) * 60.0
    max_reboots = cfg.getint("recovery", "max_reboots_per_day", fallback=2)

    def _tick(left: float) -> None:
        # 重启后台线程 → 窗口线程安全更新（win_gui 内部有锁）
        if gui:
            gui.show_countdown(left)

    reboot_ctl = reboot.RebootController(
        probe_fn=lambda: mon.probe().online,
        countdown_seconds=countdown,
        idle_gate_seconds=idle_gate,
        cooldown_seconds=cfg.getfloat("recovery", "cooldown_minutes",
                                      fallback=30.0) * 60.0,
        max_per_day=max_reboots,
        dry_run=dry_run,
        tick_fn=_tick,
    )
    if gui:
        # 窗口「取消重启」按钮 → 置位取消事件（线程安全，仅 set Event）
        gui.on_cancel = reboot_ctl.cancel

    def do_nic_flip() -> tuple[bool, str]:
        if not nic_flip_enabled or not nic_name:
            return (False, "网卡翻转未启用或未选到网卡")
        LOG.info("执行网卡翻转: %s", nic_name)
        return nic_control.flip_interface(
            nic_name, lambda: mon.probe().online,
            down_seconds=cfg.getfloat("recovery", "nic_down_seconds", fallback=2.0),
            dry_run=dry_run,
        )

    portal_credential_ok = True  # 凭据类错误（630xx）后置 False，停止重试防锁号

    def do_portal_login() -> portal_login.PortalResult:
        """
        Portal 网页认证（L0.5）：只在序列内掉线时调用，天然门控「网络通不动」。

        DRY_RUN 下只记日志不 POST；凭据从 iNode 配置内存读取，不落盘。
        """
        nonlocal portal_credential_ok
        if dry_run:
            LOG.info("[DRY_RUN] Portal 网页认证跳过（不提交凭据）")
            return portal_login.PortalResult(False, "DRY_RUN 跳过")
        if not portal_credential_ok:
            # 参照同路线项目教训：凭据错误反复 POST 会触发账号锁定，
            # 停止网页认证层（重启进程可重新加载凭据再试）
            return portal_login.PortalResult(
                False, "凭据已失效（630xx），网页认证层已停止", fatal=True)
        url = cfg.get("portal", "login_url",
                      fallback=portal_login.DEFAULT_LOGIN_URL).strip()
        ok, msg, fields = portal_login.fetch_login_page(url)
        if not ok:
            return portal_login.PortalResult(False, "登录页不可达: %s" % msg)
        LOG.info("Portal 登录页可达: %s", msg)
        user, pwd = portal_login.load_credentials()
        if not user or not pwd:
            return portal_login.PortalResult(False, "iNode 凭据读取失败")
        LOG.info("已从 iNode 配置读取凭据（用户名=%s，密码不落日志）", user)
        result = portal_login.login(url, user, pwd, fields)
        if result.fatal:
            portal_credential_ok = False
            LOG.error("Portal 凭据/权限错误，停止网页认证层防账号锁定: %s",
                      result.reason)
            return result
        if not result.success:
            return result
        # 探活确认（POST 200 不等于真上线，必须外网验证）
        timeout = cfg.getfloat("portal", "verify_timeout", fallback=12.0)
        interval = cfg.getfloat("portal", "verify_interval", fallback=2.0)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if mon.probe().online:
                return portal_login.PortalResult(True, "网页认证成功且外网恢复")
            time.sleep(interval)
        return portal_login.PortalResult(False, "POST 已发但外网未恢复: %s"
                                         % result.reason)

    portal_enabled = (cfg.getboolean("portal", "enabled", fallback=True)
                      and recovery_enabled)
    LOG.info("Portal 网页认证层: %s（正规下线态可行，link-down 态不可行）",
             "启用" if portal_enabled else "关闭")

    rec = recovery.RecoveryOrchestrator(
        probe_fn=lambda: mon.probe().online,
        nic_flip_fn=do_nic_flip,
        reboot_fn=reboot_ctl.run_countdown,
        wait_fn=time.sleep,
        backoff_base=cfg.getfloat("recovery", "backoff_base", fallback=30.0),
        backoff_max=cfg.getfloat("recovery", "backoff_max", fallback=120.0),
        max_fail=cfg.getint("recovery", "max_fail", fallback=5),
        post_flip_wait_seconds=cfg.getfloat(
            "recovery", "post_flip_wait_seconds", fallback=30.0),
        post_flip_probe_interval=cfg.getfloat(
            "recovery", "post_flip_probe_interval", fallback=5.0),
        portal_login_fn=do_portal_login if portal_enabled else None,
    )

    # 旧引擎保留作人工兜底（托盘菜单仍可走 GUI 点击）
    eng = reconnect.ReconnectEngine(
        click_fn=lambda n: click_connect(cfg, n),
        probe_fn=lambda: mon.probe().online,
        window_ready_fn=lambda: ensure_window(cfg),
        wait_after_click=cfg.getfloat("reconnect", "wait_after_click", fallback=20.0),
        backoff_base=cfg.getfloat("reconnect", "backoff_base", fallback=30.0),
        backoff_max=cfg.getfloat("reconnect", "backoff_max", fallback=120.0),
        max_fail=cfg.getint("reconnect", "max_fail", fallback=5),
        disconnect_fn=lambda n: click_disconnect(cfg, n),
        ui_state_fn=lambda: read_ui_state(cfg),
        stale_max_rounds=cfg.getint("reconnect", "stale_max_rounds", fallback=2),
        wait_after_disconnect=cfg.getfloat("reconnect", "wait_after_disconnect",
                                          fallback=10.0),
        unknown_as=cfg.get("reconnect", "unknown_as", fallback="offline"),
    )

    def hook(state: str, msg: str) -> None:
        if tray:
            if state in ("click1", "wait1", "click2", "wait2",
                         "disconnect", "disconnect_result", "wait_disconnect",
                         "stale_retry", "path", "nic_flip", "nic_flip_fail",
                         "reboot_countdown", "backoff", "portal_login"):
                tray.set_state("yellow")
            elif state in ("success", "state"):
                tray.set_state("green")
            elif state in ("error", "paused", "nic_flip_skip", "reboot_fail"):
                tray.set_state("red")
            elif state == "reboot_cancelled":
                tray.set_state("green")
        # 状态转换气泡（低频路径才弹，退避等高频路径静默）
        if tray:
            if state == "success":
                tray.notify("网络已恢复：%s" % msg[:60])
            elif state == "reboot_countdown":
                tray.notify(
                    "将在 %d 秒后重启整机\n打开状态窗口或托盘菜单"
                    "「取消重启倒计时」可中止" % int(countdown),
                    duration="long")
            elif state == "reboot_cancelled":
                tray.notify("已取消重启倒计时：%s" % msg[:60])
            elif state == "paused":
                tray.notify("连续失败达上限，自动恢复已暂停\n"
                            "请检查网络，或右键托盘「立即恢复」")
        # 倒计时结束（取消/失败/成功）都清掉窗口倒计时显示区
        if gui and state in ("reboot_cancelled", "reboot_fail", "success"):
            gui.clear_countdown()
        if state == "backoff":
            LOG.info("退避: %s", msg)

    def manual() -> None:
        # 托盘菜单回调运行在 pystray 主循环线程；恢复序列含倒计时等待，
        # 同步执行会卡死托盘（主线程阻塞红线）。投递到独立线程执行。
        LOG.info("手动触发立即恢复（后台线程执行）")

        def _run() -> None:
            try:
                if recovery_enabled:
                    rec.run_sequence(hook)
                else:
                    eng.run_sequence(hook)
            except Exception:
                LOG.exception("手动恢复序列异常")

        threading.Thread(target=_run, name="manual-recovery", daemon=True).start()

    def cancel_countdown() -> None:
        """托盘「取消倒计时」：中止即将执行的整机重启。"""
        LOG.info("托盘请求取消重启倒计时")
        reboot_ctl.cancel()

    def toggle() -> None:
        paused = eng.paused
        if paused:
            eng.resume()
            rec.resume()
        else:
            eng.pause()
            rec.pause()
        LOG.info("监测状态切换: paused=%s", not paused)
        if tray:
            tray.set_state("red" if not paused else "green")

    if tray:
        tray.on_manual = manual
        tray.on_toggle = toggle
        tray.on_cancel_reboot = cancel_countdown

    interval = max(5.0, cfg.getfloat("probe", "interval", fallback=300.0))
    retry = max(5.0, cfg.getfloat("probe", "retry_interval", fallback=15.0))
    LOG.info("监测线程启动：随机目标池（ping=%d http=%d） 常规=%.0fs 失败重试=%.0fs",
             len(ping_pool), len(http_pool), interval, retry)
    # 持续掉线重试调度：monitor._triggered 只在首次判定掉线时让 feed() 返回 True，
    # 之后即使一直失败也返回 False。若只在 offline 时重连，序列失败后便永不重试
    # （退避 backoff_delay 算了却没人用）。这里记录下次允许重试的时间戳，
    # 只要仍判定掉线（status_text == offline）且退避到期，就主动再跑序列。
    # 启动宽限期：开机自启后网络/iNode 可能尚未就绪，宽限内只探测不触发恢复
    # 序列，避免开机误判触发网卡翻转或重启倒计时（同类工具 hotplug 空窗经验）。
    grace = max(0.0, cfg.getfloat("recovery", "startup_grace_seconds", fallback=120.0))
    started_at = time.monotonic()
    next_retry_at = 0.0
    while not stop_event.is_set():
        # 主循环异常兜底：monitor/恢复序列抛未捕获异常会让 daemon 线程静默死亡
        # （托盘还在、监测停摆、心跳消失且无人报警）。捕获后等待一个重试间隔继续。
        try:
            offline = mon.feed()
            is_down = offline or mon.status_text == "offline"
            if offline:
                # 新判定一次掉线（feed 仅在判定沿返回 True，不会重复计数）
                daily.increment("downs")
                if tray:
                    tray.set_tooltip(daily.line())
                    tray.notify("网络掉线，正在自动恢复\n"
                                "（网卡翻转 → 等待重连 → 重启兜底）")
            if gui:
                status_text = ("状态: %s\n暂停: %s\n最近探测: %s\n累计: %s"
                               "\n%s\n%s" % (
                    "掉线（执行恢复中）" if is_down else
                    {"online": "在线", "degraded": "波动",
                     "offline": "离线"}[mon.status_text],
                    "是" if eng.paused else "否",
                    mon.last_result.summary() if mon.last_result else "-",
                    mon.stats_line(),
                    daily.line(), daily.line_yesterday()))
                gui.set_status(status_text)
            if tray and not eng.paused and not offline:
                tray.set_state("green" if mon.status_text == "online" else "yellow")
            if not is_down:
                # 网络已恢复：清零重试调度，下次掉线可立即重连
                next_retry_at = 0.0
            elif not eng.paused:
                due = not offline and time.monotonic() >= next_retry_at
                if offline or due:
                    elapsed = time.monotonic() - started_at
                    if elapsed < grace:
                        LOG.info("启动宽限期（剩余 %.0f 秒）：暂不执行恢复序列，"
                                 "仅持续探测确认是否真掉线", grace - elapsed)
                    else:
                        if due:
                            LOG.info("退避到期，自动重试恢复（第 %d 次失败后）",
                                     rec.fail_count if recovery_enabled
                                     else eng.fail_count)
                        if recovery_enabled:
                            out = rec.run_sequence(hook)
                            pause_flag = out.paused
                        else:
                            out = eng.run_sequence(hook)
                            pause_flag = out.paused
                        if out.success:
                            next_retry_at = 0.0
                            daily.increment("recoveries")
                            if getattr(out, "reboot_attempted", False):
                                # 仅统计真实执行成功的重启（取消分支
                                # reboot_attempted=True 但 success=False，不计）
                                daily.increment("reboots")
                            if tray:
                                tray.set_tooltip(daily.line())
                        else:
                            # 退避至少等 retry_interval，避免退避值异常时高频空转
                            delay = max(out.backoff_delay, retry)
                            next_retry_at = time.monotonic() + delay
                            LOG.warning("恢复序列未完成：%s（退避 %.0f 秒后重试）",
                                        out.reason, delay)
                            if tray:
                                tray.set_state("yellow" if not pause_flag else "red")
            # 双速探测：在线时按 interval 常规巡检（省资源）；
            # 一旦失败按 retry_interval 快速重探，尽快确认掉线并触发重连。
            stop_event.wait(min(retry if mon.fail_streak else interval, interval))
        except Exception:
            LOG.exception("监测主循环异常（已捕获，%.0f 秒后继续）", retry)
            stop_event.wait(retry)


def _icon_dominant(img: object) -> tuple[int, int, int] | None:
    """取图标非透明且非近白像素的主色，用于诊断三态是否真的变色。"""
    from collections import Counter
    im = img.convert("RGBA") if hasattr(img, "convert") else img
    # Pillow 14+ 弃用 getdata，优先新 API，旧版回退
    pixels = im.get_flattened_data() if hasattr(im, "get_flattened_data") else im.getdata()
    px = [(r, g, b) for r, g, b, a in pixels
          if a > 200 and not (r > 240 and g > 240 and b > 240)]
    return Counter(px).most_common(1)[0][0] if px else None


def _diag_icon() -> int:
    """诊断托盘图标：打印三态文件主色、缓存对象与当前状态后退出。"""
    try:
        from PIL import Image  # noqa: F401  # type: ignore
    except ImportError:
        print("PIL 未安装，无法诊断图标")
        return 1
    print("--- tray icon diagnostic ---")
    for state in ("green", "yellow", "red"):
        p = resource_path(STATE_ICON[state])
        img = make_icon_image(state)
        print("[%s] file_exists=%s dominant=%s cached=%s" % (
            state, p.exists(), _icon_dominant(img), state in _ICON_CACHE))
    print("说明: green 应接近 (0,247,136)、yellow 接近 (247,239,0)、"
          "red 接近 (247,42,0)。若状态切换后颜色不变，检查日志中"
          "「更新托盘图标失败」WARNING。")
    return 0


def _icon_selftest() -> bool:
    """验证 set_state 原子性：图标更新抛异常时不得提交 _color。"""
    class _BoomIcon:
        def __init__(self) -> None:
            self._img: object = None

        @property
        def icon(self) -> object:
            return self._img

        @icon.setter
        def icon(self, value: object) -> None:
            raise RuntimeError("simulated GDI failure")

    t = TrayController(None, Path("x.log"), lambda: None, lambda: None)
    boom = _BoomIcon()
    t.icon = boom
    t._color = "red"
    t.set_state("green")
    ok = t._color == "red"
    print("icon-atomicity: %s" % ("PASS" if ok else "FAIL"))
    return ok


def _dry_run_selftest() -> bool:
    """验证 DRY_RUN 解析优先级：命令行 --dry-run > config.ini > 默认 false。"""
    import configparser as _cp

    def _cfg(val: str | None) -> _cp.ConfigParser:
        c = _cp.ConfigParser()
        c.add_section("recovery")
        if val is not None:
            c.set("recovery", "dry_run", val)
        return c

    cases = [
        ("默认（无 dry_run 键）", _cfg(None), None, False),
        ("config 显式 false", _cfg("false"), None, False),
        ("config 显式 true", _cfg("true"), None, True),
        ("config=false + --dry-run 强制", _cfg("false"), True, True),
        ("config=true + 无参数", _cfg("true"), False, True),
    ]
    ok = True
    for name, c, override, expect in cases:
        got = resolve_dry_run(c, override)
        passed = got == expect
        ok = ok and passed
        print("dry-run-resolve [%s] %s: got=%s expect=%s"
              % ("PASS" if passed else "FAIL", name, got, expect))
    return ok


def _verify_bundle(cfg: configparser.ConfigParser) -> int:
    """校验单exe资源完整性：配置、目标池、三态图标、随机探测各一次。"""
    checks = []
    # 1) 配置已释放且可解析
    cfg_path = app_dir() / "config.ini"
    checks.append(("配置释放并可读", cfg_path.exists() and cfg.has_section("probe")))
    # 2) 目标池已释放且数量正确
    pool_path = app_dir() / "target_pools.json"
    pools = monitor.load_target_pools(pool_path)
    np, nh = len(pools["ping_ip_pool"]), len(pools["http_url_pool"])
    checks.append(("目标池释放 ping=%d http=%d" % (np, nh), np >= 50 and nh >= 50))
    # 3) 三态整图均可加载且各不相同
    try:
        imgs = {st: make_icon_image(st).tobytes() for st in ("green", "yellow", "red")}
        distinct = len(set(imgs.values())) == 3
    except Exception as exc:  # noqa: BLE001
        LOG.debug("三态图标校验失败: %s", exc)
        distinct = False
    checks.append(("三态整图可加载且互不相同", distinct))
    # 4) 随机探测一次（真实网络），报告选中目标
    mon = monitor.NetworkMonitor(
        gateway="", urls=[],
        ping_pool=pools["ping_ip_pool"], http_pool=pools["http_url_pool"],
        timeout=cfg.getfloat("probe", "timeout", fallback=3.0),
    )
    r = mon.probe()
    checks.append(("随机探测执行成功", bool(mon.last_targets.get("ping"))))
    print("--- bundle verify ---")
    for name, ok in checks:
        print("[%s] %s" % ("PASS" if ok else "FAIL", name))
    print("探测: %s" % r.summary())
    print("随机选取: ping=%s http=%s" % (
        mon.last_targets.get("ping"), mon.last_targets.get("http")))
    return 0 if all(ok for _n, ok in checks) else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="main.py",
        description="iNode 掉线自动重连托盘工具（不结束 iNode 进程）",
    )
    p.add_argument("--config", help="指定 config.ini 路径")
    p.add_argument("--no-tray", action="store_true", help="不启动托盘，仅命令行运行")
    p.add_argument("--selftest", action="store_true", help="运行内置自测后退出")
    p.add_argument("--verify-bundle", action="store_true",
                   help="校验单exe资源：释放配置与池、加载三态图标、随机探测一次后退出")
    p.add_argument("--no-elevate", action="store_true",
                   help="禁用自动 UAC 提权（coord 点击被 UIPI 拦截时需手动以管理员运行）")
    p.add_argument("--diag-icon", action="store_true",
                   help="诊断托盘图标：打印三态实际主色与缓存状态后退出")
    p.add_argument("--dry-run", action="store_true",
                   help="强制 DRY_RUN：网卡翻转与整机重启只记日志不真实执行"
                        "（优先级高于 config.ini；默认真实执行）")
    p.add_argument("--watchdog", action="store_true",
                   help="单次存活巡检（计划任务每分钟唤起）：进程不在/心跳过期"
                        "则拉起或重启，跑完即退。退出码 0=健康 1/2=已自愈"
                        " 3=拉起失败需人工")
    p.add_argument(elevation.ELEVATED_FLAG, action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args(argv)

    if args.selftest:
        import gui_probe
        ok = (monitor._selftest() and reconnect._selftest()
              and elevation._selftest() and gui_probe._selftest()
              and nic_control._selftest() and reboot._selftest()
              and recovery._selftest() and _icon_selftest()
              and _dry_run_selftest() and _single_instance_selftest()
              and _notify_selftest() and daily_stats._selftest()
              and toast._selftest() and portal_login._selftest()
              and liveness._selftest())
        return 0 if ok else 1

    if args.diag_icon:
        return _diag_icon()

    try:
        cfg = load_config(args.config)
        log_path = setup_logging(cfg)
    except Exception as exc:  # noqa: BLE001
        print("配置/日志初始化失败: %s" % exc, file=sys.stderr)
        return 1

    if args.verify_bundle:
        return _verify_bundle(cfg)

    # 存活巡检（--watchdog）：必须在单实例互斥之前——业务实例持有互斥体，
    # 巡检者若被挡住就无法拉起。跑完即退，无常驻进程需要被保护。
    if args.watchdog:
        exe_path = Path(sys.executable) if getattr(sys, "frozen", False) \
            else Path(sys.argv[0]).resolve()
        hb = (log_path.parent / "heartbeat") if log_path \
            else (app_dir() / "logs" / "heartbeat")
        return liveness.run_watchdog_once(exe_path, hb)

    # 单实例保护：双实例会并发探测、双写日志、双份恢复序列（须在提权前拦截，
    # 否则双实例各自弹 UAC）
    _instance_mutex = acquire_single_instance()
    if _instance_mutex is None:
        LOG.error("检测到已有实例在运行，本实例退出（单实例保护）")
        with contextlib.suppress(Exception):
            ctypes.windll.user32.MessageBoxW(
                None, "iNode 自动重连已在运行中，请查看任务栏托盘图标。",
                "iNode 自动重连", 0x40)  # MB_ICONINFORMATION
        return 0

    # 自动提权：coord/image 点击需向 High 完整性的 iNode 窗口注入事件，
    # Medium 进程会被 UIPI 拦截。启动时自动请求一次 UAC，用 --elevated 标记防循环。
    if not args.no_elevate and elevation.need_elevation(cfg):
        LOG.info("当前为 Medium 完整性，请求 UAC 提权后重启...")
        if elevation.relaunch_elevated():
            LOG.info("已发起提权重启，当前实例退出")
            return 0
        LOG.warning("提权被取消或失败，继续以当前权限运行（coord 点击可能被 UIPI 拦截）")

    # 自动部署开机自启（默认开启，幂等；auto_install=false 可关闭）
    install_autostart.auto_deploy(cfg, LOG)

    stop = threading.Event()
    tray: TrayController | None = None

    if not args.no_tray:
        try:
            gui = win_gui.Win32Window()
            tray = TrayController(None, log_path, lambda: None, lambda: None,
                                  on_show=gui.show, gui=gui)  # type: ignore
            threading.Thread(target=run_daemon,
                             args=(cfg, tray, stop, gui, args.dry_run, log_path),
                             daemon=True).start()
            tray.run()
        except ImportError as exc:
            LOG.error("托盘依赖缺失（pip install pystray pillow）: %s", exc)
            LOG.info("改用 --no-tray 模式运行")
            tray = None
            stop.clear()
            run_daemon(cfg, None, stop, dry_run_override=args.dry_run,
                       log_path=log_path)
        except KeyboardInterrupt:
            LOG.info("收到中断，退出")
    else:
        try:
            run_daemon(cfg, None, stop, dry_run_override=args.dry_run,
                       log_path=log_path)
        except KeyboardInterrupt:
            LOG.info("收到中断，退出")

    LOG.info("程序退出")
    return 0


if __name__ == "__main__":
    sys.exit(main())

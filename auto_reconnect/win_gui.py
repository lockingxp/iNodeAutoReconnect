"""
原生 Win32 状态窗口：零第三方依赖（ctypes），替代控制台黑框。

行为契约（与托盘配合）：
  - 点击关闭（WM_CLOSE）→ 隐藏窗口，进程不退出；托盘菜单「退出」才真正退出。
  - 最小化（WM_SIZE + SIZE_MINIMIZED）→ 隐藏窗口。
  - show() 由托盘（双击图标/菜单项）调用，从托盘唤出窗口。
  - set_status() 线程安全地更新窗口文字，供监测线程刷新状态。
  - show_countdown() / clear_countdown()：重启倒计时显示区（红色醒目），
    与普通状态互不覆盖（分区绘制）。
  - 窗口底部「取消重启」按钮 → on_cancel 回调（重启看门狗的取消通道之一）。
"""
from __future__ import annotations

import contextlib
import ctypes
import sys
import threading
from ctypes import wintypes

if not sys.platform.startswith("win"):
    raise ImportError("win_gui 仅支持 Windows")

_user32 = ctypes.windll.user32
_kernel32 = ctypes.windll.kernel32
_gdi32 = ctypes.windll.gdi32

# 64 位下 LPARAM/WPARAM/LRESULT 需要 8 字节；默认 c_int 会在高位为 1 时溢出。
_user32.DefWindowProcW.argtypes = [
    wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
]
_user32.DefWindowProcW.restype = ctypes.c_longlong
_user32.CreateWindowExW.restype = wintypes.HWND
_user32.SendMessageW.argtypes = [
    wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
]
_user32.SendMessageW.restype = ctypes.c_longlong

WM_DESTROY = 0x0002
WM_SIZE = 0x0005
WM_CLOSE = 0x0010
WM_PAINT = 0x000F
WM_COMMAND = 0x0111
WM_SETFONT = 0x0030
WM_LBUTTONDOWN = 0x0201
SIZE_MINIMIZED = 1
SW_HIDE = 0
SW_SHOW = 5
SW_RESTORE = 9
SW_SHOWDEFAULT = 10
CS_HREDRAW = 0x0002
CS_VREDRAW = 0x0001
IDI_APPLICATION = 32512
IDC_ARROW = 32512
WHITE_BRUSH = 0
DEFAULT_GUI_FONT = 17
TRANSPARENT = 1
DT_WORDBREAK = 0x0010
DT_CALCRECT = 0x0400  # 只测量不绘制（返回所需高度）
WS_OVERLAPPEDWINDOW = 0x00CF0000
WS_VISIBLE = 0x10000000
WS_CHILD = 0x40000000
BS_DEFPUSHBUTTON = 0x0001
CW_USEDEFAULT = 0x80000000
PAINT_MARGIN = 16  # 状态文字与窗口边缘的留白（px）
BTN_CANCEL_ID = 2001  # 取消按钮子控件 ID（WM_COMMAND 识别用）
BTN_W, BTN_H, BTN_MARGIN = 128, 32, 12  # 按钮尺寸与贴边留白
RGB_RED = 0x0000C8C8  # COLORREF 是 0x00bbggrr → 红 (200,30,30)
# 可点击的统计行前缀（命中后触发 on_stats_click 弹近 7 天明细）
CLICKABLE_LINE_PREFIXES = ("今日:", "昨日:")

_STOCK_CACHE: dict[int, object] = {}


def _stock(obj_id: int) -> object:
    """GetStockObject 句柄缓存：库存对象进程内唯一，避免每次 WM_PAINT 重复获取。"""
    obj = _STOCK_CACHE.get(obj_id)
    if obj is None:
        obj = _gdi32.GetStockObject(obj_id)
        _STOCK_CACHE[obj_id] = obj
    return obj


WNDPROC = ctypes.WINFUNCTYPE(
    ctypes.c_longlong,
    wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


class PAINTSTRUCT(ctypes.Structure):
    _fields_ = [
        ("hdc", wintypes.HDC),
        ("fErase", wintypes.BOOL),
        ("rcPaint", wintypes.RECT),
        ("fRestore", wintypes.BOOL),
        ("fIncUpdate", wintypes.BOOL),
        ("rgbReserved", ctypes.c_byte * 32),
    ]


class Win32Window:
    """原生 Win32 状态窗口；最小化/关闭均隐藏到托盘，由托盘负责真正退出。"""

    def __init__(self, title: str = "iNode 自动重连",
                 width: int = 480, height: int = 260) -> None:
        self.title = title
        self.width = width
        self.height = height
        self.hwnd = None
        self._status = "初始化中..."
        self._countdown = ""  # 倒计时显示文本（空=无倒计时）
        self.on_cancel = None  # 「取消重启」按钮回调（外部注入，如 reboot_ctl.cancel）
        self.on_stats_click = None  # 点击今日/昨日统计行回调（弹近 7 天明细）
        self._click_rects: list[tuple[str, wintypes.RECT]] = []  # 可点击行区域
        self._btn = None
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._error = ""
        self._proc_ref = None  # 保引用防回调被 GC
        self._thread = threading.Thread(target=self._run, name="win-gui", daemon=True)
        self._thread.start()
        if not self._ready.wait(5):
            raise RuntimeError("Win32 窗口创建超时: %s" % self._error)
        if self.hwnd is None:
            raise RuntimeError("Win32 窗口创建失败: %s" % self._error)

    # ------------------------------------------------------------------ 线程
    def _run(self) -> None:
        try:
            hinst = _kernel32.GetModuleHandleW(None)
            class_name = "iNodeAutoReconnectWnd"
            self._proc_ref = WNDPROC(self._wndproc)
            wc = WNDCLASSW()
            wc.style = CS_HREDRAW | CS_VREDRAW
            wc.lpfnWndProc = self._proc_ref
            wc.hInstance = hinst
            wc.hCursor = _user32.LoadCursorW(None, IDC_ARROW)
            wc.hbrBackground = _stock(WHITE_BRUSH)
            wc.lpszClassName = class_name
            if not _user32.RegisterClassW(ctypes.byref(wc)):
                self._error = "RegisterClassW failed err=%d" % _kernel32.GetLastError()
                self._ready.set()
                return
            hwnd = _user32.CreateWindowExW(
                0, class_name, self.title, WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                CW_USEDEFAULT, CW_USEDEFAULT, self.width, self.height,
                None, None, hinst, None,
            )
            if not hwnd:
                self._error = "CreateWindowExW failed err=%d" % _kernel32.GetLastError()
                self._ready.set()
                return
            self.hwnd = hwnd
            # 取消重启按钮（子控件）：字体与窗口一致，避免系统粗体突兀
            btn = _user32.CreateWindowExW(
                0, "BUTTON", "取消重启",
                WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                self.width - BTN_W - BTN_MARGIN,
                self.height - BTN_H - BTN_MARGIN,
                BTN_W, BTN_H,
                hwnd, BTN_CANCEL_ID, hinst, None,
            )
            if btn:
                font = ctypes.cast(_gdi32.GetStockObject(DEFAULT_GUI_FONT),
                                   ctypes.c_void_p).value or 0
                _user32.SendMessageW(btn, WM_SETFONT, font, 1)
                self._btn = btn
            self._ready.set()
            msg = wintypes.MSG()
            while _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                _user32.TranslateMessage(ctypes.byref(msg))
                _user32.DispatchMessageW(ctypes.byref(msg))
        except Exception as exc:  # noqa: BLE001
            self._error = repr(exc)
            self._ready.set()

    # ---------------------------------------------------------------- 回调
    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == WM_CLOSE:
            _user32.ShowWindow(hwnd, SW_HIDE)  # 关闭 = 隐藏到托盘，不退出
            return 0
        if msg == WM_SIZE and wparam == SIZE_MINIMIZED:
            _user32.ShowWindow(hwnd, SW_HIDE)  # 最小化 = 隐藏到托盘
            return 0
        if msg == WM_SIZE:
            # 同步窗口尺寸：WM_PAINT 绘制区域依赖 width/height，resize 不同步
            # 会导致文字区与按钮错位（审计发现 P0）
            cw, ch = lparam & 0xFFFF, (lparam >> 16) & 0xFFFF
            with self._lock:
                self.width, self.height = cw, ch
            self._layout_button(cw, ch)
            return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)
        if msg == WM_COMMAND and (wparam & 0xFFFF) == BTN_CANCEL_ID:
            cb = self.on_cancel
            if cb:
                with contextlib.suppress(Exception):
                    cb()  # 回调异常不让窗口线程崩（取消通道另有托盘菜单兜底）
            return 0
        if msg == WM_LBUTTONDOWN:
            # 命中今日/昨日统计行 → 弹近 7 天明细（lparam 为客户区坐标，
            # 多显示器下可能为负，需按 16 位有符号还原）
            x, y = lparam & 0xFFFF, (lparam >> 16) & 0xFFFF
            if x >= 32768:
                x -= 65536
            if y >= 32768:
                y -= 65536
            with self._lock:
                rects = list(self._click_rects)
            for _label, r in rects:
                if r.left <= x <= r.right and r.top <= y <= r.bottom:
                    cb = self.on_stats_click
                    if cb:
                        with contextlib.suppress(Exception):
                            cb()
                    break
            return 0
        if msg == WM_PAINT:
            ps = PAINTSTRUCT()
            hdc = _user32.BeginPaint(hwnd, ctypes.byref(ps))
            try:
                with self._lock:
                    text = self._status
                    countdown = self._countdown
                    ww, wh = self.width, self.height
                old_font = _gdi32.SelectObject(hdc, _stock(DEFAULT_GUI_FONT))
                _gdi32.SetBkMode(hdc, TRANSPARENT)
                m = PAINT_MARGIN
                # 逐行绘制（整块 DrawTextW 无法得知每行位置，点击命中需要
                # 每行的实际矩形）；DT_CALCRECT 先测行高再画
                y = m
                click_rects: list[tuple[str, wintypes.RECT]] = []
                for ln in text.split("\n"):
                    if y > wh - BTN_H - 2 * m:
                        break  # 超出状态区（按钮上方），不再绘制
                    rc_meas = wintypes.RECT(m, y, ww - 2 * m, wh)
                    _user32.DrawTextW(hdc, ctypes.c_wchar_p(ln), -1,
                                      ctypes.byref(rc_meas),
                                      DT_WORDBREAK | DT_CALCRECT)
                    h = max(12, rc_meas.bottom - rc_meas.top)
                    rc_draw = wintypes.RECT(m, y, ww - 2 * m, y + h)
                    _user32.DrawTextW(hdc, ctypes.c_wchar_p(ln), -1,
                                      ctypes.byref(rc_draw), DT_WORDBREAK)
                    if ln.startswith(CLICKABLE_LINE_PREFIXES):
                        click_rects.append((ln, rc_draw))
                    y += h
                with self._lock:
                    self._click_rects = click_rects
                status_bottom = y
                if countdown:
                    # 倒计时区红字绘制在状态区下方，两块文本互不覆盖
                    old_color = _gdi32.SetTextColor(hdc, RGB_RED)
                    top = max(wh // 2, status_bottom + 8)
                    rc2 = wintypes.RECT(m, top, ww - 2 * m,
                                        wh - BTN_H - 2 * m)
                    _user32.DrawTextW(hdc, ctypes.c_wchar_p(countdown), -1,
                                      ctypes.byref(rc2), DT_WORDBREAK)
                    _gdi32.SetTextColor(hdc, old_color)
                _gdi32.SelectObject(hdc, old_font)
            finally:
                _user32.EndPaint(hwnd, ctypes.byref(ps))
            return 0
        if msg == WM_DESTROY:
            _user32.PostQuitMessage(0)
            return 0
        return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _layout_button(self, client_w: int, client_h: int) -> None:
        """窗口尺寸变化时把取消按钮固定在右下角（窗口线程内调用）。"""
        if not self._btn:
            return
        x = max(BTN_MARGIN, client_w - BTN_W - BTN_MARGIN)
        y = max(BTN_MARGIN, client_h - BTN_H - BTN_MARGIN)
        _user32.MoveWindow(self._btn, x, y, BTN_W, BTN_H, True)

    # ------------------------------------------------------------------ API
    def set_status(self, text: str) -> None:
        """更新窗口状态文字（线程安全；触发重绘）。"""
        with self._lock:
            self._status = text
        self._redraw()

    def show_countdown(self, seconds_left: float) -> None:
        """显示重启倒计时（红色醒目区；线程安全，由重启后台线程调用）。"""
        with self._lock:
            self._countdown = (
                "将在 %d 秒后重启整机（网卡翻转无效后的兜底动作）\n"
                "点击「取消重启」按钮可中止" % max(0, int(seconds_left)))
        self._redraw()

    def clear_countdown(self) -> None:
        """清除倒计时显示（取消/恢复/失败后调用）。"""
        with self._lock:
            if not self._countdown:
                return
            self._countdown = ""
        self._redraw()

    def _redraw(self) -> None:
        hwnd = self.hwnd
        if hwnd:
            _user32.InvalidateRect(hwnd, None, True)
            _user32.UpdateWindow(hwnd)

    def show(self) -> None:
        """从托盘唤出窗口（覆盖最小化/隐藏态）。"""
        hwnd = self.hwnd
        if not hwnd:
            return
        _user32.ShowWindow(hwnd, SW_RESTORE)
        _user32.SetForegroundWindow(hwnd)

    def hide(self) -> None:
        hwnd = self.hwnd
        if hwnd:
            _user32.ShowWindow(hwnd, SW_HIDE)


def _selftest() -> bool:
    """离线自测：窗口创建、状态/倒计时更新、按钮与取消回调均不抛异常。"""
    try:
        w = Win32Window()
        w.set_status("自测：状态文字更新\n今日: 断网 1 次 · 恢复 0 次 · 重启 0 次"
                     "\n昨日: 断网 2 次 · 恢复 2 次 · 重启 0 次\n第三行")
        w.show_countdown(120)
        w.clear_countdown()
        fired = []
        w.on_cancel = lambda: fired.append(1)
        if w.on_cancel:
            w.on_cancel()
        clicked = []
        w.on_stats_click = lambda: clicked.append(1)
        if w.on_stats_click:
            w.on_stats_click()
        w.hide()
        w.show()
        # 等 WM_PAINT 跑完，验证可点击行矩形已被记录
        import time
        time.sleep(0.4)
        rects = list(w._click_rects)
        w.hide()
        ok = (bool(w.hwnd) and fired == [1] and clicked == [1]
              and w._btn is not None and len(rects) == 2
              and all(lbl.startswith(("今日:", "昨日:")) for lbl, _r in rects))
    except Exception as exc:  # noqa: BLE001
        print("[FAIL] win_gui 自测异常: %s" % exc)
        return False
    print("[%s] win_gui 窗口/状态/倒计时/取消按钮/统计行命中区/隐藏恢复"
          % ("PASS" if ok else "FAIL"))
    return ok


if __name__ == "__main__":
    import time

    if "--selftest" in sys.argv:
        sys.exit(0 if _selftest() else 1)
    w = Win32Window()
    w.set_status("演示窗口\n点 X 或最小化会隐藏到托盘（进程不退出）\n3 秒后自动隐藏")
    time.sleep(3)
    w.hide()
    time.sleep(1)
    w.show()
    time.sleep(5)

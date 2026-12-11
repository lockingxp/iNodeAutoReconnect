"""
原生 Win32 状态窗口：零第三方依赖（ctypes），替代控制台黑框。

行为契约（与托盘配合）：
  - 点击关闭（WM_CLOSE）→ 隐藏窗口，进程不退出；托盘菜单「退出」才真正退出。
  - 最小化（WM_SIZE + SIZE_MINIMIZED）→ 隐藏窗口。
  - show() 由托盘（双击图标/菜单项）调用，从托盘唤出窗口。
  - set_status() 线程安全地更新窗口文字，供监测线程刷新状态。
"""
from __future__ import annotations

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

WM_DESTROY = 0x0002
WM_SIZE = 0x0005
WM_CLOSE = 0x0010
WM_PAINT = 0x000F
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
WS_OVERLAPPEDWINDOW = 0x00CF0000
WS_VISIBLE = 0x10000000
CW_USEDEFAULT = 0x80000000
PAINT_MARGIN = 16  # 状态文字与窗口边缘的留白（px）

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
        if msg == WM_PAINT:
            ps = PAINTSTRUCT()
            hdc = _user32.BeginPaint(hwnd, ctypes.byref(ps))
            try:
                with self._lock:
                    text = self._status
                old_font = _gdi32.SelectObject(hdc, _stock(DEFAULT_GUI_FONT))
                _gdi32.SetBkMode(hdc, TRANSPARENT)
                m = PAINT_MARGIN
                rc = wintypes.RECT(m, m, self.width - 2 * m, self.height - 2 * m)
                _user32.DrawTextW(hdc, ctypes.c_wchar_p(text), -1,
                                  ctypes.byref(rc), DT_WORDBREAK)
                _gdi32.SelectObject(hdc, old_font)
            finally:
                _user32.EndPaint(hwnd, ctypes.byref(ps))
            return 0
        if msg == WM_DESTROY:
            _user32.PostQuitMessage(0)
            return 0
        return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    # ------------------------------------------------------------------ API
    def set_status(self, text: str) -> None:
        """更新窗口状态文字（线程安全；触发重绘）。"""
        with self._lock:
            self._status = text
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
    """离线自测：窗口创建、文字更新、隐藏/恢复 API 均不抛异常。"""
    try:
        w = Win32Window()
        w.set_status("自测：状态文字更新\n下一行\n第三行")
        w.hide()
        w.show()
        w.hide()
        ok = bool(w.hwnd)
    except Exception as exc:  # noqa: BLE001
        print("[FAIL] win_gui 自测异常: %s" % exc)
        return False
    print("[%s] win_gui 窗口创建/状态/隐藏/恢复" % ("PASS" if ok else "FAIL"))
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

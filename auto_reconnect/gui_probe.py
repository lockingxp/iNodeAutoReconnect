"""
GUI 现场探测：打印 iNode 窗口句柄/标题/控件树/坐标，供实机回填 config.ini。

为什么需要：iNode 是 Qt5 程序，控件是否暴露 UIA 名称/AutomationId 因版本而异。
交付前必须实机运行一次 `python gui_probe.py --inspect`，再决定用 uia / coord / image。

探测本身只读，不点击、不修改窗口。
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import ctypes.wintypes
import sys
from dataclasses import dataclass


@dataclass
class WindowInfo:
    handle: int
    pid: int
    title: str
    visible: bool
    rect: str
    class_name: str = ""
    iconic: bool = False
    left: int = 0
    top: int = 0
    right: int = 0
    bottom: int = 0

    @property
    def origin(self) -> tuple[int, int]:
        """窗口左上角屏幕坐标；最小化时为伪坐标（约 -32000）。"""
        return (self.left, self.top)

    @property
    def area(self) -> int:
        """窗口面积；最小化伪坐标判 0，避免选窗时误选收起的窗口。"""
        if self.iconic or self.left < -1000 or self.top < -1000:
            return 0
        return max(0, self.right - self.left) * max(0, self.bottom - self.top)


def list_windows_ctypes(keyword: str = "",
                        include_hidden: bool = False) -> list[WindowInfo]:
    """
    用 Win32 API 枚举顶层窗口（无需第三方依赖）。非 Windows 返回空列表。

    include_hidden=True 时连隐藏窗口（收在托盘、IsWindowVisible=False）也返回，
    供主程序唤起主界面使用；visible 字段如实反映原始可见性。
    """
    if not sys.platform.startswith("win"):
        return []
    user32 = ctypes.windll.user32
    EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    out: list[WindowInfo] = []

    def _cb(hwnd, _lparam):
        visible = bool(user32.IsWindowVisible(hwnd))
        if not visible and not include_hidden:
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value
        if keyword and keyword.lower() not in title.lower():
            return True
        cls_buf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, cls_buf, 256)
        pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        r = ctypes.wintypes.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(r))
        out.append(WindowInfo(
            handle=int(hwnd), pid=int(pid.value), title=title,
            visible=visible,
            rect="(%d,%d)-(%d,%d)" % (r.left, r.top, r.right, r.bottom),
            class_name=cls_buf.value,
            iconic=bool(user32.IsIconic(hwnd)),
            left=int(r.left), top=int(r.top),
            right=int(r.right), bottom=int(r.bottom),
        ))
        return True

    user32.EnumWindows(EnumWindowsProc(_cb), 0)
    return out


def inspect_uia(pid: int | None, title_keyword: str, depth: int) -> bool:
    """用 pywinauto UIA backend 打印控件树。返回是否成功执行。"""
    try:
        from pywinauto import Desktop  # type: ignore
    except ImportError:
        print("pywinauto 未安装：pip install pywinauto")
        return False

    try:
        desktop = Desktop(backend="uia")
        wins = desktop.windows()
        targets = []
        for w in wins:
            try:
                ti = w.element_info.name or ""
                if pid is not None and w.element_info.process_id != pid:
                    continue
                if title_keyword and title_keyword.lower() not in ti.lower():
                    continue
                targets.append(w)
            except Exception:  # noqa: BLE001
                continue

        if not targets:
            print("未找到匹配窗口。请先用 --list 查看窗口标题与 PID。")
            return True

        for w in targets[:3]:
            print("\n=== 窗口: %s (pid=%s, handle=%s) ==="
                  % (w.element_info.name, w.element_info.process_id,
                     w.element_info.handle))
            with contextlib.suppress(Exception):
                print("矩形:", w.rectangle())
            try:
                w.print_control_identifiers(depth=depth)
            except Exception as exc:  # noqa: BLE001
                print("控件树打印失败: %s" % exc)

        print("\n关注标题为「连接」、control_type=Button 的控件，记录其 "
              "Name / AutomationId / 矩形坐标，回填到 config.ini 的 "
              "gui.button_title 或 gui.coord_x/coord_y。")
        return True
    except Exception as exc:  # noqa: BLE001
        print("UIA 探测失败: %s" % exc)
        print("回退方案：使用 --list 找到窗口坐标后，配置 gui.mode=coord。")
        return False


def inspect_state(pid: int | None, title_keyword: str,
                  connected_kw: str, disconnected_kw: str) -> bool:
    """只读判定连接状态：枚举 UIA Button 文字，返回是否成功读取。"""
    try:
        from pywinauto import Desktop  # type: ignore
    except ImportError:
        print("pywinauto 未安装：pip install pywinauto")
        return False

    try:
        desktop = Desktop(backend="uia")
        targets = []
        for w in desktop.windows():
            try:
                name = w.element_info.name or ""
                if pid is not None and w.element_info.process_id != pid:
                    continue
                if title_keyword and title_keyword.lower() not in name.lower():
                    continue
                targets.append(w)
            except Exception:  # noqa: BLE001
                continue
        if not targets:
            print("未找到匹配窗口；先用 --list 确认标题与 PID。")
            return True

        w = targets[0]
        names = []
        try:
            for ctrl in w.descendants(control_type="Button"):
                try:
                    names.append(ctrl.window_text())
                except Exception:  # noqa: BLE001
                    continue
        except Exception as exc:  # noqa: BLE001
            print("枚举 Button 失败: %s" % exc)
            return False

        print("窗口: %s (pid=%s)" % (w.element_info.name, w.element_info.process_id))
        print("Button 文字列表: %s" % names)
        if connected_kw and any(connected_kw in n for n in names):
            print("判定: connected（界面显示已连接，网络不通时属断流）")
        elif disconnected_kw and any(disconnected_kw in n for n in names):
            print("判定: disconnected（界面未连接，走点连接两次路径）")
        else:
            print("判定: unknown（未识别按钮文字，按 reconnect.unknown_as 兜底）")
        print("提示：若这里始终 unknown，说明 Qt5 控件未暴露 UIA，"
              "请用 coord/image 模式并实机回填按钮坐标/截图。")
        return True
    except Exception as exc:  # noqa: BLE001
        print("状态探测失败: %s" % exc)
        return False


def _selftest() -> bool:
    """结构化坐标字段与派生属性的自测（纯数据，无 Win32 依赖）。"""
    normal = WindowInfo(handle=1, pid=2, title="t", visible=True,
                        rect="(100,200)-(300,600)",
                        left=100, top=200, right=300, bottom=600)
    assert normal.origin == (100, 200), normal.origin
    assert normal.area == 200 * 400, normal.area
    mini = WindowInfo(handle=1, pid=2, title="t", visible=False,
                      rect="(-32000,-32000)-(-31840,-31840)",
                      iconic=True, left=-32000, top=-32000,
                      right=-31840, bottom=-31840)
    assert mini.area == 0, mini.area
    assert mini.origin == (-32000, -32000)
    print("gui_probe selftest: 2/2 PASS")
    return True


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="gui_probe.py",
        description="iNode 主界面控件探测（只读，不点击）",
    )
    p.add_argument("--list", action="store_true", help="列出可见顶层窗口")
    p.add_argument("--selftest", action="store_true", help="运行内置自测后退出")
    p.add_argument("--inspect", action="store_true", help="用 UIA 打印控件树")
    p.add_argument("--state", action="store_true", help="只读判定当前连接状态（UIA）")
    p.add_argument("--pid", type=int, help="限定进程 PID")
    p.add_argument("--title", default="iNode", help="窗口标题关键字（默认 iNode）")
    p.add_argument("--depth", type=int, default=4, help="控件树深度（默认 4）")
    p.add_argument("--connected-kw", default="断开", help="已连接状态关键字（默认 断开）")
    p.add_argument("--disconnected-kw", default="连接", help="未连接状态关键字（默认 连接）")
    args = p.parse_args(argv)

    if args.selftest:
        return 0 if _selftest() else 1

    if args.list or not (args.inspect or args.state):
        wins = list_windows_ctypes(args.title if args.list else "")
        if not wins:
            print("未枚举到窗口（非 Windows 或关键字不匹配）。")
        for w in wins:
            print("handle=%s pid=%-6s rect=%-24s title=%s"
                  % (w.handle, w.pid, w.rect, w.title))
        if not (args.inspect or args.state):
            return 0

    if args.state:
        return 0 if inspect_state(args.pid, args.title,
                                  args.connected_kw, args.disconnected_kw) else 1

    ok = inspect_uia(args.pid, args.title, args.depth)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

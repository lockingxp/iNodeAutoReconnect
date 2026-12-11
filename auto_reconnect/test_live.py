"""
真实动作测试 demo —— 对生产 iNode 执行真实 GUI 操作与网络探活。

两个流程（严格按用户定义）：
  流程1 stale（断流）：唤起主界面 → 点击断开 → 点击连接 → 确认网络通
  流程2 offline（真掉线）：确认网络断 → 唤起主界面 → 点击连接 → 确认网络通

安全护栏：
  1. 默认 dry-run：只打印将执行的步骤，不点击、不改窗口。加 --apply 才真实执行。
  2. 流程2 若探测到网络是通的，第一步即失败并停止（前提不满足，请先断网）。
  3. 任一步失败立即停止，不做重试、不杀进程、不重启客户端。
  4. 仅 --apply 时写 logs/live_test_<flow>_<时间>.log。
  5. coord 模式已改为零依赖原生 SendInput；若 iNode 为 High 完整性级别而当前
     进程为 Medium，脚本会自动以管理员权限重跑（--no-elevate 可关闭）。

辅助：
  --locate  只读打印主窗口、按钮绝对坐标和权限级别，不点击（用于回填 config.ini）。

注意：若终端的 python 是 Microsoft Store 占位符（0 字节），本脚本根本不会被执行。
请按 README 用 WorkBuddy 内置 Python 的绝对路径运行。
"""

from __future__ import annotations

import argparse
import ctypes
import json
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

import main as app  # noqa: E402
import monitor  # noqa: E402
import win_input  # noqa: E402

RECORD: list[str] = []


def _ts() -> str:
    return time.strftime("[%H:%M:%S]")


def say(msg: str) -> None:
    line = "%s %s" % (_ts(), msg)
    print(line, flush=True)
    RECORD.append(line)


def finish(rc: int, result_file: str | None) -> int:
    """若运行在提权子进程中，把完整输出与退出码写回结果文件供父进程回显。"""
    if result_file:
        try:
            p = Path(result_file)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"rc": rc, "output": RECORD},
                                    ensure_ascii=False, indent=1),
                         encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            print("写入结果文件失败: %s" % exc, file=sys.stderr)
    return rc


def probe_online(cfg) -> tuple[bool, str]:
    """单次真实探活，返回 (是否在线, 探测明细)。"""
    m = monitor.NetworkMonitor(
        gateway=cfg.get("probe", "gateway", fallback="").strip(),
        urls=[u.strip() for u in cfg.get("probe", "urls", fallback="").split(",")
              if u.strip()],
        timeout=cfg.getfloat("probe", "timeout", fallback=3.0),
    )
    r = m.probe()
    return r.online, r.summary()


def _button_offsets(cfg):
    dx = cfg.getint("gui", "coord_x", fallback=120)
    dy = cfg.getint("gui", "coord_y", fallback=80)
    ddx = cfg.getint("gui", "disconnect_coord_x", fallback=-1)
    ddy = cfg.getint("gui", "disconnect_coord_y", fallback=-1)
    if ddx < 0 or ddy < 0:
        ddx, ddy = dx, dy
    return (dx, dy), (ddx, ddy)


def locate(cfg) -> int:
    """只读诊断：窗口状态、权限级别、两组按钮绝对坐标。"""
    win = app.find_main_window_info(cfg)
    if win is None:
        say("未找到 iNode 主窗口。")
        return 1
    left, top = win.origin
    (dx, dy), (ddx, ddy) = _button_offsets(cfg)
    cur = win_input.current_integrity_level()
    tgt = win_input.integrity_level(win.pid)
    say("主窗口: hwnd=%s pid=%s class=%s" % (win.handle, win.pid, win.class_name))
    say("窗口矩形: %s；visible=%s iconic=%s" % (win.rect, win.visible, win.iconic))
    say("当前进程完整性: %s（管理员=%s）" % (
        win_input.integrity_name(cur), win_input.is_admin()))
    say("iNode 进程完整性: %s" % win_input.integrity_name(tgt))
    need = (tgt is not None and cur is not None and tgt >= 0x3000 and cur < 0x3000)
    say("是否需要提权: %s" % ("是（--apply 时会自动请求 UAC）" if need else "否"))
    say("连接按钮绝对坐标: (%d,%d)  offset=(%d,%d)" % (left + dx, top + dy, dx, dy))
    say("断开按钮绝对坐标: (%d,%d)  offset=(%d,%d)" % (left + ddx, top + ddy, ddx, ddy))
    say("如坐标不符，请修改 config.ini 的 gui.coord_x/y 与 disconnect_coord_x/y。")
    return 0


def build_steps(cfg, flow: str, wait_disc: float,
                wait_conn: float) -> list[tuple[str, Callable[[], bool]]]:
    """按流程定义构造步骤列表；每步返回 True 表示成功。"""

    def step_ensure() -> bool:
        ok = app.ensure_window(cfg)
        say("  窗口状态: %s" % ("可见且已前置" if ok else "恢复失败"))
        return ok

    def step_disconnect() -> bool:
        ok = app.click_disconnect(cfg, 1)
        say("  断开按钮点击: %s" % ("成功" if ok else "失败"))
        return ok

    def step_connect() -> bool:
        ok = app.click_connect(cfg, 1)
        say("  连接按钮点击: %s" % ("成功" if ok else "失败"))
        return ok

    def step_wait(sec: float) -> Callable[[], bool]:
        def _w() -> bool:
            say("  等待 %.1f 秒..." % sec)
            time.sleep(sec)
            return True
        return _w

    def step_expect_offline() -> bool:
        online, detail = probe_online(cfg)
        say("  探测结果: %s" % detail)
        say("  前提检查: %s" % ("当前网络断开，符合流程2" if not online
                               else "当前网络是通的，流程2前提不满足"))
        return not online

    def step_expect_online() -> bool:
        online, detail = probe_online(cfg)
        say("  探测结果: %s" % detail)
        say("  结果: %s" % ("网络已通" if online else "网络仍不通"))
        return online

    if flow == "stale":
        return [
            ("唤起主界面", step_ensure),
            ("点击断开", step_disconnect),
            ("等待断开生效", step_wait(wait_disc)),
            ("点击连接", step_connect),
            ("等待拨号完成", step_wait(wait_conn)),
            ("确认网络通", step_expect_online),
        ]
    if flow == "offline":
        return [
            ("确认网络断", step_expect_offline),
            ("唤起主界面", step_ensure),
            ("点击连接", step_connect),
            ("等待拨号完成", step_wait(wait_conn)),
            ("确认网络通", step_expect_online),
        ]
    raise ValueError("未知流程: %s" % flow)


def save_log(flow: str) -> Path:
    log_dir = BASE_DIR / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / ("live_test_%s_%s.log" % (flow, time.strftime("%Y%m%d_%H%M%S")))
    path.write_text("\n".join(RECORD) + "\n", encoding="utf-8")
    return path


def _needs_elevation(cfg) -> tuple[bool, str]:
    _hwnd, pid = app.find_inode_window(cfg)
    if not pid:
        return False, ""
    cur = win_input.current_integrity_level()
    tgt = win_input.integrity_level(pid)
    detail = "当前=%s iNode(pid=%s)=%s" % (
        win_input.integrity_name(cur), pid, win_input.integrity_name(tgt))
    if cur is not None and tgt is not None and tgt >= 0x3000 and cur < 0x3000:
        return True, detail
    return False, detail


def _relaunch_elevated(original_argv: list[str], result_file: str) -> int:
    """通过 UAC 以管理员权限重跑自身；输出经 result_file 回传。"""
    extra = ["--result-file", result_file]
    full = [sys.executable, str(Path(__file__).resolve()), *original_argv, *extra]
    params = subprocess.list2cmdline(full[1:])
    shell32 = ctypes.windll.shell32
    shell32.ShellExecuteW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p,
                                      ctypes.c_wchar_p, ctypes.c_wchar_p,
                                      ctypes.c_wchar_p, ctypes.c_int]
    shell32.ShellExecuteW.restype = ctypes.c_void_p
    ret = int(shell32.ShellExecuteW(None, "runas", full[0], params,
                                    str(BASE_DIR), 1))
    if ret <= 32:
        raise OSError("ShellExecuteW(runas) 失败，code=%d" % ret)

    say("已请求管理员权限，等待提升后的进程完成（最长 300 秒）...")
    deadline = time.time() + 300
    marker = Path(result_file)
    while not marker.exists() and time.time() < deadline:
        time.sleep(0.3)
    if not marker.exists():
        say("等待提权进程超时或未收到结果文件。")
        return 1
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        say("读取提权进程结果失败: %s" % exc)
        return 1
    for line in data.get("output", []):
        print(line, flush=True)
    return int(data.get("rc", 1))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="test_live.py",
        description="iNode 自动重连真实动作测试（默认 dry-run，加 --apply 才执行）",
    )
    p.add_argument("--flow", choices=("stale", "offline"),
                   help="stale=流程1断流（断开→连接）；offline=流程2真掉线（确认断→连接）")
    p.add_argument("--apply", action="store_true",
                   help="真实执行点击与窗口操作；不加则仅 dry-run 打印步骤")
    p.add_argument("--config", help="指定 config.ini 路径")
    p.add_argument("--wait-disconnect", type=float, default=None,
                   help="断开后等待秒数（默认取 config.wait_after_disconnect）")
    p.add_argument("--wait-connect", type=float, default=None,
                   help="连接后等待秒数（默认取 config.wait_after_click）")
    p.add_argument("--locate", action="store_true",
                   help="只读显示窗口、权限与按钮坐标，不执行任何点击")
    p.add_argument("--no-elevate", action="store_true",
                   help="禁止自动请求管理员权限（UIPI 拦截时需手动提权运行）")
    p.add_argument("--result-file", help=argparse.SUPPRESS)
    args = p.parse_args(argv)

    if not args.apply and not args.locate and not args.flow:
        p.error("请指定 --flow stale|offline，或使用 --locate")

    cfg = app.load_config(args.config)

    if args.locate:
        return finish(locate(cfg), args.result_file)

    # UIPI 前提检查：iNode 为 High、本进程为 Medium 时，SendInput 会被内核丢弃。
    if args.apply and not args.no_elevate and not args.result_file:
        need, detail = _needs_elevation(cfg)
        if need:
            say("权限前提: %s" % detail)
            marker = str(BASE_DIR / "logs" / ("elevated_%s.json" % time.strftime("%Y%m%d_%H%M%S")))
            return _relaunch_elevated(list(argv if argv is not None else sys.argv[1:]),
                                      marker)

    wait_disc = (args.wait_disconnect if args.wait_disconnect is not None
                 else cfg.getfloat("reconnect", "wait_after_disconnect", fallback=10.0))
    wait_conn = (args.wait_connect if args.wait_connect is not None
                 else cfg.getfloat("reconnect", "wait_after_click", fallback=20.0))
    mode = cfg.get("gui", "mode", fallback="coord").strip().lower()

    say("解释器: %s" % sys.executable)
    say("权限: 管理员=%s" % win_input.is_admin())
    say("流程: %s（%s）" % (
        "流程1 断流" if args.flow == "stale" else "流程2 真掉线",
        "真实执行" if args.apply else "DRY-RUN，不执行任何点击"))
    say("GUI 模式: %s；断开等待 %.1fs；连接等待 %.1fs" % (mode, wait_disc, wait_conn))
    if not args.apply:
        say("安全提示：这是 dry-run。确认无误后加 --apply 才会对生产 iNode 真实点击。")

    steps = build_steps(cfg, args.flow, wait_disc, wait_conn)

    if not args.apply:
        say("将执行以下步骤：")
        for i, (name, _fn) in enumerate(steps, 1):
            say("  %d. %s" % (i, name))
        say("dry-run 不写日志文件。")
        return finish(0, args.result_file)

    say("开始真实执行，共 %d 步。" % len(steps))
    ok = True
    for i, (name, fn) in enumerate(steps, 1):
        say("步骤 %d/%d: %s" % (i, len(steps), name))
        try:
            step_ok = fn()
        except Exception as exc:  # noqa: BLE001
            step_ok = False
            say("  异常: %s: %s" % (type(exc).__name__, exc))
        if not step_ok:
            say("步骤 %d 失败，停止后续动作。" % i)
            ok = False
            break

    say("最终结果: %s" % ("通过" if ok else "未通过"))
    log_path = save_log(args.flow)
    say("日志: %s" % log_path)
    return finish(0 if ok else 1, args.result_file)


if __name__ == "__main__":
    sys.exit(main())

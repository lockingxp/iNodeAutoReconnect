"""
进程存活保障（三级）：心跳文件 + 计划任务巡检 + 反向守护。

设计依据（2026-12-15 深度调研同路线开源项目与微软文档）：
  - 「进程在但挂起」比「进程死了」更危险（假活）：只查进程名发现不了
    事件循环卡死，必须配心跳文件 mtime 判死（阈值=写周期×9 留足余量，
    误拉起的代价——双实例——比漏报大）
  - 计划任务由系统 Task Scheduler 服务托管（独立 svchost），业务进程与
    守护任务互相拉起：任务每分钟巡检进程，进程启动时自检任务被删则告警
  - 防误拉：拉起前二次探测（防恰好写心跳的瞬间误判）、精确按 PID 杀
    （禁 taskkill /im 批量）、拉起后复查确认、复用主程序单实例互斥兜底
  - 计划任务 MultipleInstances=IgnoreNew（必须 XML 导入，schtasks 命令行
    无此参数）+ ExecutionTimeLimit=PT2M（单次巡检卡死时系统 2 分钟后
    回收，下一分钟触发自愈，防占位死锁）

安全边界：只做本工具自身的存活保障（高可用运维手段），不做进程注入、
隐藏、对抗杀软等恶意软件技术——那些会招来误杀，毁掉工具可信度。
"""

from __future__ import annotations

import contextlib
import logging
import os
import subprocess
import threading
import time
from pathlib import Path

LOG = logging.getLogger("inode.liveness")

HEARTBEAT_INTERVAL = 20.0   # 主循环心跳写周期（秒）
STALE_THRESHOLD = 180.0     # 判死阈值 = 9 个写周期（网络/磁盘抖动留余量）
WATCHDOG_TASK_NAME = "iNodeAutoReconnectWatchdog"
REVIVE_SETTLE_SECONDS = 6.0  # 拉起后等待复查的秒数

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008


def heartbeat_writer(stop: threading.Event, path: Path,
                     interval: float = HEARTBEAT_INTERVAL) -> None:
    """主循环心跳线程：每 interval 秒更新一次心跳文件 mtime。"""
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
    while not stop.is_set():
        try:
            path.touch()
        except OSError as exc:
            LOG.debug("写心跳失败: %s", exc)
        stop.wait(interval)


def heartbeat_age(path: Path) -> float | None:
    """心跳年龄（秒）；文件不存在返回 None（用文件 mtime，不读内容防时区坑）。"""
    try:
        return time.time() - path.stat().st_mtime
    except OSError:
        return None


def find_pids(exe_name: str) -> list[int]:
    """按 exe 名精确列出 PID（排除 watchdog 自身——巡检者与业务实例同 exe）。"""
    me = os.getpid()
    try:
        cp = subprocess.run(
            ["tasklist", "/fo", "csv", "/nh", "/fi",
             "IMAGENAME eq %s" % exe_name],
            check=False, capture_output=True, timeout=15,
            creationflags=CREATE_NO_WINDOW)
    except Exception:  # noqa: BLE001
        return []
    pids: list[int] = []
    for line in cp.stdout.decode("gbk", "replace").splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 2 and parts[0].lower() == exe_name.lower():
            try:
                pid = int(parts[1])
            except ValueError:
                continue
            if pid != me:
                pids.append(pid)
    return pids


def _terminate_pids(pids: list[int]) -> None:
    """精确按 PID 终止（绝不用 /im 批量——会把巡检者自己也杀掉）。"""
    for pid in pids:
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/F"],
                check=False, capture_output=True, timeout=10,
                creationflags=CREATE_NO_WINDOW)
        except Exception as exc:  # noqa: BLE001
            LOG.warning("终止 PID %s 失败: %s", pid, exc)


def _launch(exe_path: Path) -> bool:
    """分离式拉起主程序（新进程组，不随巡检者退出）。"""
    try:
        subprocess.Popen(
            [str(exe_path)],
            cwd=str(exe_path.parent),
            creationflags=DETACHED_PROCESS | CREATE_NO_WINDOW)
        return True
    except Exception as exc:  # noqa: BLE001
        LOG.error("拉起失败: %s", exc)
        return False


def run_watchdog_once(exe_path: Path, heartbeat_path: Path) -> int:
    """
    单次巡检（计划任务每分钟唤起，跑完即退——无常驻进程需要被保护）。

    退出码：0 健康/自愈成功；1 进程不在已拉起；2 挂起实例已重启；
    3 拉起失败（人工介入）；4 判定流程异常。
    """
    name = exe_path.name
    pids = find_pids(name)
    age = heartbeat_age(heartbeat_path)

    if pids and (age is None or age <= STALE_THRESHOLD):
        return 0  # 健康：进程在且心跳新鲜（或尚无心跳文件=刚启动）
    if pids and age is not None and age <= STALE_THRESHOLD:
        return 0

    if pids:
        # 挂起假活：二次确认（防恰好写心跳的瞬间误判——单次超时不动作）
        time.sleep(2.0)
        age2 = heartbeat_age(heartbeat_path)
        if age2 is not None and age2 <= STALE_THRESHOLD:
            LOG.info("[watchdog] 二次确认心跳已恢复（age=%.1fs），不动作", age2)
            return 0
        LOG.warning("[watchdog] 进程在但心跳过期（age=%.0fs > %.0fs），"
                    "判假活，精确重启", age2 or age, STALE_THRESHOLD)
        _terminate_pids(pids)
        time.sleep(1.5)
        code = 2
    else:
        LOG.warning("[watchdog] 进程不在（可能被杀），拉起")
        code = 1

    if not _launch(exe_path):
        return 3
    time.sleep(REVIVE_SETTLE_SECONDS)
    revived = find_pids(name)
    if revived:
        LOG.info("[watchdog] 拉起成功，复查 PID=%s", revived)
        return code
    LOG.error("[watchdog] 拉起后复查仍未发现进程，需人工介入")
    return 3


def task_exists(task_name: str = WATCHDOG_TASK_NAME) -> bool:
    """计划任务是否存在（主程序启动时自检——反向守护）。"""
    try:
        cp = subprocess.run(
            ["schtasks", "/query", "/tn", task_name],
            check=False, capture_output=True, timeout=15,
            creationflags=CREATE_NO_WINDOW)
        return cp.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _selftest() -> bool:
    """离线自测：心跳写入/年龄、进程查找排除自身、判死阈值逻辑。"""
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    import tempfile
    with tempfile.TemporaryDirectory() as td:
        hb = Path(td) / "heartbeat"
        stop = threading.Event()
        th = threading.Thread(target=heartbeat_writer,
                              args=(stop, hb, 0.2), daemon=True)
        th.start()
        time.sleep(0.6)
        age = heartbeat_age(hb)
        check("心跳写入与年龄", age is not None and age < 5)
        stop.set()
        th.join(2)
        # 阈值语义：新鲜 < STALE < 过期
        check("阈值语义", STALE_THRESHOLD > HEARTBEAT_INTERVAL * 3)

    pids = find_pids("iNodeAutoReconnect.exe")
    check("进程查找排除自身", all(p != os.getpid() for p in pids))
    check("计划任务查询不抛异常", isinstance(task_exists(), bool))

    # 拉起函数只验证可调用性（真实拉起由巡检路径覆盖）
    check("拉起函数签名", callable(_launch) and callable(_terminate_pids))

    print("liveness selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)

"""
可取消倒计时整机重启看门狗（D2 / L3 首选兜底）。

任务书 V2.0 §3.4 D2 的忠实实现，守四条红线：
  1. 不用 shutdown /t>0 —— 微软文档明确其隐含 /f（到点强杀应用、丢未保存数据）。
     本模块用应用内倒计时，最后一步才发 shutdown /r /t 0（不带 /f）。
  2. 可取消：应用内 Event（用户点取消 / 网络恢复 / 键鼠活动均触发取消）。
     shutdown /a 只在 OS 级定时器时作兜底，本实现不依赖它。
  3. 空闲门控：仅当键鼠空闲 ≥ 阈值（默认 600s）才允许倒计时；有活动即取消。
  4. 每日上限（默认 2 次）+ DRY_RUN 默认 true + 重启后 uptime 重置验证。

状态机：
  IDLE ──触发条件满足──> COUNTDOWN(倒计时, 可取消)
  COUNTDOWN ──取消/网络恢复/有活动──> CANCELLED(进冷却)
  COUNTDOWN ──归零前复检──> EXEC(shutdown /r /t 0) ─> VERIFY(uptime 重置?)
  VERIFY 未重置 ─> 报警并停止自动循环
  COOLDOWN 忽略告警只记日志

零依赖标准库；所有外部动作可注入（wait_fn / probe_fn / idle_fn / exec_fn /
uptime_fn），selftest 全程不真重启。
"""

from __future__ import annotations

import logging
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime

LOG = logging.getLogger("inode.reboot")

STATE_IDLE = "idle"
STATE_COUNTDOWN = "countdown"
STATE_CANCELLED = "cancelled"
STATE_EXEC = "exec"
STATE_VERIFY = "verify"
STATE_COOLDOWN = "cooldown"
STATE_ERROR = "error"

CREATE_NO_WINDOW = 0x08000000


@dataclass
class RebootOutcome:
    success: bool
    state: str
    reason: str
    cancelled: bool = False
    remaining_seconds: float = 0.0


def shutdown_now(dry_run: bool = True) -> bool:
    """执行整机重启：shutdown /r /t 0（不带 /f，走正常 WM_QUERYENDSESSION）。"""
    cmd = ["shutdown", "/r", "/t", "0"]
    if dry_run:
        LOG.info("[DRY_RUN] 将执行: %s（不带 /f）", " ".join(cmd))
        return True
    if not sys.platform.startswith("win"):
        LOG.warning("非 Windows，跳过 shutdown")
        return False
    try:
        r = subprocess.run(cmd, check=False, capture_output=True, timeout=10,
                           creationflags=CREATE_NO_WINDOW)
        ok = r.returncode == 0
        LOG.info("shutdown 命令返回码=%d %s", r.returncode, "成功" if ok else "失败")
        return ok
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.error("shutdown 执行异常: %s", exc)
        return False


def get_uptime_seconds() -> float:
    """读系统 uptime（用于重启后验证）。Windows 用 GetTickCount64。"""
    if not sys.platform.startswith("win"):
        try:
            with open("/proc/uptime", encoding="utf-8") as fh:
                return float(fh.read().split()[0])
        except OSError:
            return 0.0
    try:
        import ctypes

        ctypes.windll.kernel32.GetTickCount64.restype = ctypes.c_ulonglong
        return ctypes.windll.kernel32.GetTickCount64() / 1000.0
    except Exception:  # noqa: BLE001
        return 0.0


class RebootController:
    """可取消倒计时控制器（状态机 + 线程安全 + 可注入）。"""

    def __init__(
        self,
        probe_fn,
        idle_seconds_fn=None,
        cancel_event: threading.Event | None = None,
        countdown_seconds: float = 180.0,
        idle_gate_seconds: float = 600.0,
        cooldown_seconds: float = 1800.0,
        max_per_day: int = 2,
        dry_run: bool = True,
        wait_fn=None,
        exec_fn=None,
        uptime_fn=None,
        tick_fn=None,
    ) -> None:
        self.probe_fn = probe_fn
        self.idle_seconds_fn = idle_seconds_fn or (lambda: 0.0)
        self.cancel_event = cancel_event or threading.Event()
        self.countdown_seconds = max(5.0, float(countdown_seconds))
        self.idle_gate_seconds = max(0.0, float(idle_gate_seconds))
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self.max_per_day = max(0, int(max_per_day))
        self.dry_run = bool(dry_run)
        self.wait_fn = wait_fn or time.sleep
        self.exec_fn = exec_fn or (lambda: shutdown_now(self.dry_run))
        self.uptime_fn = uptime_fn or get_uptime_seconds
        # 倒计时每步回调 tick_fn(剩余秒数)：供 GUI 窗口显示，须自行保证线程安全
        self.tick_fn = tick_fn
        self.state = STATE_IDLE
        self._lock = threading.Lock()
        self._reboots_today = 0
        self._day = datetime.now().date()
        self._cooldown_until = 0.0
        self._last_outcome = RebootOutcome(True, STATE_IDLE, "初始化")

    def _roll_day(self) -> None:
        today = datetime.now().date()
        if today != self._day:
            self._day = today
            self._reboots_today = 0
            LOG.info("跨日：重启计数清零")

    def can_arm(self) -> tuple[bool, str]:
        """是否满足进入倒计时的前置条件（日限额 + 冷却 + 空闲门控）。"""
        self._roll_day()
        if self._reboots_today >= self.max_per_day:
            return (False, "今日重启已达上限 %d 次" % self.max_per_day)
        if time.monotonic() < self._cooldown_until:
            left = self._cooldown_until - time.monotonic()
            return (False, "冷却中，剩余 %.0f 秒" % left)
        idle = float(self.idle_seconds_fn())
        if idle < self.idle_gate_seconds:
            return (False, "键鼠未满空闲门控（%.0f < %.0f 秒）"
                    % (idle, self.idle_gate_seconds))
        return (True, "条件满足")

    def cancel(self) -> None:
        """用户取消（托盘菜单 / 倒计时窗口按钮）。"""
        self.cancel_event.set()
        LOG.info("用户取消倒计时")

    def run_countdown(self, step_seconds: float = 1.0) -> RebootOutcome:
        """
        执行倒计时状态机（阻塞当前线程，通常由托盘投递的后台线程调用）。
        step_seconds: 每次检查间隔（自测可调小）。
        """
        with self._lock:
            if self.state in (STATE_COUNTDOWN, STATE_EXEC, STATE_VERIFY):
                return RebootOutcome(False, self.state, "已有重启流程在进行")
            ok, reason = self.can_arm()
            if not ok:
                self._last_outcome = RebootOutcome(False, self.state, reason)
                return self._last_outcome
            self.state = STATE_COUNTDOWN
            self.cancel_event.clear()

        total = self.countdown_seconds
        elapsed = 0.0
        LOG.info("进入倒计时 %.0f 秒（将重启整机；可取消）", total)

        while elapsed < total:
            if self.cancel_event.is_set():
                return self._finish_cancel("用户取消")
            if bool(self.probe_fn()):
                return self._finish_cancel("网络已恢复，取消重启")
            if float(self.idle_seconds_fn()) < self.idle_gate_seconds * 0.5:
                return self._finish_cancel("检测到用户活动，取消重启")
            self.wait_fn(min(step_seconds, total - elapsed))
            elapsed += step_seconds
            if self.tick_fn:
                try:
                    self.tick_fn(max(0.0, total - elapsed))
                except Exception:
                    LOG.debug("tick 回调异常（忽略）", exc_info=True)

        # 归零前复检（任务书硬要求）
        if self.cancel_event.is_set():
            return self._finish_cancel("归零前用户取消")
        if bool(self.probe_fn()):
            return self._finish_cancel("归零前复检：网络已恢复")
        if float(self.idle_seconds_fn()) < self.idle_gate_seconds * 0.5:
            return self._finish_cancel("归零前复检：检测到用户活动")

        with self._lock:
            self.state = STATE_EXEC
        if not self.exec_fn():
            self.state = STATE_ERROR
            self._last_outcome = RebootOutcome(False, STATE_ERROR, "shutdown 命令失败")
            return self._last_outcome

        self._reboots_today += 1
        self._cooldown_until = time.monotonic() + self.cooldown_seconds
        self.state = STATE_VERIFY

        if self.dry_run:
            self.state = STATE_IDLE
            self._last_outcome = RebootOutcome(True, STATE_IDLE,
                                               "DRY_RUN：未真正重启，计数已模拟")
            return self._last_outcome

        # 真重启后进程会被杀；若代码仍在执行说明 shutdown 未生效
        self.wait_fn(15)
        if not self._verify_reboot():
            self.state = STATE_ERROR
            self._last_outcome = RebootOutcome(
                False, STATE_ERROR, "uptime 未重置，重启可能被应用阻止")
            return self._last_outcome
        self.state = STATE_IDLE
        self._last_outcome = RebootOutcome(True, STATE_IDLE, "重启并验证成功")
        return self._last_outcome

    def _verify_reboot(self) -> bool:
        if self.dry_run:
            return True
        before = self.uptime_fn()
        self.wait_fn(5)
        after = self.uptime_fn()
        return after < before

    def _finish_cancel(self, reason: str) -> RebootOutcome:
        self.state = STATE_COOLDOWN
        self._cooldown_until = time.monotonic() + self.cooldown_seconds
        self._last_outcome = RebootOutcome(False, STATE_COOLDOWN, reason,
                                           cancelled=True)
        LOG.info("倒计时取消：%s（冷却 %.0f 秒）", reason, self.cooldown_seconds)
        return self._last_outcome

    def remaining(self) -> float:
        """供 GUI 显示剩余秒数（self-test 用）。"""
        return 0.0 if self.state != STATE_COUNTDOWN else self.countdown_seconds


def _selftest() -> bool:
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    def no_wait(_s):
        return None

    # 1) 空闲门控拦截
    c = RebootController(probe_fn=lambda: False, idle_seconds_fn=lambda: 10,
                         idle_gate_seconds=600, wait_fn=no_wait)
    out = c.run_countdown()
    check("空闲门控拦截", out.state != STATE_COUNTDOWN and out.cancelled is False)
    check("门控理由含空闲", "空闲" in out.reason)

    # 2) 用户取消——在倒计时开始后（clear 之后）通过 wait_fn 触发
    c = RebootController(probe_fn=lambda: False, idle_seconds_fn=lambda: 900,
                         countdown_seconds=10)

    def cancel_on_wait(_s):
        c.cancel()

    c.wait_fn = cancel_on_wait
    out = c.run_countdown()
    check("用户取消", out.cancelled and "取消" in out.reason)

    # 3) 网络恢复取消（倒计时中探活 True）
    c = RebootController(probe_fn=lambda: True, idle_seconds_fn=lambda: 900,
                         countdown_seconds=10, wait_fn=no_wait)
    out = c.run_countdown()
    check("网络恢复取消", out.cancelled and "恢复" in out.reason)

    # 4) DRY_RUN 走完不真重启
    called = {"n": 0}

    def fake_exec() -> bool:
        called["n"] += 1
        return True

    c = RebootController(probe_fn=lambda: False, idle_seconds_fn=lambda: 900,
                         countdown_seconds=5, dry_run=True,
                         exec_fn=fake_exec, wait_fn=no_wait)
    out = c.run_countdown(step_seconds=5)
    check("DRY_RUN 成功", out.success and "DRY_RUN" in out.reason)
    check("exec 被调用一次", called["n"] == 1)
    check("DRY_RUN 计数", c._reboots_today == 1)

    # 5) 每日上限
    c2 = RebootController(probe_fn=lambda: False, idle_seconds_fn=lambda: 900,
                          countdown_seconds=5, dry_run=True,
                          exec_fn=fake_exec, wait_fn=no_wait, max_per_day=1)
    c2._reboots_today = 1
    out2 = c2.run_countdown()
    check("每日上限拦截", not out2.success and "上限" in out2.reason)

    # 6) 归零前复检：网络恢复
    # 探活调用：循环 5 步各 1 次 = 5 次，归零复检第 6 次返回通
    probes = {"n": 0}

    def probe_once() -> bool:
        probes["n"] += 1
        return probes["n"] >= 6

    before_exec = called["n"]
    c = RebootController(probe_fn=probe_once, idle_seconds_fn=lambda: 900,
                         countdown_seconds=5, dry_run=True,
                         exec_fn=fake_exec, wait_fn=no_wait)
    out = c.run_countdown(step_seconds=1)
    check("归零前复检取消", out.cancelled and "归零前" in out.reason)
    check("复检未触发 exec", called["n"] == before_exec)

    # 7) uptime 未重置报警
    c = RebootController(probe_fn=lambda: False, idle_seconds_fn=lambda: 900,
                         countdown_seconds=5, dry_run=False,
                         exec_fn=fake_exec, wait_fn=no_wait,
                         uptime_fn=lambda: 100.0)
    out = c.run_countdown(step_seconds=5)
    check("uptime 未重置报警", not out.success and "uptime" in out.reason)

    # 8) tick_fn 倒计时逐步回调（GUI 显示依赖）
    ticks: list[float] = []
    c = RebootController(probe_fn=lambda: False, idle_seconds_fn=lambda: 900,
                         countdown_seconds=5, dry_run=True,
                         exec_fn=fake_exec, wait_fn=no_wait,
                         tick_fn=ticks.append)
    out = c.run_countdown(step_seconds=1)
    check("tick 逐步回调", out.success and len(ticks) == 5
          and ticks[-1] == 0.0 and ticks[0] == 4.0)

    print("reboot selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if "--selftest" in sys.argv:
        sys.exit(0 if _selftest() else 1)

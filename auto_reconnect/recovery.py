"""
恢复序列编排器（重构后的自动主路径）。

路线裁决（2026-12-13，基于 Portal 认证实证）：
  - 原 GUI 点击重连降级为人工兜底（见 reconnect.ReconnectEngine，本模块不调用）
  - 新主路径：网卡翻转（link-down 清 Portal 会话）→ 探活 → 倒计时重启 → 验证

职责边界（阿构红线）：
  - 本模块只做编排：调 nic_control 翻网卡、调 reboot 控制器倒计时、调 probe 探活
  - 不碰 GUI 控件、不做 Win32 绘制、不发网络请求（全部注入）
  - 保留 hook 事件机制与互斥锁（与旧引擎一致，跨线程安全）

任务书依据：V2.0 §3.4 D2 / L3；§2.2 自助决策树第 5-6 步。
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

LOG = logging.getLogger("inode.recovery")

Hook = Callable[[str, str], None]


@dataclass
class RecoveryOutcome:
    success: bool
    reason: str
    steps: list[str] = field(default_factory=list)
    nic_flip_attempted: bool = False
    reboot_attempted: bool = False
    cancelled: bool = False
    fail_count: int = 0
    backoff_delay: float = 0.0
    paused: bool = False
    session_id: str = ""


class RecoveryOrchestrator:
    """新恢复序列编排（线程安全，全部外部动作注入）。"""

    def __init__(
        self,
        probe_fn: Callable[[], bool],
        nic_flip_fn: Callable[[], tuple[bool, str]],
        reboot_fn: Callable[[], object],
        wait_fn: Callable[[float], None] | None = None,
        backoff_base: float = 30.0,
        backoff_max: float = 120.0,
        max_fail: int = 5,
        probe_after_flip_delay: float = 5.0,
    ) -> None:
        self.probe_fn = probe_fn
        self.nic_flip_fn = nic_flip_fn
        self.reboot_fn = reboot_fn
        self.wait_fn = wait_fn or time.sleep
        self.backoff_base = max(1.0, float(backoff_base))
        self.backoff_max = max(self.backoff_base, float(backoff_max))
        self.max_fail = max(1, int(max_fail))
        self.probe_after_flip_delay = max(0.0, float(probe_after_flip_delay))
        self.fail_count = 0
        self.paused = False
        self._lock = threading.Lock()
        self._session_seq = 0
        self._session_id = "-"  # 当前恢复会话 ID（进程内递增，日志可 grep 关联）

    def _emit(self, hook: Hook | None, state: str, msg: str,
              steps: list[str]) -> None:
        LOG.info("[%s] [%s] %s", self._session_id, state, msg,
                 extra={"session": self._session_id})
        steps.append(state)
        if hook:
            try:
                hook(state, msg)
            except Exception:
                LOG.exception("状态回调异常")

    def pause(self) -> None:
        with self._lock:
            self.paused = True
        LOG.warning("自动恢复已暂停")

    def resume(self) -> None:
        with self._lock:
            self.paused = False
            self.fail_count = 0
        LOG.info("自动恢复已继续，失败计数清零")

    def run_sequence(self, hook: Hook | None = None) -> RecoveryOutcome:
        """
        执行完整恢复序列（非阻塞互斥：拿不到锁直接返回 busy）。

        每次序列分配会话 ID（rec-NNN），所有日志带该前缀，序列结束打一条
        SUMMARY 摘要（结果/原因/步骤/耗时/动作），一次恢复可 grep 单行还原。
        """
        if not self._lock.acquire(blocking=False):
            return RecoveryOutcome(False, "已有恢复序列在进行", backoff_delay=0.0)
        t0 = time.monotonic()
        self._session_seq += 1
        self._session_id = "rec-%03d" % self._session_seq
        LOG.info("[%s] === 恢复序列开始 ===", self._session_id,
                 extra={"session": self._session_id})
        try:
            out = self._run_locked(hook)
            out.session_id = self._session_id
            LOG.info(
                "[%s] SUMMARY: result=%s reason=\"%s\" steps=%s duration=%.1fs"
                " nic_flip=%s reboot=%s",
                self._session_id,
                "SUCCESS" if out.success else "FAIL",
                out.reason,
                ",".join(out.steps) or "-",
                time.monotonic() - t0,
                "executed" if out.nic_flip_attempted else "skipped",
                "executed" if out.reboot_attempted else "skipped",
                extra={"session": self._session_id},
            )
            return out
        finally:
            self._lock.release()

    def _run_locked(self, hook: Hook | None) -> RecoveryOutcome:
        steps: list[str] = []
        if self.paused:
            self._emit(hook, "paused", "当前暂停，跳过自动恢复", steps)
            return RecoveryOutcome(False, "已暂停", steps, paused=True)

        # 复检：进入序列时网络可能已自己恢复
        if self._safe_probe():
            self._emit(hook, "success", "进入序列前网络已恢复", steps)
            return self._success(steps, "自愈")

        # 第一层：网卡翻转（Portal link-down 清会话）
        self._emit(hook, "nic_flip", "执行网卡翻转（轻量 link-down）", steps)
        try:
            flipped, detail = self.nic_flip_fn()
        except Exception as exc:  # noqa: BLE001
            flipped, detail = False, "网卡翻转异常: %s" % type(exc).__name__
        if flipped:
            self._emit(hook, "nic_flip_result", detail, steps)
            self.wait_fn(self.probe_after_flip_delay)
            if self._safe_probe():
                self._emit(hook, "success", "网卡翻转后网络恢复", steps)
                return self._success(steps, "网卡翻转恢复", nic_flip=True)
            self._emit(hook, "nic_flip_fail", "网卡翻转后仍未通", steps)
        else:
            self._emit(hook, "nic_flip_skip", detail, steps)

        # 第二层：整机重启看门狗（应用内倒计时 / 可取消）
        self._emit(hook, "reboot_countdown", "网卡翻转无效，进入重启倒计时", steps)
        try:
            out = self.reboot_fn()
        except Exception as exc:  # noqa: BLE001
            return self._failure(hook, steps,
                                 "重启控制器异常: %s" % type(exc).__name__)

        # RebootOutcome 鸭子类型判定（避免硬依赖 reboot 模块）
        cancelled = bool(getattr(out, "cancelled", False))
        success = bool(getattr(out, "success", False))
        reason = str(getattr(out, "reason", ""))

        if cancelled:
            self._emit(hook, "reboot_cancelled", reason, steps)
            return RecoveryOutcome(False, reason, steps,
                                   nic_flip_attempted=True, reboot_attempted=True,
                                   cancelled=True)
        if success:
            self._emit(hook, "success", reason, steps)
            return self._success(steps, reason, nic_flip=True, reboot=True)
        self._emit(hook, "reboot_fail", reason, steps)
        return self._failure(hook, steps, reason, nic_flip=True, reboot=True)

    def _safe_probe(self) -> bool:
        try:
            return bool(self.probe_fn())
        except Exception as exc:  # noqa: BLE001
            LOG.warning("探活异常: %s", exc)
            return False

    def _success(self, steps: list[str], reason: str,
                 nic_flip: bool = False, reboot: bool = False) -> RecoveryOutcome:
        self.fail_count = 0
        return RecoveryOutcome(True, reason, steps, nic_flip, reboot, False, 0, 0.0)

    def _failure(self, hook: Hook | None, steps: list[str], reason: str,
                 nic_flip: bool = False, reboot: bool = False) -> RecoveryOutcome:
        self.fail_count += 1
        delay = min(self.backoff_base * (2 ** (self.fail_count - 1)), self.backoff_max)
        self._emit(hook, "backoff",
                   "第 %d 次恢复失败，退避 %.0f 秒" % (self.fail_count, delay), steps)
        paused = self.fail_count >= self.max_fail
        if paused:
            self.paused = True
            self._emit(hook, "paused",
                       "连续失败达上限 %d，暂停自动恢复" % self.max_fail, steps)
        return RecoveryOutcome(False, reason, steps, nic_flip, reboot, False,
                                self.fail_count, delay, paused)


def _selftest() -> bool:
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    no_wait = lambda _s: None  # noqa: E731

    # 1) 进入序列前已恢复 → 不翻网卡不重启
    called = {"flip": 0, "reboot": 0}
    o = RecoveryOrchestrator(
        probe_fn=lambda: True,
        nic_flip_fn=lambda: (called.__setitem__("flip", called["flip"] + 1) or (True, "ok")),
        reboot_fn=lambda: called.__setitem__("reboot", called["reboot"] + 1),
        wait_fn=no_wait)
    r = o.run_sequence()
    check("自愈不动作", r.success and called["flip"] == 0 and called["reboot"] == 0)

    # 2) 网卡翻转后恢复 → 不重启
    probe_n = {"n": 0}

    def probe() -> bool:
        probe_n["n"] += 1
        return probe_n["n"] >= 2  # 第1次进入判掉线，第2次翻转后通

    o = RecoveryOrchestrator(
        probe_fn=probe,
        nic_flip_fn=lambda: (True, "翻转成功"),
        reboot_fn=lambda: called.__setitem__("reboot", called["reboot"] + 1),
        wait_fn=no_wait, probe_after_flip_delay=0)
    r = o.run_sequence()
    check("网卡翻转恢复", r.success and r.nic_flip_attempted
          and "网卡翻转" in r.reason)

    # 3) 翻转无效 → 重启取消
    from reboot import STATE_COOLDOWN, RebootOutcome

    o = RecoveryOrchestrator(
        probe_fn=lambda: False,
        nic_flip_fn=lambda: (False, "翻转失败"),
        reboot_fn=lambda: RebootOutcome(False, STATE_COOLDOWN, "用户取消", True),
        wait_fn=no_wait)
    r = o.run_sequence()
    check("重启取消", r.cancelled and not r.success and r.reboot_attempted)

    # 4) 重启成功
    o = RecoveryOrchestrator(
        probe_fn=lambda: False,
        nic_flip_fn=lambda: (False, "跳过"),
        reboot_fn=lambda: RebootOutcome(True, "idle", "重启成功"),
        wait_fn=no_wait)
    r = o.run_sequence()
    check("重启成功", r.success and r.reboot_attempted)

    # 5) 全失败 → 退避
    o = RecoveryOrchestrator(
        probe_fn=lambda: False,
        nic_flip_fn=lambda: (False, "失败"),
        reboot_fn=lambda: RebootOutcome(False, "error", "uptime 未重置"),
        wait_fn=no_wait)
    r = o.run_sequence()
    check("全失败退避", not r.success and r.backoff_delay > 0 and r.fail_count == 1)

    # 6) 暂停态不动作
    o.pause()
    r = o.run_sequence()
    check("暂停态跳过", not r.success and r.paused)

    # 7) 互斥锁 busy 快速返回
    o2 = RecoveryOrchestrator(probe_fn=lambda: False, nic_flip_fn=lambda: (False, "x"),
                              reboot_fn=lambda: None, wait_fn=no_wait)
    with o2._lock:
        t0 = time.monotonic()
        r = o2.run_sequence()
        dt = time.monotonic() - t0
    check("互斥 busy 快速返回", not r.success and dt < 0.1)

    print("recovery selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    if "--selftest" in __import__("sys").argv:
        sys_exit = __import__("sys").exit
        sys_exit(0 if _selftest() else 1)

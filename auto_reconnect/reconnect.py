"""
重连状态机：按 iNode 主界面状态分两条恢复路径，全程不结束、不重启进程。

两条路径：
  - 真掉线（界面显示未连接）：点击"连接"两次。第一次常被 EAD 首轮策略踢下，
    第二次才稳定；退避单位是完整的两轮序列，不把"第一次必被踢"误计为失败。
  - 断流（界面显示已连接但网络不通）：先点"断开"，再点"连接"。实测通常一轮
    即恢复；若仍不通，按需重试最多 stale_max_rounds 轮，每轮后探活。

界面状态三态：
  UI_CONNECTED / UI_DISCONNECTED / UI_UNKNOWN。判定函数 ui_state_fn 可注入；
  读不到时按 unknown_as 选择兜底路径（默认走真掉线路径，保持原有实测行为）。

所有外部动作（点击/断开/探活/等待/窗口检查/状态读取）均可注入，便于离线自测。
"""

from __future__ import annotations

import logging
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

LOG = logging.getLogger("inode.reconnect")

StateHook = Callable[[str, str], None] | None

UI_CONNECTED = "connected"
UI_DISCONNECTED = "disconnected"
UI_UNKNOWN = "unknown"
UI_STATES = (UI_CONNECTED, UI_DISCONNECTED, UI_UNKNOWN)

PATH_STALE = "stale"
PATH_OFFLINE = "offline"


@dataclass
class SequenceOutcome:
    success: bool
    clicks: int
    reason: str
    fail_count: int
    backoff_delay: float = 0.0
    paused: bool = False
    path: str = PATH_OFFLINE
    ui_state: str = UI_UNKNOWN
    disconnects: int = 0
    retries: int = 0
    states: list[str] = field(default_factory=list)


class ReconnectEngine:
    def __init__(self, click_fn: Callable[[int], bool],
                 probe_fn: Callable[[], bool],
                 window_ready_fn: Callable[[], bool] | None = None,
                 wait_after_click: float = 20.0,
                 backoff_base: float = 30.0,
                 backoff_max: float = 120.0,
                 max_fail: int = 5,
                 wait_fn: Callable[[float], None] = time.sleep,
                 disconnect_fn: Callable[[int], bool] | None = None,
                 ui_state_fn: Callable[[], str] | None = None,
                 stale_max_rounds: int = 2,
                 wait_after_disconnect: float = 10.0,
                 unknown_as: str = PATH_OFFLINE) -> None:
        """
        stale_max_rounds: 断流路径最多执行几轮"断开→连接"，默认 2（首轮 + 1 次按需重试）。
        wait_after_disconnect: 点断开后等待多少秒再点连接，给客户端状态切换留时间。
        unknown_as: 界面状态读不到时走哪条路径，取 "offline" 或 "stale"。
        """
        self.click_fn = click_fn
        self.probe_fn = probe_fn
        self.window_ready_fn = window_ready_fn
        self.disconnect_fn = disconnect_fn
        self.ui_state_fn = ui_state_fn
        self.wait_after_click = max(1.0, float(wait_after_click))
        self.wait_after_disconnect = max(0.0, float(wait_after_disconnect))
        self.backoff_base = max(1.0, float(backoff_base))
        self.backoff_max = max(self.backoff_base, float(backoff_max))
        self.max_fail = max(1, int(max_fail))
        self.stale_max_rounds = max(1, int(stale_max_rounds))
        self.unknown_as = (
            PATH_STALE if str(unknown_as).strip().lower() in ("stale", "connected")
            else PATH_OFFLINE
        )
        self.wait_fn = wait_fn
        self.fail_count = 0
        self.paused = False
        # 互斥：探测线程与托盘手动触发可能并发进入 run_sequence，
        # fail_count/paused 状态竞态会导致退避错乱与重复点击。
        self._seq_lock = threading.Lock()

    def _emit(self, hook: StateHook, state: str, msg: str,
              states: list[str] | None = None) -> None:
        LOG.info("[%s] %s", state, msg)
        if states is not None:
            states.append(state)
        if hook:
            try:
                hook(state, msg)
            except Exception:
                LOG.exception("状态回调异常")

    def pause(self) -> None:
        self.paused = True
        LOG.warning("自动重连已暂停，需手动恢复或退出")

    def resume(self) -> None:
        self.paused = False
        self.fail_count = 0
        LOG.info("自动重连已恢复，失败计数清零")

    def _safe_state(self) -> str:
        if self.ui_state_fn is None:
            return UI_UNKNOWN
        try:
            s = str(self.ui_state_fn() or "").strip().lower()
        except Exception as exc:  # noqa: BLE001
            LOG.warning("界面状态读取异常，按 unknown 处理: %s", exc)
            return UI_UNKNOWN
        return s if s in UI_STATES else UI_UNKNOWN

    def _safe_click(self, n: int, hook: StateHook, states: list[str]) -> bool:
        try:
            ok = self.click_fn(n)
        except Exception as exc:
            ok = False
            LOG.exception("第 %d 次点击异常: %s", n, exc)
        self._emit(hook, "click_result", "第 %d 次点击连接结果: %s" % (n, ok), states)
        return bool(ok)

    def _safe_disconnect(self, n: int, hook: StateHook, states: list[str]) -> bool:
        if self.disconnect_fn is None:
            self._emit(hook, "error", "未配置断开动作，无法执行断流恢复", states)
            return False
        try:
            ok = self.disconnect_fn(n)
        except Exception as exc:
            ok = False
            LOG.exception("第 %d 次点击断开异常: %s", n, exc)
        self._emit(hook, "disconnect_result", "第 %d 次点击断开结果: %s" % (n, ok), states)
        return bool(ok)

    def _safe_probe(self) -> bool:
        try:
            return bool(self.probe_fn())
        except Exception:
            LOG.exception("探活回调异常，按失败处理")
            return False

    def _decide_path(self, ui_state: str) -> str:
        if ui_state == UI_DISCONNECTED:
            return PATH_OFFLINE
        if ui_state == UI_CONNECTED:
            return PATH_STALE
        return self.unknown_as

    def run_sequence(self, hook: StateHook = None,
                     ui_state_override: str | None = None) -> SequenceOutcome:
        """执行一轮完整恢复序列，返回结构化结果。

        非阻塞互斥：已有序列在执行时直接返回 busy，绝不排队——
        否则托盘手动触发会卡在探测线程的长序列上（主线程阻塞红线）。
        """
        states: list[str] = []
        if not self._seq_lock.acquire(blocking=False):
            self._emit(hook, "busy", "已有重连序列在执行，跳过本次请求", states)
            return SequenceOutcome(False, 0, "已有重连在进行", self.fail_count,
                                   0.0, False, PATH_OFFLINE, UI_UNKNOWN, 0, 0, states)
        try:
            return self._run_sequence_locked(hook, ui_state_override, states)
        finally:
            self._seq_lock.release()

    def _run_sequence_locked(self, hook: StateHook,
                             ui_state_override: str | None,
                             states: list[str]) -> SequenceOutcome:
        if self.paused:
            self._emit(hook, "paused", "当前处于暂停状态，跳过自动重连", states)
            return SequenceOutcome(False, 0, "已暂停", self.fail_count, 0.0, True,
                                   PATH_OFFLINE, UI_UNKNOWN, 0, 0, states)

        # 确保主界面可见。未找到窗口则记录失败并通知，不启动、不杀进程。
        if self.window_ready_fn is not None:
            try:
                ready = self.window_ready_fn()
            except Exception as exc:  # noqa: BLE001
                ready = False
                LOG.warning("窗口检查异常: %s", exc)
            if not ready:
                self._emit(hook, "error", "未找到 iNode 主窗口或窗口不可见，未执行点击", states)
                return self._record_failure(hook, 0, "主窗口不可见", PATH_OFFLINE,
                                            UI_UNKNOWN, 0, 0, states)

        ui_state = (str(ui_state_override).strip().lower()
                    if ui_state_override is not None else self._safe_state())
        path = self._decide_path(ui_state)
        self._emit(hook, "path", "界面状态=%s，采用%s恢复路径"
                   % (ui_state, "断流" if path == PATH_STALE else "真掉线"), states)

        if path == PATH_STALE:
            return self._run_stale(hook, ui_state, states)
        return self._run_offline(hook, ui_state, states)

    def _run_offline(self, hook: StateHook, ui_state: str,
                     states: list[str]) -> SequenceOutcome:
        """真掉线路径：点连接两次（兼容一次成功）。"""
        self._emit(hook, "click1", "第 1 次点击连接按钮", states)
        if not self._safe_click(1, hook, states):
            return self._record_failure(hook, 1, "第 1 次点击失败",
                                        PATH_OFFLINE, ui_state, 0, 0, states)

        self._emit(hook, "wait1", "等待 %.0f 秒后探活" % self.wait_after_click, states)
        self.wait_fn(self.wait_after_click)
        if self._safe_probe():
            self._emit(hook, "success", "一次点击即恢复（与常见实测不同，已兼容）", states)
            return self._record_success(hook, 1, "一次成功", PATH_OFFLINE,
                                        ui_state, 0, 0, states)

        self._emit(hook, "click2", "第 1 次后被踢或未通，执行第 2 次点击", states)
        if not self._safe_click(2, hook, states):
            return self._record_failure(hook, 2, "第 2 次点击失败",
                                        PATH_OFFLINE, ui_state, 0, 1, states)

        self._emit(hook, "wait2", "等待 %.0f 秒后探活" % self.wait_after_click, states)
        self.wait_fn(self.wait_after_click)
        if self._safe_probe():
            self._emit(hook, "success", "重连成功（点击次数=2）", states)
            return self._record_success(hook, 2, "重连成功（点击次数=2）",
                                        PATH_OFFLINE, ui_state, 0, 1, states)

        self._emit(hook, "error", "两轮点击后仍未恢复网络", states)
        return self._record_failure(hook, 2, "两轮点击后仍失败",
                                    PATH_OFFLINE, ui_state, 0, 1, states)

    def _run_stale(self, hook: StateHook, ui_state: str,
                   states: list[str]) -> SequenceOutcome:
        """断流路径：断开→连接，失败则按需重试，每轮后探活。"""
        total_clicks = 0
        total_disconnects = 0
        for rnd in range(1, self.stale_max_rounds + 1):
            if rnd > 1:
                self._emit(hook, "stale_retry",
                           "断流第 %d 轮未通，按需重试（最多 %d 轮）"
                           % (rnd - 1, self.stale_max_rounds), states)

            self._emit(hook, "disconnect", "第 %d 轮：点击断开按钮" % rnd, states)
            if not self._safe_disconnect(rnd, hook, states):
                return self._record_failure(hook, total_clicks, "断开点击失败",
                                            PATH_STALE, ui_state, total_disconnects,
                                            rnd - 1, states)
            total_disconnects += 1

            self._emit(hook, "wait_disconnect",
                       "等待 %.0f 秒让客户端完成断开" % self.wait_after_disconnect, states)
            self.wait_fn(self.wait_after_disconnect)

            self._emit(hook, "click1", "第 %d 轮：点击连接按钮" % rnd, states)
            if not self._safe_click(rnd, hook, states):
                return self._record_failure(hook, total_clicks, "连接点击失败",
                                            PATH_STALE, ui_state, total_disconnects,
                                            rnd - 1, states)
            total_clicks += 1

            self._emit(hook, "wait1", "等待 %.0f 秒后探活" % self.wait_after_click, states)
            self.wait_fn(self.wait_after_click)
            if self._safe_probe():
                self._emit(hook, "success",
                           "断流恢复成功（断开→连接，第 %d 轮）" % rnd, states)
                return self._record_success(hook, total_clicks,
                                            "断流恢复成功（第 %d 轮）" % rnd,
                                            PATH_STALE, ui_state, total_disconnects,
                                            rnd - 1, states)

        self._emit(hook, "error", "%d 轮断开→连接后仍未恢复网络" % self.stale_max_rounds,
                   states)
        return self._record_failure(hook, total_clicks,
                                    "%d 轮断流恢复失败" % self.stale_max_rounds,
                                    PATH_STALE, ui_state, total_disconnects,
                                    self.stale_max_rounds - 1, states)

    def _record_success(self, hook: StateHook, clicks: int, reason: str,
                        path: str, ui_state: str, disconnects: int,
                        retries: int, states: list[str]) -> SequenceOutcome:
        self.fail_count = 0
        self._emit(hook, "state", "失败计数清零，恢复在线", states)
        return SequenceOutcome(True, clicks, reason, 0, 0.0, False,
                               path, ui_state, disconnects, retries, states)

    def _record_failure(self, hook: StateHook, clicks: int, reason: str,
                        path: str, ui_state: str, disconnects: int,
                        retries: int, states: list[str]) -> SequenceOutcome:
        self.fail_count += 1
        delay = min(self.backoff_base * (2 ** (self.fail_count - 1)), self.backoff_max)
        out = SequenceOutcome(False, clicks, reason, self.fail_count, delay,
                              self.fail_count >= self.max_fail, path, ui_state,
                              disconnects, retries, states)
        self._emit(hook, "backoff", "第 %d 次序列失败，退避 %.0f 秒（上限 %d 次）"
                   % (self.fail_count, delay, self.max_fail), states)
        if out.paused:
            self.paused = True
            self._emit(hook, "paused", "连续失败达到上限 %d，暂停自动重连" % self.max_fail,
                       states)
        return out


def _selftest() -> bool:
    """用假点击/假探活跑通两条路径，不接触生产 iNode。"""
    results: list[tuple] = []

    def check(name: str, ok: bool) -> None:
        results.append((name, ok))
        print("[%s] %s" % ("PASS" if ok else "FAIL", name))

    no_wait = lambda _s: None  # noqa: E731

    # 场景 A：真掉线——第一次被踢，第二次成功
    clicks: list[int] = []
    probe_calls = {"n": 0}

    def click_a(n: int) -> bool:
        clicks.append(n)
        return True

    def probe_a() -> bool:
        probe_calls["n"] += 1
        return probe_calls["n"] == 2

    eng = ReconnectEngine(click_a, probe_a, wait_fn=no_wait)
    out = eng.run_sequence(ui_state_override=UI_DISCONNECTED)
    check("真掉线两轮点击成功",
          out.success and out.clicks == 2 and clicks == [1, 2] and out.path == PATH_OFFLINE)
    check("成功后失败计数清零", eng.fail_count == 0)

    # 场景 B：真掉线——一次成功兼容分支
    clicks.clear()
    eng2 = ReconnectEngine(lambda n: (clicks.append(n), True)[1],
                           lambda: True, wait_fn=no_wait)
    out2 = eng2.run_sequence(ui_state_override=UI_DISCONNECTED)
    check("一次成功兼容", out2.success and out2.clicks == 1 and clicks == [1])

    # 场景 C：真掉线——两轮均失败 → 退避递增，达上限暂停，暂停后跳过
    eng3 = ReconnectEngine(lambda n: True, lambda: False, backoff_base=30,
                           backoff_max=120, max_fail=2, wait_fn=no_wait)
    o1 = eng3.run_sequence(ui_state_override=UI_DISCONNECTED)
    o2 = eng3.run_sequence(ui_state_override=UI_DISCONNECTED)
    check("失败退避 30->60",
          [o1.backoff_delay, o2.backoff_delay] == [30.0, 60.0] and eng3.fail_count == 2)
    check("达上限暂停", eng3.paused and o2.paused)
    o3 = eng3.run_sequence(ui_state_override=UI_DISCONNECTED)
    check("暂停后跳过", (not o3.success) and o3.clicks == 0)

    # 场景 D：窗口不可见时不点击
    clicked = {"n": 0}
    eng4 = ReconnectEngine(lambda n: (clicked.__setitem__("n", clicked["n"] + 1), True)[1],
                           lambda: True, window_ready_fn=lambda: False, wait_fn=no_wait)
    o4 = eng4.run_sequence()
    check("窗口不可见不点击", (not o4.success) and clicked["n"] == 0)

    # 场景 E：断流——首轮断开→连接即成功
    acts: list[str] = []
    probes = {"n": 0}
    eng5 = ReconnectEngine(
        click_fn=lambda n: (acts.append("connect%d" % n), True)[1],
        probe_fn=lambda: (probes.__setitem__("n", probes["n"] + 1), True)[1],
        disconnect_fn=lambda n: (acts.append("disconnect%d" % n), True)[1],
        wait_fn=no_wait,
    )
    o5 = eng5.run_sequence(ui_state_override=UI_CONNECTED)
    check("断流首轮断开→连接成功",
          o5.success and o5.path == PATH_STALE and o5.disconnects == 1
          and o5.clicks == 1 and acts == ["disconnect1", "connect1"])

    # 场景 F：断流——首轮不通，第 2 轮恢复（按需重试）
    acts.clear()
    probes["n"] = 0
    eng6 = ReconnectEngine(
        click_fn=lambda n: (acts.append("connect%d" % n), True)[1],
        probe_fn=lambda: (probes.__setitem__("n", probes["n"] + 1), probes["n"] == 2)[1],
        disconnect_fn=lambda n: (acts.append("disconnect%d" % n), True)[1],
        stale_max_rounds=2, wait_fn=no_wait,
    )
    o6 = eng6.run_sequence(ui_state_override=UI_CONNECTED)
    check("断流按需重试第 2 轮成功",
          o6.success and o6.retries == 1 and o6.disconnects == 2 and o6.clicks == 2
          and acts == ["disconnect1", "connect1", "disconnect2", "connect2"])

    # 场景 G：断流——所有轮次失败后退避，且重试次数不超过上限
    acts.clear()
    eng7 = ReconnectEngine(
        click_fn=lambda n: (acts.append("connect%d" % n), True)[1],
        probe_fn=lambda: False,
        disconnect_fn=lambda n: (acts.append("disconnect%d" % n), True)[1],
        stale_max_rounds=3, backoff_base=30, backoff_max=120, wait_fn=no_wait,
    )
    o7 = eng7.run_sequence(ui_state_override=UI_CONNECTED)
    check("断流全轮失败后退避且次数受限",
          (not o7.success) and o7.clicks == 3 and o7.disconnects == 3
          and o7.backoff_delay == 30.0 and eng7.fail_count == 1)

    # 场景 H：界面状态读不到 → 默认走真掉线路径（保持原实测行为）
    eng8 = ReconnectEngine(lambda n: True, lambda: True, wait_fn=no_wait)
    o8 = eng8.run_sequence()
    check("unknown 默认走真掉线路径", o8.path == PATH_OFFLINE and o8.ui_state == UI_UNKNOWN)

    # 场景 I：状态函数注入被使用；unknown_as=stale 时走断流路径
    eng9 = ReconnectEngine(lambda n: True, lambda: True,
                           disconnect_fn=lambda n: True,
                           ui_state_fn=lambda: UI_CONNECTED, wait_fn=no_wait)
    o9 = eng9.run_sequence()
    check("注入状态函数生效", o9.path == PATH_STALE and o9.ui_state == UI_CONNECTED)

    # 场景 J：断开点击失败 → 不点连接，计入失败
    no_click = {"n": 0}
    eng10 = ReconnectEngine(
        click_fn=lambda n: (no_click.__setitem__("n", no_click["n"] + 1), True)[1],
        probe_fn=lambda: True, disconnect_fn=lambda n: False, wait_fn=no_wait,
    )
    o10 = eng10.run_sequence(ui_state_override=UI_CONNECTED)
    check("断开失败不点连接", (not o10.success) and no_click["n"] == 0)

    return all(ok for _, ok in results)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(0 if _selftest() else 1)
    print("本模块为状态机库，请运行 main.py 或加 --selftest")

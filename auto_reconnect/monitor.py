"""
掉线检测：随机 IP 池 ICMP + 随机 URL 池 HTTP 探活，连续 N 次失败才判掉线（防抖）。

判据说明：
  - 目标不是网关：本机网关禁 ICMP，改用实测目标池，每次各随机取一个
    ping IP 与 HTTP URL，避免固定网关不可达造成误判。
  - HTTP 优先短路：HTTP 通则直接判在线、不发起 ping（零子进程）；
    HTTP 不通才用 ping 兜底，避免单个站点故障误判掉线。
  - 辅助只读判据：iNode 进程是否存在 / 最近下线日志时间，仅写日志不去重，
    不作为主判据。
  - 不使用网卡 link 状态（802.1X 掉线时仍 up），不使用 Windows EAPHost 事件日志。

本模块不依赖 GUI，也不结束任何进程。探测函数可注入，便于离线自测。
"""


from __future__ import annotations

import json
import logging
import random
import re
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

LOG = logging.getLogger("inode.monitor")

# 探测专用 opener：绕过系统代理（Clash/mihomo TUN 等会让「代理通」冒充「直连通」，
# 同类工具 CampusPortal 实测的代理干扰问题）。OpenerDirector.open 线程安全。
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# RFC1918 私有网段（Portal 劫持跳转目标的识别用）
_PRIVATE_IP_RE = re.compile(
    r"^(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})$")


def load_target_pools(path) -> dict:
    """
    读取实测生成的目标池 JSON，返回 {'ping_ip_pool': [...], 'http_url_pool': [...]}。
    文件不存在或格式错误时返回空池（调用方回退到固定目标），不抛异常。
    """
    empty = {"ping_ip_pool": [], "http_url_pool": []}
    try:
        p = Path(path)
        if not p.exists():
            LOG.warning("目标池文件不存在: %s（回退到固定目标）", p)
            return empty
        data = json.loads(p.read_text(encoding="utf-8"))
        ping = [str(x).strip() for x in data.get("ping_ip_pool", []) if str(x).strip()]
        http = [str(x).strip() for x in data.get("http_url_pool", []) if str(x).strip()]
        return {"ping_ip_pool": ping, "http_url_pool": http}
    except Exception as exc:  # noqa: BLE001
        LOG.warning("读取目标池失败: %s（回退到固定目标）", exc)
        return empty


@dataclass
class ProbeResult:
    gateway: bool
    http: bool
    detail: str = ""

    @property
    def online(self) -> bool:
        """双目标任一可达即视为在线。"""
        return self.gateway or self.http

    def summary(self) -> str:
        """按实际执行的探测输出，避免把「未执行的 ping」显示成失败。"""
        if self.http and not self.gateway:
            # HTTP 快路径：ping 未执行，不当作失败，也不打印随机 ping 目标。
            head = "在线 [HTTP 快路径，未发起 ping]"
        elif self.gateway:
            head = "在线 [ping 兜底]"
        elif self.http:
            head = "在线 [HTTP]"
        else:
            head = "失败 [ping 与 HTTP 均不通]"
        return head + ((" | " + self.detail) if self.detail else "")


def ping_once(target: str, timeout: float = 2.0) -> bool:
    """单次 ICMP 探测。Windows 用 -n 1 -w，其他平台用 -c 1 -W。"""
    if not target:
        return False
    is_win = sys.platform.startswith("win")
    args = (["ping", "-n", "1", "-w", str(int(timeout * 1000)), target]
            if is_win else ["ping", "-c", "1", "-W", str(int(timeout)), target])
    try:
        cp = subprocess.run(args, check=False, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=timeout + 2)
        return cp.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def http_once(url: str, timeout: float = 3.0) -> bool:
    """
    单次 HTTP 探活：2xx/3xx 视为可达；DNS/超时/5xx 视为不可达。

    防护两件事（同类工具实测经验）：
      1. 绕过系统代理——代理软件在线时「代理通」不等于「直连通」；
      2. 防 Portal 劫持假 200——http 明文请求被 302 到内网门户 IP 时判不可达
        （https 有证书校验天然免疫，池中少数 http 目标靠本检查兜底）。
    """
    if not url:
        return False
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "iNodeAutoReconnect/1.0"})
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            if not (200 <= resp.status < 400):
                return False
            final_host = urllib.parse.urlsplit(resp.geturl()).hostname or ""
            orig_host = urllib.parse.urlsplit(url).hostname or ""
            if (final_host != orig_host and _PRIVATE_IP_RE.match(final_host)):
                LOG.debug("疑似 Portal 劫持: %s -> %s，判不可达", url, resp.geturl())
                return False
            return True
    except Exception:  # noqa: BLE001
        return False


class NetworkMonitor:
    """带防抖的在线状态检测器。"""

    def __init__(self, gateway: str, urls: Sequence[str],
                 threshold: int = 2, timeout: float = 3.0,
                 probe_fn: Callable[[], ProbeResult] | None = None,
                 ping_pool: Sequence[str] | None = None,
                 http_pool: Sequence[str] | None = None) -> None:
        self.gateway = gateway.strip()
        self.urls = [u.strip() for u in urls if u and u.strip()]
        self.ping_pool = [str(x).strip() for x in (ping_pool or []) if str(x).strip()]
        self.http_pool = [str(x).strip() for x in (http_pool or []) if str(x).strip()]
        self.threshold = max(1, int(threshold))
        self.timeout = timeout
        self.fail_streak = 0
        self._triggered = False  # 已判掉线，需一次成功才复位，避免重复触发
        self.last_result: ProbeResult | None = None
        self._probe_fn = probe_fn
        self.last_targets = {"ping": "", "http": ""}
        # 可诊断性统计：掉线事件数、累计中断时长、本次掉线起点、上次事件时间
        self.offline_events = 0
        self.total_offline_seconds = 0.0
        self._offline_since = 0.0
        self._last_event_ts = time.time()

    def probe(self) -> ProbeResult:
        if self._probe_fn is not None:
            return self._probe_fn()
        # 每次探测从两个池各随机取一个目标；池为空则回退到固定配置。
        ping_target = random.choice(self.ping_pool) if self.ping_pool else self.gateway
        http_target = random.choice(self.http_pool) if self.http_pool else None
        self.last_targets = {"ping": ping_target, "http": http_target or ""}

        # 性能优化：HTTP 优先。HTTP 走纯 Python socket，不创建子进程；
        # ping 在 Windows 上每次都 fork 一个 ping.exe（实测单次 30~60ms + 进程开销）。
        # 在线是常态，HTTP 通即判在线并短路，常态探测零子进程；
        # HTTP 不通（可能目标站点临时故障）才用 ping 兜底，避免误判掉线。
        http_urls = ([http_target] if http_target else list(self.urls))
        http = any(http_once(u, self.timeout) for u in http_urls) if http_urls else False
        if http:
            # 在线短路：ping 目标仍记录到 last_targets（verify-bundle 用），
            # 但未实际发起，因此日志不展示 ping 目标，避免误读为「网关失败」。
            return ProbeResult(
                gateway=False, http=True,
                detail="URL=%s (http-fast)" % (http_target or ",".join(self.urls)),
            )

        gw = ping_once(ping_target, self.timeout) if ping_target else False
        return ProbeResult(
            gateway=gw, http=False,
            detail="IP=%s URL=%s" % (ping_target, http_target or ",".join(self.urls)),
        )

    def feed(self, result: ProbeResult | None = None) -> bool:
        """
        投入一次探测结果，返回 True 表示新判定为「掉线」（仅触发一次）。

        日志策略（可诊断性设计）：
          - 常规在线探测降为 DEBUG（在线是常态，每 5 分钟一条 INFO 是噪声）；
          - 每小时一条 [HEARTBEAT] 证明进程存活；
          - 掉线/恢复作为 [EVENT] 记录，恢复时计算中断时长并累计统计。
        """
        r = result or self.probe()
        self.last_result = r

        if r.online:
            if self.fail_streak:
                duration = (time.time() - self._offline_since
                            if self._offline_since else 0.0)
                self.total_offline_seconds += duration
                self._offline_since = 0.0
                self._last_event_ts = time.time()
                LOG.info("[EVENT] 网络恢复: 中断持续 %.0f 秒（连续失败 %d 次后恢复）",
                         duration, self.fail_streak)
            else:
                # 在线心跳：近 1 小时无任何状态事件时打一条，证明进程存活
                if time.time() - self._last_event_ts >= 3600.0:
                    LOG.info("[HEARTBEAT] 在线（近 1 小时无状态事件，累计掉线 %d 次）",
                             self.offline_events)
                    self._last_event_ts = time.time()
                LOG.debug("探测: %s", r.summary())
            self.fail_streak = 0
            self._triggered = False
            return False

        if not self.fail_streak:
            self._offline_since = time.time()  # 本轮首次失败，记掉线起点
        self.fail_streak += 1
        if self.fail_streak >= self.threshold and not self._triggered:
            self._triggered = True
            self.offline_events += 1
            self._last_event_ts = time.time()
            LOG.warning("[EVENT] 判定掉线（第 %d 次）: 连续 %d 次探测失败"
                        "（阈值 %d）详情: %s",
                        self.offline_events, self.fail_streak,
                        self.threshold, r.summary())
            return True
        LOG.debug("探测失败 %d/%d: %s", self.fail_streak, self.threshold, r.summary())
        return False

    def stats_line(self) -> str:
        """一行式累计统计（启动横幅 / 状态窗口复用）。"""
        return "掉线 %d 次，累计中断 %.1f 分钟" % (
            self.offline_events, self.total_offline_seconds / 60.0)

    @property
    def status_text(self) -> str:
        if self._triggered:
            return "offline"
        if self.fail_streak:
            return "degraded"
        return "online"


def check_inode_process(names: Sequence[str]) -> int | None:
    """只读查询 iNode 进程是否存活，返回 pid 或 None。"""
    try:
        import psutil  # type: ignore
    except ImportError:
        LOG.debug("psutil 未安装，跳过进程辅助判据")
        return None
    for p in psutil.process_iter(["pid", "name"]):
        try:
            n = (p.info.get("name") or "").lower()
            if any(k.lower() in n for k in names if k):
                return int(p.info["pid"])
        except Exception:  # noqa: BLE001
            continue
    return None


def _selftest() -> bool:
    seq: list[ProbeResult] = [
        ProbeResult(True, False), ProbeResult(True, True),   # 在线 -> 不触发
        ProbeResult(False, False),                            # 第 1 次失败 -> 不触发
        ProbeResult(False, False),                            # 第 2 次失败 -> 触发
        ProbeResult(False, False),                            # 已触发 -> 不重复
        ProbeResult(False, True),                             # HTTP 通 -> 复位
        ProbeResult(False, False), ProbeResult(False, False),  # 新一轮 -> 再触发
    ]
    it = iter(seq)
    m = NetworkMonitor("192.168.1.1", ["https://www.baidu.com"], threshold=2,
                       probe_fn=lambda: next(it))
    expect = [False, False, False, True, False, False, False, True]
    got = [m.feed() for _ in seq]
    ok = got == expect
    print("[%s] monitor 防抖序列 got=%s" % ("PASS" if ok else "FAIL", got))
    ok2 = ProbeResult(False, True).online and not ProbeResult(False, False).online
    print("[%s] monitor 双目标判据" % ("PASS" if ok2 else "FAIL"))

    # 随机取池：用 globals() 临时替换低层探测函数（脚本直运行时无独立模块副本问题）
    # 因 probe 已改为 HTTP 优先短路，这里让 http_once 恒 False 以强制走 ping 路径，
    # 从而同时观察到 http 与 ping 的随机取值。
    seen_ping, seen_http = set(), set()
    mp = NetworkMonitor("", [],
                        ping_pool=["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"],
                        http_pool=["https://a.example", "https://b.example"])
    g = globals()
    orig_ping, orig_http = g["ping_once"], g["http_once"]

    def fake_http(t, timeout):
        seen_http.add(t)
        return False  # 强制 ping 兜底路径，保证两类目标都被随机抽到

    g["ping_once"] = lambda t, timeout: seen_ping.add(t) or True
    g["http_once"] = fake_http
    try:
        for _ in range(40):
            mp.probe()
    finally:
        g["ping_once"], g["http_once"] = orig_ping, orig_http
    ok3 = (len(seen_ping) >= 3 and len(seen_http) == 2
           and all(t in mp.ping_pool for t in seen_ping)
           and all(t in mp.http_pool for t in seen_http))
    print("[%s] monitor 随机取池（ping命中%d/%d, http命中%d/%d）" % (
        "PASS" if ok3 else "FAIL", len(seen_ping), len(mp.ping_pool),
        len(seen_http), len(mp.http_pool)))

    # HTTP 优先短路：http 通时不发起 ping（子进程零创建）
    ping_calls = {"n": 0}
    ms = NetworkMonitor("", [], ping_pool=["1.1.1.1"], http_pool=["https://ok.example"])
    g["ping_once"] = lambda t, timeout: (ping_calls.__setitem__("n", ping_calls["n"] + 1), True)[1]
    g["http_once"] = lambda t, timeout: True
    try:
        rs = ms.probe()
    finally:
        g["ping_once"], g["http_once"] = orig_ping, orig_http
    ok5 = rs.online and ping_calls["n"] == 0 and "http-fast" in rs.detail
    print("[%s] monitor HTTP优先短路不创建ping子进程" % ("PASS" if ok5 else "FAIL"))

    empty = load_target_pools("__nonexistent__.json")
    ok4 = bool(empty["ping_ip_pool"] == [] and empty["http_url_pool"] == [])
    print("[%s] monitor 缺池安全回退" % ("PASS" if ok4 else "FAIL"))

    # 事件统计：掉线触发计数不重复、恢复时长累计
    m2 = NetworkMonitor("", [], threshold=2, probe_fn=lambda: ProbeResult(False, False))
    m2.feed()
    m2.feed()
    ev1 = m2.offline_events == 1          # 达到阈值 → 计 1 次掉线事件
    m2.feed()                              # 已触发态不重复计数
    ev2 = m2.offline_events == 1
    m2._offline_since = time.time() - 125.0
    m2._probe_fn = lambda: ProbeResult(False, True)
    m2.feed()                              # 恢复 → 累计中断 ≈ 125 秒
    ev3 = abs(m2.total_offline_seconds - 125.0) < 5.0
    ok6 = ev1 and ev2 and ev3
    print("[%s] monitor 事件统计（触发=%s 不重复=%s 时长=%.0fs）" % (
        "PASS" if ok6 else "FAIL", ev1, ev2, m2.total_offline_seconds))

    # 私有网段识别（Portal 劫持跳转判据）
    ok7 = (_PRIVATE_IP_RE.match("10.151.170.225") is not None
           and _PRIVATE_IP_RE.match("172.16.0.1") is not None
           and _PRIVATE_IP_RE.match("192.168.1.1") is not None
           and _PRIVATE_IP_RE.match("8.8.8.8") is None
           and _PRIVATE_IP_RE.match("172.32.0.1") is None
           and _PRIVATE_IP_RE.match("www.portal.example") is None)
    print("[%s] monitor 私有网段识别（防劫持判据）" % ("PASS" if ok7 else "FAIL"))
    return bool(ok and ok2 and ok3 and ok4 and ok5 and ok6 and ok7)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(0 if _selftest() else 1)
    m = NetworkMonitor(sys.argv[1] if len(sys.argv) > 1 else "",
                       sys.argv[2:] or ["https://www.baidu.com"])
    print(m.probe().summary())

"""
当天断网/恢复计数（持久化，跨进程重启累计，跨天自动清零）。

设计要点：
  - 进程内累计（monitor.offline_events）会随重启丢失，而本工具的恢复路径
    本身就包含「整机重启」——计数必须落盘才能跨重启累计。
  - 存储为 logs/daily_stats.json：{"date": "YYYY-MM-DD", "downs": N,
    "recoveries": M, "reboots": K}；读取/写入时发现日期变化即清零重记。
  - 线程安全：run_daemon 在独立线程调用，托盘/GUI 线程读 snapshot。

字段语义：
  downs      判定掉线次数（连续探测失败达阈值，计 1 次）
  recoveries 恢复成功次数（恢复序列成功，含自愈/网卡翻转/重启任一路径）
  reboots    整机重启执行成功次数（取消不计）
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable
from datetime import date
from pathlib import Path

LOG = logging.getLogger("inode.dailystats")

FIELDS = ("downs", "recoveries", "reboots")


def _blank(day: str) -> dict:
    return {"date": day, "downs": 0, "recoveries": 0, "reboots": 0}


class DailyStats:
    """当天计数器：线程安全、持久化、跨天自动清零。"""

    def __init__(self, path: Path | str,
                 now_fn: Callable[[], date] | None = None) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._now_fn = now_fn or date.today
        self._data = _blank(self._today())
        self._load()

    # ---------------------------------------------------------------- 内部
    def _today(self) -> str:
        try:
            return self._now_fn().isoformat()
        except Exception:  # noqa: BLE001
            return date.today().isoformat()

    def _load(self) -> None:
        """读文件；损坏/缺字段按零计；日期非当天则清零。"""
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raw = None
        except Exception as exc:  # noqa: BLE001
            LOG.warning("读取每日统计失败（按零计）: %s", exc)
            raw = None
        if isinstance(raw, dict) and raw.get("date"):
            self._data["date"] = str(raw["date"])
            for f in FIELDS:
                v = raw.get(f, 0)
                self._data[f] = int(v) if isinstance(v, int) and v > 0 else 0
        if self._data["date"] != self._today():
            self._data = _blank(self._today())
            self._save()

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps(self._data, ensure_ascii=False), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            LOG.warning("写入每日统计失败（计数仅保留在内存）: %s", exc)

    def _rolled(self) -> bool:
        """跨天则清零重记，返回是否发生了清零。"""
        if self._data["date"] != self._today():
            self._data = _blank(self._today())
            self._save()
            return True
        return False

    # ---------------------------------------------------------------- API
    def increment(self, field: str, n: int = 1) -> dict:
        """累加计数并落盘，返回最新快照；非法字段/数量为 no-op。"""
        if field not in FIELDS or n <= 0:
            return self.snapshot()
        with self._lock:
            self._rolled()
            self._data[field] += n
            self._save()
            return dict(self._data)

    def snapshot(self) -> dict:
        """当前计数快照（跨天时顺带清零落盘）。"""
        with self._lock:
            self._rolled()
            return dict(self._data)

    def line(self) -> str:
        """一行式展示（托盘提示 / 状态窗口 / 菜单复用）。"""
        s = self.snapshot()
        return "今日: 断网 %d 次 · 恢复 %d 次 · 重启 %d 次" % (
            s["downs"], s["recoveries"], s["reboots"])


def _selftest() -> bool:
    import tempfile

    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    day1 = date(2026, 12, 13)
    day2 = date(2026, 12, 14)
    now = {"d": day1}

    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "logs" / "daily_stats.json"

        # 1) 累加 + 快照
        d = DailyStats(path, now_fn=lambda: now["d"])
        d.increment("downs")
        d.increment("downs")
        d.increment("recoveries")
        s = d.snapshot()
        check("累加计数", s["downs"] == 2 and s["recoveries"] == 1
              and s["reboots"] == 0)

        # 2) 持久化：新实例读回同一天计数
        d2 = DailyStats(path, now_fn=lambda: now["d"])
        s2 = d2.snapshot()
        check("跨实例持久化", s2["downs"] == 2 and s2["recoveries"] == 1)

        # 3) 跨天自动清零
        now["d"] = day2
        s3 = d2.snapshot()
        check("跨天清零", s3["downs"] == 0 and s3["date"] == day2.isoformat())
        d3 = DailyStats(path, now_fn=lambda: now["d"])
        check("跨天后旧实例读回也为零", d3.snapshot()["downs"] == 0)

        # 4) 非法字段/数量 no-op
        before = d3.snapshot()
        d3.increment("bogus")
        d3.increment("downs", 0)
        after = d3.snapshot()
        check("非法字段 no-op", before == after)

        # 5) 展示行格式
        d3.increment("downs")
        d3.increment("reboots")
        check("展示行格式", d3.line()
              == "今日: 断网 1 次 · 恢复 0 次 · 重启 1 次")

        # 6) 损坏文件按零计不崩溃
        path.write_text("{not json", encoding="utf-8")
        d4 = DailyStats(path, now_fn=lambda: now["d"])
        check("损坏文件安全回退", d4.snapshot()["downs"] == 0)

    print("daily_stats selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)

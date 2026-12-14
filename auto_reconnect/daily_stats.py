"""
当天/近 7 天断网恢复计数（持久化，跨进程重启累计，跨天滚动保留）。

设计要点：
  - 进程内累计（monitor.offline_events）会随重启丢失，而本工具的恢复路径
    本身就包含「整机重启」——计数必须落盘才能跨重启累计。
  - 存储为 logs/daily_stats.json（v2 格式）：
      {"days": {"2026-12-13": {"downs": N, "recoveries": M, "reboots": K}, ...}}
    保留最近 7 天（含今天），写盘时裁剪；v1 单日格式自动迁移。
  - 线程安全：run_daemon 在独立线程写，托盘/GUI 线程读。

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
from datetime import date, timedelta
from pathlib import Path

LOG = logging.getLogger("inode.dailystats")

FIELDS = ("downs", "recoveries", "reboots")
DAYS_TO_KEEP = 7  # 含今天，共 7 天明细


def _blank() -> dict:
    return {f: 0 for f in FIELDS}


class DailyStats:
    """按天计数器：线程安全、持久化、保留最近 7 天、跨天自动滚动。"""

    def __init__(self, path: Path | str,
                 now_fn: Callable[[], date] | None = None) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._now_fn = now_fn or date.today
        self._days: dict[str, dict] = {}  # date_iso -> counts
        self._load()

    # ---------------------------------------------------------------- 内部
    def _day_key(self, offset_days: int = 0) -> str:
        try:
            d = self._now_fn()
        except Exception:  # noqa: BLE001
            d = date.today()
        if offset_days:
            d = d - timedelta(days=offset_days)
        return d.isoformat()

    def _load(self) -> None:
        """读文件：v2 days 字典 / v1 单日格式迁移；损坏按零计。"""
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raw = None
        except Exception as exc:  # noqa: BLE001
            LOG.warning("读取每日统计失败（按零计）: %s", exc)
            raw = None
        if isinstance(raw, dict):
            days = raw.get("days")
            if isinstance(days, dict):
                for k, v in days.items():
                    if isinstance(k, str) and isinstance(v, dict):
                        self._days[k] = {
                            f: (int(v[f]) if isinstance(v.get(f), int)
                                and v.get(f, 0) > 0 else 0)
                            for f in FIELDS}
            elif raw.get("date"):
                # v1 迁移：{"date": D, "downs": N, ...} -> days[D]
                self._days[str(raw["date"])] = {
                    f: (int(raw[f]) if isinstance(raw.get(f), int)
                        and raw.get(f, 0) > 0 else 0)
                    for f in FIELDS}
        self._prune()

    def _prune(self) -> None:
        """只保留最近 7 天（ISO 日期字符串可直接排序）。"""
        keep = sorted(self._days, reverse=True)[:DAYS_TO_KEEP]
        self._days = {k: self._days[k] for k in keep}

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps({"days": self._days}, ensure_ascii=False),
                encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            LOG.warning("写入每日统计失败（计数仅保留在内存）: %s", exc)

    def _counts_for(self, key: str) -> dict:
        return dict(self._days.get(key) or _blank())

    # ---------------------------------------------------------------- API
    def increment(self, field: str, n: int = 1) -> dict:
        """累加今天的计数并落盘，返回今天快照；非法字段/数量为 no-op。"""
        if field in FIELDS and n > 0:
            with self._lock:
                today = self._day_key()
                c = self._days.setdefault(today, _blank())
                c[field] = c.get(field, 0) + n
                self._prune()
                self._save()
        return self.snapshot()

    def snapshot(self) -> dict:
        """今天的计数快照。"""
        with self._lock:
            return self._counts_for(self._day_key())

    def line(self) -> str:
        """今日一行式（状态窗口 / 托盘提示 / 菜单复用）。"""
        s = self.snapshot()
        return "今日: 断网 %d 次 · 恢复 %d 次 · 重启 %d 次" % (
            s["downs"], s["recoveries"], s["reboots"])

    def line_yesterday(self) -> str:
        """昨日一行式（与今日行并列展示，对照判断是否惯常掉线）。"""
        s = self._counts_for(self._day_key(1))
        return "昨日: 断网 %d 次 · 恢复 %d 次 · 重启 %d 次" % (
            s["downs"], s["recoveries"], s["reboots"])

    def detail_text(self) -> str:
        """
        近 7 天明细（多行文本，弹窗展示）。

        列用制表符分隔：MessageBox 用比例字体，空格对齐不可靠（实测
        「←今天」插在日期与数字之间导致数字列错位）。tab 会展开到
        固定制表位；「今天/昨天」标记移到最后一列，不干扰数字列。
        """
        with self._lock:
            lines = ["日期\t断网\t恢复\t重启\t标记"]
            for i in range(DAYS_TO_KEEP):
                key = self._day_key(i)
                c = self._counts_for(key)
                mark = "今天" if i == 0 else ("昨天" if i == 1 else "")
                lines.append("%s\t%d\t%d\t%d\t%s" % (
                    key, c["downs"], c["recoveries"], c["reboots"], mark))
            return "\n".join(lines)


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

        # 3) 跨天滚动：昨天数据保留，今天清零
        now["d"] = day2
        s3 = d2.snapshot()
        check("跨天今日清零", s3["downs"] == 0)
        check("昨日数据保留", d2.line_yesterday()
              == "昨日: 断网 2 次 · 恢复 1 次 · 重启 0 次")

        # 4) v1 旧格式迁移
        path.write_text('{"date": "2026-12-12", "downs": 3, "recoveries": 1}',
                        encoding="utf-8")
        d4 = DailyStats(path, now_fn=lambda: now["d"])
        check("v1 格式迁移", d4._counts_for("2026-12-12")["downs"] == 3
              and d4._counts_for("2026-12-12")["reboots"] == 0)

        # 5) 7 天裁剪：造 10 天数据只留最近 7 天
        now["d"] = date(2026, 12, 20)
        d5 = DailyStats(path, now_fn=lambda: now["d"])
        for i in range(10):
            key = (date(2026, 12, 20) - timedelta(days=i)).isoformat()
            d5._days[key] = _blank()
            d5._days[key]["downs"] = i
        d5._prune()
        d5.increment("downs")
        check("7 天裁剪", len(d5._days) == 7
              and "2026-12-11" not in d5._days
              and "2026-12-14" in d5._days)

        # 6) 明细文本：表头 + 7 行 + 制表位对齐 + 今天/昨天标记在末列
        txt = d5.detail_text()
        rows = txt.splitlines()
        check("近 7 天明细",
              len(rows) == 8 and rows[0].startswith("日期\t")
              and all(r.count("\t") == 4 for r in rows)
              and rows[1].endswith("今天") and rows[2].endswith("昨天"))

        # 7) 非法字段/数量 no-op
        before = d5.snapshot()
        d5.increment("bogus")
        d5.increment("downs", 0)
        check("非法字段 no-op", d5.snapshot() == before)

        # 8) 展示行格式
        d6 = DailyStats(Path(td) / "x.json", now_fn=lambda: now["d"])
        d6.increment("downs")
        d6.increment("reboots")
        check("展示行格式", d6.line()
              == "今日: 断网 1 次 · 恢复 0 次 · 重启 1 次")

        # 9) 损坏文件按零计不崩溃
        path.write_text("{not json", encoding="utf-8")
        d7 = DailyStats(path, now_fn=lambda: now["d"])
        check("损坏文件安全回退", d7.snapshot()["downs"] == 0)

    print("daily_stats selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)

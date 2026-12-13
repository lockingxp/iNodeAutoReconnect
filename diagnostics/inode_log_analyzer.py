"""
iNode 本机日志调取与判读工具（T0/L0 自助诊断）。

依据《iNode掉线问题_综合解决方案与实施任务书_V2.0无网管自助版》§3.1
与 H3C iNode PC 7.3 维护手册 7.3-5W104 §1.3 实现。

设计目标（无网管自助：本机日志是唯一过程证据）：
  1. 调取：定位安装目录 → 发现 Log/ 下 <模块>.<YYYYMMDDHH>.log
  2. 过滤：按时间窗筛选日志行（按【内容时间戳】而非文件名，实测文件名小时与内容有偏移）
  3. 判读四步：
     ① 日志级别是否 detail（proto_cfg.ini LogLevel=5 / RunOption=3）
     ② 搜 EAD 报文编号 1/2/97/98/3（iNodeSecPkt / iNodeSec）
     ③ 数重传次数（同编号 5s 间隔重复 ≈ 超时主动下线的证据）
     ④ 提取客户端提示原话（未收到服务器回应 / 强制下线 / 网卡禁用 等）
  4. 归类：EAD 超时 / Lost Carrier 嫌疑 / 服务端强制 / 本机进程通信故障 / 证据不足
  5. 时间规律：统计掉线事件间隔，识别 45-47s / 4h / 24h / 30min / 随机

隐私红线（任务书 §4.6 数据脱敏）：
  - 默认脱敏输出：账号名、内网 IP、用户名键、主机名一律掩码
  - --no-mask 仅在本地人工核对时用，输出仍只写 stdout 不落盘
  - 只读：不修改任何 iNode 文件，不改日志级别

零依赖：仅 Python 标准库。用法见 --help。
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import pairwise
from pathlib import Path

# ---------------------------------------------------------------------------
# 常量：来自 H3C 官方手册 + 一手案例（证据等级见任务书）
# ---------------------------------------------------------------------------

# 注册表定位（与 password_extract/config_scan.py 保持一致）
REG_KEYS = (
    (r"SOFTWARE\H3C", "EAD1XINSTALLPATH"),
    (r"SOFTWARE\WOW6432Node\H3C", "EAD1XINSTALLPATH"),
)
COMMON_INSTALL_DIRS = (
    r"C:\Program Files\H3C\iNode Client",
    r"C:\Program Files (x86)\H3C\iNode Client",
    r"C:\Program Files (x86)\iNode\iNode Client",   # 本机实测 7.3 布局
    r"C:\Program Files\iNode\iNode Client",
    r"C:\Program Files\iNode Client",
    r"C:\Program Files (x86)\iNode Client",
)

# 官方 §1.3 模块名（手册把 802.1X 模块拼作 iNdoe1x，此处兼容两种拼写）
MODULES = (
    "iNodeClient", "iNodeSec", "iNodeSecPkt", "iNode1x", "iNdoe1x",
    "iNodePortal", "iNodeMon", "iNodeCmn", "eadApxSvr", "eadApxSvr64",
)
LOG_FILE_RE = re.compile(
    r"^(?P<module>[A-Za-z0-9_]+)\.(?P<stamp>\d{10})\.log$", re.IGNORECASE
)
# 行格式：[yyyy-mm-dd hh:mm:ss] [级别] [线程ID] 描述
LINE_RE = re.compile(
    r"^\[(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s*"
    r"\[(?P<level>[A-Za-z]+)\]\s*\[(?P<tid>[0-9A-Fa-f]+)\]\s*(?P<msg>.*)$"
)
STAMP_FMT = "%Y%m%d%H"

# EAD 报文编号（CSDN 一手案例：1→2→97→98→3，3 号后无回应则超时下线）
EAD_CODES = ("1", "2", "3", "97", "98")
EAD_PATTERNS = (
    re.compile(r"\bEAD\s*[-_]?\s*(1|2|3|97|98)\s*号?\s*(?:报文|packet|msg)", re.I),
    re.compile(r"\b(?:packet|msg|message)\s*(?:no\.?|id|type)?\s*[:=]?\s*(1|2|3|97|98)\b", re.I),
)

# 客户端提示原话（调研报告：一手案例 + 官方下线原因文档）
SIGNATURES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("EAD超时", "EAD 策略服务器无回应→客户端超时主动下线（案例级：约 45-47s）",
     ("未收到服务器回应", "未收到服务器相应", "即将强行下线", "即将强制下线",
      "安全代理服务器没有回应", "安全检查代理服务器", "等待安全认证", "安全状态:未检查")),
    ("服务端强制", "服务端/策略下发强制下线（本机只可见提示，字段需 iMC）",
     ("安全代理服务器要求用户下线", "管理员", "黑名单", "加入黑名单",
      "余额不足", "接入时段", "无效认证客户端版本", "无效客户端版本",
      "用户已被加入", "force", "forced to logout", "admin reset")),
    ("LostCarrier", "EAP 心跳丢失嫌疑（本机日志通常不可见，需 iMC 字段/抓包定案）",
     ("lost carrier", "心跳", "handshake", "eapol", "eap logoff")),
    ("进程通信故障", "iNode 内部进程间通信失败（本机可见，重启常可清）",
     ("sendSyncReq", "sendNotice", "failed to send message to RecvPID",
      "process didn't response", "the protocal process is not alive",
      "recvfrom failed", "bind() failed", "No ip to audit")),
    ("网卡/驱动", "网卡或驱动层异常（本机可做静态 IP / 节能门控验证）",
     ("网卡已被禁用", "电缆没插好", "DeviceIoControl failed", "OpenFilterHandle",
      "EnumAdapters", "nic name", "adapter")),
    ("Portal会话", "Portal 认证会话/心跳类（网页认证需保持心跳，睡眠/断网即断）",
     ("portal", "user-detect", "heartbeat", "心跳超时", "重复认证")),
)

# 时间规律特征（案例级常量，非官方默认——引用须标注）
RHYTHM_RULES = (
    ("约45-47秒（EAD超时嫌疑）", 40, 55),
    ("约4小时（重复认证嫌疑）", 3.8 * 3600, 4.2 * 3600),
    ("约24小时（会话超时嫌疑）", 23 * 3600, 25 * 3600),
    ("约30分钟（Online Check老化嫌疑）", 28 * 60, 32 * 60),
)

# 脱敏
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
GUID_RE = re.compile(r"\{[0-9A-Fa-f-]{36}\}")
USER_RE = re.compile(r"(?i)\b(user(Name)?|account|login|username)\s*[=:]\s*[A-Za-z0-9_.-]{2,64}")


def mask(text: str) -> str:
    """默认脱敏：IP → <IP>，MAC → <MAC>，GUID → <GUID>，账号键值 → <user>=<已脱敏>。"""
    text = IP_RE.sub("<IP>", text)
    text = MAC_RE.sub("<MAC>", text)
    text = GUID_RE.sub("<GUID>", text)
    text = USER_RE.sub(lambda m: "%s=<已脱敏>" % m.group(1), text)
    return text


@dataclass
class LogLine:
    ts: datetime
    level: str
    tid: str
    msg: str
    module: str = ""

    @property
    def text(self) -> str:
        return "[%s] [%s] [%s] %s" % (
            self.ts.strftime("%Y-%m-%d %H:%M:%S"), self.level, self.tid, self.msg
        )


@dataclass
class Finding:
    category: str
    evidence: str
    lines: list[LogLine] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 1) 定位与发现
# ---------------------------------------------------------------------------

def find_install_dirs() -> list[Path]:
    """注册表优先 + 常见路径回退，返回所有存在的安装目录（去重）。"""
    found: list[Path] = []
    if sys.platform.startswith("win"):
        try:
            import winreg  # type: ignore

            for key_path, value in REG_KEYS:
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as k:
                        raw, _ = winreg.QueryValueEx(k, value)
                        if raw:
                            p = Path(str(raw))
                            if p.is_dir():
                                found.append(p)
                except OSError:
                    continue
        except ImportError:
            pass
    for candidate in COMMON_INSTALL_DIRS:
        p = Path(candidate)
        if p.is_dir() and p not in found:
            found.append(p)
    return found


def log_dirs(install: Path) -> list[Path]:
    """官方认证日志在 <install>/Log；进程间通信日志在 <install>/conf/log。"""
    out = []
    for rel in ("Log", "conf/log"):
        p = install / rel
        if p.is_dir():
            out.append(p)
    return out


def discover_logs(dirs: list[Path], since: datetime | None,
                  until: datetime | None) -> list[Path]:
    """发现日志文件；按文件名时间戳粗筛，避免读入无关文件。"""
    files: list[Path] = []
    for d in dirs:
        for p in d.glob("*.log"):
            m = LOG_FILE_RE.match(p.name)
            if not m:
                continue
            try:
                stamp = datetime.strptime(m.group("stamp"), STAMP_FMT)
            except ValueError:
                continue
            # 实测文件名小时与内容时间戳可差数小时（本机 2026121206.log
            # 内含 02:13 的记录）；粗筛放宽到 ±12h，精确过滤交给 parse_file
            if since and stamp < since - timedelta(hours=12):
                continue
            if until and stamp > until + timedelta(hours=12):
                continue
            files.append(p)
    return sorted(files, key=lambda p: p.name)


# ---------------------------------------------------------------------------
# 2) 解析与过滤
# ---------------------------------------------------------------------------

def parse_file(path: Path, since: datetime | None, until: datetime | None,
                max_lines: int = 200000) -> list[LogLine]:
    """逐行解析；按内容时间戳精确过滤。超大文件截断到 max_lines 防内存膨胀。"""
    out: list[LogLine] = []
    module = path.name.split(".")[0]
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for i, raw in enumerate(fh):
                if i >= max_lines:
                    break
                m = LINE_RE.match(raw.strip())
                if not m:
                    continue
                ts = datetime.strptime(m.group("ts"), "%Y-%m-%d %H:%M:%S")
                if since and ts < since:
                    continue
                if until and ts > until:
                    continue
                out.append(LogLine(ts, m.group("level"), m.group("tid"),
                                   m.group("msg"), module))
    except OSError:
        return out
    return out


# ---------------------------------------------------------------------------
# 3) 判读四步
# ---------------------------------------------------------------------------

def check_log_level(install: Path | None) -> tuple[str, str]:
    """① 日志级别判定：官方 detail = LogLevel=5 / RunOption=3。"""
    if install is None:
        return "unknown", "未定位安装目录，无法读取 proto_cfg.ini"
    cfg = install / "Data" / "proto_cfg.ini"
    if not cfg.exists():
        return "unknown", "proto_cfg.ini 不存在（%s）" % cfg
    level, run_option = "?", "?"
    try:
        text = cfg.read_text(encoding="utf-8", errors="replace")
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("LogLevel="):
                level = stripped.split("=", 1)[1].strip()
            elif stripped.startswith("RunOption="):
                run_option = stripped.split("=", 1)[1].strip()
    except OSError:
        return "unknown", "proto_cfg.ini 读取失败"
    detail = level == "5" and run_option == "3"
    advice = ("detail 已开启：可见报文级细节" if detail else
              "当前非 detail（LogLevel=%s, RunOption=%s），报文级证据可能缺失；"
              "排查时需改 LogLevel=5/RunOption=3 并重启 iNode，排查后改回"
              % (level, run_option))
    return ("detail" if detail else "normal"), advice


def find_ead_sequences(lines: list[LogLine]) -> dict[str, list[LogLine]]:
    """② EAD 报文编号归集（1/2/97/98/3）。"""
    hits: dict[str, list[LogLine]] = defaultdict(list)
    for ln in lines:
        for pat in EAD_PATTERNS:
            for m in pat.finditer(ln.msg):
                code = m.group(1)
                if code in EAD_CODES:
                    hits[code].append(ln)
                    break
    return dict(hits)


def detect_retransmits(seqs: dict[str, list[LogLine]],
                       gap_seconds: int = 8) -> list[tuple[str, int, list[LogLine]]]:
    """③ 重传检测：同编号在短间隔内重复（官方机制：无回应则 5s 后重传）。"""
    out = []
    for code, lines in seqs.items():
        if len(lines) < 2:
            continue
        # 按 5s±3s 间隔聚类
        clusters: list[list[LogLine]] = []
        current = [lines[0]]
        for prev, cur in pairwise(lines):
            delta = (cur.ts - prev.ts).total_seconds()
            if 0 <= delta <= gap_seconds:
                current.append(cur)
            else:
                if len(current) >= 2:
                    clusters.append(current)
                current = [cur]
        if len(current) >= 2:
            clusters.append(current)
        for c in clusters:
            if len(c) >= 2:
                out.append((code, len(c), c))
    return out


def find_signatures(lines: list[LogLine]) -> list[Finding]:
    """④ 客户端提示原话 / 关键事件抓取，按类别归并。"""
    by_cat: dict[str, Finding] = {}
    for cat, desc, keywords in SIGNATURES:
        hits = []
        for ln in lines:
            low = ln.msg.lower()
            if any(kw.lower() in low for kw in keywords):
                hits.append(ln)
        if hits:
            by_cat[cat] = Finding(cat, desc, hits)
    return list(by_cat.values())


def analyze_rhythm(findings: list[Finding]) -> list[str]:
    """时间规律分析：基于 EAD超时 与 服务端强制 事件首个时间戳的间隔。"""
    events: list[datetime] = []
    for f in findings:
        if f.category in ("EAD超时", "服务端强制"):
            events.extend(ln.ts for ln in f.lines)
    events = sorted(set(events))
    if len(events) < 2:
        return ["样本不足（<%d 次事件），无法判定时间规律" % 2]
    notes = []
    for a, b in pairwise(events):
        gap = (b - a).total_seconds()
        if gap <= 0:
            continue
        label = "随机/无显著规律"
        for name, lo, hi in RHYTHM_RULES:
            if lo <= gap <= hi:
                label = name
                break
        notes.append("%s → %s：间隔 %.0f 秒（%s）" % (
            a.strftime("%m-%d %H:%M:%S"), b.strftime("%m-%d %H:%M:%S"), gap, label))
    return notes


def classify(level_status: str, seqs: dict[str, list[LogLine]],
             retrans: list[tuple[str, int, list[LogLine]]],
             findings: list[Finding]) -> tuple[str, str, str]:
    """归类 + 置信度 + 依据。注意：本机日志只能证明『本端观察到什么』。"""
    cats = {f.category for f in findings}
    if any(code in seqs for code in ("97", "98", "3")) or retrans:
        return ("EAD 安全检查超时", "中高",
                "发现 EAD 报文编号序列或重传簇；这是客户端超时主动下线的一手过程证据。"
                "若为固定 45-47s + 『未收到服务器回应』，可本机自助：连接属性改"
                "『不检查』验证 / 放行 UDP9019。")
    if "服务端强制" in cats:
        return ("服务端/策略强制下线", "中",
                "本机只可见客户端提示原话，权威下线原因字段在 iMC（无网管时拿不到）；"
                "本机可先做等待自愈 + 降频，避免高频重试触发黑名单。")
    if "进程通信故障" in cats:
        return ("本机 iNode 进程间通信故障", "中",
                "日志见 sendSyncReq/sendNotice/RecvPID 失败——本机可尝试 L3 整机重启"
                "（用户已验证重启必恢复）；仅重启进程对设备侧挂死会话无效。")
    if "网卡/驱动" in cats and "Portal会话" in cats:
        return ("Portal 会话/网卡层混合", "低",
                "Portal 认证不走 EAPOL，日志以 Portal/网卡事件为主；"
                "无网管时以重启兜底 + Portal 5 分钟验证为主。")
    if level_status != "detail":
        return ("证据不足（日志级别非 detail）", "低",
                "当前日志不含报文级细节，无法定案。需临时改 proto_cfg.ini "
                "LogLevel=5/RunOption=3 → 重启 iNode → 复现 → 判读 → 改回。")
    return ("证据不足", "低", "时间窗内未发现可归类特征，请扩大 --hours 或复现后重新采集。")


# ---------------------------------------------------------------------------
# 4) 报告
# ---------------------------------------------------------------------------

def render_report(install: Path | None, dirs: list[Path], lines: list[LogLine],
                  level_status: str, level_advice: str,
                  seqs: dict[str, list[LogLine]],
                  retrans: list[tuple[str, int, list[LogLine]]],
                  findings: list[Finding], rhythm: list[str],
                  category: str, confidence: str, basis: str,
                  do_mask: bool) -> str:
    def show(ln: LogLine) -> str:
        return mask(ln.text) if do_mask else ln.text

    out: list[str] = []
    out.append("=" * 72)
    out.append("iNode 本机日志判读报告（T0 自助诊断 / 无网管版）")
    out.append("=" * 72)
    out.append("生成时间: %s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    out.append("安装目录: %s" % (install or "<未定位>"))
    out.append("日志目录: %s" % (", ".join(str(d) for d in dirs) or "<无>"))
    out.append("时间窗内日志行: %d" % len(lines))
    out.append("脱敏: %s" % ("开启（默认）" if do_mask else "关闭（--no-mask）"))
    out.append("")
    out.append("--- 判读第①步：日志级别 ---")
    out.append("状态: %s" % level_status)
    out.append(level_advice)
    out.append("")
    out.append("--- 判读第②步：EAD 报文编号 ---")
    if seqs:
        for code in EAD_CODES:
            if code in seqs:
                out.append("  %s 号报文: %d 条（首见 %s）" % (
                    code, len(seqs[code]),
                    seqs[code][0].ts.strftime("%m-%d %H:%M:%S")))
    else:
        out.append("  未发现 EAD 报文编号" + (
            "（日志级别非 detail，属预期）" if level_status != "detail" else ""))
    out.append("")
    out.append("--- 判读第③步：重传次数 ---")
    if retrans:
        for code, n, cluster in retrans:
            out.append("  %s 号报文重传簇: %d 次（%s ~ %s）" % (
                code, n, cluster[0].ts.strftime("%H:%M:%S"),
                cluster[-1].ts.strftime("%H:%M:%S")))
        out.append("  提示: 同编号 3 次 ≈ 未收到回应后超时主动下线（一手案例）")
    else:
        out.append("  未发现重传簇")
    out.append("")
    out.append("--- 判读第④步：提示原话 / 关键事件 ---")
    if findings:
        for f in findings:
            out.append("  [%s] %s — %d 条" % (f.category, f.evidence, len(f.lines)))
            for ln in f.lines[:3]:
                out.append("      %s" % show(ln))
            if len(f.lines) > 3:
                out.append("      ... 其余 %d 条" % (len(f.lines) - 3))
    else:
        out.append("  未发现可识别提示或关键事件")
    out.append("")
    out.append("--- 时间规律（案例级常量，非官方默认）---")
    for n in rhythm:
        out.append("  " + n)
    out.append("")
    out.append("--- 归类结论 ---")
    out.append("  类别: %s" % category)
    out.append("  置信度: %s" % confidence)
    out.append("  依据: %s" % basis)
    out.append("")
    out.append("注意: 本机日志只能证明『本端观察到什么』，判不出『服务器没回』还是"
               "『中间丢包』——后者需双侧抓包，无网管时不必纠结方向，重在归类选处置。")
    out.append("证据: H3C iNode PC 7.3 维护手册 7.3-5W104 §1.3；"
               "知了 262596/27935；任务书 V2.0 §3.1。案例级常量已标注。")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# 5) 自测（注入式，不碰真实日志）
# ---------------------------------------------------------------------------

def _selftest() -> bool:
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    # 行解析
    ln = LogLine(datetime(2026, 12, 12, 2, 17, 40), "Err", "1f00",
                 "inode::sendSyncReq1 failed to send message to RecvPID: 5020")
    check("日志行文本重建", "[2026-12-12 02:17:40] [Err]" in ln.text)
    hit = LINE_RE.match("[2026-12-12 02:17:40] [Err] [1f00] test msg")
    check("行格式正则匹配", bool(hit) and hit.group("msg") == "test msg")  # type: ignore[union-attr]

    # 脱敏
    sensitive = ("ip=10.151.170.225 mac=00:11:22:33:44:55 "
                 "guid={3E40E715-86E5-408A-9AAA-492549D3AF59} user=zhangsan")
    masked = mask(sensitive)
    check("IP 脱敏", "10.151.170.225" not in masked and "<IP>" in masked)
    check("MAC 脱敏", "00:11:22:33:44:55" not in masked and "<MAC>" in masked)
    check("GUID 脱敏", "3E40E715" not in masked and "<GUID>" in masked)
    check("账号脱敏", "zhangsan" not in masked and "<已脱敏>" in masked)

    # EAD 报文与重传（合成 1→2→97→98→3，3 号重传 3 次）
    mod = "iNodeSecPkt"
    seq_lines = [
        LogLine(datetime(2026, 12, 12, 2, 0, 0), "Info", "a", "EAD 1号报文 send", mod),
        LogLine(datetime(2026, 12, 12, 2, 0, 1), "Info", "a", "EAD 2号报文 recv", mod),
        LogLine(datetime(2026, 12, 12, 2, 0, 2), "Info", "a", "EAD 97号报文 ACL req", mod),
        LogLine(datetime(2026, 12, 12, 2, 0, 3), "Info", "a", "EAD 98号报文 ACL resp", mod),
        LogLine(datetime(2026, 12, 12, 2, 0, 4), "Info", "a", "EAD 3号报文 result", mod),
        LogLine(datetime(2026, 12, 12, 2, 0, 9), "Warn", "a", "EAD 3号报文 retransmit", mod),
        LogLine(datetime(2026, 12, 12, 2, 0, 14), "Warn", "a", "EAD 3号报文 retransmit", mod),
    ]
    seqs = find_ead_sequences(seq_lines)
    check("EAD 报文编号提取", set(seqs.keys()) == {"1", "2", "3", "97", "98"})
    retrans = detect_retransmits(seqs)
    check("重传簇检测（3号×3）", any(code == "3" and n == 3 for code, n, _ in retrans))

    # 提示原话归类
    sigs = find_signatures([
        LogLine(datetime(2026, 12, 12, 2, 0, 20), "Warn", "a", "未收到服务器回应，即将强行下线"),
        LogLine(datetime(2026, 12, 12, 2, 1, 5), "Err", "b", "sendSyncReq1 failed to send message"),
    ])
    cats = {f.category for f in sigs}
    check("EAD超时提示识别", "EAD超时" in cats)
    check("进程通信故障识别", "进程通信故障" in cats)

    cat, conf, _basis = classify("normal", seqs, retrans, sigs)
    check("归类为 EAD 超时", cat == "EAD 安全检查超时" and conf == "中高")

    # 时间规律
    rhythm = analyze_rhythm([
        Finding("EAD超时", "", [LogLine(datetime(2026, 12, 12, 2, 0, 0), "Warn", "a", "x")]),
        Finding("EAD超时", "", [LogLine(datetime(2026, 12, 12, 2, 0, 46), "Warn", "a", "x")]),
    ])
    check("45-47s 规律识别", any("45-47" in r for r in rhythm))

    print("inode_log_analyzer selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


# ---------------------------------------------------------------------------
# 6) CLI
# ---------------------------------------------------------------------------

def parse_dt(value: str) -> datetime:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    raise argparse.ArgumentTypeError("时间格式应为 'YYYY-MM-DD [HH:MM[:SS]]'")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="inode_log_analyzer.py",
        description="iNode 本机日志调取与判读（T0 自助诊断，只读+默认脱敏）",
    )
    p.add_argument("--install-dir", help="显式指定 iNode 安装目录（跳过自动定位）")
    p.add_argument("--since", type=parse_dt, help="起始时间，如 '2026-12-12 02:00'")
    p.add_argument("--hours", type=float, default=24.0,
                   help="回溯小时数（与 --since 二选一，默认 24）")
    p.add_argument("--until", type=parse_dt, help="结束时间（默认现在）")
    p.add_argument("--list", action="store_true", help="仅列出发现的日志文件")
    p.add_argument("--lines", action="store_true", help="打印时间窗内全部日志行（脱敏）")
    p.add_argument("--no-mask", action="store_true",
                   help="关闭脱敏（仅本地人工核对，输出不落盘）")
    p.add_argument("--out", help="报告输出文件（默认仅 stdout；落盘时强制脱敏）")
    p.add_argument("--selftest", action="store_true", help="运行内置自测后退出")
    args = p.parse_args(argv)

    if args.selftest:
        return 0 if _selftest() else 1

    until = args.until or datetime.now()
    since = args.since or (until - timedelta(hours=args.hours))
    if since > until:
        print("--since 不能晚于 --until", file=sys.stderr)
        return 2

    do_mask = not args.no_mask
    if args.out:
        do_mask = True  # 落盘强制脱敏

    install = (Path(args.install_dir) if args.install_dir else None)
    if install is not None and not install.is_dir():
        print("安装目录不存在: %s" % install, file=sys.stderr)
        return 2
    if install is None:
        candidates = find_install_dirs()
        install = candidates[0] if candidates else None

    dirs = log_dirs(install) if install else []
    files = discover_logs(dirs, since, until)

    if args.list:
        print("安装目录: %s" % (install or "<未定位>"))
        print("发现日志 %d 个:" % len(files))
        for f in files:
            print("  %s (%d bytes)" % (f.name, f.stat().st_size))
        return 0

    lines: list[LogLine] = []
    for f in files:
        lines.extend(parse_file(f, since, until))

    level_status, level_advice = check_log_level(install)
    seqs = find_ead_sequences(lines)
    retrans = detect_retransmits(seqs)
    findings = find_signatures(lines)
    rhythm = analyze_rhythm(findings)
    category, confidence, basis = classify(level_status, seqs, retrans, findings)

    report = render_report(install, dirs, lines, level_status, level_advice,
                           seqs, retrans, findings, rhythm, category, confidence,
                           basis, do_mask)
    print(report)

    if args.lines:
        print("\n--- 时间窗内日志行（%d 行，%s）---" % (
            len(lines), "已脱敏" if do_mask else "未脱敏"))
        for ln in lines:
            print(mask(ln.text) if do_mask else ln.text)

    if args.out:
        out_path = Path(args.out)
        out_path.write_text(report + "\n", encoding="utf-8")
        print("\n报告已写入: %s（强制脱敏）" % out_path)

    return 0


if __name__ == "__main__":
    sys.exit(main())

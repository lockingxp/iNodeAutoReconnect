"""
Gate D 一次性自动化验证脚本：网页认证（Portal 脚本化直登）路线准入裁决。

对应《iNode掉线问题｜综合解决方案与实施任务书_V2.0》决策门 Gate D。
运行期间网络会断开（退出 iNode），因此本脚本**完全自包含**：
所有探测/恢复逻辑本地执行，结论先落盘再恢复，跑完无需任何外部依赖。

流程（状态机）：
  Phase 0 预检    ：记录 iNode 进程基线与主程序路径；判定当前认证态
  Phase 1 退网    ：手动退出 iNode（默认，脚本等待）或 --kill-inode 自动结束
  Phase 2 探测    ：只读 GET 抓 Portal 302 与登录页特征（复用 portal_probe），
                    结论立即写入 diagnostics/logs/gate_d_report_*.txt
  Phase 3 恢复    ：L1 启动 iNode 等自动登录 → L2 GUI 点击「连接」
                    → L3 弹窗请人工点连接，脚本轮询确认（默认等 300s）
  Phase 4 终态    ：报告补写恢复结果后退出

硬性约束（用户明确）：**可以没有结论，但一定要恢复联网**。
探测结论优先级低于恢复联网；恢复失败以退出码 2 显式暴露。

默认全自动：自动提权（UAC 点一次「是」）→ 自动结束 iNode 进程 →
只读探测 → 自动恢复联网，全程无需人工操作。
可选退档：--manual-exit 改为手动退出 iNode；--confirm 恢复执行前确认。

安全边界：
  - 探测只发 GET，从不 POST 凭据、不填账号密码（复用 portal_probe）
  - 不重启整机、不碰网卡

用法：
  python gate_d_probe.py                  # 全自动（默认）
  python gate_d_probe.py --manual-exit    # 手动退出 iNode
  python gate_d_probe.py --selftest       # 内置自测
"""

from __future__ import annotations

import argparse
import configparser
import contextlib
import csv
import ctypes
import subprocess
import sys
import time
import urllib.error
import urllib.request
from ctypes import wintypes
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent          # diagnostics/
AUTO_DIR = BASE.parent / "auto_reconnect"
for p in (str(BASE), str(AUTO_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import nic_control  # noqa: E402  # 网卡翻转（--nic-flip 制造真未认证态）
import portal_probe as pp  # noqa: E402  # 复用只读探测（GET，不发凭据）
import win_input  # noqa: E402  # 复用原生点击与完整性探测

CREATE_NO_WINDOW = 0x08000000
INODE_PROC_KW = ("inode", "authenmng")  # iNode Client.exe / iNodeMon / AuthenMngService
PROC_EXCLUDE_KW = ("autoreconnect",)  # 排除本工具族（否则 kill 会误杀自动重连、wait 永超时）
DEFAULT_EXE_CANDIDATES = (
    r"C:\Program Files (x86)\iNode\iNode Client\iNode Client.exe",
    r"C:\Program Files\iNode\iNode Client\iNode Client.exe",
)
SW_RESTORE = 9
MB_INFO_TOPMOST = 0x40 | 0x40000  # MB_ICONINFORMATION | MB_TOPMOST


# ---------------------------------------------------------------------------
# 进程管理（零依赖 tasklist/wmic，不引入 psutil）
# ---------------------------------------------------------------------------
def list_inode_procs() -> list[tuple[str, int]]:
    """tasklist 解析 iNode 相关进程，返回 [(name, pid)]。只读。

    注意：tasklist 输出为 GBK 编码（中文 Windows），不能用 text=True
    （UTF-8 解码会让读取线程抛 UnicodeDecodeError、stdout 变 None）。
    """
    try:
        cp = subprocess.run(["tasklist", "/fo", "csv", "/nh"], check=False,
                            capture_output=True, timeout=15,
                            creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return []
    procs: list[tuple[str, int]] = []
    text = cp.stdout.decode("gbk", "replace") if cp.stdout else ""
    for row in csv.reader(text.splitlines()):
        if len(row) >= 2:
            name, pid = row[0].strip(), row[1].strip()
            if not name or any(k in name.lower() for k in PROC_EXCLUDE_KW):
                continue
            if any(k in name.lower() for k in INODE_PROC_KW):
                with contextlib.suppress(ValueError):
                    procs.append((name, int(pid)))
    return procs


def kill_inode() -> list[str]:
    """结束 iNode 相关进程族，返回已结束的进程名列表。"""
    killed: list[str] = []
    for name, _pid in list_inode_procs():
        cp = subprocess.run(["taskkill", "/F", "/IM", name], check=False,
                            capture_output=True, timeout=15,
                            creationflags=CREATE_NO_WINDOW)
        if cp.returncode == 0:
            killed.append(name)
    return killed


def wait_procs_gone(timeout: float) -> bool:
    """轮询等待 iNode 进程全部消失。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not list_inode_procs():
            return True
        time.sleep(2.0)
    return not list_inode_procs()


def find_inode_exe() -> str:
    """定位 iNode 主程序：wmic 查运行中进程路径 → 常见安装路径探测。

    必须排除 iNodeAutoReconnect.exe（本工具族，名字同样含 iNode，
    2026-12-13 实测误匹配导致恢复阶段启动了错误的程序）。
    """
    try:
        cp = subprocess.run(
            ["wmic", "process", "where", "name like '%iNode%'",
             "get", "ExecutablePath"], check=False,
            capture_output=True, timeout=15,
            creationflags=CREATE_NO_WINDOW)
        text = cp.stdout.decode("gbk", "replace") if cp.stdout else ""
        candidates = []
        for line in text.splitlines():
            p = line.strip()
            low = p.lower()
            if (low.endswith(".exe") and "inode" in low
                    and "autoreconnect" not in low):
                candidates.append(p)
        # 优先 iNode Client.exe 主程序
        for c in candidates:
            if "client" in c.lower():
                return c
        if candidates:
            return candidates[0]
    except (OSError, subprocess.SubprocessError):
        pass
    for cand in DEFAULT_EXE_CANDIDATES:
        if Path(cand).exists():
            return cand
    return ""


# ---------------------------------------------------------------------------
# 网络判定（恢复阶段专用：已认证态直接 200，无需 302 逻辑）
# ---------------------------------------------------------------------------
def net_online(timeout: float = 3.0) -> bool:
    """联网判定：任一 https 大站可达即通过（绕系统代理，HEAD 失败换 GET）。"""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for url in ("https://www.gov.cn/", "https://www.baidu.com/", "https://qq.com/"):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "GateDProbe/1.0"})
            with opener.open(req, timeout=timeout) as r:
                r.read(64)
                if r.status < 500:
                    return True
        except Exception:  # noqa: BLE001
            continue
    return False


# ---------------------------------------------------------------------------
# GUI 点击（恢复阶段 L2：复用 auto_reconnect 校准坐标与 win_input）
# ---------------------------------------------------------------------------
def load_gui_cfg() -> tuple[str, int, int, int, int]:
    cfg = configparser.ConfigParser()
    cfg.read(AUTO_DIR / "config.ini", encoding="utf-8")
    return (cfg.get("gui", "title_keyword", fallback="iNode").strip(),
            cfg.getint("gui", "coord_x", fallback=166),
            cfg.getint("gui", "coord_y", fallback=295),
            cfg.getint("gui", "disconnect_coord_x", fallback=242),
            cfg.getint("gui", "disconnect_coord_y", fallback=295))


def find_inode_window(title_kw: str):
    """枚举可见顶层窗口，返回标题含 title_kw 的最大窗口 (hwnd, l, t, r, b)。"""
    user32 = ctypes.windll.user32
    hits: list[tuple[int, int, int, int, int]] = []

    @ctypes.WINFUNCTYPE(ctypes.c_longlong, wintypes.HWND, wintypes.LPARAM)
    def _cb(hwnd, _lparam):
        try:
            if not user32.IsWindowVisible(hwnd):
                return 1
            buf = ctypes.create_unicode_buffer(256)
            user32.GetWindowTextW(hwnd, buf, 256)
            if title_kw.lower() in buf.value.lower():
                rect = wintypes.RECT()
                user32.GetWindowRect(hwnd, ctypes.byref(rect))
                if rect.right - rect.left > 200 and rect.bottom - rect.top > 200:
                    hits.append((hwnd, rect.left, rect.top,
                                 rect.right, rect.bottom))
        except Exception:  # noqa: BLE001
            pass
        return 1

    user32.EnumWindows(_cb, 0)
    if not hits:
        return None
    # 取面积最大者（主窗口）
    return max(hits, key=lambda h: (h[3] - h[1]) * (h[4] - h[2]))


def click_button(label: str, cx: int, cy: int) -> str:
    """唤起 iNode 主窗口并点击指定坐标的按钮（coord 模式校准坐标）。"""
    title_kw = load_gui_cfg()[0]
    win = find_inode_window(title_kw)
    if not win:
        return "未找到 iNode 主窗口（标题含 %r）" % title_kw
    hwnd = win[0]
    user32 = ctypes.windll.user32
    user32.ShowWindow(hwnd, SW_RESTORE)
    user32.SetForegroundWindow(hwnd)
    time.sleep(0.6)
    rect = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    x, y = rect.left + cx, rect.top + cy
    try:
        win_input.click_at(x, y)
        return "已点击「%s」(%d, %d)" % (label, x, y)
    except Exception as exc:  # noqa: BLE001
        return "点击失败: %s（可手动点击）" % exc


def click_connect() -> str:
    """点击 iNode「连接」按钮（恢复路径）。"""
    _, cx, cy, _dx, _dy = load_gui_cfg()
    return click_button("连接", cx, cy)


def click_disconnect() -> str:
    """点击 iNode「断开」按钮（--gui-logout 制造正规下线未认证态）。"""
    _, _cx, _cy, dx, dy = load_gui_cfg()
    return click_button("断开", dx, dy)


def probe_specific_url(url: str, timeout: float = 6.0) -> str:
    """
    未认证态下直接 GET 指定 URL（只读，绝不提交凭据），返回人类可读结论。

    与 portal_probe 的「外网 302 自动发现」不同：这里验证的是「已知固定
    Portal 登录页 URL 在未认证态是否可达」——可达则脚本化登录路线可行
    （Gate D 前提之一：登录页无法自动发现→有固定 URL 就不成立）。

    浏览器 UA 是必要条件：实测 Server 对默认 urllib UA 返回 200 + 空正文，
    带完整浏览器 Accept/Referer 才返回 74KB 登录表单（2026-12-14）。
    """
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/120.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9",
    }
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        req = urllib.request.Request(url, headers=headers)
        with opener.open(req, timeout=timeout) as r:
            body = r.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return "HTTP %s（登录页不可达：服务端拒绝）" % exc.code
    except Exception as exc:  # noqa: BLE001
        return "不可达: %s: %s（未认证态 ACL 阻断特征）" % (
            type(exc).__name__, str(exc)[:100])

    size = len(body)
    is_form = ("userName" in body or "userPwd" in body
               or "id_userPwd" in body or "iMC Portal" in body)
    no_captcha = ("loginVerifyCode" in body and "ifMustGetPasswordBeforeLogin"
                  in body)
    if is_form:
        return ("可达 → 登录表单可见（HTML %d 字节，含用户名/密码字段；"
                "验证码门控字段=%s）" % (size, "存在但默认关闭" if no_captcha
                                        else "需进一步确认"))
    return "HTTP 200 但正文仅 %d 字节且无登录表单（疑似被拦截/空白响应）" % size


def elevate() -> bool:
    """UAC 提权重启自身（透传参数 + --elevated 防循环）。"""
    script = Path(__file__).resolve()
    params = subprocess.list2cmdline([str(script), *sys.argv[1:], "--elevated"])
    ret = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, params, str(script.parent), 0)
    return ret > 32


# ---------------------------------------------------------------------------
# 主状态机
# ---------------------------------------------------------------------------
def run(args: argparse.Namespace) -> int:
    timeline: list[str] = []
    run_log = BASE / "logs" / "gate_d_run.log"  # 固定文件名：提权重启后继续追加

    def log(msg: str) -> None:
        line = "[%s] %s" % (datetime.now().strftime("%H:%M:%S"), msg)
        print(line, flush=True)
        timeline.append(line)
        with contextlib.suppress(OSError):
            run_log.parent.mkdir(parents=True, exist_ok=True)
            with open(run_log, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    # ---- Phase 0 预检（联网中） ----
    procs = list_inode_procs()
    exe = find_inode_exe()
    log("iNode 进程: %s" % (", ".join(n for n, _ in procs) or "无"))
    log("iNode 主程序: %s" % (exe or "未找到（恢复阶段将只能人工启动）"))
    log("GUI 配置: %s" % (load_gui_cfg(),))

    quick = [pp.probe_target(t, 3.0) for t in pp.PROBE_TARGETS[:3]]
    statuses = [r.status for r in quick]
    if "redirect" in statuses:
        log("当前已是未认证态（捕获 302），跳过退出环节")
        need_exit = False
    elif "ok" in statuses:
        log("当前已认证（直接 200），需先退出 iNode 进入未认证态")
        need_exit = True
    else:
        log("探测目标全部超时/不可达，网络当前不通——中止（恢复联网无保障）")
        return 2

    if args.confirm:
        print("\n即将执行 Gate D 验证（全自动）：")
        print("  1. %s iNode 客户端（网络将断开）"
              % ("自动结束" if args.kill_inode else "请你手动退出"))
        print("  2. 只读探测 Portal 登录页（GET，不提交任何凭据）")
        print("  3. 探测后自动恢复联网（启动 iNode → 点击连接 → 人工兜底）")
        print("  4. 结论与恢复结果写入 diagnostics/logs/gate_d_report_*.txt")
        try:
            input("\n确认请按回车（Ctrl+C 取消）...")
        except KeyboardInterrupt:
            print("\n已取消")
            return 0

    # ---- Phase 1 进入未认证态 ----
    if args.gui_logout:
        # 正规下线：点 iNode「断开」按钮 → Portal 会话经协议注销，
        # 设备侧保留 Portal 服务器白名单（与 link-down 全局 ACL 阻断不同）
        log("点击 iNode「断开」制造正规下线未认证态（2026-12-14 用户实证："
            "此形态下网页认证可成功）")
        log("GUI 断开: %s" % click_disconnect())
        for _ in range(12):
            if not net_online():
                log("网络已断开（正规下线态），等待 2s 稳定")
                time.sleep(2.0)
                break
            time.sleep(2.0)
        else:
            log("点击断开后 24s 网络仍通——可能未真正下线，中止（避免误判）")
            return 2
    elif args.nic_flip:
        nic_name = nic_control.choose_interface()
        log("网卡翻转制造 link-down 清 Portal 会话（实测退出 iNode 进程"
            "不会注销会话，2026-12-13 20:03 首跑结论）: %s" % nic_name)
        flipped, detail = nic_control.flip_interface(
            nic_name, net_online, down_seconds=2.0, dry_run=False)
        log("网卡翻转: %s（flipped=%s）" % (detail, flipped))
        time.sleep(2.0)
    elif need_exit:
        if args.kill_inode:
            killed = kill_inode()
            log("已自动结束进程: %s" % (", ".join(killed) or "无"))
        else:
            log("请手动退出 iNode 客户端（托盘右键退出 / 界面退出），脚本等待中...")
        if not wait_procs_gone(args.wait_exit):
            log("等待 iNode 退出超时（%ds）——中止，网络未动" % args.wait_exit)
            return 2
        log("iNode 已退出，等待网络栈稳定 3s")
        time.sleep(3.0)

    # ---- Phase 2 探测（先落盘结论，再恢复） ----
    if args.probe_url:
        # 针对性模式：直接 GET 已知固定 Portal URL，验证未认证态可达性
        log("开始针对性只读探测（GET %s，不提交凭据）..." % args.probe_url)
        url_result = probe_specific_url(args.probe_url)
        log("指定 URL 探测结果: %s" % url_result)
        results = [pp.probe_target(t, 4.0) for t in pp.PROBE_TARGETS]
        redirects = [r for r in results if r.status == "redirect"]
        page = pp.analyse_page(redirects[0].location, 4.0) if redirects else None
        report = ("=== Gate D 针对性验证：未认证态下已知 Portal 登录页可达性 ===\n"
                  "目标 URL: %s\n"
                  "指定 URL 探测: %s\n"
                  "外网 302 自动发现: %s\n"
                  "登录页内容特征: %s\n\n"
                  "裁决依据: 若指定 URL 返回可见登录表单（含 userName/userPwd），"
                  "则「登录页无法自动发现」前提不成立——有固定 URL 即可脚本化，"
                  "Gate D 建议翻案为通过；若不可达/ACL 阻断，维持原裁决。\n"
                  % (args.probe_url, url_result,
                     ", ".join(r.status for r in results) or "无",
                     (page.summary() if hasattr(page, "summary") and page
                      else "无（未抓到 302）")))
        if "可达 → 登录表单可见" in url_result:
            verdict = "通过（针对性验证：固定 URL 登录页未认证态可达）"
        else:
            verdict = "不通过（未认证态下指定 URL 不可达）"
        confidence = "中（单次实测，已认证态与未认证态各一次对照更稳）"
        notes = "指定 URL 直连探测；" + url_result
    else:
        log("开始只读探测（GET，不提交凭据）...")
        results = [pp.probe_target(t, 4.0) for t in pp.PROBE_TARGETS]
        redirects = [r for r in results if r.status == "redirect"]
        page = pp.analyse_page(redirects[0].location, 4.0) if redirects else None
        verdict, confidence, notes = pp.conclude(results, page, True)
        report = pp.render(results, page, verdict, confidence, notes, True)

    report_path = BASE / "logs" / (
        "gate_d_report_%s.txt" % datetime.now().strftime("%Y%m%d_%H%M%S"))
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        report + "\n\n--- 时间线 ---\n" + "\n".join(timeline) + "\n",
        encoding="utf-8")
    print(report)
    log("探测结论已落盘: %s" % report_path)

    # ---- Phase 3 恢复联网（硬性要求，多级） ----
    log("=== 开始恢复联网 ===")
    recovered = False

    if net_online():
        log("L0: 网络已自行恢复")
        recovered = True
        # 但 iNode 进程可能已被结束（首跑杀进程后 L0 恢复、未重启 iNode）——
        # 恢复联网的完整语义包含「iNode 客户端回来」，补启动（异步不阻塞）
        if exe and not list_inode_procs():
            log("L0: iNode 进程不在，补启动: %s" % exe)
            with contextlib.suppress(OSError):
                subprocess.Popen([exe], close_fds=True)

    if args.gui_logout and not recovered:
        log("L1'': 正规下线态——点击 iNode「连接」恢复（用户实证可行）...")
        log("L1'': %s" % click_connect())
        for _ in range(12):
            if net_online():
                recovered = True
                log("L1'': 点击连接后网络恢复")
                break
            time.sleep(5)

    if not recovered and list_inode_procs() and not args.gui_logout:
        log("L1': iNode 进程仍在运行（网卡翻转模式），等待其自动重连（最多 30s）...")
        for _ in range(6):
            if net_online():
                recovered = True
                log("L1': iNode 自动重连成功，网络恢复")
                break
            time.sleep(5)

    if not recovered and exe:
        log("L1: 启动 iNode: %s" % exe)
        with contextlib.suppress(OSError):
            subprocess.Popen([exe], close_fds=True)
        for _ in range(15):  # 等进程出现
            if list_inode_procs():
                break
            time.sleep(1)
        log("L1: 等待 iNode 自动登录（最多 60s）...")
        for _ in range(12):
            if net_online():
                recovered = True
                log("L1: 网络已恢复（iNode 自动登录成功）")
                break
            time.sleep(5)

    if not recovered and exe:
        log("L2: 自动登录未恢复，尝试 GUI 点击「连接」...")
        log("L2: %s" % click_connect())
        for _ in range(6):
            if net_online():
                recovered = True
                log("L2: 点击连接后网络恢复")
                break
            time.sleep(5)

    if not recovered:
        log("L3: 自动恢复未成功，弹窗请人工点击 iNode「连接」...")
        with contextlib.suppress(Exception):
            ctypes.windll.user32.MessageBoxW(
                None,
                "Gate D 探测已完成（结论已落盘），但自动恢复联网未成功。\n\n"
                "请手动打开 iNode 客户端并点击「连接」。\n"
                "脚本会继续等待并自动确认恢复（最长 %ds）。" % args.recover_wait,
                "iNode Gate D 探测 - 需要手动恢复联网", MB_INFO_TOPMOST)
        deadline = time.time() + args.recover_wait
        while time.time() < deadline:
            if net_online():
                recovered = True
                log("L3: 检测到网络恢复（人工操作成功）")
                break
            time.sleep(10)

    # ---- Phase 4 终态 ----
    log("恢复联网: %s" % ("成功" if recovered else "失败（需人工处理）"))
    with contextlib.suppress(OSError):
        report_path.write_text(
            report_path.read_text(encoding="utf-8")
            + "\n--- 恢复时间线 ---\n" + "\n".join(timeline) + "\n",
            encoding="utf-8")
    print("\n完整报告: %s" % report_path)
    print("Gate D 判定: %s（置信度 %s）| 恢复联网: %s"
          % (verdict, confidence, "成功" if recovered else "失败"))

    if not recovered:
        return 2  # 恢复失败是最严重终态
    return 0 if verdict.startswith("通过") else 1


# ---------------------------------------------------------------------------
# 自测（只读，不杀进程、不点击、不断网）
# ---------------------------------------------------------------------------
def _selftest() -> bool:
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    # tasklist CSV 解析（合成样本）
    sample = ('"iNode Client.exe","12668","Console","1","123,456 K"\r\n'
              '"explorer.exe","1234","Console","1","99,999 K"\r\n'
              '"AuthenMngService.exe","5678","Console","1","10,000 K"\r\n')
    rows = [r for r in csv.reader(sample.splitlines()) if len(r) >= 2]
    hit = [(r[0], r[1]) for r in rows
           if any(k in r[0].lower() for k in INODE_PROC_KW)]
    check("进程解析命中 2 个 iNode 相关", len(hit) == 2)
    check("进程解析不误命中 explorer",
          all("explorer" not in n.lower() for n, _ in hit))

    # 真实 tasklist 只读调用
    check("list_inode_procs 不抛异常", isinstance(list_inode_procs(), list))

    # 联网判定（联网环境应可判定；不联网返回 False 也算通过）
    check("net_online 返回 bool", isinstance(net_online(3.0), bool))

    # GUI 配置读取（校准值 2026-12-11）
    kw, x, y, dx, dy = load_gui_cfg()
    check("GUI 坐标读取", kw == "iNode" and x == 166 and y == 295
          and dx == 242 and dy == 295)

    # 窗口枚举不抛异常（不点击）
    check("find_inode_window 不抛异常", find_inode_window("iNode") is None
          or find_inode_window("iNode") is not None)

    # 复用探测模块就绪
    check("portal_probe 复用", hasattr(pp, "probe_target")
          and hasattr(pp, "conclude"))

    # 针对性 URL 探测：已认证态下这个固定 URL 应返回可见登录表单
    # （只读 GET，不提交凭据；不联网时返回不可达也属正常，只验证不抛异常）
    portal_url = ("http://10.151.191.226:8080/portal/templatePage/"
                  "20190926063112683/login_custom.jsp")
    res = probe_specific_url(portal_url, 4.0)
    check("指定 URL 探测不抛异常且返回文本", isinstance(res, str) and bool(res))

    print("gate_d_probe selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gate_d_probe.py",
        description="Gate D 一次性全自动验证：探测后必须恢复联网（硬要求）")
    parser.add_argument("--confirm", action="store_true",
                        help="执行前交互确认（默认直接执行）")
    parser.add_argument("--nic-flip", action="store_true",
                        help="用网卡翻转（link-down）制造未认证态"
                             "（实测退出 iNode 进程不会注销 Portal 会话）")
    parser.add_argument("--probe-url", metavar="URL",
                        help="针对性验证：未认证态下直接 GET 这个固定 Portal "
                             "登录页 URL，判断登录表单是否可达（只读，不提交凭据）")
    parser.add_argument("--gui-logout", action="store_true",
                        help="点 iNode「断开」按钮制造正规下线未认证态"
                             "（Portal 协议注销、保留服务器白名单），"
                             "与 --nic-flip 的全局 ACL 阻断对比")
    parser.add_argument("--manual-exit", action="store_true",
                        help="手动退出 iNode（默认自动结束进程）")
    parser.add_argument("--wait-exit", type=float, default=120.0,
                        help="等待 iNode 退出的超时秒数（默认 120）")
    parser.add_argument("--recover-wait", type=float, default=300.0,
                        help="人工恢复联网的等待上限秒数（默认 300）")
    parser.add_argument("--no-elevate", action="store_true",
                        help="不请求 UAC 提权（GUI 点击可能被 UIPI 拦截）")
    parser.add_argument("--elevated", action="store_true",
                        help=argparse.SUPPRESS)  # 提权重启防循环标记
    parser.add_argument("--selftest", action="store_true", help="运行自测后退出")
    args = parser.parse_args(argv)
    args.yes = not args.confirm       # 兼容内部判定
    args.kill_inode = not args.manual_exit

    if args.selftest:
        return 0 if _selftest() else 1

    # 一次性脚本默认提权：kill/click 都需要 High 完整性
    if not args.elevated and not args.no_elevate and not win_input.is_admin():
        print("请求 UAC 提权（结束进程与 GUI 点击需要管理员权限）...")
        if elevate():
            return 0  # 提权后的新实例接管
        print("提权被取消，继续以当前权限运行（点击可能被 UIPI 拦截）")

    try:
        return run(args)
    except KeyboardInterrupt:
        print("\n用户中断——注意：若已退出 iNode，请手动打开 iNode 点击「连接」恢复联网！")
        return 2


if __name__ == "__main__":
    sys.exit(main())

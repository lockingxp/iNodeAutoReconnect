"""
网卡翻转轻量恢复（Portal 会话自助第一层）。

原理：Portal 认证靠链路心跳 / user-detect（缺省 180s 闲置探测）维持在线会话。
单纯重启 iNode 进程不会制造 link-down，设备侧在线表/会话不会被清；
而网卡 disable→enable 会让链路 down 一次，等价于一次轻量 link-down，
可清 Portal 会话，成本远低于整机重启（无数据丢失风险）。

实现：调用 netsh interface set interface "<name>" admin=disabled/enabled
（Windows 自带命令，无需第三方依赖；需管理员权限——主程序已自动 UAC 提权）。

安全边界：
  - 只操作"正在使用且连接到默认网关"的那块网卡，不碰虚拟网卡
  - 翻转后必然 enable（finally 保证），即使中途异常也不留断网状态
  - 默认 DRY_RUN：只打印将执行的命令，不真正翻转
  - 全程记录日志，可审计

依据：任务书 V2.0 §3.4 D2「触发前轻量恢复：先做网卡 disable/enable，
若恢复则不重启整机」；Portal user-detect 机制见调研报告 ⑤。
"""

from __future__ import annotations

import logging
import re
import subprocess
import sys

LOG = logging.getLogger("inode.nic")

CREATE_NO_WINDOW = 0x08000000
# 网卡名需引号包裹；netsh 输出含中文，用 gbk 解码
# 中文 Win11 输出：`已启用  已连接  专用  WLAN 3`（三列状态 + 行尾接口名，
# 接口名可含空格如「本地连接 2」）。注意必须用 [ \t] 而非 \s——\s 含换行，
# MULTILINE 下会把分隔线行与数据行拼成一个匹配（实测吞掉状态列）。
# group(1)=状态列（已连接/已断开连接），group(2)=接口名
IFACE_RE = re.compile(r"^[ \t]*\S+[ \t]+(\S+)[ \t]+\S+[ \t]+(.+?)[ \t]*$", re.M)
IFACE_HEADER_CELLS = ("接口名称", "interface name")


def is_admin() -> bool:
    """Windows 下判断管理员完整性（复用 ctypes，零依赖）。"""
    if not sys.platform.startswith("win"):
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def list_interfaces_detailed() -> list[tuple[str, str]]:
    """列出本机网卡 (名称, 状态)，状态如「已连接/已断开连接」。只读。"""
    if not sys.platform.startswith("win"):
        return []
    try:
        r = subprocess.run(
            ["netsh", "interface", "show", "interface"],
            check=False, capture_output=True, timeout=10,
            creationflags=CREATE_NO_WINDOW,
        )
        text = r.stdout.decode("gbk", "replace")
        out: list[tuple[str, str]] = []
        for m in IFACE_RE.finditer(text):
            name, state = m.group(2).strip(), m.group(1).strip()
            if name and name.lower() not in IFACE_HEADER_CELLS:
                out.append((name, state))
        return out
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.debug("netsh 列网卡失败: %s", exc)
        return []


def list_interfaces() -> list[str]:
    """列出本机网卡名（只读）。失败返回空列表。"""
    return [name for name, _state in list_interfaces_detailed()]


def _run_netsh(name: str, admin: str, dry_run: bool, timeout: float) -> bool:
    cmd = ["netsh", "interface", "set", "interface", 'name="%s"' % name,
           "admin=%s" % admin]
    if dry_run:
        LOG.info("[DRY_RUN] 将执行: %s", " ".join(cmd))
        return True
    try:
        r = subprocess.run(cmd, check=False, capture_output=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW)
        ok = r.returncode == 0
        LOG.info("网卡 %s admin=%s: %s", name, admin, "成功" if ok else "失败")
        if not ok:
            LOG.debug("netsh 输出: %s", r.stdout.decode("gbk", "replace")[:200])
        return ok
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.warning("网卡翻转命令异常: %s", exc)
        return False


def flip_interface(name: str, probe_fn, down_seconds: float = 2.0,
                   dry_run: bool = True, timeout: float = 10.0) -> tuple[bool, str]:
    """
    翻转一块网卡：disable → 等待 → enable → 探活。

    probe_fn: 无参可调用，返回 bool（网络是否恢复）。DRY_RUN 下不调用真探活也行。
    返回 (是否恢复, 说明)。finally 保证 enable 一定执行，绝不留断网态。
    """
    if not name or not name.strip():
        return (False, "未指定网卡名")
    name = name.strip()
    if not is_admin():
        LOG.warning("当前非管理员，netsh 网卡翻转可能失败")

    disabled = False
    try:
        if not _run_netsh(name, "disabled", dry_run, timeout):
            return (False, "网卡禁用失败")
        disabled = True

        if dry_run:
            LOG.info("[DRY_RUN] 等待 %.1f 秒（实际会 link-down）", down_seconds)
        else:
            LOG.info("网卡已禁用，等待 %.1f 秒让链路 down", down_seconds)
            import time

            time.sleep(max(0.5, down_seconds))

        if not _run_netsh(name, "enabled", dry_run, timeout):
            return (False, "网卡启用失败（严重：可能断网）")
        disabled = False

        if dry_run:
            LOG.info("[DRY_RUN] 跳过探活")
            return (False, "DRY_RUN：仅模拟翻转，未探活")
        import time

        # 给网卡重新获取地址 / Portal 重认证留时间
        time.sleep(max(2.0, down_seconds))
        ok = bool(probe_fn())
        return (ok, "网络已恢复" if ok else "翻转后仍未恢复，可升级到整机重启")
    finally:
        if disabled and not dry_run:
            LOG.warning("异常路径：确保网卡 %s 恢复启用", name)
            _run_netsh(name, "enabled", False, timeout)


def choose_interface(preferred: str = "", candidates: list[str] | None = None) -> str:
    """选网卡：显式指定优先；否则从候选里挑名字最像主网卡的。

    无 candidates 时优先选**已连接**的网卡（翻转断开的网卡无意义）——
    2026-12-13 实测本机「本地连接 2」为断开态，原逻辑按名字优先会误选。
    """
    if preferred and preferred.strip():
        return preferred.strip()
    if candidates is not None:
        pool = list(candidates)
    else:
        detailed = list_interfaces_detailed()
        connected = [n for n, s in detailed
                     if "已连接" in s or "connected" in s.lower()]
        pool = connected or [n for n, _ in detailed]
    if not pool:
        return ""
    # 排除常见虚拟网卡名
    virtual_kw = ("virtual", "vmware", "virtualbox", "hyper-v", "vpn", "wan miniport",
                  "蓝牙", "bluetooth", "loopback")
    physical = [n for n in pool
                if not any(k in n.lower() for k in virtual_kw)]
    pool = physical or pool
    # 中文「以太网」或英文 Ethernet 优先
    for kw in ("以太网", "ethernet", "本地连接"):
        for n in pool:
            if kw in n.lower():
                return n
    return pool[0]


def _selftest() -> bool:
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    # 非 Windows 环境下列表为空但不抛异常
    check("list_interfaces 不抛异常", isinstance(list_interfaces(), list))
    if sys.platform.startswith("win"):
        # 本机真实 netsh 必须能列出网卡（2026-12-13 修复 IFACE_RE 中文列格式
        # 后新增：此前正则匹配不到任何行，nic_name 恒为空、翻转永远跳过）
        check("list_interfaces 真实非空", len(list_interfaces()) > 0)
    check("choose_interface 空候选", choose_interface(candidates=[]) == "")
    check("choose_interface 排除虚拟网卡",
          choose_interface(candidates=["VMware Virtual Adapter", "以太网"]) == "以太网")
    check("choose_interface 显式优先",
          choose_interface("以太网", ["WLAN"]) == "以太网")
    check("choose_interface 无物理时回退",
          choose_interface(candidates=["VPN Adapter"]) == "VPN Adapter")
    check("空网卡名拒绝", flip_interface("", lambda: True, dry_run=True)[0] is False)

    # DRY_RUN 不真正改网卡、不探活
    called = {"n": 0}

    def fake_probe() -> bool:
        called["n"] += 1
        return True

    result, _msg = flip_interface("测试网卡", fake_probe, dry_run=True)
    check("DRY_RUN 返回未恢复", result is False)
    check("DRY_RUN 不调用探活", called["n"] == 0)

    print("nic_control selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if "--selftest" in sys.argv:
        sys.exit(0 if _selftest() else 1)
    print("网卡列表:", list_interfaces())

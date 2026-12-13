"""
Win10/11 原生 Toast 通知（零第三方依赖）。

实现方式：PowerShell 5.1 + WinRT（Windows.UI.Notifications），系统自带组件，
不需要 winsdk/winrt 等 PyPI 包。每次通知 fork 一个隐藏的 powershell 进程
（实测约 300-600ms），通知是低频事件（掉线沿/恢复/重启倒计时），可接受。

限制：通知来源显示为「Windows PowerShell」——toast 来源名要求应用以
AUMID 注册（需开始菜单快捷方式），本工具用 HKCU Run 自启没有快捷方式；
借用系统 PowerShell 的 AUMID 最稳。若后续想要自有来源名，在自启安装时
补建开始菜单快捷方式并注册 AUMID 即可。

回退：发送失败返回 False，调用方（TrayController.notify）回退到
pystray 气泡（Shell_NotifyIcon balloon，Win10 上同样进通知中心）。
"""

from __future__ import annotations

import base64
import logging
import subprocess
import sys
from xml.sax.saxutils import escape

LOG = logging.getLogger("inode.toast")

CREATE_NO_WINDOW = 0x08000000
# PowerShell 的 AUMID（系统已注册，toast 来源显示「Windows PowerShell」）
_AUMID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\powershell.exe"

_PS_TEMPLATE = r"""
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast duration="__DURATION__"><visual><binding template="ToastGeneric"><text>__TITLE__</text><text>__MSG__</text></binding></visual></toast>')
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('__AUMID__').Show($toast)
"""


def build_script(title: str, message: str, duration: str = "short") -> str:
    """构造 PowerShell 脚本文本（XML 转义 + 模板填充）。"""
    dur = "long" if duration == "long" else "short"
    script = _PS_TEMPLATE.replace("__DURATION__", dur)
    script = script.replace("__TITLE__", escape(title, {'"': "&quot;"}))
    script = script.replace("__MSG__", escape(message, {'"': "&quot;"}))
    script = script.replace("__AUMID__", escape(_AUMID, {'"': "&quot;"}))
    return script


def notify_native(title: str, message: str, duration: str = "short") -> bool:
    """
    发送 Win10 原生 Toast。返回 True=发送成功；False=失败（调用方回退）。

    同步等待 powershell 退出（低频场景，~0.5s 可接受）；超时/非零返回码
    均按失败处理。非 Windows 平台直接 False。
    """
    if not sys.platform.startswith("win"):
        return False
    try:
        script = build_script(title, message, duration)
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        cp = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive",
             "-EncodedCommand", encoded],
            check=False, capture_output=True, timeout=15,
            creationflags=CREATE_NO_WINDOW)
        if cp.returncode != 0:
            LOG.debug("toast 发送失败 rc=%s stderr=%s",
                      cp.returncode,
                      cp.stderr.decode("gbk", "replace")[:200] if cp.stderr else "")
            return False
        return True
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.debug("toast 发送异常（回退气泡）: %s", exc)
        return False


def _selftest() -> bool:
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    # 1) XML 转义：特殊字符不破坏脚本结构
    s = build_script('标题"a<b>&c', "正文&<x>\n第二行", "long")
    check("XML 转义与 duration",
          "&quot;a&lt;b&gt;&amp;c" in s and 'duration="long"' in s
          and "正文&amp;&lt;x&gt;" in s and "\n第二行" in s)

    # 2) 默认 duration
    s2 = build_script("t", "m")
    check("默认 duration=short", 'duration="short"' in s2)

    # 3) 真实发送一条（屏幕可见，同时验证 powershell 链路）
    sent = notify_native("iNode 自动重连",
                         "Win10 原生 Toast 验证\n掉线/恢复/重启将以此提醒",
                         "short")
    check("真实发送成功", sent)

    print("toast selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)

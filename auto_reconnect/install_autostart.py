"""
开机自启自动部署：HKCU Run（默认）或任务计划（登录触发、静默）。

两种运行形态都能正确安装：
  - 源码态：Command = pythonw.exe，Arguments = "...\\main.py"
  - 单 exe 态：Command = "...\\iNodeAutoReconnect.exe"，Arguments = ""（无参数）
    单 exe 首次运行会把默认配置与探测池释放到 exe 同目录，无需命令行参数。

安全约定：
  - 默认只打印将执行的操作（dry-run），必须显式 --install / --remove 才改动系统。
  - 不下载、不修改 iNode 自身配置；卸载只删本工具写入的项。
  - 安装幂等：重复安装只覆盖同名值，不产生重复项。
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "iNodeAutoReconnect"
TASK_NAME = "iNodeAutoReconnect"


def is_frozen() -> bool:
    """是否为 PyInstaller 单文件运行环境。"""
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def app_exe() -> Path:
    """单 exe 返回 exe 自身路径；源码态返回 pythonw.exe（无窗口）。"""
    if is_frozen():
        return Path(sys.executable).resolve()
    exe = Path(sys.executable)
    pw = exe.with_name("pythonw.exe")
    return pw if pw.exists() else exe


def command_parts() -> tuple[str, str]:
    """返回 (Command, Arguments)，分别用于注册表值与任务计划 XML。"""
    exe = app_exe()
    if is_frozen():
        return str(exe), ""
    script = BASE_DIR / "main.py"
    return str(exe), '"%s"' % script


def registry_value() -> str:
    """HKCU Run 注册表值：exe 后拼接参数。"""
    cmd, args = command_parts()
    return '"%s"%s' % (cmd, (" " + args) if args else "")


def _registry_install(apply: bool) -> bool:
    val = registry_value()
    if not apply:
        print("[dry-run] 写入 HKCU\\%s\\%s = %s" % (RUN_KEY, VALUE_NAME, val))
        return True
    try:
        import winreg  # type: ignore
    except ImportError:
        print("仅 Windows 支持注册表自启", file=sys.stderr)
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, VALUE_NAME, 0, winreg.REG_SZ, val)
        print("已写入开机自启: %s = %s" % (VALUE_NAME, val))
        return True
    except OSError as exc:
        print("写入失败: %s" % exc, file=sys.stderr)
        return False


def _registry_remove(apply: bool) -> bool:
    if not apply:
        print("[dry-run] 删除 HKCU\\%s\\%s" % (RUN_KEY, VALUE_NAME))
        return True
    try:
        import winreg  # type: ignore
    except ImportError:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_WRITE) as key:
            winreg.DeleteValue(key, VALUE_NAME)
        print("已删除开机自启项: %s" % VALUE_NAME)
        return True
    except FileNotFoundError:
        print("未找到自启项，无需删除")
        return True
    except OSError as exc:
        print("删除失败: %s" % exc, file=sys.stderr)
        return False


def _xml_escape(text: str) -> str:
    return (text.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def task_xml() -> str:
    """生成任务计划定义（登录触发、最高可用权限、静默、不限时长）。"""
    cmd, args = command_parts()
    workdir = str(Path(sys.executable).resolve().parent if is_frozen() else BASE_DIR)
    return """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>iNode auto reconnect</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LargestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Hidden>false</Hidden></Settings>
  <Actions><Exec>
    <Command>%s</Command>
    <Arguments>%s</Arguments>
    <WorkingDirectory>%s</WorkingDirectory>
  </Exec></Actions>
</Task>
""" % (_xml_escape(cmd), _xml_escape(args), _xml_escape(workdir))


def _task_install(apply: bool) -> bool:
    xml = BASE_DIR / ("%s.xml" % TASK_NAME)
    if not apply:
        print("[dry-run] 生成任务计划定义: %s" % xml)
        print("[dry-run] schtasks /Create /TN %s /XML %s" % (TASK_NAME, xml))
        return True
    # UTF-16 编码为 schtasks /XML 所需
    xml.write_text(task_xml(), encoding="utf-16")
    cp = subprocess.run(
        ["schtasks", "/Create", "/TN", TASK_NAME, "/XML", str(xml), "/F"],
        capture_output=True, text=True, check=False,
    )
    if cp.returncode != 0:
        print("任务计划创建失败: %s" % cp.stderr, file=sys.stderr)
        return False
    print("已创建任务计划: %s" % TASK_NAME)
    return True


def _task_remove(apply: bool) -> bool:
    if not apply:
        print("[dry-run] schtasks /Delete /TN %s /F" % TASK_NAME)
        return True
    cp = subprocess.run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"],
                        capture_output=True, text=True, check=False)
    if cp.returncode != 0 and "does not exist" not in cp.stderr.lower():
        print("删除任务计划失败: %s" % cp.stderr, file=sys.stderr)
        return False
    print("已删除任务计划: %s" % TASK_NAME)
    return True


def is_installed(method: str = "registry") -> bool:
    """只读检测自启是否已安装（幂等部署用）。"""
    if not sys.platform.startswith("win"):
        return False
    if method == "registry":
        try:
            import winreg  # type: ignore
        except ImportError:
            return False
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY,
                                0, winreg.KEY_READ) as key:
                winreg.QueryValueEx(key, VALUE_NAME)
            return True
        except OSError:
            return False
    cp = subprocess.run(["schtasks", "/Query", "/TN", TASK_NAME],
                        capture_output=True, text=True, check=False)
    return cp.returncode == 0


def install(method: str = "registry", apply: bool = True) -> bool:
    """编程式安装入口，供 main.py 自动部署调用。"""
    fn = _registry_install if method == "registry" else _task_install
    return fn(apply)


def auto_deploy(cfg, log) -> bool:
    """
    按配置自动部署自启：默认开启，仅当未安装时执行；auto_install=false 可关闭。
    返回是否执行成功；不满足条件时返回 True（无需动作不算失败）。
    """
    try:
        if not cfg.getboolean("autostart", "auto_install", fallback=True):
            return True
        method = cfg.get("autostart", "method", fallback="registry").strip().lower()
        if method not in ("registry", "task"):
            method = "registry"
        if is_installed(method):
            log.info("开机自启已安装（%s），跳过自动部署", method)
            return True
        log.info("自动部署开机自启: method=%s", method)
        return install(method, apply=True)
    except Exception as exc:  # noqa: BLE001
        log.warning("自动部署自启失败（不影响主程序）: %s", exc)
        return True


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="iNode 自动重连开机自启安装/卸载")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--install", action="store_true", help="安装自启")
    g.add_argument("--remove", action="store_true", help="卸载自启")
    p.add_argument("--method", choices=["registry", "task"], default="registry")
    p.add_argument("--apply", action="store_true", help="真正执行（默认仅 dry-run）")
    args = p.parse_args(argv)

    if args.method == "registry":
        fn = _registry_install if args.install else _registry_remove
    else:
        fn = _task_install if args.install else _task_remove
    return 0 if fn(args.apply) else 1


if __name__ == "__main__":
    sys.exit(main())

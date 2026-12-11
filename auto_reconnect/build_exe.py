"""
单 exe 打包脚本（PyInstaller --onefile）。

产物：dist/iNodeAutoReconnect.exe
内嵌资源：
  - assets/inode_auto_reconnect_256.png  托盘图标底图
  - config.default.ini                   首次运行释放到 exe 同目录的默认配置
  - ico 作为 exe 文件图标

运行：
  python build_exe.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
DIST = BASE / "dist"
BUILD = BASE / "build"
NAME = "iNodeAutoReconnect"
ICON = BASE / "assets" / "inode_auto_reconnect.ico"


def _pyinstaller() -> str:
    exe = Path(sys.executable).with_name("Scripts") / "pyinstaller.exe"
    return str(exe) if exe.exists() else "pyinstaller"


def build() -> int:
    # 清理由本脚本产生的旧产物，避免版本混杂
    for p in (DIST / (NAME + ".exe"), BASE / (NAME + ".spec")):
        if p.exists():
            p.unlink()
    if BUILD.exists():
        shutil.rmtree(BUILD, ignore_errors=True)

    sep = ";" if sys.platform.startswith("win") else ":"
    adds = [
        "%s%sassets" % (BASE / "assets", sep),
        "%s%s." % (BASE / "config.default.ini", sep),
        "%s%s." % (BASE / "target_pools.json", sep),
    ]
    cmd = [
        _pyinstaller(), "--onefile", "--noconfirm", "--clean", "--noconsole",
        "--name", NAME,
        "--icon", str(ICON),
        "--hidden-import", "pystray._win32",
        "--hidden-import", "PIL.Image",
    ]
    for a in adds:  # 三条 add-data：图标资源 / 默认配置 / 目标池
        cmd += ["--add-data", a]
    cmd.append("main.py")
    print("CMD:", " ".join(cmd))
    rc = subprocess.run(cmd, check=False, cwd=str(BASE)).returncode
    if rc != 0:
        print("打包失败 rc=%d" % rc, file=sys.stderr)
        return rc
    out = DIST / (NAME + ".exe")
    print("OK: %s (%d bytes)" % (out, out.stat().st_size if out.exists() else -1))
    return 0


if __name__ == "__main__":
    sys.exit(build())

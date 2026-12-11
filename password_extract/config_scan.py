"""
iNode 配置只读扫描：定位安装目录、读取 8021 配置文件、提取账号与 hash。

边界：
  - 只读。绝不写入 / 修改 / 删除任何 iNode 文件。
  - 只在调用方指定的本机路径上工作；不联网、不枚举网络邻居。
  - 不调用任何第三方 exe / dll。

兼容性：
  - Windows: 优先注册表 HKLM\\SOFTWARE\\H3C\\EAD1XINSTALLPATH，失败回退常见路径。
  - 非 Windows（如自测环境）: 仅使用传入的显式路径，注册表部分跳过。

文件布局（来自 ParaseH3C 源码 file.c / main.c 审计）：
  - 802.1X 配置：iNode 安装目录\\Data\\8021\\*cfg.dat 或 1cfg.xml
  - 用户名固定偏移 0x7B，仅含 [0-9A-Za-z]
  - 口令 hash 固定偏移 0x229，仅含 base64 字符与 '='，典型长度 24
  - 另有 Data\\5020 / Data\\7000 目录，若存在一并扫描
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

REG_PATH = r"SOFTWARE\H3C"
REG_VALUE = "EAD1XINSTALLPATH"

# 注册表 Wow6432Node 视图（32 位客户端装在 64 位系统上的常见位置）
REG_PATH_WOW64 = r"SOFTWARE\WOW6432Node\H3C"

COMMON_INSTALL_DIRS = (
    r"C:\Program Files\H3C\iNode Client",
    r"C:\Program Files (x86)\H3C\iNode Client",
    r"C:\Program Files\iNode Client",
    r"C:\Program Files (x86)\iNode Client",
    # iNode 7.3 实测布局：安装根多一层 iNode 目录
    r"C:\Program Files\iNode\iNode Client",
    r"C:\Program Files (x86)\iNode\iNode Client",
    r"C:\H3C\iNode Client",
    r"C:\iNode\iNode Client",
)

# 配置文件相对安装目录的候选位置（顺序即扫描顺序）
CONFIG_GLOBS = (
    "Data/8021/*cfg.dat",
    "Data/8021/*.xml",
    "Data/5020/*cfg.dat",
    "Data/5020/*.xml",
    "Data/7000/*cfg.dat",
    "Data/7000/*.xml",
)

B64_RE = re.compile(rb"[A-Za-z0-9+/=]+")
USER_RE = re.compile(rb"[0-9A-Za-z]+")
# XML hash：标签内的 24 位 base64 串（可带 = 填充）
XML_HASH_RE = re.compile(rb">\s*([A-Za-z0-9+/]{20,32}={0,2})\s*<")
XML_NAME_RE = re.compile(rb"<([A-Za-z0-9_]+)[^>]*>\s*([^<]{1,128})\s*</\1>")

USERNAME_OFFSET = 0x7B
HASH_OFFSET = 0x229
MAX_USER_BYTES = 32
MAX_HASH_BYTES = 65


@dataclass
class Connection:
    """一个扫描到的连接项。hash 值默认不外显，由调用方决定是否打印。"""

    name: str
    account: str
    hash_value: str
    source: str
    offset: int | None = None
    kind: str = "dat"
    notes: list[str] = field(default_factory=list)

    @property
    def hash_len(self) -> int:
        return len(self.hash_value)


def _read_registry_string(path: str, value_name: str) -> str | None:
    try:
        import winreg  # type: ignore
    except ImportError:
        return None
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ)
    except OSError:
        return None
    try:
        val, _ = winreg.QueryValueEx(key, value_name)
        return val if isinstance(val, str) else None
    except OSError:
        return None
    finally:
        winreg.CloseKey(key)


def find_install_dirs(explicit: Sequence[str] | None = None) -> list[Path]:
    """返回候选 iNode 安装目录（去重、存在性过滤）。explicit 优先。"""
    found: list[Path] = []

    def add(p: str) -> None:
        if not p:
            return
        try:
            q = Path(p.strip().rstrip("\\/"))
        except Exception:  # noqa: BLE001
            return
        if q.is_dir() and q not in found:
            found.append(q)

    for p in explicit or ():
        add(p)

    for reg in (REG_PATH, REG_PATH_WOW64):
        add(_read_registry_string(reg, REG_VALUE) or "")

    for p in COMMON_INSTALL_DIRS:
        add(p)

    return found


def iter_config_files(install_dirs: Iterable[Path]) -> Iterable[Path]:
    seen = set()
    for base in install_dirs:
        for pattern in CONFIG_GLOBS:
            for p in sorted(base.glob(pattern)):
                if p.is_file() and p.name.lower() not in seen:
                    seen.add(p.name.lower())
                    yield p


def _decode_bytes(raw: bytes) -> str:
    for enc in ("gbk", "utf-8", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="replace")


def _parse_dat(path: Path) -> list[Connection]:
    """按固定偏移解析 cfg.dat（ParaseH3C file.c 的布局）。"""
    try:
        data = path.read_bytes()
    except OSError:
        return []

    user = ""
    if len(data) > USERNAME_OFFSET:
        user_raw = data[USERNAME_OFFSET:USERNAME_OFFSET + MAX_USER_BYTES]
        m = USER_RE.match(user_raw)
        if m:
            user = _decode_bytes(m.group(0))

    hash_text = ""
    if len(data) > HASH_OFFSET:
        h = data[HASH_OFFSET:HASH_OFFSET + MAX_HASH_BYTES]
        m = B64_RE.match(h)
        if m:
            hash_text = m.group(0).decode("ascii")

    if len(hash_text) < 4:
        return []

    notes = []
    if len(hash_text) != 24:
        notes.append("hash 长度非典型 24 位，版本可能不同")

    return [Connection(
        name=path.stem,
        account=user,
        hash_value=hash_text,
        source=str(path),
        offset=HASH_OFFSET,
        kind="dat",
        notes=notes,
    )]


def _parse_xml(path: Path) -> list[Connection]:
    """从 XML 标签内提取 24 位 hash，并从邻近标签猜测连接名/账号。"""
    try:
        data = path.read_bytes()
    except OSError:
        return []

    out: list[Connection] = []
    for idx, m in enumerate(XML_HASH_RE.finditer(data), 1):
        h = m.group(1).decode("ascii")
        context = data[max(0, m.start() - 512):m.start()]
        name = "%s#%d" % (path.stem, idx)
        account = ""
        for nm in XML_NAME_RE.finditer(context):
            key = _decode_bytes(nm.group(1)).lower()
            val = _decode_bytes(nm.group(2)).strip()
            if not val:
                continue
            user_keys = ("user", "account", "name", "login", "username")
            if not account and any(k in key for k in user_keys):
                account = val
            if (name.startswith(path.stem) and any(k in key for k in ("conn", "profile", "title"))):
                name = val
        notes = []
        if len(h) != 24:
            notes.append("hash 长度非典型 24 位，版本可能不同")
        out.append(Connection(
            name=name,
            account=account,
            hash_value=h,
            source=str(path),
            kind="xml",
            notes=notes,
        ))
    return out


def scan_connections(explicit_dirs: Sequence[str] | None = None,
                     paths: Sequence[str] | None = None) -> list[Connection]:
    """扫描所有候选配置，返回连接列表。paths 为显式文件列表时优先。"""
    results: list[Connection] = []
    files: list[Path] = []

    if paths:
        for s in paths:
            p = Path(s)
            if p.is_file():
                files.append(p)
    else:
        files = list(iter_config_files(find_install_dirs(explicit_dirs)))

    for p in files:
        if p.suffix.lower() == ".xml":
            results.extend(_parse_xml(p))
        else:
            results.extend(_parse_dat(p))
    return results


def format_connections(conns: Sequence[Connection], show_hash: bool = False) -> str:
    lines = []
    for c in conns:
        h = c.hash_value if show_hash else "*" * min(c.hash_len, 8)
        lines.append("连接: %s" % c.name)
        lines.append("  账号: %s" % (c.account or "(未识别)"))
        lines.append("  来源: %s" % c.source)
        lines.append("  类型: %s%s" % (c.kind, (" @0x%X" % c.offset) if c.offset else ""))
        lines.append("  hash 长度: %d" % c.hash_len)
        lines.append("  hash: %s" % h)
        for note in c.notes:
            lines.append("  提示: %s" % note)
        lines.append("")
    return "\n".join(lines)


def _selftest() -> bool:
    """用临时构造的最小样本验证固定偏移解析，不依赖本机 iNode 安装。"""
    import tempfile

    ok = True
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "1cfg.dat"
        buf = bytearray(b"\x00" * 0x400)
        buf[0x7B:0x7B + 6] = b"123456"
        buf[0x229:0x229 + 24] = b"ABCDEFGHIJKLMNOPQRSTUVWX"
        p.write_bytes(buf)
        conns = scan_connections(paths=[str(p)])
        ok &= len(conns) == 1
        if conns:
            ok &= conns[0].account == "123456"
            ok &= conns[0].hash_value == "ABCDEFGHIJKLMNOPQRSTUVWX"
            ok &= conns[0].hash_len == 24
            ok &= "*" in format_connections(conns, show_hash=False)
            ok &= "ABCDEFGHIJKLMNOPQRSTUVWX" in format_connections(conns, show_hash=True)
    print("[%s] config_scan 固定偏移样本" % ("PASS" if ok else "FAIL"))
    return bool(ok)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(0 if _selftest() else 1)
    dirs = [a for a in sys.argv[1:] if not a.startswith("--")]
    show = "--show-hash" in sys.argv
    print(format_connections(scan_connections(dirs), show_hash=show))

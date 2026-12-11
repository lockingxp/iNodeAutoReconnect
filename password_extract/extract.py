"""
iNode 本机已存口令提取 —— 命令行主入口。

用法：
  python extract.py --list               列出连接（默认不显示 hash）
  python extract.py --list --show-hash   列出连接并显示 hash
  python extract.py --decrypt <连接名>   解密指定连接
  python extract.py --all                解密全部连接
  python extract.py --out <文件>         将解密结果写入文件（默认不落盘）
  python extract.py --dir <安装目录>     显式指定 iNode 安装目录（可多次）
  python extract.py --file <配置文件>    显式指定单个配置文件（可多次）
  python extract.py --selftest           运行内置测试向量

边界声明（务必遵守）：
  仅限本人本机、自己保存的凭据；不得扫描他人机器、不做网络传播、
  不批量收集、不上传任何数据。终端明文"仅本机显示，勿截图/转发"。
"""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from collections.abc import Sequence
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config_scan
import decrypt

PRIVACY_NOTICE = "提示：明文仅在本机终端显示，请勿截图或转发。"
EXPORT_NOTICE = "提示：明文已落盘，请核对后立即删除该文件。"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="extract.py",
        description="iNode 本机已保存账号口令提取工具（仅限本人本机本人账号）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "用途边界：\n"
            "  仅用于找回本人在本机保存的遗忘口令；如为单位分配账号，\n"
            "  使用者须自行遵守单位网络与账号管理规定。工具不联网、不上传。\n"
        ),
    )
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--list", action="store_true", help="列出扫描到的连接")
    g.add_argument("--decrypt", metavar="连接名", help="解密指定连接（名称可模糊匹配）")
    g.add_argument("--all", action="store_true", help="解密全部连接")
    g.add_argument("--selftest", action="store_true", help="运行内置测试向量")
    p.add_argument("--show-hash", action="store_true", help="在 --list 中显示 hash 原文")
    p.add_argument("--out", metavar="文件", help="将明文结果写入文件（默认仅在终端显示）")
    p.add_argument("--dir", action="append", default=[], metavar="安装目录",
                   help="显式指定 iNode 安装目录（可重复）")
    p.add_argument("--file", action="append", default=[], metavar="配置文件",
                   help="显式指定单个配置文件（可重复）")
    p.add_argument("--yes", action="store_true", help="导出明文时跳过确认（谨慎）")
    return p


def _load_connections(args: argparse.Namespace) -> list[config_scan.Connection]:
    return config_scan.scan_connections(explicit_dirs=args.dir, paths=args.file)


def _decrypt_one(conn: config_scan.Connection) -> str:
    try:
        return decrypt.decode_inode_password(conn.hash_value)
    except ValueError as exc:
        raise RuntimeError("算法不匹配或 iNode 版本不受支持（hash 长度 %d）: %s"
                           % (conn.hash_len, exc)) from exc
    except UnicodeDecodeError as exc:
        raise RuntimeError("解密结果非预期文本编码，可能版本不匹配: %s" % exc) from exc
    except Exception as exc:
        raise RuntimeError("解密失败: %s" % exc) from exc


def _write_export(path: str, lines: Sequence[str]) -> None:
    """以 0600 权限创建导出文件；已存在则拒绝覆盖，避免误伤。"""
    target = Path(path)
    if target.exists():
        raise RuntimeError("导出文件已存在，拒绝覆盖: %s" % target)
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except Exception:
        os.close(fd)
        raise
    with contextlib.suppress(OSError):
        # Windows 上 chmod 语义有限，已在创建时传 0600
        os.chmod(str(target), 0o600)


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.selftest:
        ok = decrypt.selftest() and config_scan._selftest()
        return 0 if ok else 1

    conns = _load_connections(args)
    if not conns:
        print("未扫描到可解析的 iNode 连接配置。")
        print("请确认 iNode 安装路径，或用 --dir / --file 显式指定；"
              "若客户端未勾选'保存密码'，配置文件中不含 hash。")
        return 1

    out_lines: list[str] = []

    if args.list:
        text = config_scan.format_connections(conns, show_hash=args.show_hash)
        print(text)
        print("共 %d 个连接。" % len(conns))
        return 0

    if args.decrypt:
        key = args.decrypt
        matched = [c for c in conns
                   if key == c.name or key in c.name
                   or (c.account and key == c.account)
                   or (c.account and key in c.account)]
        if not matched:
            print("未找到匹配的连接: %s" % key, file=sys.stderr)
            print("可用连接：", ", ".join(c.name for c in conns), file=sys.stderr)
            return 1
        targets = matched
    else:
        targets = conns

    errors = 0
    for c in targets:
        try:
            pwd = _decrypt_one(c)
        except RuntimeError as exc:
            print("[失败] %s: %s" % (c.name, exc), file=sys.stderr)
            errors += 1
            continue
        block = [
            "连接: %s" % c.name,
            "账号: %s" % (c.account or "(未识别)"),
            "密码: %s" % pwd,
            "来源: %s" % c.source,
            "",
        ]
        out_lines.extend(block)
        if not args.out:
            print("\n".join(block))

    if args.out and out_lines:
        if not args.yes:
            try:
                answer = input("即将把 %d 条明文写入 %s，确认？[y/N] "
                               % (len(targets) - errors, args.out))
            except EOFError:
                answer = ""
            if answer.strip().lower() not in ("y", "yes"):
                print("已取消导出。")
                return 0
        try:
            _write_export(args.out, out_lines)
            print("已导出到 %s（权限 0600）" % args.out)
            print(EXPORT_NOTICE)
        except RuntimeError as exc:
            print("[失败] 导出失败: %s" % exc, file=sys.stderr)
            return 1

    if any("密码:" in ln for ln in out_lines) and not args.out:
        print(PRIVACY_NOTICE)

    if errors:
        print("有 %d 个连接解密失败，详见 stderr。" % errors, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

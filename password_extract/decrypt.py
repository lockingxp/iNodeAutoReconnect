"""
iNode 802.1X 口令解密算法 —— ParaseH3C 源码的 Python 逐行移植。

来源：https://github.com/cityofEmbera/h3c-inode-password
      ParaseH3C/decode.c  (decode.h / file.c / main.c 亦已审计)

移植范围：
  - InitRevBase64Table / DecodeINodeP
  - DecodePhase1（字节逆序还原）
  - DecodePhase2（12 步位变换 + 32 轮 DES 类 Feistel 网络）

严格约束：
  1. 纯 Python 实现，不调用任何第三方 exe / dll / 未知来源二进制。
  2. 只处理调用方传入的 hash 字符串，不主动扫描、上传、外传任何数据。
  3. 所有 32 位运算显式掩码，模拟 Windows x86 C 的 32 位 int 语义。

自测向量来自上游 decode.c 注释中的真实中间值链（口令 "123456"）：
  vs121/vs122 = E1519E0B / 3E26CD9D  ->  a/b = 31323334 / 35360202
"""

from __future__ import annotations

import base64
from collections.abc import Sequence

MASK32 = 0xFFFFFFFF


def u32(x: int) -> int:
    """模拟 C 的 32 位无符号截断。"""
    return x & MASK32


def rol32(x: int, n: int) -> int:
    x = u32(x)
    return u32((x << n) | (x >> (32 - n)))


def ror32(x: int, n: int) -> int:
    x = u32(x)
    return u32((x >> n) | (x << (32 - n)))


# ---------------------------------------------------------------------------
# 八张 64 项置换表（源自 decode.c，逐值抄录，顺序与源码一致）
# table1..4 用于 L3/L1 分支，table5..8 用于 L4/L2 分支
# ---------------------------------------------------------------------------
TABLE1: tuple[int, ...] = (
    0x01010400, 0x00000000, 0x00010000, 0x01010404,
    0x01010004, 0x00010404, 0x00000004, 0x00010000,
    0x00000400, 0x01010400, 0x01010404, 0x00000400,
    0x01000404, 0x01010004, 0x01000000, 0x00000004,
    0x00000404, 0x01000400, 0x01000400, 0x00010400,
    0x00010400, 0x01010000, 0x01010000, 0x01000404,
    0x00010004, 0x01000004, 0x01000004, 0x00010004,
    0x00000000, 0x00000404, 0x00010404, 0x01000000,
    0x00010000, 0x01010404, 0x00000004, 0x01010000,
    0x01010400, 0x01000000, 0x01000000, 0x00000400,
    0x01010004, 0x00010000, 0x00010400, 0x01000004,
    0x00000400, 0x00000004, 0x01000404, 0x00010404,
    0x01010404, 0x00010004, 0x01010000, 0x01000404,
    0x01000004, 0x00000404, 0x00010404, 0x01010400,
    0x00000404, 0x01000400, 0x01000400, 0x00000000,
    0x00010004, 0x00010400, 0x00000000, 0x01010004,
)

TABLE2: tuple[int, ...] = (
    0x00000208, 0x08020200, 0x00000000, 0x08020008,
    0x08000200, 0x00000000, 0x00020208, 0x08000200,
    0x00020008, 0x08000008, 0x08000008, 0x00020000,
    0x08020208, 0x00020008, 0x08020000, 0x00000208,
    0x08000000, 0x00000008, 0x08020200, 0x00000200,
    0x00020200, 0x08020000, 0x08020008, 0x00020208,
    0x08000208, 0x00020200, 0x00020000, 0x08000208,
    0x00000008, 0x08020208, 0x00000200, 0x08000000,
    0x08020200, 0x08000000, 0x00020008, 0x00000208,
    0x00020000, 0x08020200, 0x08000200, 0x00000000,
    0x00000200, 0x00020008, 0x08020208, 0x08000200,
    0x08000008, 0x00000200, 0x00000000, 0x08020008,
    0x08000208, 0x00020000, 0x08000000, 0x08020208,
    0x00000008, 0x00020208, 0x00020200, 0x08000008,
    0x08020000, 0x08000208, 0x00000208, 0x08020000,
    0x00020208, 0x00000008, 0x08020008, 0x00020200,
)

TABLE3 = (
    0x00000100, 0x02080100, 0x02080000, 0x42000100, 0x00080000, 0x00000100,
    0x40000000, 0x02080000, 0x40080100, 0x00080000, 0x02000100, 0x40080100,
    0x42000100, 0x42080000, 0x00080100, 0x40000000, 0x02000000, 0x40080000,
    0x40080000, 0x00000000, 0x40000100, 0x42080100, 0x42080100, 0x02000100,
    0x42080000, 0x40000100, 0x00000000, 0x42000000, 0x02080100, 0x02000000,
    0x42000000, 0x00080100, 0x00080000, 0x42000100, 0x00000100, 0x02000000,
    0x40000000, 0x02080000, 0x42000100, 0x40080100, 0x02000100, 0x40000000,
    0x42080000, 0x02080100, 0x40080100, 0x00000100, 0x02000000, 0x42080000,
    0x42080100, 0x00080100, 0x42000000, 0x42080100, 0x02080000, 0x00000000,
    0x40080000, 0x42000000, 0x00080100, 0x02000100, 0x40000100, 0x00080000,
    0x00000000, 0x40080000, 0x02080100, 0x40000100,
)

TABLE4 = (
    0x00200000, 0x04200002, 0x04000802, 0x00000000, 0x00000800, 0x04000802,
    0x00200802, 0x04200800, 0x04200802, 0x00200000, 0x00000000, 0x04000002,
    0x00000002, 0x04000000, 0x04200002, 0x00000802, 0x04000800, 0x00200802,
    0x00200002, 0x04000800, 0x04000002, 0x04200000, 0x04200800, 0x00200002,
    0x04200000, 0x00000800, 0x00000802, 0x04200802, 0x00200800, 0x00000002,
    0x04000000, 0x00200800, 0x04000000, 0x00200800, 0x00200000, 0x04000802,
    0x04000802, 0x04200002, 0x04200002, 0x00000002, 0x00200002, 0x04000000,
    0x04000800, 0x00200000, 0x04200800, 0x00000802, 0x00200802, 0x04200800,
    0x00000802, 0x04000002, 0x04200802, 0x04200000, 0x00200800, 0x00000000,
    0x00000002, 0x04200802, 0x00000000, 0x00200802, 0x04200000, 0x00000800,
    0x04000002, 0x04000800, 0x00000800, 0x00200002,
)

TABLE5 = (
    0x80108020, 0x80008000, 0x00008000, 0x00108020, 0x00100000, 0x00000020,
    0x80100020, 0x80008020, 0x80000020, 0x80108020, 0x80108000, 0x80000000,
    0x80008000, 0x00100000, 0x00000020, 0x80100020, 0x00108000, 0x00100020,
    0x80008020, 0x00000000, 0x80000000, 0x00008000, 0x00108020, 0x80100000,
    0x00100020, 0x80000020, 0x00000000, 0x00108000, 0x00008020, 0x80108000,
    0x80100000, 0x00008020, 0x00000000, 0x00108020, 0x80100020, 0x00100000,
    0x80008020, 0x80100000, 0x80108000, 0x00008000, 0x80100000, 0x80008000,
    0x00000020, 0x80108020, 0x00108020, 0x00000020, 0x00008000, 0x80000000,
    0x00008020, 0x80108000, 0x00100000, 0x80000020, 0x00100020, 0x80008020,
    0x80000020, 0x00100020, 0x00108000, 0x00000000, 0x80008000, 0x00008020,
    0x80000000, 0x80100020, 0x80108020, 0x00108000,
)

TABLE6 = (
    0x00802001, 0x00002081, 0x00002081, 0x00000080, 0x00802080, 0x00800081,
    0x00800001, 0x00002001, 0x00000000, 0x00802000, 0x00802000, 0x00802081,
    0x00000081, 0x00000000, 0x00800080, 0x00800001, 0x00000001, 0x00002000,
    0x00800000, 0x00802001, 0x00000080, 0x00800000, 0x00002001, 0x00002080,
    0x00800081, 0x00000001, 0x00002080, 0x00800080, 0x00002000, 0x00802080,
    0x00802081, 0x00000081, 0x00800080, 0x00800001, 0x00802000, 0x00802081,
    0x00000081, 0x00000000, 0x00000000, 0x00802000, 0x00002080, 0x00800080,
    0x00800081, 0x00000001, 0x00802001, 0x00002081, 0x00002081, 0x00000080,
    0x00802081, 0x00000081, 0x00000001, 0x00002000, 0x00800001, 0x00002001,
    0x00802080, 0x00800081, 0x00002001, 0x00002080, 0x00800000, 0x00802001,
    0x00000080, 0x00800000, 0x00002000, 0x00802080,
)

TABLE7 = (
    0x20000010, 0x20400000, 0x00004000, 0x20404010, 0x20400000, 0x00000010,
    0x20404010, 0x00400000, 0x20004000, 0x00404010, 0x00400000, 0x20000010,
    0x00400010, 0x20004000, 0x20000000, 0x00004010, 0x00000000, 0x00400010,
    0x20004010, 0x00004000, 0x00404000, 0x20004010, 0x00000010, 0x20400010,
    0x20400010, 0x00000000, 0x00404010, 0x20404000, 0x00004010, 0x00404000,
    0x20404000, 0x20000000, 0x20004000, 0x00000010, 0x20400010, 0x00404000,
    0x20404010, 0x00400000, 0x00004010, 0x20000010, 0x00400000, 0x20004000,
    0x20000000, 0x00004010, 0x20000010, 0x20404010, 0x00404000, 0x20400000,
    0x00404010, 0x20404000, 0x00000000, 0x20400010, 0x00000010, 0x00004000,
    0x20400000, 0x00404010, 0x00004000, 0x00400010, 0x20004010, 0x00000000,
    0x20404000, 0x20000000, 0x00400010, 0x20004010,
)

TABLE8 = (
    0x10001040, 0x00001000, 0x00040000, 0x10041040, 0x10000000, 0x10001040,
    0x00000040, 0x10000000, 0x00040040, 0x10040000, 0x10041040, 0x00041000,
    0x10041000, 0x00041040, 0x00001000, 0x00000040, 0x10040000, 0x10000040,
    0x10001000, 0x00001040, 0x00041000, 0x00040040, 0x10040040, 0x10041000,
    0x00001040, 0x00000000, 0x00000000, 0x10040040, 0x10000040, 0x10001000,
    0x00041040, 0x00040000, 0x00041040, 0x00040000, 0x10041000, 0x00001000,
    0x00000040, 0x10040040, 0x00001000, 0x00041040, 0x10001000, 0x00000040,
    0x10000040, 0x10040000, 0x10040040, 0x10000000, 0x00040000, 0x10001040,
    0x00000000, 0x10041040, 0x00040040, 0x10000040, 0x10040000, 0x10001000,
    0x10001040, 0x00000000, 0x10041040, 0x00041000, 0x00041000, 0x00001040,
    0x00001040, 0x00040040, 0x10000000, 0x10041000,
)

# 上游注释：key 由字符串 "liuan814" 变换而来，固定 32 字。
G_KEY = (
    0x3C3A2A09, 0x0A26082C, 0x3C381010, 0x0B263438,
    0x38390224, 0x0B26130C, 0x38192802, 0x0F360534,
    0x391D102A, 0x0D321027, 0x390D2522, 0x2D332019,
    0x2B0D000D, 0x3D133115, 0x0B0F0406, 0x351B3A20,
    0x0B0F0509, 0x3519060F, 0x07270D03, 0x35192900,
    0x07272015, 0x36190A23, 0x07360B38, 0x360D2A00,
    0x16361E15, 0x320D0412, 0x16320300, 0x1A2D1C0A,
    0x34323111, 0x1A2E0700, 0x343A1620, 0x0A2E1911,
)

TABLES_A = (TABLE1, TABLE2, TABLE3, TABLE4)
TABLES_B = (TABLE5, TABLE6, TABLE7, TABLE8)


def _build_rev_base64() -> list[int]:
    table = [-1] * 128
    for i in range(ord("A"), ord("Z") + 1):
        table[i] = i - ord("A")
    for i in range(ord("a"), ord("z") + 1):
        table[i] = i - ord("a") + 26
    for i in range(ord("0"), ord("9") + 1):
        table[i] = i - ord("0") + 52
    table[ord("+")] = 62
    table[ord("/")] = 63
    table[ord("=")] = -2
    return table


REV_BASE64 = _build_rev_base64()


def _f_mix(t: int, tables: Sequence[Sequence[int]]) -> int:
    """S 盒混合：t 的四个字节分别查四张表后异或。"""
    t = u32(t)
    return u32(
        tables[0][(t >> 24) & 0x3F]
        ^ tables[1][(t >> 16) & 0x3F]
        ^ tables[2][(t >> 8) & 0x3F]
        ^ tables[3][t & 0x3F]
    )


def _record(trace: list | None, label: str, c0: int, c1: int) -> None:
    if trace is not None:
        trace.append((label, u32(c0), u32(c1)))


def decode_phase2(code: Sequence[int], trace: list | None = None) -> tuple[int, int]:
    """
    对应 C 版 DecodePhase2：12 步逐层位逆变换 + 32 轮 Feistel。
    code 为两个 32 位密文分组，返回解密后的两个 32 位明文分组。
    """
    c0, c1 = u32(code[0]), u32(code[1])

    # decode step 1  (encode step12)
    c0 = u32(c0 ^ u32((c1 & 0x0F0F0F0F) << 4))
    c1 = u32(c1 ^ u32((c0 & 0xF0F0F0F0) >> 4))
    c0 = u32(c0 ^ u32((c1 & 0x0F0F0F0F) << 4))
    _record(trace, "vs111/vs112", c0, c1)

    # decode step 2  (encode step11)
    c0 = u32(c0 ^ u32((c1 & 0xFFFF) << 16))
    c1 = u32(c1 ^ u32((c0 & 0xFFFF0000) >> 16))
    c0 = u32(c0 ^ u32((c1 & 0xFFFF) << 16))
    _record(trace, "vs102/vs101", c0, c1)

    # decode step 3  (encode step10)
    c1 = u32(c1 ^ u32((c0 & 0x33333333) << 2))
    c0 = u32(c0 ^ u32((c1 & 0xCCCCCCCC) >> 2))
    c1 = u32(c1 ^ u32((c0 & 0x33333333) << 2))
    _record(trace, "vs92/vs91", c0, c1)

    # decode step 4  (encode step9) + rol(code[1], 1)
    c1 = u32(c1 ^ u32((c0 & 0x00FF00FF) << 8))
    c0 = u32(c0 ^ u32((c1 & 0xFF00FF00) >> 8))
    c1 = u32(c1 ^ u32((c0 & 0x00FF00FF) << 8))
    c1 = rol32(c1, 1)
    _record(trace, "vs82/vs81", c0, c1)

    # decode step 5  (encode step8) + rol(code[0], 1)
    c1 = u32(c1 ^ u32(c0 & 0xAAAAAAAA))
    c0 = u32(c0 ^ u32(c1 & 0xAAAAAAAA))
    c1 = u32(c1 ^ u32(c0 & 0xAAAAAAAA))
    c0 = rol32(c0, 1)
    _record(trace, "vs72/vs71", c0, c1)

    # decode step 6  (encode step7): 32-word Feistel, i = 31 -> 0
    vs61, vs62 = c1, c0
    i = 31
    while i >= 0:
        t1 = u32(G_KEY[i])
        i -= 1
        t1 = u32(t1 ^ vs61)
        vs62 = u32(vs62 ^ _f_mix(t1, TABLES_B))

        t1 = ror32(vs61, 4)
        t1 = u32(t1 ^ G_KEY[i])
        i -= 1
        vs62 = u32(vs62 ^ _f_mix(t1, TABLES_A))

        t1 = u32(G_KEY[i])
        i -= 1
        t1 = u32(t1 ^ vs62)
        vs61 = u32(vs61 ^ _f_mix(t1, TABLES_B))

        t1 = ror32(vs62, 4)
        t1 = u32(t1 ^ G_KEY[i])
        i -= 1
        vs61 = u32(vs61 ^ _f_mix(t1, TABLES_A))

    c0, c1 = vs62, vs61
    _record(trace, "vs62/vs61", c0, c1)

    # decode step 7  (encode step6)
    c1 = ror32(c1, 1)
    c1 = u32(c1 ^ u32(c0 & 0xAAAAAAAA))
    c0 = u32(c0 ^ u32(c1 & 0xAAAAAAAA))
    c1 = u32(c1 ^ u32(c0 & 0xAAAAAAAA))
    c0 = ror32(c0, 1)
    _record(trace, "vs51/vs52", c0, c1)

    # decode step 8  (encode step5)
    c0 = u32(c0 ^ u32((c1 & 0x00FF00FF) << 8))
    c1 = u32(c1 ^ u32((c0 & 0xFF00FF00) >> 8))
    c0 = u32(c0 ^ u32((c1 & 0x00FF00FF) << 8))
    _record(trace, "vs41/vs42", c0, c1)

    # decode step 9  (encode step4)
    c0 = u32(c0 ^ u32((c1 & 0x33333333) << 2))
    c1 = u32(c1 ^ u32((c0 & 0xCCCCCCCC) >> 2))
    c0 = u32(c0 ^ u32((c1 & 0x33333333) << 2))
    _record(trace, "vs31/vs32", c0, c1)

    # decode step 10 (encode step3)
    c0 = u32(c0 ^ u32((c1 & 0xFFFF0000) >> 16))
    c1 = u32(c1 ^ u32((c0 & 0xFFFF) << 16))
    c0 = u32(c0 ^ u32((c1 & 0xFFFF0000) >> 16))
    _record(trace, "vs1/vs2", c0, c1)

    # decode step 11 (encode step2/1)
    c0 = u32(c0 ^ u32((c1 & 0xF0F0F0F0) >> 4))
    c1 = u32(c1 ^ u32((c0 & 0x0F0F0F0F) << 4))
    c0 = u32(c0 ^ u32((c1 & 0xF0F0F0F0) >> 4))
    c0 ^= c1
    c1 ^= c0
    c0 ^= c1  # C 版为三元异或交换，等价于 tuple swap
    _record(trace, "a/b", c0, c1)

    return u32(c0), u32(c1)


def decode_block(block: bytes) -> bytes:
    """
    对应 C 版 DecodePhase1：对单个 8 字节密文块做两次字节逆序 + DecodePhase2。
    返回 8 字节明文块（可能含填充字节）。
    """
    if len(block) != 8:
        raise ValueError("密文块必须正好 8 字节")
    # C 中 (int*)&pEncrypt[i] 在 x86 小端下按小端读，随后逐字节逆序 == 大端读
    c0 = int.from_bytes(block[0:4], "big")
    c1 = int.from_bytes(block[4:8], "big")
    d0, d1 = decode_phase2((c0, c1))
    return d0.to_bytes(4, "big") + d1.to_bytes(4, "big")


def _base64_decode_like_c(hash_text: str) -> bytes:
    """按 C 版 DecodeINodeP 的自定义反表逐 4 字符解码（含 '=' 尾部处理）。"""
    if not hash_text or len(hash_text) % 4 != 0:
        raise ValueError("hash 长度必须为 4 的倍数且非空")
    raw = []
    n = len(hash_text)
    i = 0
    while i < n - 4:
        b = []
        for k in range(4):
            ch = hash_text[i + k]
            if ord(ch) >= len(REV_BASE64) or REV_BASE64[ord(ch)] < 0:
                raise ValueError("hash 含非法 base64 字符: %r" % ch)
            b.append(REV_BASE64[ord(ch)])
        raw.append(((b[0] << 2) | ((b[1] >> 4) & 3)) & 0xFF)
        raw.append(((b[1] << 4) | ((b[2] >> 2) & 0xF)) & 0xFF)
        raw.append(((b[2] << 6) | (b[3] & 0x3F)) & 0xFF)
        i += 4
    # 尾部 4 字符（C 版对 '=' 采用位置判断而非数值判断）
    b = []
    for k in range(4):
        ch = hash_text[i + k]
        idx = ord(ch)
        b.append(REV_BASE64[idx] if idx < len(REV_BASE64) else -1)
    raw.append(((b[0] << 2) | ((b[1] >> 4) & 3)) & 0xFF)
    if hash_text[i + 2] != "=":
        raw.append(((b[1] << 4) | ((b[2] >> 2) & 0xF)) & 0xFF)
        if hash_text[i + 3] != "=":
            raw.append(((b[2] << 6) | (b[3] & 0x3F)) & 0xFF)
    out = bytes(raw)
    if len(out) % 8 != 0:
        raise ValueError("解码后密文长度不是 8 的倍数")
    return out


def strip_pkcs7(plain: bytes) -> bytes:
    """
    去除 PKCS#7 填充（块大小 8）。

    注意：上游 decode.c 写作 `if (pEncrypt[j - 1] < 8)`，严格小于会漏掉
    pad == 8 的整块填充（明文恰好 8 字节时）。本机 iNode 7.3 实测即触发
    该边界，因此此处修正为 1 <= pad <= 8。pad == 0 按上游行为视为无填充。
    """
    if not plain:
        raise ValueError("空明文")
    pad = plain[-1]
    if 1 <= pad <= 8:
        if len(plain) < pad:
            raise ValueError("填充布局校验失败")
        if any(b != pad for b in plain[-pad:]):
            raise ValueError("填充布局校验失败")
        return plain[:-pad]
    if pad > 8:
        raise ValueError("填充字节越界（>8），可能算法或版本不匹配")
    return plain


def decode_inode_password(hash_text: str) -> str:
    """
    解密单个 24 位（或 4 倍数长度）hash，返回明文口令字符串。
    失败时抛出 ValueError / UnicodeDecodeError，由调用方给出明确原因。
    """
    encrypted = _base64_decode_like_c(hash_text.strip())
    plain = bytearray()
    for i in range(0, len(encrypted), 8):
        plain.extend(decode_block(encrypted[i:i + 8]))
    plain = strip_pkcs7(bytes(plain))

    try:
        return plain.decode("gbk")
    except UnicodeDecodeError:
        return plain.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# 自测：来自上游源码注释的真实中间值链，可逐层验证移植正确性
# ---------------------------------------------------------------------------
EXPECTED_TRACE = (
    ("vs111/vs112", 0xE161DEDB, 0x3E25C990),
    ("vs102/vs101", 0xC990DEDB, 0x3E25E161),
    ("vs92/vs91",   0xCB81FCD8, 0x3661696D),
    ("vs82/vs81",   0xCB36FC69, 0x02C3B0DB),
    ("vs72/vs71",   0x872DE996, 0x8A63B879),
    ("vs62/vs61",   0x007E01CC, 0x007E702A),
    ("vs51/vs52",   0x003F14A2, 0x003F109D),
    ("vs41/vs42",   0x3F3F9DA2, 0x00001014),
    ("vs31/vs32",   0x33335162, 0x03032324),
    ("vs1/vs2",     0x33330303, 0x51622324),
    ("a/b",         0x31323334, 0x35360202),
)

# 上游注释中 "123456" 对应的密文块（8 字节）与其 base64 hash
SELFTEST_CIPHER_BYTES = bytes.fromhex("E1519E0B3E26CD9D")
SELFTEST_PLAIN_BLOCK = b"123456\x02\x02"


def _raises(fn) -> bool:
    try:
        fn()
        return False
    except (ValueError, UnicodeDecodeError):
        return True


def selftest(verbose: bool = True) -> bool:
    """执行内置测试向量，返回是否全部通过。"""
    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, ok, detail))

    check("table1..8 各 64 项",
          all(len(t) == 64 for t in (TABLE1, TABLE2, TABLE3, TABLE4,
                                     TABLE5, TABLE6, TABLE7, TABLE8)))
    check("g_key 32 项", len(G_KEY) == 32)
    check("填充 0x02 常规去除",
          strip_pkcs7(b"123456\x02\x02") == b"123456")
    check("填充 0x08 整块去除（7.3 实测边界）",
          strip_pkcs7(b"12345678" + b"\x08" * 8) == b"12345678")
    check("填充不一致应拒绝", _raises(lambda: strip_pkcs7(b"123456\x02\x03")))
    check("填充越界应拒绝", _raises(lambda: strip_pkcs7(b"12345678\x09")))

    trace: list = []
    got = decode_phase2((0xE1519E0B, 0x3E26CD9D), trace)
    check("DecodePhase2 终值", got == (0x31323334, 0x35360202),
          "got=%08X/%08X" % got)
    for (label, ec0, ec1), (glabel, gc0, gc1) in zip(
            EXPECTED_TRACE, trace, strict=False):
        check("中间向量 %s" % label,
              (label, gc0, gc1) == (glabel, ec0, ec1),
              "got=%s/%08X/%08X" % (glabel, gc0, gc1))
    check("中间向量条数", len(trace) == len(EXPECTED_TRACE),
          "got=%d" % len(trace))

    block = decode_block(SELFTEST_CIPHER_BYTES)
    check("DecodePhase1 输出块", block == SELFTEST_PLAIN_BLOCK,
          "got=%r" % block)

    h = base64.b64encode(SELFTEST_CIPHER_BYTES).decode("ascii")
    try:
        pwd = decode_inode_password(h)
        check("端到端 hash -> 明文", pwd == "123456", "got=%r" % pwd)
    except Exception as exc:  # noqa: BLE001
        check("端到端 hash -> 明文", False, repr(exc))

    for bad in ("", "ABC", "AAAA!!!!!", "12345"):
        try:
            decode_inode_password(bad)
            check("非法输入应失败 %r" % bad, False, "未抛异常")
        except (ValueError, UnicodeDecodeError):
            check("非法输入应失败 %r" % bad, True)
        except Exception as exc:  # noqa: BLE001
            check("非法输入应失败 %r" % bad, False, repr(exc))

    if verbose:
        for name, ok, detail in results:
            print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                                  ("  -> " + detail) if detail else ""))
        passed = sum(1 for _, ok, _ in results if ok)
        print("\n自测结果: %d/%d 通过" % (passed, len(results)))

    return all(ok for _, ok, _ in results)


if __name__ == "__main__":
    import sys
    sys.exit(0 if selftest() else 1)

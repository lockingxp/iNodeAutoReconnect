# 本机 iNode 已保存口令提取工具

**边界（首屏声明）**：仅限本人本机、自己保存的凭据；用于找回个人遗忘口令。不得扫描他人机器、不做网络传播、不批量收集、不上传任何数据。不做 Keylogger、不做内存抓取、不绕过系统账户保护——只解析 iNode 自己写在配置文件里的加密串。如账号为单位分配，使用者须自行遵守单位网络与账号管理规定。

纯 Python 标准库实现，无第三方依赖、不调用任何外部 exe/dll。算法来源与移植证据见 `算法说明.md`。

---

## 安装

无需安装，Python 3.8+ 即可。

```bat
python extract.py --selftest
```

## 用法

```bat
:: 1. 列出本机扫描到的连接（hash 默认打码）
python extract.py --list

:: 2. 列出时显示 hash 原文（排查用）
python extract.py --list --show-hash

:: 3. 解密指定连接（名称可模糊匹配，也可匹配账号名）
python extract.py --decrypt <连接名>

:: 4. 解密全部
python extract.py --all

:: 5. 导出到文件（默认不落盘；导出时 0600 权限且拒绝覆盖）
python extract.py --all --out result.txt

:: 6. 显式指定安装目录或配置文件（自测/排查）
python extract.py --list --dir "C:\Program Files (x86)\iNode\iNode Client"
python extract.py --decrypt 连接1 --file "D:\cfg\1cfg.xml"
```

输出明文时终端会提示："仅本机显示，勿截图/转发。"

## 定位规则

1. 注册表 `HKLM\SOFTWARE\H3C\EAD1XINSTALLPATH`（兼容 `WOW6432Node`）。
2. 回退常见安装目录，含 7.3 实测路径 `C:\Program Files (x86)\iNode\iNode Client`。
3. 扫描 `Data\8021`、`Data\5020`、`Data\7000` 下的 `*cfg.dat` 与 `*.xml`。
4. XML（7.3 实测）：`Data\5020\1cfg.xml` 的 `<userPwd>` 标签，24 位 base64。
5. 旧版 `*cfg.dat`：用户名偏移 `0x7B`，hash 偏移 `0x229`（7.3 上无效，仅作旧版兜底）。

全程只读，不修改、不删除 iNode 任何文件。

## 失败原因

| 现象 | 含义 / 处置 |
|---|---|
| 未扫到连接 | 路径不对，或未勾选"保存密码"；用 `--dir`/`--file` 指定 |
| hash 长度非 24 | 版本可能不同，算法可能已变；记录版本与长度回报 |
| 算法不匹配 | 明确报错，不做试错，不暴力破解 |
| 解密结果乱码 | 编码不匹配，大概率版本变化，勿强猜 |

## 验收

`python extract.py --selftest` 必须全绿（25/25 + config_scan 样本）。真机人工核对一次是唯一可靠验收。

**7.3 实测**：本机已验证扫描命中（`Data\5020\1cfg.xml` → `<userPwd>`）且算法可解（8 位纯可打印口令）。运行 `python extract.py --decrypt <连接名>` 人工核对即可完成验收。

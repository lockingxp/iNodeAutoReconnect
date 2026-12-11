# ParaseH3C 上游源码审计留档

审计日期：2026-12-11

## 1. 来源

- 仓库：`https://github.com/cityofEmbera/h3c-inode-password`
- README 自述：由 Google Code 项目 `h3c-inode-password` 自动导出；原作者不可考，前端由 CCAV 修改。
- 仓库状态：未归档，4 star，最后推送 2015-08-23。

## 2. 文件树与校验

| 路径 | 大小（字节） | 获取方式 | SHA / 备注 |
|---|---|---|---|
| `ParaseH3C.sln` | 715 | 仓库 API 列目录 | 未读取内容 |
| `ParaseH3C/ParaseH3C.vcproj` | 2757 | 仓库 API 列目录 | 未读取内容 |
| `ParaseH3C/decode.h` | 358 | 仓库 API 全文 | SHA `0fbcad8f971746eb8cd03b59c6ed918a66446b2c` |
| `ParaseH3C/decode.c` | 22441 | raw 内容全文 | SHA `b03ad862d933fe25503d2885d3269507d6b8e4f0` |
| `ParaseH3C/file.c` | 5891 | raw 内容全文 | SHA `98edddf76fb348aba2a7a49fa427ed7fc1db056f` |
| `ParaseH3C/main.c` | 3609 | raw 内容全文 | SHA `5c8c6b7135e50cf9e048490cc79d44b4464f34a7` |
| `README.md` | 690 | 仓库 API 全文 | SHA `30f66243299ce9a5ab4010274910e1c29fd3fd09` |

说明：仓库 API 对 `decode.c` / `file.c` / `main.c` 返回 "blob is not a valid internal symbolic link target"，故改用 raw 内容路径读取全文；`decode.h` 与 `README.md` 经 API 成功获取。四个 C 文件均已逐段读取并交叉比对，无依赖未获取片段。

## 3. 各文件职责

- `decode.h`：声明 `DecodeINodeP(char*, size_t, char*, size_t*)`、`ParaseH3CDataFile()`，定义长度常量 `USER_ACCOUNT_LENGTH=9`、`USER_PASSWORD_LENGTH=65`。
- `decode.c`：八张 64 项表 `table1..table8`、32 字密钥 `g_key`、Base64 反表、`InitRevBase64Table()`、`DecodeINodeP()`、`DecodePhase1()`、`DecodePhase2()`。
- `file.c`：注册表定位 `HKLM\SOFTWARE\H3C\EAD1XINSTALLPATH`；`\Data\8021\?*.*` 枚举；固定偏移 0x7B（用户名）、0x229（hash）读取。
- `main.c`：打印网卡信息；手工输入 hash 解密交互；确认上述偏移与示例 hash `6YwmTXWrzTw=`。

## 4. 安全审计结论

1. 源码只做：读注册表、读本地配置文件、内存解密、打印结果。**无网络发送代码、无写文件代码、无进程注入代码**。
2. `decode.c` 注释提及 `X1Face.dll + 0CEA7` / `+0CE09` 可 patch 记录口令，但**相关代码并未实现**（注释性探讨），移植时未采纳。
3. 注释亦提及 `h3c_utility.dll` 有导出解密函数，但移植选择自行实现算法，未调用任何 DLL。
4. 因此满足任务书红线："只用开源源码自行移植，禁止下载第三方密码查看器绿色版/破解版 exe"。

## 5. 移植对应表

| C 函数 / 数据 | Python 位置 |
|---|---|
| `InitRevBase64Table` / `g_rev_base64` | `decrypt.py::_build_rev_base64` / `REV_BASE64` |
| `DecodeINodeP` | `decrypt.py::decode_inode_password` + `_base64_decode_like_c` |
| `DecodePhase1` | `decrypt.py::decode_block` |
| `DecodePhase2` | `decrypt.py::decode_phase2` |
| `table1..table8` | `decrypt.py::TABLE1..TABLE8` |
| `g_key` | `decrypt.py::G_KEY` |
| `file.c::FindH3CDataFilePath` | `config_scan.py::find_install_dirs` |
| `file.c::ParaseH3CDataFile` | `config_scan.py::scan_connections` / `iter_config_files` |
| `file.c::ParaseH3CFileInfoByPath` | `config_scan.py::_parse_dat` |

## 6. 版本限制提醒

源码存在 ≠ 对当前 iNode 版本有效。上游与 CSDN 实操帖均提到解密器可能不支持 7.3 以上版本，但未经本机验证。移植版对失败给出明确原因，不做任何猜测性"破解"。

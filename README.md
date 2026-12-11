# iNodeSuite —— 本机口令找回 + 掉线自动重连（双合一工具包）

编制：2026-12-11　|　平台：Windows 10　|　需求方：用户本人（单工位）

---

## 0. 用途边界（先读这段）

**本工具包仅用于用户本人本机、自己保存的凭据与自己的网络会话。**

- ✅ 允许：找回自己忘记的 iNode 上网口令；在自己工位上自动重连自己的网络。
- ❌ 禁止：扫描他人机器、网络传播、批量收集、上传任何数据到任何服务器。
- ❌ 禁止：Keylogger、抓取其他进程内存凭据、绕过系统账户保护。
- ❌ 禁止：把本工具或导出的明文文件交给他人；导出文件必须核对后删除。
- 若账号为单位分配，使用者须自行确认并遵守单位网络与账号管理规定。
- 自动重连可能违反单位网络管理规定；账号锁定与合规风险由使用方评估。
- AI 输出不作为执法直接依据。

工具**不联网**（除自动重连模块的 HTTP 探活访问公开 URL）、不上传、不采集非本人账号信息。

---

## 1. 两个模块

| 模块 | 目录 | 作用 | 第三方依赖 |
|---|---|---|---|
| 本机口令提取 | `password_extract/` | 只读扫描本机 iNode 配置，解析自己保存的 802.1X 口令 | 无（纯标准库） |
| 掉线自动重连 | `auto_reconnect/` | 托盘常驻，区分真掉线与断流两条路径；coord 模式零依赖原生 SendInput | 托盘需 pystray/Pillow；uia 需 pywinauto；image 需 pyautogui/opencv |

设计上两者**完全分离**：口令提取是一次性命令行工具，不常驻；自动重连不接触任何账号密码，只读进程/窗口/日志并做网络探测。

---

## 2. 快速开始

### 口令提取

```bat
cd password_extract
python extract.py --selftest
python extract.py --list
python extract.py --decrypt <连接名>
```

### 自动重连

```bat
cd auto_reconnect
python main.py --selftest
python gui_probe.py --list --title iNode
python gui_probe.py --inspect --title iNode
python test_live.py --locate      :: 只读核对窗口与按钮坐标
python test_live.py --flow stale  :: 真实动作测试（先 dry-run）
python main.py
```

**权限前提**：iNode 主进程为 High 完整性级别，普通终端为 Medium，UIPI 会拦截鼠标事件注入；`test_live.py --apply` 会自动请求管理员权限，托盘常驻也须以管理员身份运行。

依赖安装（仅在需要托盘/uia/image 功能时，coord 模式无需安装）：

```bat
pip install -r ../requirements.txt
```

---

## 3. 交付内容

```
iNodeSuite/
├── README.md                    本文件（边界声明）
├── requirements.txt             可选依赖清单
├── password_extract/
│   ├── decrypt.py               算法移植 + 自测向量（21/21 通过）
│   ├── config_scan.py           注册表定位 + XML/dat 解析（只读）
│   ├── extract.py               命令行主入口
│   └── 算法说明.md              源码审计与移植记录
├── auto_reconnect/
│   ├── main.py                  托盘主程序 + 主循环
│   ├── monitor.py               ping + HTTP 双探活与防抖
│   ├── reconnect.py             两轮点击状态机 + 指数退避
│   ├── gui_probe.py             --inspect 控件树探测（只读）
│   ├── config.ini               外置配置（因机而异）
│   ├── install_autostart.py     开机自启安装/卸载（默认 dry-run）
│   └── README.md                该模块说明
└── reference/paraseh3c/         上游源码审计留档
```

---

## 4. 交付前验证（已执行）

- `python -m py_compile *.py`：全绿。
- `python decrypt.py`：25/25 自测通过（含源码注释的 11 条中间向量、端到端、4 条填充边界）。
- `python config_scan.py --selftest`：通过。
- `python monitor.py --selftest`：通过。
- `python reconnect.py --selftest`：13/13 通过（双路径 + 按需重试）。
- `python main.py --selftest`：13/13 通过。
- 各入口 `--help` 退出码 0。

---

## 5. 版本实测结论（2026-12-11）

本机 iNode 版本 **7.3**，已做只读结构核对与盲验证：

- 实际安装目录：`C:\Program Files (x86)\iNode\iNode Client`（较早期路径多一层 `iNode`）。
- 实际配置文件：`Data\5020\1cfg.xml`；口令位于 `<userPwd>` 标签，24 位 base64。
- **源码假设的固定偏移 `0x7B` / `0x229` 在 7.3 的 XML 上无效**；扫描器已改为 XML 语义解析为主、固定偏移为旧版兜底。
- 上游 `decode.c` 的填充判断 `pEncrypt[j-1] < 8` 存在边界缺陷，漏掉 `pad == 8` 整块填充（明文恰好 8 字节时）。7.3 实测命中该边界，移植版已修正为 `1 <= pad <= 8`，自测从 21 项扩至 25 项。
- 盲验证（不回显明文）：本机 hash 成功解出 8 位纯可打印 ASCII 口令，结构合理。**7.3 仍使用同一 hash 算法**，推翻了"7.3 以上不支持"的传闻在本机的适用性。

## 6. 自动重连双路径（2026-12-11 新增）

按用户实测补充"断流"场景——界面显示已连接但网络不通：

- **真掉线**（界面未连接）：点"连接"两次（沿用原实测）。
- **断流**（界面已连接）：点"断开"→点"连接"，通常一轮恢复；不通则按需重试，最多 `stale_max_rounds`（默认 2）轮。
- 界面状态用 UIA 枚举 Button 文字判定；Qt5 常不暴露 UIA，读不到时按 `unknown_as`（默认 `offline`）兜底。
- 窗口从托盘恢复：实测 `WM_SYSCOMMAND/SC_RESTORE` 有效（`SW_SHOW/SW_RESTORE` 单独使用无效），并修正了主窗口误选工具提示小窗的问题。全程不结束、不重启 iNode 进程。

## 7. 未决事项（需现场确认）

1. **口令真机核对**：用户已反馈本机 `--decrypt` 显示口令正确，此项已验收。
2. 按钮坐标已按 2026-12-11 现场截图校准：`coord_x/y=(166,295)`、`disconnect_coord_x/y=(242,295)`（窗口矩形 328×422，按钮中心像素读数）。若 iNode 版本/分辨率变化，用 `test_live.py --locate` 复核后回填。
3. 若实机多为断流且 coord 模式下状态判定失效，设 `reconnect.unknown_as = stale` 让兜底走断流路径。
4. 账号是否单位分配，使用者须自行确认合规。
5. 7.3 以上版本（如 7.4+）是否变更算法，本机无法验证。

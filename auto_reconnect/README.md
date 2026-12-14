# iNode 掉线自动重连托盘工具

**边界声明**：仅限本人单工位使用；自动重连可能违反单位网络管理规定，合规与账号锁定风险由使用方评估。本工具不采集账号密码、不上传日志、不结束或重启 iNode 进程、不碰协议、不调私有 API。AI 输出不作为执法直接依据。

依据用户实测：不杀进程，直接在 iNode 主界面操作按钮。分两条恢复路径：

- **真掉线**（界面未连接）：点"连接"两次（第一次几乎必被踢，第二次才稳定）。
- **断流**（界面显示"已连接"但网络不通）：先点"断开"再点"连接"，通常一轮即恢复；仍不通则按需重试，最多 `stale_max_rounds` 轮。

全程 GUI 按钮点击式，不采用进程守护式，也不结束/重启 iNode 进程。

---

## 1. 依赖

```bat
pip install -r ../requirements.txt
```

- 托盘必需：`pystray`、`Pillow`
- UIA 点击（`gui.mode=uia`）：`pywinauto`
- 坐标点击（`gui.mode=coord`，**当前默认**）：**零第三方依赖**，`win_input.py` 直接调 Win32 `SendInput`
- 图像点击（`gui.mode=image`）：`pyautogui` + `opencv-python`
- 辅助只读判据：`psutil`（可选，缺失不影响主流程）

缺失托盘依赖时会自动退回 `--no-tray` 命令行模式，仅记日志不点击。

**权限前提（实测）**：本机 iNode 主进程 `iNode Client.exe` 为 **High** 完整性级别，普通终端进程为 **Medium**。UIPI 会阻止 Medium 进程向 High 窗口注入鼠标事件，因此必须以管理员身份运行。**生产 `main.py` 启动时会自动请求 UAC 提权并以管理员重启**（`elevation.py`，`--elevated` 标记防循环，可用 `--no-elevate` 关闭）；`test_live.py --apply` 同样自动提权。UAC 弹窗请点"是"。安装 `pyautogui` 不能绕过此限制。

## 2. 现场探测（必须先做）

iNode 是 Qt5 程序，控件是否暴露 UIA 因版本而异。先只读探测：

```bat
python gui_probe.py --list --title iNode
python gui_probe.py --inspect --title iNode --depth 5
python gui_probe.py --state --title iNode   :: 只读判定当前连接状态（UIA）
```

在输出中找标题为"连接"、`control_type=Button` 的控件，记下 `Name`、`AutomationId` 与矩形坐标：

- 有 UIA 名称 → `config.ini` 设 `gui.mode=uia`，填 `button_title`（必要时 `button_automation_id`）。
- 无 UIA 控件 → 设 `gui.mode=coord`，按窗口左上角偏移填 `coord_x/coord_y`。
- 窗口位置变化频繁 → 设 `gui.mode=image`，提供 `button_image` 截图路径。

**坐标核对（推荐先做）**：`test_live.py --locate` 只读打印主窗口句柄、类、矩形、当前/iNode 进程完整性级别，以及连接/断开按钮的**屏幕绝对坐标**。

**2026-12-11 现场截图校准值**（截图与窗口矩形同为 328×422，1:1 对应）：

| 按钮 | 像素边界（相对窗口左上角） | 中心偏移 | config.ini |
|---|---|---|---|
| 连接 | x=134–199, y=287–304 | (166, 295) | `coord_x=166`, `coord_y=295` |
| 断开 | x=210–275, y=287–304 | (242, 295) | `disconnect_coord_x=242`, `disconnect_coord_y=295` |

窗口位置变化不影响点击：`coord` 模式每次点击前重新读取主窗口矩形，再加上上述偏移。若 iNode 版本/分辨率不同，用 `--locate` 复核后回填。

**权限一致性**：脚本进程完整性级别须 ≥ iNode 窗口，否则 UIPI 会拦截点击（本机实测 Medium→High 被拦截）。`--apply` 时脚本自动请求 UAC 提权；锁屏/RDP 断开会话下 GUI 注入失效，此时只记日志、不强行点击。

## 3. 配置要点（`config.ini`）

| 段 | 键 | 说明 |
|---|---|---|
| probe | use_target_pools | 是否启用实测目标池（默认 true，推荐）；每次从两个池各随机取一个目标 |
| probe | target_pools | 目标池文件（默认 `target_pools.json`，内置 50 个可 ping IP + 50 个可 GET 网址） |
| probe | gateway / urls | **仅当 use_target_pools=false 生效**。本机网关 10.151.170.1 不回 ICMP，勿填；留空则跳过 ping |
| probe | threshold | 连续失败 N 次才判掉线（防抖，默认 2） |
| probe | interval | 常规探测间隔（默认 300 秒 = 5 分钟，在线巡检） |
| probe | retry_interval | 失败后快速重试间隔（默认 15 秒，尽快确认掉线） |
| autostart | auto_elevate | 启动时自动 UAC 提权（默认 true，需管理员权限点击） |
| autostart | auto_install | 启动时自动部署开机自启（默认 true，设 false 可关闭） |
| recovery | enabled | 新恢复路径开关（默认 true；false 回退旧 GUI 点击引擎） |
| recovery | nic_flip_enabled | 网卡翻转制造 link-down 清 Portal 会话（默认 true） |
| recovery | dry_run | **默认 false（真实执行）**；设 true 或启动带 `--dry-run` 才只记日志不执行 |
| recovery | countdown_seconds | 重启前应用内倒计时（默认 180 秒，托盘菜单可取消） |
| recovery | idle_gate_minutes | 空闲门控：键鼠空闲满 N 分钟才允许倒计时（默认 10） |
| recovery | max_reboots_per_day | 每日整机重启上限（默认 2） |
| recovery | post_flip_wait_seconds | 翻转后等待 iNode 自动重连的窗口秒数（默认 30，窗口内多次探活，通了就不进重启层） |
| recovery | post_flip_probe_interval | 等待窗口内的探活间隔秒数（默认 5） |
| recovery | nic_down_seconds | 网卡禁用保持秒数（默认 2，给链路 down 与会话老化留时间） |
| recovery | startup_grace_seconds | 启动宽限期秒数（默认 120，宽限内只探测不触发恢复，防开机误判） |
| portal | enabled | Portal 网页认证层开关（默认 true；只在确认掉线后触发，网络通时绝不动） |
| portal | login_url | 固定登录页 URL（默认本机 iMC Portal 地址） |
| portal | credential_source | 凭据来源（inode_config = 从 iNode 配置只读提取，无明文落盘） |
| reconnect | wait_after_click | 每次点击后等待秒数（默认 20，可调 15-30） |
| reconnect | backoff_base/max | 退避基数与上限；**单位是一轮完整恢复序列** |
| reconnect | max_fail | 连续失败多少轮后暂停（默认 5，防账号锁定） |
| reconnect | stale_max_rounds | 断流路径最多几轮"断开→连接"（默认 2） |
| reconnect | wait_after_disconnect | 断开后等待秒数再连接（默认 10） |
| reconnect | unknown_as | 状态读不到时走 offline（默认）或 stale |
| gui | mode | uia / coord / image |
| gui | title_keyword | iNode 主窗口标题关键字 |
| gui | coord_x/y、disconnect_coord_x/y | 连接/断开按钮偏移；断开未配置则回退到连接坐标 |
| gui | state_connected_keyword / state_disconnected_keyword | UIA 状态判定关键字（默认 断开 / 连接） |

**探测目标池（`target_pools.json`）**：由本机实测生成——对 130 个常见大网站逐一做 DNS 解析 + ICMP ping + HTTP GET，两轮复验后筛出 50 个稳定回包的 IP 与 50 个稳定可达的网址。每次探测从两个池各随机取一个（ping 与 HTTP 互为补充，任一通即在线），避免固定网关 `10.151.170.1` 因 ACL 禁 ICMP 而永远失败导致误判。该文件可从 `probe_pools.py` + `build_pools.py` 重新实测生成。

**性能优化**：探测改为 **HTTP 优先**——HTTP 走纯 Python socket 不创建子进程，在线是常态，HTTP 通则直接判在线并短路，跳过 ping.exe（Windows 每次 ping 都要 fork 子进程，约 30–60ms + 进程开销）。仅当 HTTP 不通时才用 ping 兜底，兼顾低开销与抗单点故障。

## 4. 运行

源码运行：
```cmd
python main.py --selftest     :: 仅自测
python main.py --no-tray      :: 无托盘调试
python main.py                :: 托盘常驻
python main.py --dry-run      :: 托盘常驻，恢复动作只记日志不真实执行
```

**DRY_RUN 语义**：默认**真实执行**（网卡翻转 + 整机重启均生效）。两种方式进入只记日志的演练模式：`config.ini` 设 `[recovery] dry_run = true`，或启动带 `--dry-run` 参数（优先级高于配置文件，提权重启后参数保留）。启动日志会打印 `DRY_RUN=...` 当前模式。

单 exe（无需 Python 环境，推荐）：
```
dist\iNodeAutoReconnect.exe                  双击即托盘常驻
dist\iNodeAutoReconnect.exe --selftest       内置自测（看退出码）
dist\iNodeAutoReconnect.exe --verify-bundle  资源自检：释放配置/池、加载三态图标、随机探测一次
dist\iNodeAutoReconnect.exe --diag-icon      图标诊断：打印三态实际主色与缓存状态后退出
dist\iNodeAutoReconnect.exe --dry-run        演练模式：恢复动作只记日志不真实执行
```
首次运行会在 exe 同目录释放 `config.ini` 与 `target_pools.json`，之后编辑该 `config.ini` 即可改参数；
三态图标（`assets/inode_auto_reconnect_{green,yellow,red}.png`）与 ICO 已内嵌，无需外部文件。
`--verify-bundle` 建议部署后跑一次，退出码 0 表示全部资源就绪。
若托盘图标颜色不随状态变化（如一直红），先跑 `--diag-icon` 确认三态主色是否正确，
再查日志中「更新托盘图标失败」WARNING（新版已把该失败从 debug 提升为 warning 并可自动重试）。

托盘图标：网络节点+循环箭头造型（与 iNode 同源但明显区分），采用**整图三色**——
绿=在线、黄=重连中、红=失败/暂停，三张图标整体变色（非角标）。
三张图位于 `assets/inode_auto_reconnect_{green,yellow,red}.png`。
右键菜单：顶部灰字显示今日/昨日计数（断网/恢复/重启）+「查看近 7 天统计」
（弹明细窗）+ 立即恢复 / 查看日志 / 暂停监测 / 取消重启倒计时 / 退出。
悬停提示实时显示今日计数。
双击图标唤出状态窗口（含今日/昨日计数行、重启倒计时红字显示与
「取消重启」按钮）。**点击窗口里的「今日:」或「昨日:」行**弹出近 7 天
明细（每天一行：日期 / 断网 / 恢复 / 重启，今天与昨天有标记）。

**通知（Win10 原生 Toast）**：仅在低频状态转换时弹系统通知——判定掉线、恢复成功、
重启倒计时开始（long 时长）、取消重启、连续失败暂停。实现为 PowerShell + WinRT
（`Windows.UI.Notifications`，系统自带组件，零第三方依赖，约 0.5s/条）；发送失败
自动回退 pystray 气泡（Shell_NotifyIcon balloon）。通知来源显示为「Windows
PowerShell」（toast 来源名要求 AUMID 注册，本工具用 HKCU Run 自启无开始菜单
快捷方式，借用系统 PowerShell 的 AUMID 最稳）。退避重试等高频路径不弹。

## 5. 重连序列

### 自动主路径（`[recovery] enabled = true`，默认）

探测连续 2 次失败 → 判定掉线 → 进入 `RecoveryOrchestrator` 分层恢复（日志带 `[rec-NNN]` 会话 ID）：

0. **Portal 网页认证（L0.5，`[portal] enabled`，默认开）**：**只在确认掉线后**触发，网络通时绝不动。
   从 iNode 自身配置只读提取用户名（`portalUserName`）+ 解密密码（内存，不落盘、不进日志），
   GET 登录页确认表单可见 → POST `/portal/pws?t=li`（base64 编码字段，无验证码）→ 外网探活确认。
   适用「iNode 点断开后的正规下线态」（2026-12-14 用户实证可行）；link-down 全局 ACL 态下
   Portal 服务器本身不可达（WinError 10065），此层自动跳过降级。DRY_RUN 下不提交凭据。
1. **网卡翻转（L1）**：netsh disable/enable 制造 link-down 清 Portal 会话，
   翻转后窗口内多次探活等 iNode 自动重连（默认 30s / 每 5s）。
2. **整机重启（L2 兜底）**：应用内 180s 可取消倒计时（空闲门控 10min、每日≤2 次、
   归零前网络复检），不用 `shutdown /t>0` 避免隐含 `/f`。
3. 每层恢复成功即清零失败计数；全失败退避 30→60→120s，`max_fail` 轮后暂停转红。

### 旧 GUI 点击引擎（`[recovery] enabled = false` 或人工兜底）

以下描述旧 `ReconnectEngine`（托盘「立即恢复」在 recovery 关闭时走此路径）：
2. 确保主界面可见：从托盘/iconic 状态用 `WM_SYSCOMMAND/SC_RESTORE` 恢复（实测有效），
   再 `SetForegroundWindow`；属主窗口类 `Qt5QWindowIcon` 被优先选中，避免误选工具提示小窗。
   找不到窗口则记录失败并通知，**不启动、不杀客户端进程**。
3. 判定界面状态（UIA 枚举 Button 文字）：
   - `disconnected` 或读不到（默认兜底）→ **真掉线路径**：点连接 → 等待 → 探活；
     不通再点一次 → 等待 → 探活（兼容一次成功）。
   - `connected` → **断流路径**：点断开 → 等 `wait_after_disconnect` → 点连接 → 等待 → 探活；
     不通则按需重试，最多 `stale_max_rounds` 轮。
4. 整轮失败 → 退避 30s→60s→120s（按完整序列计），连续 `max_fail` 轮后暂停转红。
5. 任一路径恢复成功即失败计数清零，托盘转绿。

## 6. 真实动作测试 demo

`test_live.py` 提供两个固定流程，默认 dry-run（只打印步骤，不点击），加 `--apply` 才真实操作 iNode：

```bat
:: 流程1 断流：唤起主界面 → 点击断开 → 点击连接 → 确认网络通
"C:\Users\yw\.workbuddy\binaries\python\versions\3.13.12\python.exe" test_live.py --flow stale --apply

:: 流程2 真掉线：确认网络断 → 唤起主界面 → 点击连接 → 确认网络通
"C:\Users\yw\.workbuddy\binaries\python\versions\3.13.12\python.exe" test_live.py --flow offline --apply
```

先跑 `--locate` 核对坐标，再不加 `--apply` 确认步骤，最后才加 `--apply`。护栏：流程2 若当前网络是通的会立即停止；任一步失败即停止、不重试、不杀进程；`--apply` 时每步与结果写入 `logs/live_test_<flow>_<时间>.log`。可用 `--wait-disconnect` / `--wait-connect` 覆盖默认等待秒数。

上次现场失败已修复：原 `coord` 模式因 `pyautogui` 未安装直接返回失败；现改为 `win_input.py` 原生 `SendInput`，零依赖。同时实测发现 UIPI 权限差距，`--apply` 会先检测主窗口进程完整性级别，必要时自动以管理员权限重跑并把输出回显到当前终端（UAC 弹窗请点"是"）；`--no-elevate` 可禁用自动提权。

注意：终端的 `python` 若指向 Store 占位符（0 字节），不会执行脚本，务必使用上面的绝对路径。

## 7. 开机自启（自动部署）

```bat
:: 手动安装（默认 dry-run，加 --apply 才生效）
python install_autostart.py --install --method registry --apply   :: HKCU Run
python install_autostart.py --install --method task --apply       :: 任务计划（登录触发、最高可用权限）
python install_autostart.py --remove --method registry --apply
```

**自动部署**：默认开启。主程序启动时检测未安装则自动写入开机自启（幂等，已安装跳过）；如需关闭，在 `config.ini` 设 `[autostart] auto_install = false`。注意：单 exe 仅在首次运行时释放默认配置，已有 `config.ini` 不会被覆盖——旧部署需手动把该项改为 `true`，或删除 `config.ini` 让其重新释放。

**单 exe 兼容**：安装脚本能识别运行形态——源码态写 `pythonw.exe + main.py`，单 exe 态直接写 `exe 自身路径`（无参数，首次运行自动释放配置与探测池到 exe 同目录）。任务计划 XML 的 `Command`/`Arguments` 分列，避免参数被当作命令解析。`task` 方式用 `LargestAvailable` 运行级别，配合提权逻辑。

由于自启进程默认仍是 Medium，`auto_elevate=true` 时启动会自动弹 UAC 请求提权；若希望登录时完全静默且已提权，优先用 `task` 方式（任务计划可设最高权限）。

## 8. 日志（可诊断设计）

`logs/reconnect.log` 按大小滚动（默认 1MB × 7）。设计原则：**常规噪声降级、关键事件醒目、一次恢复可单行还原**。

- **启动横幅**：每次启动打印 6 行环境快照——运行形态/管理员/自启、DRY_RUN 模式、恢复路径参数（网卡/倒计时/空闲门控/每日上限/冷却）、探测参数（间隔/阈值/池大小）、日志路径。排查问题先看这段。
- **`[EVENT]` 状态事件**：仅状态转换才记——`判定掉线（第 N 次）`、`网络恢复: 中断持续 X 秒`。常规在线探测降为 DEBUG 不刷屏。
- **`[HEARTBEAT]`**：近 1 小时无状态事件时打一条，证明进程存活（区分「没掉线」和「进程死了」）。
- **`[rec-NNN]` 恢复会话**：每次恢复序列分配递增 ID，全部步骤日志带该前缀；序列结束打一条 `SUMMARY: result=... reason=... steps=... duration=...s nic_flip=executed/skipped reboot=executed/skipped`，grep 一个 ID 即可还原整次恢复。
- **累计统计**：`stats_line()`（掉线次数/累计中断分钟）同时显示在状态窗口与日志事件中。

日志格式：`时间 [级别] [会话] 模块: 消息`（非恢复序列日志会话列显示 `-`）。不记录账号密码，不上传。

**状态窗口**：双击托盘图标唤出。普通状态（在线/掉线/暂停/最近探测/累计统计）与重启倒计时分区显示——倒计时期间下方红字显示 `将在 NNN 秒后重启整机`，右下角「取消重启」按钮与托盘菜单均可中止倒计时。

## 9. 常见问题

- **点击无效（coord 模式报 SendInput 被拒绝）**：本机 iNode 为 High、普通终端为 Medium，UIPI 拦截注入 → 允许 `test_live.py --apply` 自动提权，或手动以管理员身份打开终端；`main.py` 常驻也须管理员权限运行。装 `pyautogui` 无法绕过。
- **总在第一次成功后又掉**：真掉线路径固定点两次连接，覆盖 EAD 首轮超时（约 45-47 秒）。
- **界面显示已连接但断流**：需确保断流路径生效；coord/image 模式读不到 UIA，会把 `unknown_as` 当兜底，若实机多为断流，可设 `unknown_as = stale`。
- **账号被锁**：降低 `max_fail`，增大 `backoff_base`，并降低 `stale_max_rounds`。
- **无 UIA 控件**：Qt5 常见，属预期，走 coord/image 回退；此时状态判定失效，按 `unknown_as` 处理。
- **窗口恢复失败**：实测 `WM_SYSCOMMAND/SC_RESTORE` 可从托盘恢复；若客户端版本不同，会自动回退 `SW_SHOW/SW_RESTORE`。
- **每次启动都弹 UAC**：这是 UIPI 提权的必要步骤（Windows 不允许静默提权）。确认后提权进程带 `--elevated` 标记不再重复请求；若不想弹窗，设 `auto_elevate=false` 并手动以管理员运行，但 coord 点击会被 UIPI 拦截。

## 10. 自测

`python main.py --selftest` 覆盖 23 项：monitor 防抖序列、双目标判据、随机取池、HTTP 优先短路不创建 ping 子进程、缺池回退，reconnect 十三条路径（真掉线两轮、一次成功、退避、暂停、断流首轮/重试/失败、unknown 兜底、状态注入、断开失败），elevation 标记识别/无标记/非 Windows/配置开关。全部使用假回调，不接触生产 iNode，不触发 UAC。

# iNode 本机日志调取与判读工具（T0/L0）

对应《iNode 掉线问题｜综合解决方案与实施任务书 V2.0》任务包 T0 / 方案 A（§3.1）：
在无网管环境下，本机日志是**唯一可获取的过程证据**。本工具把调研报告的
「日志判读四步」固化为可重复执行的命令。

## 设计边界

- **只读**：不修改 iNode 任何文件，不改日志级别。
- **默认脱敏**：账号 / 内网 IP / MAC / GUID 掩码；`--out` 落盘时强制脱敏。
- **零依赖**：仅 Python 标准库。
- **诚实标注**：45-47s、4h、24h 等为案例级常量（非官方默认）；报告内显式说明。
- **能力上限**：本机日志只能证明「本端观察到什么」，判不出「服务器没回」还是
  「中间丢包」——后者需双侧抓包。无网管时不必纠结方向，重在归类选处置。

## 用法

```bash
PY="C:/Users/yw/.workbuddy/binaries/python/versions/3.13.12/python.exe"

# 1) 自测（注入式，不碰真实日志）
$PY diagnostics/inode_log_analyzer.py --selftest

# 2) 列出时间窗内可用日志（先确认有哪些模块日志）
$PY diagnostics/inode_log_analyzer.py --since "2026-12-12 02:00" --hours 1 --list

# 3) 判读指定时段（四步：级别 → 报文编号 → 重传 → 提示原话，并给归类）
$PY diagnostics/inode_log_analyzer.py --since "2026-12-12 02:00" --until "2026-12-12 03:00"

# 4) 打印时间窗内全部日志行（脱敏）
$PY diagnostics/inode_log_analyzer.py --since "2026-12-12 02:00" --hours 1 --lines

# 5) 导出报告（强制脱敏）
$PY diagnostics/inode_log_analyzer.py --since "2026-12-12 02:00" --out report.md
```

参数：`--install-dir` 显式指定安装目录（默认注册表 + 常见路径自动定位）；
`--no-mask` 关闭脱敏（仅本地人工核对，输出不落盘）。

## 日志位置（H3C 官方 7.3-5W104 §1.3，本机实测一致）

| 路径 | 内容 | 工具处理 |
| --- | --- | --- |
| `<安装目录>\iNode\iNode Client\Log\*.<YYYYMMDDHH>.log` | 认证模块运行日志（iNodeSecPkt / iNodeSec / iNodePortal / iNodeCmn / iNodeClient 等） | **判读重点** |
| `<安装目录>\iNode\iNode Client\conf\log\imf_*.log`、`img_*.log` | 进程间通信日志，约 5MB 滚动 | 纳入发现，噪声较多 |
| `Data\proto_cfg.ini` | `[MainInfo] LogLevel / RunOption` | 用于第①步判定 |

**坑（已处理）**：文件名时间戳与内容时间戳可差数小时（本机 `iNodeSec.2026121206.log`
内含 02:13 的记录）。工具按文件名 ±12h 粗筛、按**内容时间戳**精确过滤。

## 判读四步与归类

1. **级别**：`LogLevel=5 且 RunOption=3` = detail（报文级细节可见）；否则提示如何开启
   （排查后**必须改回**，调试日志可达数十 GB）。
2. **报文编号**：EAD 1/2/97/98/3（一手案例序列：1→2→97 ACL请求→98 ACL下发→3 结果上报）。
3. **重传**：同编号 5s±3s 间隔重复成簇，≥2 次判为重传；3 次 ≈ 未收到回应后超时主动下线。
4. **提示原话**：EAD 超时 / 服务端强制 / Lost Carrier / 进程通信故障 / 网卡驱动 / Portal 会话
   六类签名抓取。

归类输出：EAD 安全检查超时 / 服务端策略强制 / 本机进程间通信故障 / Portal+网卡混合 /
证据不足（附置信度与依据）。时间规律识别 45-47s、4h、24h、30min 四档（样本 ≥2 才输出）。

## 本机实测结论（2026-12-13）

- 本机日志级别为 **LogLevel=2 / RunOption=1（非 detail）**，因此看不到 EAD 报文编号——
  这是「上次凌晨断网日志无报文级证据」的直接原因。
- 认证类型经日志确认为 **Portal**（`iNodePortal` 活跃、`coName=蓬莱政务外网`），
  关闭任务书未决事项 #1（此前为「待确认」）。
- 02:00-03:00 时段工具归类为**本机 iNode 进程间通信故障**，见
  `sendSyncReq1 failed to send message to RecvPID: 5020`、`bind() failed`、
  `the protocal process is not alive`，与「整机重启必恢复」的实测现象一致（L3 兜底方向）。


---

# Portal 网页认证可行性探测（T6 / Gate D）

`portal_probe.py` —— 只读探针，回答「当前网络能不能走网页认证」，
对应任务书 §3.5 的 5 分钟验证法。

## 安全边界

- **只发 GET，从不 POST 凭据**，不填账号密码，不做登录
- 不退出 iNode、不改配置；进入未认证状态须人工操作
- 内网 IP / 会话令牌默认脱敏；`--no-mask` 仅供本地人工核对
- 结论三态：通过 / 需未认证状态 / 失败；另给「受限 ACL」「验证码」风险提示

## 用法

```bash
PY="C:/Users/yw/.workbuddy/binaries/python/versions/3.13.12/python.exe"
$PY diagnostics/portal_probe.py --selftest
$PY diagnostics/portal_probe.py                          # 内置 HTTP 目标池
$PY diagnostics/portal_probe.py --targets "http://neverssl.com/,http://10.151.170.1/"
$PY diagnostics/portal_probe.py --no-fetch-page          # 只探 302，不抓登录页
```

退出码：判定「通过」= 0，其他 = 1（便于脚本门控）。

## 探测原理与两个真实坑

1. **必须纯 HTTP**：HTTPS 经 TLS 加密，网关看不到明文，无法插 302——
   这就是「打开百度不弹认证页」的原因。
2. **禁止自动跟随 302**：urllib 默认跟随，会把 Location 吃掉；工具用
   `HTTPRedirectHandler` 子类禁止跟随，才能读到 Portal 真身。
3. **站点自身 http→https 跳转必须排除**（实测踩坑）：`www.qq.com` 会返回
   302 → `https://www.qq.com/`，若不看 Location 主机就会把腾讯首页误判为
   Portal 登录页。工具要求 Location 主机为**私有 IP**（10/172.16-31/192.168）
   才认定为 Portal，并把该回归用例写进自测。
4. **已认证状态不会触发 302**：实测当前网络直接 200，工具据此判定
   「需未认证状态」并提示先退出 iNode 再重跑。

## 判定逻辑

- 302 → 内网地址 + 登录页有 iMC 特征（`t=li`/`userPwd`/`t=hb`）→ **通过（高）**
- 302 → 内网但无 iMC 特征 → 待人工确认（中）
- 全部直连 200 → 需未认证状态（中），提示退出 iNode 后重跑
- 全部超时 → 失败（低），提示检查链路或 `--targets` 自定义目标

**通过 ≠ 可用**：脚本只证明存在 Portal 认证页及其策略特征；是否真能上网
须人工登录验证（二三次登录 + 全网访问 + 睡眠恢复）。若端口强制「仅限 iNode」
或页面有验证码，脚本化需降级为浏览器自动化。

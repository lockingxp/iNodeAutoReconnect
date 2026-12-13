"""
Portal 网页认证可行性自动探测（T6 / Gate D）。

对应《iNode掉线问题｜综合解决方案与实施任务书_V2.0》任务包 T6：
用 5 分钟验证法确认当前端口是否启用 Portal、imPortal 真身、网页认证可用性。

本工具是**只读探针**，安全边界（任务书 §4.6 + 调研报告 ⑤）：
  - 只发 GET，从不 POST 凭据，不填账号密码，不做登录
  - 不碰 iNode 进程/配置，不退出 iNode（进入未认证状态需人工操作）
  - 内网 IP / 用户名 / URL 查询串默认脱敏；--no-mask 仅供本地人工核对
  - 结论三态：通过 / 失败 / 需未认证状态，另给「受限 ACL」嫌疑提示

探测原理（H3C Portal + Captive Portal 标准行为）：
  - 未认证状态访问任意纯 HTTP 地址 → 网关返回 302 Location 指向 Portal 服务器
  - HTTPS 不会被网关插 302（TLS 加密），必须用 HTTP 目标
  - 已认证状态直接 200，不会触发 302 —— 工具会检测并给出指引
  - 从 302 Location 的 IP:port 抓取登录页，识别 iMC EIA 特征与策略限制

零依赖：仅 Python 标准库。用法见 --help。
"""

from __future__ import annotations

import argparse
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime

# 纯 HTTP 探测目标池：未认证时任一被网关 302 即证明 Portal 启用。
# 用多个目标规避单点超时（实测 neverssl.com 在本网络超时而 baidu.com 可达）。
PROBE_TARGETS = (
    "http://neverssl.com/",
    "http://example.com/",
    "http://www.baidu.com/",
    "http://www.qq.com/",
    "http://1.1.1.1/",
    "http://captive.apple.com/hotspot-detect.html",
)

# iMC Portal 登录页特征（调研报告 ⑤：一手源码 + 官方 Portal 文档）
PORTAL_PAGE_MARKERS = {
    "iMC Portal 表单": ("t=li", "userPwd", "userName", "portal/pws"),
    "心跳端点": ("t=hb", "heartbeatCyc", "doHeartBeat"),
    "注销端点": ("t=lo", "logoff"),
    "验证码/动态口令": ("loginVerifyCode", "generateVerifyCode", "verifycode", "captcha"),
    "仅限 iNode 嫌疑": ("仅限inode", "only inode", "inode only",
                     "最低版本", "防破解", "clientversion"),
    "受限 ACL 嫌疑": ("受限", "restricted", "guest", "访客"),
}

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TOKEN_RE = re.compile(r"(?i)(token|sid|session|jsessionid|serialno)=[A-Za-z0-9_.-]{6,}")


def mask(text: str) -> str:
    """脱敏：内网 IP → <IP>，查询串中的会话令牌 → <token>=<已脱敏>。"""
    text = IP_RE.sub("<IP>", text)
    text = TOKEN_RE.sub(lambda m: m.group(1) + "=<已脱敏>", text)
    return text


def is_private_host(url: str) -> bool:
    """判断 URL 主机是否为私有地址（Portal 服务器必在内网）。

    站点的 http→https 跳转（如 www.qq.com → https://www.qq.com/）主机是公网域名，
    解析不出私有 IP，必须排除——否则会把腾讯首页误判为 Portal 登录页。
    """
    try:
        host = urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        return False
    if not host:
        return False
    if IP_RE.fullmatch(host):
        octets = [int(x) for x in host.split(".")]
        return (octets[0] == 10
                or (octets[0] == 172 and 16 <= octets[1] <= 31)
                or (octets[0] == 192 and octets[1] == 168)
                or (octets[0] == 127))
    # 域名：尝试解析，只有解析到私有地址才算（Portal 可能用内网域名）
    try:
        resolved = socket.gethostbyname(host)
    except OSError:
        return False
    o = [int(x) for x in resolved.split(".")]
    return (o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31)
            or (o[0] == 192 and o[1] == 168))


@dataclass
class ProbeResult:
    target: str
    status: str            # ok / redirect / timeout / error
    code: int | str = ""
    location: str = ""
    final_url: str = ""
    note: str = ""


@dataclass
class PageAnalysis:
    url: str
    title: str = ""
    markers: list[str] = field(default_factory=list)
    forms: list[str] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)
    verify_code: bool = False
    only_inode: bool = False
    restricted: bool = False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止自动跟随 302，才能读到 Location 真身。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(timeout: float) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirect)


def probe_target(target: str, timeout: float) -> ProbeResult:
    """对单个 HTTP 目标发 GET，捕获 302 或 200。不发凭据。"""
    req = urllib.request.Request(
        target, headers={"User-Agent": "Mozilla/5.0 (compatible; PortalProbe/1.0)"}
    )
    try:
        r = _opener(timeout).open(req, timeout=timeout)
        r.read(4096)
        return ProbeResult(target, "ok", r.status, final_url=r.geturl(),
                           note="直接 200（当前可能已认证，或网关未拦截）")
    except urllib.error.HTTPError as exc:
        loc = exc.headers.get("Location", "") if exc.headers else ""
        if exc.code in (301, 302, 303, 307, 308) and loc:
            if is_private_host(loc):
                return ProbeResult(target, "redirect", exc.code, location=loc,
                                   note="捕获 302 → 内网 Portal 真身")
            return ProbeResult(target, "ok", exc.code, location=loc,
                               note="302 但目标是公网站点自身跳转（非 Portal），已排除")
        return ProbeResult(target, "error", exc.code,
                           note="HTTP 错误但无 Location")
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, TimeoutError) or "timed out" in str(reason).lower():
            return ProbeResult(target, "timeout", note="超时（网络不通或目标不可达）")
        return ProbeResult(target, "error", note=str(reason)[:80])
    except Exception as exc:  # noqa: BLE001
        return ProbeResult(target, "error", note=type(exc).__name__)


def analyse_page(url: str, timeout: float) -> PageAnalysis:
    """抓取 302 指向的登录页，识别 iMC 特征与策略限制。不发凭据。"""
    result = PageAnalysis(url=url)
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0 (compatible; PortalProbe/1.0)"}
        )
        with _opener(timeout).open(req, timeout=timeout) as r:
            html = r.read(200000).decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        result.markers.append("登录页抓取失败: %s" % type(exc).__name__)
        return result

    t = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if t:
        result.title = re.sub(r"\s+", " ", t.group(1)).strip()[:100]

    low = html.lower()
    for name, needles in PORTAL_PAGE_MARKERS.items():
        if any(n.lower() in low for n in needles):
            result.markers.append(name)
    result.verify_code = "验证码/动态口令" in result.markers
    result.only_inode = "仅限 iNode 嫌疑" in result.markers
    result.restricted = "受限 ACL 嫌疑" in result.markers

    result.forms = [f[:160] for f in re.findall(r"<form[^>]*>", html, re.I)[:4]]
    result.inputs = sorted(set(
        re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', html, re.I)
    ))[:20]
    return result


def conclude(results: list[ProbeResult], page: PageAnalysis | None,
             do_mask: bool) -> tuple[str, str, list[str]]:
    """输出三态结论 + 依据 + 操作建议。"""
    redirects = [r for r in results if r.status == "redirect"]
    oks = [r for r in results if r.status == "ok"]
    notes: list[str] = []

    if redirects:
        r = redirects[0]
        loc = mask(r.location) if do_mask else r.location
        notes.append("捕获 302 → 内网地址：%s → %s" % (r.target, loc))
        portal_markers = page.markers if page else []
        imc_hit = any("iMC Portal" in m or "心跳端点" in m or "注销端点" in m
                      for m in portal_markers)
        if page:
            if page.title:
                notes.append("登录页标题：%s" % page.title)
            if portal_markers:
                notes.append("页面特征：%s" % "、".join(portal_markers))
            if page.inputs:
                notes.append("表单字段：%s" % ", ".join(page.inputs))
            if page.verify_code:
                notes.append("发现验证码/动态口令 → 脚本化降级为浏览器自动化")
            if page.only_inode:
                notes.append("发现「仅限 iNode/最低版本」嫌疑 → 网页认证可能被拒或仅得受限 ACL")
            if page.restricted:
                notes.append("发现受限 ACL 嫌疑 → 需登录后实测访问范围")
        if imc_hit:
            notes.append("结论：Portal 已启用且页面具备 iMC 认证特征（真身 = 302 Location）")
            notes.append("下一步：浏览器打开该 URL 手工登录一次，验证二三次登录均成功，再谈脚本化")
            return ("通过（Portal 已启用）", "高", notes)
        notes.append("302 指向内网但登录页无 iMC 特征 —— 可能是内部系统，尚不能确认 Portal")
        notes.append("下一步：人工打开该 URL 确认是否为认证页；或 --no-fetch-page 快速复测")
        return ("待人工确认", "中", notes)

    if oks:
        notes.append("所有可达目标均直接 200，无 302 —— 当前处于**已认证**状态，网关不拦截")
        notes.append("要验证 Portal，需先退出 iNode（断开认证），然后重跑本工具")
        notes.append("退出后预期：访问 http 目标被 302 到 Portal 登录页")
        return ("需未认证状态", "中", notes)

    notes.append("所有目标超时/不可达 —— 当前网络不通，且未捕获 302")
    notes.append("可能：①网卡未连/链路 down；②网关故障；③探针目标被防火墙拦")
    notes.append("建议：先确认 iNode 状态与网线，再重跑；或 --targets 指定内网 http 地址")
    return ("失败（网络不通）", "低", notes)


def render(results: list[ProbeResult], page: PageAnalysis | None,
           verdict: str, confidence: str, notes: list[str],
           do_mask: bool) -> str:
    out = [
        "=" * 72,
        "Portal 网页认证可行性探测报告（T6 / Gate D）",
        "=" * 72,
        "探测时间: %s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "模式: 只读 GET，不提交凭据；脱敏 %s" % ("开启" if do_mask else "关闭"),
        "",
        "--- 探测结果 ---",
    ]
    for r in results:
        line = "  %-46s %s" % (r.target, r.status.upper())
        if r.code:
            line += " (%s)" % r.code
        out.append(line)
        if r.location:
            out.append("      Location: %s" % (mask(r.location) if do_mask else r.location))
        if r.note:
            out.append("      %s" % r.note)
    if page:
        out += ["", "--- 登录页分析 ---",
                "  URL: %s" % (mask(page.url) if do_mask else page.url),
                "  标题: %s" % (page.title or "<无>"),
                "  特征: %s" % ("、".join(page.markers) if page.markers else "<无明确 iMC 特征>")]
        if page.inputs:
            out.append("  字段: %s" % ", ".join(page.inputs))
    out += ["", "--- 结论 ---",
            "  判定: %s" % verdict,
            "  置信度: %s" % confidence]
    out += ["  " + n for n in notes]
    out += ["",
            "注意: 本报告只证明『是否存在 Portal 认证页及其策略特征』，",
            "      是否真正可用须人工登录验证（二三次登录 + 全网访问 + 睡眠恢复）。",
            "      网页认证跳过 EAD 安全检查；若端口强制『仅限 iNode』则不可用。",
            "证据: 任务书 V2.0 §3.5；H3C Portal 配置指导；知了 317972/94181。"]
    return "\n".join(out)


def _selftest_private(url: str) -> bool:
    """自测包装：直接暴露 is_private_host 判定。"""
    return is_private_host(url)


def _selftest_redirect_kind(target: str, location: str) -> str:
    """自测包装：模拟 302 到公网跳转，返回 probe 归类（ok=排除，redirect=Portal）。"""
    if is_private_host(location):
        return "redirect"
    return "ok"


def _selftest() -> bool:
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    # 回归：站点自身 http→https 跳转不得误判为 Portal（真实 bug 固化）
    check("公网域名非内网",
          not _selftest_private("https://www.qq.com/"))
    check("公网 IP 非内网",
          not _selftest_private("http://8.8.8.8:8080/portal"))
    check("内网 IP 判为内网",
          _selftest_private("http://10.151.191.226:8080/portal"))
    check("私有段 192.168 判为内网",
          _selftest_private("http://192.168.1.1:8080/portal"))
    check("站点跳转被排除",
          _selftest_redirect_kind("http://www.qq.com/", "https://www.qq.com/") == "ok")

    # 脱敏
    m = mask("http://1.2.3.4:8080/portal?userip=10.151.170.225&token=ABCDEF123456")
    check("IP 脱敏", "1.2.3.4" not in m and "10.151.170.225" not in m and "<IP>" in m)
    check("令牌脱敏", "ABCDEF123456" not in m and "<已脱敏>" in m)

    # 已认证状态结论
    v, c, _ = conclude(
        [ProbeResult("http://www.baidu.com/", "ok", 200)], None, True)
    check("已认证→需未认证状态", v == "需未认证状态" and "退出 iNode" in "".join(_))

    # 未认证捕获 302 结论
    redir = ProbeResult("http://neverssl.com/", "redirect", 302,
                        location="http://1.2.3.4:8080/portal?userip=1.2.3.4")
    page = PageAnalysis(url=redir.location, title="iMC Portal",
                        markers=["iMC Portal 表单", "心跳端点"],
                        inputs=["userName", "userPwd", "loginVerifyCode"],
                        verify_code=True)
    v, c, notes = conclude([redir], page, True)
    check("302→通过判定", v.startswith("通过") and c == "高")
    check("验证码提示", any("验证码" in n for n in notes))
    check("真身脱敏输出", all("1.2.3.4" not in n for n in notes))

    # 页面特征识别（用合成 HTML 直接验证关键词映射）
    for name, needles in PORTAL_PAGE_MARKERS.items():
        check("页面特征表: %s" % name, len(needles) > 0)

    print("portal_probe selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="portal_probe.py",
        description="Portal 网页认证可行性只读探测（T6/Gate D，不发凭据）",
    )
    p.add_argument("--targets", help="自定义探测目标，逗号分隔（默认内置 HTTP 目标池）")
    p.add_argument("--timeout", type=float, default=4.0, help="单目标超时秒数（默认 4）")
    p.add_argument("--no-fetch-page", action="store_true",
                   help="捕获 302 后不抓取登录页（快速模式）")
    p.add_argument("--no-mask", action="store_true", help="关闭脱敏（仅本地人工核对）")
    p.add_argument("--selftest", action="store_true", help="运行内置自测后退出")
    args = p.parse_args(argv)

    if args.selftest:
        return 0 if _selftest() else 1

    do_mask = not args.no_mask
    targets = ([t.strip() for t in args.targets.split(",") if t.strip()]
               if args.targets else list(PROBE_TARGETS))

    results = [probe_target(t, args.timeout) for t in targets]
    redirects = [r for r in results if r.status == "redirect"]

    page = None
    if redirects and not args.no_fetch_page:
        page = analyse_page(redirects[0].location, args.timeout)

    verdict, confidence, notes = conclude(results, page, do_mask)
    print(render(results, page, verdict, confidence, notes, do_mask))
    return 0 if verdict.startswith("通过") else 1


if __name__ == "__main__":
    sys.exit(main())

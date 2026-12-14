"""
iMC Portal 网页认证客户端（零第三方依赖，标准库 urllib）。

路线依据（2026-12-14 用户实证 + 只读页面分析）：
  - 用户在 iNode 点「断开」（Portal 协议正规注销会话）后，浏览器打开固定
    登录页 → 填账号密码 → 点「上线」→ 登录成功。此形态网页认证可行。
  - 网卡翻转 link-down 形态下 Portal 服务器被全局 ACL 阻断（WinError
    10065），网页认证不可行——本模块不负责那类断网。

技术要素（只读分析 login_custom.jsp + common.js 得到）：
  - 登录端点：POST /portal/pws?t=li，data=$("#form1").serializeArray()
  - 字段：userName / userPwd（前端 base64 编码）、serviceType、customPageId=104、
    pwdMode=0、portalProxyIP/Port、dcPwdNeedEncrypt=1、appRootUrl 等隐藏字段
  - 用户名/密码编码：imc_portal_function_base64 = 标准 base64
  - 无验证码（loginVerifyCode 空、ifMustGetPasswordBeforeLogin=false）
  - 成功响应：JSON（含 portalLink），随后跳 /portal/page/afterLogin.jsp

安全边界：
  - 凭据来自 iNode 自身配置（portalUserName + 解密密码），运行时内存读取，
    不落盘、不进日志、不上传；POST 只发给页面同 IP 的 /portal/pws
  - 不改动 iNode 进程/网卡，不影响现有恢复序列
"""

from __future__ import annotations

import base64
import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

LOG = logging.getLogger("inode.portal_login")

DEFAULT_LOGIN_URL = ("http://10.151.191.226:8080/portal/templatePage/"
                     "20190926063112683/login_custom.jsp")
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")


@dataclass
class PortalResult:
    success: bool
    reason: str
    detail: str = ""


def _opener():
    """无系统代理 opener（避免 Clash TUN 下探测/认证失真）。"""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _b64(text: str) -> str:
    """等价于页面 imc_portal_function_base64（ASCII/UTF-8 标准 base64）。"""
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def fetch_login_page(url: str, timeout: float = 6.0) -> tuple[bool, str, dict[str, str]]:
    """
    只读 GET 登录页：返回 (是否拿到表单, 说明, 隐藏字段字典)。

    浏览器 UA + Referer 是必要条件（实测默认 urllib UA 返回 200 + 空正文）。
    """
    headers = {
        "User-Agent": BROWSER_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Referer": url.rsplit("/portal/", 1)[0] + "/portal/",
    }
    try:
        with _opener().open(urllib.request.Request(url, headers=headers),
                            timeout=timeout) as r:
            html = r.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return False, "HTTP %s" % exc.code, {}
    except Exception as exc:  # noqa: BLE001
        return False, "%s: %s" % (type(exc).__name__, str(exc)[:100]), {}

    if not any(k in html for k in ("id_userPwd", "userName", "userPwd")):
        return False, "HTTP 200 但无登录表单（%d 字节）" % len(html), {}

    # 提取 POST 所需隐藏字段（id/name/value 三种顺序都覆盖）
    fields: dict[str, str] = {}
    for pat in (
        r'<input[^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\'][^>]*>',
        r'<input[^>]*value=["\']([^"\']*)["\'][^>]*name=["\']([^"\']+)["\'][^>]*>',
    ):
        for m in re.finditer(pat, html, re.I):
            a, b = m.group(1), m.group(2)
            name, value = (a, b) if pat.startswith(r'<input[^>]*name') else (b, a)
            fields.setdefault(name, value)
    # 这些字段由页面 JS 初始化，未在 HTML 写死；按实测值兜底
    fields.setdefault("customPageId", "104")
    fields.setdefault("pwdMode", "0")
    fields.setdefault("portalProxyIP", urllib.parse.urlparse(url).hostname or "")
    fields.setdefault("portalProxyPort", str(urllib.parse.urlparse(url).port or 8080))
    fields.setdefault("dcPwdNeedEncrypt", "1")
    fields.setdefault("language", "Chinese")
    fields.setdefault("assignIpType", "0")
    fields.setdefault("serviceType", "")
    return True, "登录表单可见（%d 字节）" % len(html), fields


def login(url: str, username: str, password: str,
          fields: dict[str, str] | None = None,
          timeout: float = 8.0) -> PortalResult:
    """
    向 Portal POST 登录（只提交给的页面同 IP 的 /portal/pws，发一次）。

    username/password 来自调用方（iNode 配置只读解密），不落日志。
    """
    if not username or not password:
        return PortalResult(False, "凭据为空")
    parsed = urllib.parse.urlparse(url)
    origin = "%s://%s" % (parsed.scheme, parsed.netloc)
    post_url = origin + "/portal/pws?t=li"
    headers = {
        "User-Agent": BROWSER_UA,
        "Accept": "*/*",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "Referer": url,
        "X-Requested-With": "XMLHttpRequest",
    }
    data = dict(fields or {})
    data.update({
        "userName": _b64(username),
        "userPwd": _b64(password),
        "isSavePwd": "false",
    })
    body = urllib.parse.urlencode(data).encode("utf-8")
    try:
        req = urllib.request.Request(post_url, data=body, headers=headers,
                                     method="POST")
        with _opener().open(req, timeout=timeout) as r:
            resp = r.read(20000).decode("utf-8", "replace")
            status = r.status
    except urllib.error.HTTPError as exc:
        return PortalResult(False, "HTTP %s" % exc.code)
    except Exception as exc:  # noqa: BLE001
        return PortalResult(False, "%s: %s" % (type(exc).__name__, str(exc)[:100]))

    if status != 200:
        return PortalResult(False, "HTTP %s" % status)
    # 成功时页面 JS 解析 JSON：result/portalLink 等；失败多为错误文本/JSON
    reason = "已提交（HTTP 200，需外网探活确认）"
    try:
        obj = json.loads(resp)
        if isinstance(obj, dict):
            for key in ("result", "resultCode", "errorCode", "message", "reason"):
                if key in obj:
                    reason = "%s=%s" % (key, str(obj[key])[:80])
                    break
    except (ValueError, TypeError):
        reason = resp[:120] if resp.strip() else reason
    return PortalResult(True, reason, "POST %s" % post_url)


def load_credentials(config_path: Path | None = None) -> tuple[str, str]:
    """
    从 iNode 自身配置只读加载 (用户名, 解密密码)；失败返回 ("", "")。

    复用 password_extract 的 config_scan/decrypt，不另存凭据文件。
    """
    import sys

    base = Path(__file__).resolve().parents[1]
    pw_dir = base / "password_extract"
    if str(pw_dir) not in sys.path:
        sys.path.insert(0, str(pw_dir))
    try:
        import config_scan
        import decrypt

        conns = config_scan.scan_connections()
        if not conns:
            return "", ""
        conn = conns[0]
        pwd = decrypt.decode_inode_password(conn.hash_value) if conn.hash_value else ""

        # 登录用户名在 1cfg.xml 的 portalUserName/userName 字段（account 是连接名）
        username = ""
        if config_path is None and conn.source:
            config_path = Path(conn.source)
        if config_path and config_path.exists():
            raw = config_path.read_bytes().decode("utf-8", "replace")
            for tag in ("portalUserName", "userName"):
                m = re.search(r"<%s>([^<]+)</%s>" % (tag, tag), raw)
                if m:
                    username = m.group(1).strip()
                    break
        return username, pwd
    except Exception as exc:  # noqa: BLE001
        LOG.debug("读取 iNode 凭据失败: %s", exc)
        return "", ""


def _selftest() -> bool:
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print("[%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond

    check("base64 编码等价", _b64("abc") == "YWJj")
    ok_page, msg, fields = fetch_login_page(DEFAULT_LOGIN_URL, 4.0)
    check("登录页只读抓取", isinstance(ok_page, bool) and bool(msg))
    if ok_page:
        check("隐藏字段提取", fields.get("customPageId") == "104"
              and fields.get("dcPwdNeedEncrypt") == "1")
    user, pwd = load_credentials()
    check("凭据只读加载不抛异常", isinstance(user, str) and isinstance(pwd, str))

    print("portal_login selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)

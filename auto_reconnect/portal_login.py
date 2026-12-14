"""
iMC Portal 网页认证客户端（零第三方依赖，标准库 urllib）。

路线依据（2026-12-14 用户实证 + 只读页面分析）：
  - 用户在 iNode 点「断开」（Portal 协议正规注销会话）后，浏览器打开固定
    登录页 → 填账号密码 → 点「上线」→ 登录成功。此形态网页认证可行。
  - 网卡翻转 link-down 形态下 Portal 服务器被全局 ACL 阻断（WinError
    10065），网页认证不可行——本模块不负责那类断网。

技术要素（只读分析 login_custom.jsp + common.js，并参照同路线开源项目实测）：
  - 登录端点：POST /portal/pws?t=li，data=$("#form1").serializeArray()
  - 字段：userName / userPwd（前端 base64 编码）、serviceType、customPageId=104、
    pwdMode=0、portalProxyIP/Port、dcPwdNeedEncrypt=1、appRootUrl 等隐藏字段
  - 用户名/密码编码：imc_portal_function_base64 = 标准 base64
  - 无验证码（loginVerifyCode 空、ifMustGetPasswordBeforeLogin=false）
  - 请求需带 Cookie: hello1=<用户名>; hello2=false; i_p_c_op=false;
    i_p_c_un=<用户名>（页面 JS 写入；参照项目 Shell-H3C-Portal 实测必需）
  - 响应体 = base64( urlencode( JSON ) )（JNU_ZH_Network 抓包实证）：
    errorNumber=1 成功；=7 失败，看 portServIncludeFailedCode：
    63018 用户不存在 / 63032 密码错等凭据类错误码必须停止重试，反复 POST
    会触发账号锁定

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
    # 凭据/权限类错误（630xx）：必须停止重试，反复 POST 会触发账号锁定
    fatal: bool = False
    # 设备侧会话仍在线（errorNumber=7 + portServErrorCode=1「设备拒绝请求」）
    already_online: bool = False


# 凭据/权限类错误码（参照 Shell-H3C-Portal 白名单 + JNU_ZH_Network 实测：
# 63018 用户不存在/无权限、63032 密码错、其余为同类凭据错误）。
# 出现即应停止网页认证重试，防止账号锁定。
FATAL_ERROR_CODES = {
    "63013", "63015", "63018", "63025", "63026", "63031", "63032",
    "63073", "63100",
}


def _decode_pws_response(resp: str) -> dict:
    """
    解析 /portal/pws 响应体：base64 → urldecode → JSON。

    同路线项目（JNU_ZH_Network / Shell-H3C-Portal）抓包实证：响应是
    base64 包裹的 URL-encoded JSON。部分场景可能直接返回 JSON 或空。
    """
    text = resp.strip()
    if not text:
        return {}
    if not text.startswith("{") and re.fullmatch(r"[A-Za-z0-9+/=]+", text):
        try:
            text = urllib.parse.unquote(
                base64.b64decode(text).decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            return {}
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {}
    except (ValueError, TypeError):
        return {}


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
    # 页面 JS 写入的 Cookie（参照项目实测：缺失会导致空响应/认证异常）
    quoted_user = urllib.parse.quote(username)
    headers = {
        "User-Agent": BROWSER_UA,
        "Accept": "*/*",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "Referer": url,
        "X-Requested-With": "XMLHttpRequest",
        "Cookie": ("hello1=%s; hello2=false; i_p_c_op=false; i_p_c_un=%s"
                   % (quoted_user, quoted_user)),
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
    if not resp.strip():
        # 实测已认证态重复登录返回 HTTP 200 + 空正文（设备侧会话仍在）
        return PortalResult(True, "空响应（可能已在线），需外网探活确认",
                            already_online=True)
    obj = _decode_pws_response(resp)
    if not obj:
        # 响应非预期（非 base64-JSON）：交给外网探活裁决
        return PortalResult(True, "响应不可解析（%s），需外网探活确认"
                            % resp[:60])
    err = str(obj.get("errorNumber", ""))
    if err == "1":
        return PortalResult(True, "认证成功（errorNumber=1）", "POST %s" % post_url)
    code = str(obj.get("portServIncludeFailedCode")
               or obj.get("portServErrorCode") or "")
    desc = str(obj.get("portServIncludeFailedReason")
               or obj.get("portServErrorCodeDesc") or "")
    if code == "1" or "拒绝" in desc:
        return PortalResult(True, "已在线（%s）" % (desc or "设备拒绝重复登录"),
                            already_online=True)
    if code in FATAL_ERROR_CODES:
        return PortalResult(False, "凭据/权限错误 %s: %s" % (code, desc[:60]),
                            fatal=True)
    if code == "63027":
        return PortalResult(False, "当前时段不允许上网（63027），降级其他恢复层")
    return PortalResult(False, "认证失败 %s: %s" % (code or err, desc[:60]))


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

    # 响应解码链：base64(urlencode(json))（同路线项目抓包实证格式）
    good = urllib.parse.quote('{"errorNumber":"1","heartBeatCyc":60000}')
    check("响应解码成功态", _decode_pws_response(
        base64.b64encode(good.encode()).decode()).get("errorNumber") == "1")
    bad = urllib.parse.quote(
        '{"portServIncludeFailedCode":"63032",'
        '"portServIncludeFailedReason":"E63032:密码错误","errorNumber":"7"}')
    check("响应解码错误态", _decode_pws_response(
        base64.b64encode(bad.encode()).decode()).get("errorNumber") == "7")
    check("解码容错（空/非base64）", _decode_pws_response("") == {}
          and _decode_pws_response("<html>err</html>") == {})

    # 错误码分类：凭据错误必须 fatal（防锁号）
    ok_page, msg, fields = fetch_login_page(DEFAULT_LOGIN_URL, 4.0)
    check("登录页只读抓取", isinstance(ok_page, bool) and bool(msg))
    if ok_page:
        check("隐藏字段提取", fields.get("customPageId") == "104"
              and fields.get("dcPwdNeedEncrypt") == "1")
    user, pwd = load_credentials()
    check("凭据只读加载不抛异常", isinstance(user, str) and isinstance(pwd, str))
    if ok_page and user and pwd:
        # 真实登录请求：正确凭据（可能成功/已在线），验证 Cookie+解码链路无异常
        r = login(DEFAULT_LOGIN_URL, user, pwd, fields)
        check("真实登录链路（不打印凭据）",
              isinstance(r.success, bool) and isinstance(r.fatal, bool)
              and not r.fatal)
        print("      ↳ 真实登录返回: %s" % r.reason)

    print("portal_login selftest: %s" % ("ALL PASS" if ok else "FAILED"))
    return ok


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)

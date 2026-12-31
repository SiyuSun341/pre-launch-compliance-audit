#!/usr/bin/env python3
"""Read-only active probe of ONE authorized public website for pre-launch compliance evidence.

Usage:
    python probe_site.py https://example.com [--out <evidence-probe.json>] [--timeout 10]

Collects: DNS resolution, HTTP redirects/status/security headers/Cookie flags,
TLS certificate metadata, homepage filing numbers & required links, privacy /
agreement / reporting / AI-label clues, robots.txt and sitemap.xml availability.

Safety & scope:
    - Single target URL only; no crawling, brute-forcing, auth/captcha bypass, or user-data collection.
    - Read-only against the target; never modifies local project files.
    - Findings are clues, NOT legal conclusions. Filing status must be confirmed on official portals.
"""

import argparse
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser

UA = "pre-launch-compliance-audit/1.0 (read-only evidence collector)"
PROVINCES = "京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼"
ICP_BEIAN_RE = re.compile(rf"[{PROVINCES}]ICP备\d+号(?:-\d+)?", re.I)
ICP_LICENSE_RE = re.compile(rf"(?:[{PROVINCES}]ICP证\d+号|[{PROVINCES}]B[12]-\d+)", re.I)
POLICE_BEIAN_RE = re.compile(rf"[{PROVINCES}]公网安备\d+号", re.I)
ALGORITHM_NO_RE = re.compile(r"网信算备\d+号", re.I)
AI_LABEL_RE = re.compile(r"AI生成|人工智能生成|生成合成|AIGC|深度合成", re.I)

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

LINK_KEYWORDS = {
    "privacy": ("隐私", "个人信息处理", "个人信息保护", "privacy", "user-privacy", "个人信息收集"),
    "agreement": ("用户协议", "服务协议", "服务条款", "terms", "agreement", "用户服务"),
    "report": ("举报", "投诉", "违法信息", "12377", "report", "feedback"),
    "filing": ("备案", "beian", "icp"),
    "ai_label": ("AI生成", "生成合成", "标识", "AIGC"),
    "entity": ("关于我们", "主体信息", "营业执照", "经营主体", "关于", "about"),
}


class RedirectRecorder(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append({
            "from": req.full_url,
            "status": code,
            "to": urllib.parse.urljoin(req.full_url, newurl),
        })
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self.links = []
        self.scripts = []
        self.text_parts = []
        self.meta = {}

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "a":
            self.links.append({"href": d.get("href", ""), "text": ""})
        elif tag == "script" and d.get("src"):
            self.scripts.append(d["src"])
        elif tag == "meta":
            name = d.get("name") or d.get("property")
            if name and d.get("content"):
                self.meta[name] = d["content"][:300]

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        s = data.strip()
        if s:
            self.text_parts.append(s)
            if self._in_title:
                self.title += s
            if self.links and not self.links[-1]["text"]:
                self.links[-1]["text"] = s[:200]


def http_get(url, timeout=10, max_bytes=512 * 1024, rec=None):
    """Single GET with size cap; returns (status, headers, body_text, final_url, error)."""
    if rec is None:
        rec = RedirectRecorder()
    opener = urllib.request.build_opener(rec)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "zh-CN,zh;q=0.9"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes + 1)
            truncated = len(raw) > max_bytes
            if truncated:
                raw = raw[:max_bytes]
            charset = resp.headers.get_content_charset() or "utf-8"
            body = raw.decode(charset, errors="ignore")
            return {
                "status": resp.status,
                "headers": dict(resp.headers.items()),
                "body": body,
                "body_truncated": truncated,
                "final_url": resp.geturl(),
                "error": None,
            }
    except urllib.error.HTTPError as e:
        return {
            "status": e.code,
            "headers": dict(e.headers.items()) if e.headers else {},
            "body": "",
            "body_truncated": False,
            "final_url": url,
            "error": f"HTTPError {e.code}",
        }
    except Exception as e:
        return {
            "status": None,
            "headers": {},
            "body": "",
            "body_truncated": False,
            "final_url": url,
            "error": f"{type(e).__name__}: {e}",
        }


def dns_info(host):
    out = {"host": host, "addresses": [], "aliases": [], "error": None}
    try:
        infos = socket.getaddrinfo(host, None)
        addrs = sorted({i[4][0] for i in infos})
        out["addresses"] = addrs
    except Exception as e:
        out["error"] = f"getaddrinfo: {e}"
    try:
        _, aliases, _ = socket.gethostbyname_ex(host)
        out["aliases"] = aliases
    except Exception:
        pass
    return out


def tls_info(host, port=443, timeout=8):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                san = []
                for typ, val in cert.get("subjectAltName", []):
                    san.append(val)
                return {
                    "tls_version": tls.version(),
                    "cipher": tls.cipher()[0] if tls.cipher() else None,
                    "issuer": ", ".join(f"{k}={v}" for rdn in cert.get("issuer", ()) for k, v in rdn),
                    "subject": ", ".join(f"{k}={v}" for rdn in cert.get("subject", ()) for k, v in rdn),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san": san[:30],
                    "error": None,
                }
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}


def cookie_flags(headers):
    out = []
    for k, v in headers.items():
        if k.lower() == "set-cookie":
            name = v.split("=", 1)[0].strip()
            low = v.lower()
            out.append({
                "name": name,
                "Secure": "secure" in low,
                "HttpOnly": "httponly" in low,
                "SameSite": bool(re.search(r"samesite\s*=\s*(strict|lax|none)", low)),
            })
    return out


def classify_links(links):
    groups = {k: [] for k in LINK_KEYWORDS}
    for l in links:
        hay = f"{l['text']} {l['href']}".lower()
        for key, kws in LINK_KEYWORDS.items():
            if any(kw.lower() in hay for kw in kws):
                groups[key].append({"text": l["text"][:120], "href": l["href"][:300]})
                break
    return {k: v[:15] for k, v in groups.items()}


def unique_matches(pattern, text):
    seen = []
    for m in pattern.finditer(text):
        v = m.group(0)
        if v not in seen:
            seen.append(v)
    return seen


def main():
    ap = argparse.ArgumentParser(description="Read-only active probe of one authorized website")
    ap.add_argument("url", help="target URL (http/https), must be authorized for testing")
    ap.add_argument("--out", help="optional path to write JSON evidence")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--max-bytes", type=int, default=512 * 1024)
    ap.add_argument("--no-extra", action="store_true", help="skip robots.txt / sitemap.xml checks")
    args = ap.parse_args()

    parsed = urllib.parse.urlparse(args.url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("ERROR: URL must start with http:// or https://", file=sys.stderr)
        return 2

    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    rec = RedirectRecorder()
    resp = http_get(args.url, timeout=args.timeout, max_bytes=args.max_bytes, rec=rec)
    final = urllib.parse.urlparse(resp["final_url"])
    final_host = final.hostname or host

    page = PageParser()
    html = resp["body"]
    if html:
        try:
            page.feed(html)
        except Exception:
            pass

    visible_text = " ".join(page.text_parts)
    icp_numbers = unique_matches(ICP_BEIAN_RE, html)
    icp_licenses = unique_matches(ICP_LICENSE_RE, html)
    police_numbers = unique_matches(POLICE_BEIAN_RE, html)
    algorithm_numbers = unique_matches(ALGORITHM_NO_RE, html)
    ai_label_terms = unique_matches(AI_LABEL_RE, visible_text or html)

    # Check whether filing numbers are accompanied by official portal links
    official_links = {
        "beian.miit.gov.cn": any("beian.miit.gov.cn" in (l["href"] + l["text"]) for l in page.links) or "beian.miit.gov.cn" in html,
        "beian.mps.gov.cn": any("beian.mps.gov.cn" in (l["href"] + l["text"]) for l in page.links) or "beian.mps.gov.cn" in html,
        "beian.cac.gov.cn": "beian.cac.gov.cn" in html,
    }

    header_present = {h: resp["headers"].get(h) for h in SECURITY_HEADERS}
    missing_headers = [k for k, v in header_present.items() if not v]

    extra = {}
    if not args.no_extra:
        base = f"{final.scheme}://{final.netloc}"
        r = http_get(base + "/robots.txt", timeout=args.timeout, max_bytes=65536)
        extra["robots.txt"] = {"status": r["status"], "exists": r["status"] == 200, "error": r["error"]}
        s = http_get(base + "/sitemap.xml", timeout=args.timeout, max_bytes=65536)
        extra["sitemap.xml"] = {"status": s["status"], "exists": s["status"] == 200, "error": s["error"]}

    clues = []
    if icp_numbers and not official_links["beian.miit.gov.cn"]:
        clues.append("页面出现 ICP 备案号但未发现指向 beian.miit.gov.cn 的链接（《非经营性互联网信息服务备案管理办法》第 13 条）")
    if not icp_numbers:
        clues.append("首页未发现 ICP 备案号（如由网关/CDN 注入或仅 App/小程序，需人工提供线上截图或备案回执）")
    if not police_numbers:
        clues.append("首页未发现公安联网备案号（仅适用于需办理公安联网备案的网站，需人工在官方平台核验）")
    if missing_headers:
        clues.append("缺少安全响应头：" + ", ".join(missing_headers))
    if final.scheme == "http":
        clues.append("最终访问为明文 HTTP，未强制 HTTPS")
    for c in cookie_flags(resp["headers"]):
        if not (c["Secure"] and c["HttpOnly"] and c["SameSite"]):
            clues.append(f"Cookie {c['name']} 安全属性不完整（Secure={c['Secure']}, HttpOnly={c['HttpOnly']}, SameSite={c['SameSite']}）")

    report = {
        "tool": "pre-launch-compliance-audit/probe_site.py",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "read_only": True,
        "target": args.url,
        "final_url": resp["final_url"],
        "http_status": resp["status"],
        "error": resp["error"],
        "redirect_chain": rec.chain,
        "dns": dns_info(final_host),
        "tls": tls_info(final_host, 443 if final.scheme == "https" else 80, timeout=args.timeout) if final.scheme == "https" else {"note": "非 HTTPS，未检查证书"},
        "security_headers": header_present,
        "missing_security_headers": missing_headers,
        "cookies": cookie_flags(resp["headers"]),
        "page": {
            "title": page.title[:200],
            "meta": page.meta,
            "icp_beian_numbers": icp_numbers,
            "icp_license_numbers": icp_licenses,
            "police_beian_numbers": police_numbers,
            "algorithm_filing_numbers": algorithm_numbers,
            "ai_label_terms": ai_label_terms,
            "official_links_present": official_links,
            "classified_links": classify_links(page.links),
            "script_sources": page.scripts[:40],
            "body_truncated": resp["body_truncated"],
        },
        "extra": extra,
        "clues": clues,
        "official_portals": {
            "ICP/App/小程序备案": "https://beian.miit.gov.cn/",
            "公安联网备案": "https://beian.mps.gov.cn/",
            "算法/生成式AI/深度合成/区块链备案": "https://beian.cac.gov.cn/",
        },
        "disclaimer": "仅为目标站点的只读主动探测线索；备案/许可状态须在上述官方系统人工查询核实，不得据此直接下 P0 结论。",
    }

    if args.out:
        from pathlib import Path
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"# 网站主动探测摘要 — {args.url}")
    print(f"- 最终地址：{resp['final_url']}（HTTP {resp['status']}，错误：{resp['error'] or '无'}）")
    print(f"- DNS 解析：{', '.join(report['dns']['addresses']) or '解析失败'}")
    if report["tls"].get("issuer"):
        print(f"- TLS：{report['tls'].get('tls_version')}，签发者 {report['tls']['issuer']}，到期 {report['tls'].get('not_after')}")
    print(f"- 页面标题：{page.title[:120] or '(空)'}")
    print(f"- ICP 备案号：{', '.join(icp_numbers) or '未发现'}；ICP 证/许可：{', '.join(icp_licenses) or '未发现'}")
    print(f"- 公安网备号：{', '.join(police_numbers) or '未发现'}；算法备案号：{', '.join(algorithm_numbers) or '未发现'}")
    print(f"- 官方备案链接：{', '.join(k for k, v in official_links.items() if v) or '未发现'}")
    print(f"- 缺失安全响应头：{', '.join(missing_headers) or '无'}")
    print("- 分类链接发现：" + "；".join(f"{k} {len(v)}" for k, v in report["page"]["classified_links"].items()))
    print("\n## 线索（需人工复核）")
    for c in clues:
        print(f"- {c}")
    if args.out:
        print(f"\nJSON 已写入：{Path(args.out).resolve()}")
    print("\n注意：备案/许可真实状态请到官方系统查询核实，本工具不绕过验证码或登录。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

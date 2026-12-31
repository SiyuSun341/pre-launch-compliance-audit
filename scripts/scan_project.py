#!/usr/bin/env python3
"""Read-only static pre-launch compliance/evidence scanner.

Usage:
    python scan_project.py <PROJECT_ROOT> [--out <report.json>] [--max-files 4000]

Produces deterministic clues only. Never modifies or deletes project files.
All legal conclusions must be drawn against official sources in
references/regulation-catalog.md after human/code verification.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SKIP_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "dist", "build", ".next", ".nuxt",
    "target", "vendor", "__pycache__", ".venv", "venv", "env", ".idea",
    ".vscode", ".workbuddy", "coverage", ".tox", ".gradle", "bin", "obj",
    "Pods", ".cache", ".pytest_cache", ".mypy_cache", ".angular", "out",
    ".turbo", "storybook-static", "site-packages",
}

SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pdf", ".doc", ".docx",
    ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".7z", ".tar", ".gz",
    ".bz2", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".pyc", ".pyo", ".so",
    ".dll", ".exe", ".dylib", ".class", ".jar", ".war", ".wasm", ".min.js",
    ".map", ".lock", ".sqlite", ".db", ".bin", ".dat", ".DS_Store",
}

MAX_FILE_BYTES = 512 * 1024
MAX_LINE_LEN = 4000
MAX_FINDINGS_PER_RULE = 30

RULE_DEFS = {
    "private_key": {
        "category": "secrets", "severity": "P0",
        "title": "疑似私钥或高敏凭证硬编码",
        "pattern": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9]{20,}\b|\bghp_[A-Za-z0-9]{30,}\b|\bAIza[0-9A-Za-z_-]{35}\b",
        "check": "立即轮换凭证并移出代码库，改用密钥管理服务/环境变量；复核《网络安全法》第 21 条与《网络数据安全管理条例》第 9 条",
    },
    "generic_secret": {
        "category": "secrets", "severity": "P0",
        "title": "配置文件中疑似明文口令/密钥",
        "pattern": r"(?i)(?:password|passwd|secret[_-]?key|api[_-]?key|access[_-]?token|db[_-]?pass)\s*[:=]\s*['\"](?!\$\{?|<|example|changeme|your_|xxx|placeholder|test|dummy)[A-Za-z0-9_\-./+]{8,}['\"]",
        "check": "确认是否为真实凭据；真实凭据立即轮换并移至配置中心/密钥管理",
    },
    "insecure_http": {
        "category": "transport", "severity": "P1",
        "title": "疑似明文 HTTP 生产地址",
        "pattern": r"https?://[^\s'\"<>`]+",
        "check": "排除 localhost/127.0.0.1/命名空间 URL 后，生产接口与资源统一改 HTTPS；启用 HSTS",
    },
    "debug_exposure": {
        "category": "engineering", "severity": "P1",
        "title": "疑似调试开关或过宽跨域配置",
        "pattern": r"(?i)(?:FLASK_DEBUG\s*=\s*True|DEBUG\s*=\s*True|ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]|spring-boot-starter-actuator|/swagger-ui|/actuator/)",
        "check": "生产环境关闭调试/文档接口，CORS 改白名单并禁止与凭证同用",
    },
    "pii_logging": {
        "category": "privacy", "severity": "P1",
        "title": "日志中疑似输出个人信息或凭证",
        "pattern": r"(?i)(?:console\.log|print|logger\.(?:info|debug|warn|error)|logging\.(?:info|debug|warning|error))\s*\([^)]{0,300}(?:phone|mobile|idcard|id_card|身份证|手机号|password|passwd|token|secret|银行卡|bank_card|request\.body)",
        "check": "脱敏手机号/身份证/银行卡/令牌与请求体，禁止原样落盘；复核《个人信息保护法》第 51 条",
    },
    "android_perm": {
        "category": "permission", "severity": "P1",
        "title": "Android 高风险权限声明",
        "pattern": r'android:name="android\.permission\.(READ_SMS|SEND_SMS|READ_CONTACTS|WRITE_CONTACTS|ACCESS_FINE_LOCATION|ACCESS_BACKGROUND_LOCATION|CAMERA|RECORD_AUDIO|READ_EXTERNAL_STORAGE|WRITE_EXTERNAL_STORAGE|SYSTEM_ALERT_WINDOW|QUERY_ALL_PACKAGES|READ_PHONE_STATE)"',
        "check": "逐项核验功能必要性、动态申请与隐私政策声明；拒绝非必要权限不得阻断基本功能",
    },
    "ios_perm": {
        "category": "permission", "severity": "P1",
        "title": "iOS 敏感权限用途声明",
        "pattern": r"<key>NS(?:Location|Camera|Microphone|PhotoLibrary|Contacts|Calendars|FaceID|Health|Bluetooth)[A-Za-z]*UsageDescription</key>",
        "check": "核对用途描述与实际功能一致、最小必要；与 App Store 隐私清单一致",
    },
    "sdk_signal": {
        "category": "third_party", "severity": "info",
        "title": "检测到第三方 SDK / 统计 / 支付 / 地图线索",
        "pattern": r"(?i)(umeng|友盟|jpush|极光|getui|个推|sensors|数数| FirebaseAnalytics|google-analytics|gtag\(|sentry|appsflyer|adjust|amplitude|mixpanel|amap|高德地图|baidu-map|百度地图|alipay-sdk|wxpay|wechatpay|stripe|paypal|腾讯云 IM|tim-sdk|rongcloud|环信)",
        "check": "编制第三方 SDK 清单，在隐私政策中列明接收方与共享目的，取得必要单独同意；复核《网络数据安全管理条例》第 12、21 条",
    },
    "ai_signal": {
        "category": "ai", "severity": "P1",
        "title": "检测到 AI / 生成式能力线索",
        "pattern": r"(?i)(openai|anthropic|langchain|llama|deepseek|qwen|通义千问|文心一言|智谱|chatglm|生成式|大模型|AIGC|diffusion|whisper|text-to-speech|AI生成|生成合成)",
        "check": "核查算法备案、生成式 AI 备案/登记、安全评估、显式与隐式标识（GB 45438-2025）；如为情感陪伴另核查拟人化互动办法",
    },
    "ugc_signal": {
        "category": "content", "severity": "P1",
        "title": "检测到 UGC / 社区 / 直播 / 即时通讯线索",
        "pattern": r"(?i)(跟帖|评论|弹幕|发帖|论坛|社区|直播间|网络直播|群组|群聊|即时通讯|私信|论坛|user[-_]?generated|comment[-_]?list|bullet[-_]?chat|message[-_]?send)",
        "check": "核查实名认证、内容审核、先审后发、举报入口、违法信息处置、日志留存与上线前安全评估",
    },
    "commerce_signal": {
        "category": "commerce", "severity": "info",
        "title": "检测到交易 / 支付 / 电商线索",
        "pattern": r"(?i)(支付宝|微信支付|订单|购物车|商城|商品详情|在线支付|checkout|payment[-_]?intent|create[-_]?order|stripe\.checkout)",
        "check": "核查经营主体公示、平台规则公示、交易与直播回放留存期限、涉税信息报送、消费者权益条款",
    },
    "crossborder_signal": {
        "category": "data", "severity": "info",
        "title": "检测到境外服务或跨境部署线索",
        "pattern": r"(?i)(\baws\b|azure|gcp|cloudflare|heroku|vercel|netlify|海外节点|境外服务器|数据出境|跨境|overseas|cross[-_]?border)",
        "check": "核查境外是否可访问境内数据；按《促进和规范数据跨境流动规定》判断豁免/标准合同/认证/安全评估路径",
    },
    "face_signal": {
        "category": "privacy", "severity": "P1",
        "title": "检测到人脸识别 / 生物识别线索",
        "pattern": r"(?i)(人脸识别|face[-_]?recognition|face[-_]?verify|liveness|活体检测|faceid|swiper.*face)",
        "check": "核查单独同意、事前个人信息保护影响评估、非人脸替代方案与达到 10 万人存储后的备案义务",
    },
}

LOCAL_OR_NS = (
    "localhost", "127.0.0.1", "0.0.0.0", "w3.org", "schemas.", "xmlns",
    "maven.apache.org", "gradle.org", "example.com", "127.0.0.2", "[::1]",
)

CONFIG_HEADER_FILES = {
    "nginx.conf", "web.config", ".htaccess", "vercel.json", "netlify.toml",
    "next.config.js", "next.config.mjs", "next.config.ts", "Dockerfile",
    "docker-compose.yml", "docker-compose.yaml", "server.js", "app.js",
    "index.js", "main.go", "application.yml", "application.properties",
}

STACK_MARKERS = {
    "Node.js/npm": "package.json",
    "Python/pip": "requirements.txt",
    "Python/poetry": "pyproject.toml",
    "Java/Maven": "pom.xml",
    "Java/Gradle": "build.gradle",
    "Go": "go.mod",
    "Rust": "Cargo.toml",
    "PHP/Composer": "composer.json",
    "Docker": "Dockerfile",
    "Nginx": "nginx.conf",
    "Android": "AndroidManifest.xml",
    "iOS": "Info.plist",
    "WeChat Mini Program": "project.config.json",
    "Vite": "vite.config.js",
    "Next.js": "next.config.js",
}


def iter_files(root: Path, max_files: int):
    """Yield text candidate files; return (files, truncated)."""
    scanned = 0
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            if name in SKIP_DIRS or Path(name).suffix.lower() in SKIP_EXT:
                continue
            full = Path(dirpath) / name
            try:
                if not full.is_file() or full.is_symlink():
                    continue
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            scanned += 1
            if scanned > max_files:
                truncated = True
                return scanned, truncated
            yield full
    return scanned, truncated


def read_text(path: Path):
    try:
        raw = path.read_bytes()
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return None


def rel(root: Path, path: Path):
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def main():
    ap = argparse.ArgumentParser(description="Read-only pre-launch compliance evidence scanner")
    ap.add_argument("root", help="project root directory")
    ap.add_argument("--out", help="optional path to write JSON report")
    ap.add_argument("--max-files", type=int, default=4000)
    args = ap.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"ERROR: not a directory: {root}", file=sys.stderr)
        sys.exit(2)

    compiled = {k: re.compile(v["pattern"]) for k, v in RULE_DEFS.items()}
    findings = []
    rule_counts = {k: 0 for k in RULE_DEFS}
    file_count = 0
    truncated = False
    has_html = False
    has_icp = False
    has_privacy = False
    privacy_files = []
    header_config_files = []
    env_files = []
    dependency_files = []
    found_markers = set()

    for path in iter_files(root, args.max_files):
        file_count += 1
        rpath = rel(root, path)
        name = path.name.lower()
        suffix = path.suffix.lower()

        for marker_name, marker_file in STACK_MARKERS.items():
            if name == marker_file.lower():
                found_markers.add(marker_name)
        if name == "app.json" and (root / "project.config.json").exists():
            found_markers.add("WeChat Mini Program")
        if suffix in {".html", ".htm", ".jsx", ".tsx", ".vue", ".jsp", ".asp", ".aspx", ".ejs", ".ftl", ".twig"}:
            has_html = True
        if any(k in name for k in ("privacy", "隐私", "user-agreement", "用户协议", "terms", "个人信息处理规则", "隐私保护指引")):
            privacy_files.append(rpath)
        if name in CONFIG_HEADER_FILES or name.endswith((".conf", ".config.js", ".config.ts", ".config.mjs")):
            header_config_files.append(rpath)
        if name.startswith(".env"):
            env_files.append(rpath)
        if name in {"package.json", "requirements.txt", "pyproject.toml", "pom.xml",
                    "build.gradle", "go.mod", "Cargo.toml", "composer.json"}:
            dependency_files.append(rpath)

        text = read_text(path)
        if text is None:
            continue

        if "ICP备" in text or "beian.miit.gov.cn" in text or "公网安备" in text:
            has_icp = True
        if "隐私政策" in text or "个人信息处理规则" in text or "隐私保护指引" in text:
            has_privacy = True

        for lineno, line in enumerate(text.splitlines(), 1):
            if len(line) > MAX_LINE_LEN:
                line = line[:MAX_LINE_LEN]
            for key, pattern in compiled.items():
                if rule_counts[key] >= MAX_FINDINGS_PER_RULE:
                    continue
                for m in pattern.finditer(line):
                    evidence = m.group(0).strip()[:240]
                    if key == "insecure_http" and any(x in evidence for x in LOCAL_OR_NS):
                        continue
                    rule_counts[key] += 1
                    findings.append({
                        "id": f"F-{len(findings)+1:04d}",
                        "rule": key,
                        "category": RULE_DEFS[key]["category"],
                        "severity_hint": RULE_DEFS[key]["severity"],
                        "title": RULE_DEFS[key]["title"],
                        "file": rpath,
                        "line": lineno,
                        "evidence": evidence,
                        "official_check": RULE_DEFS[key]["check"],
                    })
                    break

    # Aggregate / absence signals
    aggregates = []
    if has_html and not has_icp:
        aggregates.append({
            "id": "A-0001", "rule": "icp_footer_missing", "category": "access",
            "severity_hint": "P1", "title": "项目内未发现 ICP 备案号/公安联网备案号或工信部备案系统链接",
            "file": "(全项目 HTML/模板)", "line": 0, "evidence": "未匹配 ICP备 / beian.miit.gov.cn / 公网安备",
            "official_check": "核验是否已备案并在首页显著位置/底部中央标明，链接 beian.miit.gov.cn；若由网关或外部模板注入，请提供线上首页截图（《互联网信息服务管理办法》第 12 条；《非经营性互联网信息服务备案管理办法》第 13 条）",
        })
    if not has_privacy and not privacy_files:
        aggregates.append({
            "id": "A-0002", "rule": "privacy_policy_missing", "category": "privacy",
            "severity_hint": "P1", "title": "项目内未发现隐私政策/个人信息处理规则/用户协议",
            "file": "(全项目)", "line": 0, "evidence": "未匹配隐私政策 / 个人信息处理规则 / 隐私保护指引，也无相关文件名",
            "official_check": "补齐集中公开、易于访问的隐私政策与用户协议，含《网络数据安全管理条例》第 21 条全部要素；如通过后台 CMS 下发，提供线上可访问链接",
        })
    for hc in header_config_files[:20]:
        aggregates.append({
            "id": f"A-HDR-{len(aggregates)+1}", "rule": "security_headers_review", "category": "engineering",
            "severity_hint": "P2", "title": "需复核安全响应头与 HSTS/CSP",
            "file": hc, "line": 0, "evidence": "服务器/应用配置文件，需人工确认响应头",
            "official_check": "确认线上响应含 Strict-Transport-Security、Content-Security-Policy、X-Content-Type-Options、X-Frame-Options、Referrer-Policy；若由 CDN/网关注入，提供 curl -I 结果",
        })
    for ef in env_files[:10]:
        aggregates.append({
            "id": f"A-ENV-{len(aggregates)+1}", "rule": "env_file_present", "category": "secrets",
            "severity_hint": "P1", "title": "项目内存在 .env 文件",
            "file": ef, "line": 0, "evidence": "环境变量文件",
            "official_check": "确认 .env 已加入 .gitignore / 未进入版本库，且不含真实生产凭证",
        })
    for df in dependency_files[:10]:
        aggregates.append({
            "id": f"A-DEP-{len(aggregates)+1}", "rule": "dependency_audit", "category": "engineering",
            "severity_hint": "P2", "title": "存在依赖清单，建议运行漏洞扫描",
            "file": df, "line": 0, "evidence": "依赖声明文件",
            "official_check": "执行对应生态的官方漏洞审计工具（npm audit / pip-audit 等）并记录高危项整改结果",
        })
    if "WeChat Mini Program" in found_markers:
        aggregates.append({
            "id": "A-MP-0001", "rule": "miniprogram_filing", "category": "access",
            "severity_hint": "P1", "title": "识别为微信小程序，需核验备案与用户隐私保护指引",
            "file": "project.config.json", "line": 0, "evidence": "存在 project.config.json 与 app.json",
            "official_check": "依据《关于开展移动互联网应用程序备案工作的通知》及微信公众平台备案通知，未备案不得上架；同时核对用户隐私保护指引与服务类目资质",
        })

    findings.extend(aggregates)

    report = {
        "tool": "pre-launch-compliance-audit/scan_project.py",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root": root.as_posix(),
        "read_only": True,
        "files_scanned": file_count,
        "truncated": truncated,
        "stack_markers": sorted(found_markers),
        "privacy_files": privacy_files[:20],
        "dependency_files": dependency_files[:20],
        "rule_counts": rule_counts,
        "findings": findings,
        "disclaimer": "仅为静态线索发现，不等于合规结论；法规依据须以 references/regulation-catalog.md 所列官方原文为准。",
    }

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    # Markdown summary to stdout
    print(f"# 静态扫描摘要 — {root.name}")
    print(f"- 扫描文件数：{file_count}" + ("（已达上限，结果不完整）" if truncated else ""))
    print(f"- 识别技术栈/形态：{', '.join(sorted(found_markers)) or '未识别'}")
    print(f"- 线索数：{len(findings)}（P0 提示 {sum(1 for f in findings if f['severity_hint']=='P0')}，P1 提示 {sum(1 for f in findings if f['severity_hint']=='P1')}，P2/信息 {sum(1 for f in findings if f['severity_hint'] in ('P2','info'))}）")
    print()
    print("| ID | 级别提示 | 类别 | 标题 | 位置 | 证据 |")
    print("|---|---|---|---|---|---|")
    for f in findings[:120]:
        title = f["title"].replace("|", "\\|")
        ev = f["evidence"].replace("|", "\\|").replace("\n", " ")
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"| {f['id']} | {f['severity_hint']} | {f['category']} | {title} | `{loc}` | `{ev}` |")
    if len(findings) > 120:
        print(f"\n（另有 {len(findings)-120} 条，详见 JSON 输出）")
    if args.out:
        print(f"\nJSON 已写入：{Path(args.out).resolve()}")
    print("\n注意：以上仅为静态线索，必须结合官方原文与人工/运行态核验后才能写入风险报告。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

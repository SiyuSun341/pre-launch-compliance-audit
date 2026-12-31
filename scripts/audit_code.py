#!/usr/bin/env python3
"""Structured code evidence extraction for pre-launch compliance review.

Usage:
    python audit_code.py <PROJECT_ROOT> [--out <evidence-code.json>] [--max-files 4000]

Complements scan_project.py: builds a "target profile" from code evidence —
feature signals, personal-data API calls, third-party SDK inventory, outbound
hosts, consent/privacy-policy text coverage, AI labeling implementation,
minor-protection and reporting entry clues, and declared filing numbers.

Pure standard library, read-only, heuristic (no AST/taint analysis).
Every hit includes file:line so it can be verified by a human or code reviewer.
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan_project as sp  # noqa: E402  (reuse SKIP_DIRS / iter_files / read_text / rel)

RULES = {
    "personal_data_api": {
        "title": "个人信息/敏感权限相关 API 调用",
        "pattern": re.compile(
            r"(?i)(?:geolocation\.getCurrentPosition|navigator\.geolocation|watchPosition|"
            r"getUserMedia|navigator\.mediaDevices|webkitGetUserMedia|"
            r"getClipboardData|clipboard\.readText|navigator\.clipboard|"
            r"CHOICE_LOCATION|ACCESS_FINE_LOCATION|READ_CONTACTS|READ_SMS|"
            r"requestPermissions\s*\(|CLLocationManager|PHPhotoLibrary|CNContactStore|"
            r"wx\.getLocation|wx\.chooseLocation|wx\.getUserInfo|wx\.getUserProfile|"
            r"getSystemInfoSync|getDeviceId|deviceId|idfa|idfv|oaid|imei|macAddress|"
            r"TelephonyManager|getSubscriberId|getSimSerialNumber|"
            r"生物识别|人脸识别|faceID|FaceID|liveness)",
        ),
    },
    "sdk_inventory": {
        "title": "第三方 SDK / 服务依赖",
        "pattern": re.compile(
            r"(?i)(umeng|友盟|jpush|极光推送|getui|个推|sensorsdata|神策|talkingdata|"
            r"firebase|google-analytics|gtag\(|sentry|appsflyer|adjust|amplitude|mixpanel|"
            r"bugly|腾讯移动分析|amap|高德地图|baidu-map|百度地图|mapbox|"
            r"alipay-sdk|wxpay|wechatpay|stripe|paypal|braintree|"
            r"tim-sdk|腾讯云\s*IM|rongcloud|融云|hyphenate|环信|leancloud|"
            r"穿山甲|csj|pangolin|gromore|admob|百度联盟|腾讯广告|"
            r"openai|anthropic|dashscope|通义|wenxin|文心|zhipu|智谱|deepseek|moonshot|"
            r"@tencentcloud|aws-sdk|@aws-sdk|azure|google-cloud)",
        ),
    },
    "outbound_url": {
        "title": "外联网络地址",
        "pattern": re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+"),
    },
    "ai_label_impl": {
        "title": "AI 生成合成标识实现线索",
        "pattern": re.compile(
            r"(?i)(AIGC|ContentProducer|ProduceID|ContentPropagator|PropagateID|"
            r"ai[-_]?generated|generated[-_]?by[-_]?ai|AI生成|人工智能生成|生成合成|显式标识|隐式标识)",
        ),
    },
    "minor_protection": {
        "title": "未成年人保护线索",
        "pattern": re.compile(r"(?i)(未成年人模式|青少年模式|防沉迷|未满14周岁|不满14周岁|年龄校验|实名认证|监护人|消费限额)"),
    },
    "reporting_entry": {
        "title": "投诉举报入口线索",
        "pattern": re.compile(r"(?i)(举报入口|违法信息举报|投诉举报|12377|一键举报|内容举报|用户投诉)"),
    },
    "consent_mechanism": {
        "title": "同意/授权机制线索",
        "pattern": re.compile(
            r"(?i)(单独同意|知情同意|同意隐私政策|勾选同意|consent|privacy[-_]?dialog|"
            r"授权弹窗|拒绝非必要权限|撤回同意|Cookie\s*同意|agreement[-_]?checkbox)",
        ),
    },
    "auth_risk": {
        "title": "认证与存储风险线索",
        "pattern": re.compile(
            r"(?i)(localStorage\.setItem\s*\([^)]*(?:token|password|secret|idcard)|"
            r"addJavascriptInterface|allowUniversalAccessFromFileURLs|"
            r"admin/admin|root/123456|password\s*=\s*['\"]123456|"
            r"verify\s*=\s*False|check_hostname\s*=\s*False|CERT_NONE)",
        ),
    },
    "filing_declaration": {
        "title": "备案编号声明线索",
        "pattern": re.compile(
            r"(?:[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼]"
            r"(?:ICP备\d+号(?:-\d+)?|ICP证\d+号|B[12]-\d+|公网安备\d+号)|网信算备\d+号)",
        ),
    },
}

PRIVACY_ELEMENTS = {
    "处理者名称与联系方式": ("处理者", "联系方式", "客服", "邮箱", "电话"),
    "目的/方式/种类": ("处理目的", "处理方式", "个人信息种类", "收集哪些"),
    "保存期限": ("保存期限", "留存期限", "存储时间", "保留时间"),
    "第三方共享/SDK": ("第三方", "共享", "委托处理", "SDK"),
    "敏感个人信息": ("敏感个人信息", "生物识别", "行踪轨迹", "单独同意"),
    "用户权利与行权路径": ("查阅", "复制", "删除", "更正", "注销", "撤回同意"),
    "未成年人规则": ("未成年人", "不满14周岁", "未满14周岁", "儿童"),
}

OVERSEAS_HOST_HINTS = (
    "amazonaws.com", "googleapis.com", "gstatic.com", "firebaseio.com",
    "firebaseapp.com", "cloudflare.com", "vercel.app", "netlify.app",
    "herokuapp.com", "azurewebsites.net", "s3.", "cloudfront.net",
    "openai.com", "anthropic.com", "sentry.io", "datadoghq.com",
)
LOCAL_HOST_HINTS = ("localhost", "127.0.0.1", "0.0.0.0", "example.com", "w3.org", "schemas.", "[::1]")


def flatten_findings(rule_key, path, lineno, line):
    m = RULES[rule_key]["pattern"].search(line)
    if not m:
        return None
    return {
        "rule": rule_key,
        "title": RULES[rule_key]["title"],
        "file": path,
        "line": lineno,
        "evidence": m.group(0)[:240],
    }


def main():
    ap = argparse.ArgumentParser(description="Structured code evidence extractor")
    ap.add_argument("root", help="project root directory")
    ap.add_argument("--out", help="optional path to write JSON evidence")
    ap.add_argument("--max-files", type=int, default=4000)
    args = ap.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"ERROR: not a directory: {root}", file=sys.stderr)
        return 2

    findings = defaultdict(list)
    outbound_hosts = defaultdict(set)
    sdk_hits = defaultdict(set)
    filing_numbers = set()
    privacy_text = []
    file_count = 0
    truncated = False
    stack_markers = set()

    for path in sp.iter_files(root, args.max_files):
        file_count += 1
        rpath = sp.rel(root, path)
        name = path.name.lower()
        for marker, fname in sp.STACK_MARKERS.items():
            if name == fname.lower():
                stack_markers.add(marker)
        if name == "app.json" and (root / "project.config.json").exists():
            stack_markers.add("WeChat Mini Program")

        text = sp.read_text(path)
        if text is None:
            continue
        if any(k in name for k in ("privacy", "隐私", "user-agreement", "用户协议", "terms", "个人信息处理规则", "隐私保护指引")):
            privacy_text.append(text[:200000])

        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw[:sp.MAX_LINE_LEN]
            for key, cfg in RULES.items():
                if len(findings[key]) >= 100:
                    continue
                item = flatten_findings(key, rpath, lineno, line)
                if not item:
                    continue
                if key == "outbound_url":
                    if any(x in item["evidence"] for x in LOCAL_HOST_HINTS):
                        continue
                    host = re.sub(r"^https?://", "", item["evidence"]).split("/")[0].split("?")[0].split(":")[0]
                    outbound_hosts[host].add(f"{rpath}:{lineno}")
                elif key == "sdk_inventory":
                    sdk_hits[item["evidence"].lower()].add(f"{rpath}:{lineno}")
                elif key == "filing_declaration":
                    filing_numbers.add(item["evidence"])
                findings[key].append(item)

    combined_privacy = "\n".join(privacy_text)
    privacy_coverage = {
        k: any(any(kw in combined_privacy for kw in kws) for kws in kws_tuple)
        for k, kws_tuple in PRIVACY_ELEMENTS.items()
    } if combined_privacy else {}

    overseas_hosts = sorted(h for h in outbound_hosts if any(x in h.lower() for x in OVERSEAS_HOST_HINTS))
    evidence = {
        "tool": "pre-launch-compliance-audit/audit_code.py",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "read_only": True,
        "root": root.as_posix(),
        "files_scanned": file_count,
        "truncated": truncated,
        "stack_markers": sorted(stack_markers),
        "feature_profile": {
            "personal_data_api_hits": len(findings["personal_data_api"]),
            "ai_label_hits": len(findings["ai_label_impl"]),
            "minor_protection_hits": len(findings["minor_protection"]),
            "reporting_entry_hits": len(findings["reporting_entry"]),
            "consent_mechanism_hits": len(findings["consent_mechanism"]),
            "auth_risk_hits": len(findings["auth_risk"]),
        },
        "sdk_inventory": [{"name": k, "locations": sorted(v)[:10]} for k, v in sorted(sdk_hits.items())],
        "outbound_hosts": [{"host": h, "locations": sorted(v)[:10], "overseas_hint": any(x in h.lower() for x in OVERSEAS_HOST_HINTS)}
                           for h, v in sorted(outbound_hosts.items())],
        "overseas_host_hints": overseas_hosts,
        "declared_filing_numbers": sorted(filing_numbers),
        "privacy_policy_files": [sp.rel(root, p) for p in root.rglob("*") if p.is_file() and any(k in p.name.lower() for k in ("privacy", "隐私", "user-agreement", "用户协议", "个人信息处理规则"))][:20],
        "privacy_element_coverage": privacy_coverage,
        "findings": {k: v for k, v in findings.items()},
        "disclaimer": "启发式代码线索，非 AST/污点分析，亦非合规结论；所有命中须人工/代码复核并对照官方原文。",
    }

    if args.out:
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"# 代码证据画像 — {root.name}")
    print(f"- 扫描文件数：{file_count}；技术栈/形态：{', '.join(sorted(stack_markers)) or '未识别'}")
    print(f"- 个人信息/权限 API 命中：{len(findings['personal_data_api'])}；SDK 种类：{len(sdk_hits)}；外联主机：{len(outbound_hosts)}")
    print(f"- 境外云/服务域名线索：{', '.join(overseas_hosts) or '无'}")
    print(f"- 声明的备案/许可编号：{', '.join(sorted(filing_numbers)) or '未发现'}")
    print("- 功能线索计数：" + "，".join(f"{k}={v}" for k, v in evidence["feature_profile"].items()))
    if privacy_coverage:
        missing = [k for k, v in privacy_coverage.items() if not v]
        print(f"- 隐私政策要素覆盖：{sum(privacy_coverage.values())}/{len(privacy_coverage)}；未发现：{', '.join(missing) or '无'}")
    else:
        print("- 未找到独立隐私政策/协议文件，无法核对要素覆盖")
    print("\n## SDK 清单（线索）")
    for sdk in evidence["sdk_inventory"][:30]:
        print(f"- {sdk['name']} — {', '.join(sdk['locations'][:3])}")
    if args.out:
        print(f"\nJSON 已写入：{Path(args.out).resolve()}")
    print("\n注意：所有命中均需复核；备案与法定义务以官方系统查询结果和官方原文为准。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

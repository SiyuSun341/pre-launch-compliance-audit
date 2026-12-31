#!/usr/bin/env python3
"""Official-source-only filing & qualification verification helper.

Usage:
    python check_filing.py [--domain example.com] [--app-name "Demo"] [--entity "xxx公司"]
                           [--icp "京ICP备12345678号-1"] [--police "京公网安备11010102000001号"]
                           [--algorithm-no "网信算备110101xxxx号"]
                           [--site-json probe.json] [--official-result official.html]
                           [--probe-official] [--out filing.json]

Hard rule:
    ALL filing / qualification status comes ONLY from official government portals or
    user-imported official query results. No third-party ICP/WHOIS lookup websites are
    called or cited. Missing official evidence is ALWAYS reported as "待官方核验"
    and is never used as a P0 blocking conclusion by itself.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# Official portals and their official notices (verified 2026-12-31)
OFFICIAL_PORTALS = {
    "icp": {
        "name": "ICP/IP地址/域名信息备案管理系统（ICP备案、App备案、小程序备案查询）",
        "url": "https://beian.miit.gov.cn/",
        "official_notice": "https://www.miit.gov.cn/jgsj/xgj/hlwgl/art/2020/art_b9c05f8e533744f18a8c447f26fcf86c.html",
        "app_filing_notice": "https://wap.miit.gov.cn/zwgk/zcjd/art/2023/art_39b4f1acc36745b98478e0ec3e07128d.html",
        "query_hint": "在官网「ICP备案查询 / 网站 / APP / 小程序」按域名、备案号或主体名称查询；公开查询通常需要图形验证码，需人工完成并保存结果页面或截图。",
    },
    "police": {
        "name": "全国互联网安全管理服务平台（公安联网备案公共查询）",
        "url": "https://beian.mps.gov.cn/",
        "official_notice": "https://app.mps.gov.cn/gdnps/n2257048/n7387898/n7415293/n7415353/n7415434/c10373968/part/10386564.pdf",
        "query_hint": "在官网点击「公共查询」按域名/备案号查询；依据《计算机信息网络国际联网安全保护管理办法》（公安部令第33号）第 12 条，网络正式联通起 30 日内办理。",
    },
    "algorithm": {
        "name": "互联网新技术新应用信息服务备案系统（生成式AI、算法、深度合成、区块链）",
        "url": "https://beian.cac.gov.cn/",
        "official_notice": "https://www.cac.gov.cn/2026-11/09/c_1795978604463007.htm",
        "public_list": "https://www.cac.gov.cn/2022-08/12/c_1661927474338504.htm",
        "query_hint": "2026-11-09 上线，原「互联网信息服务算法备案系统」和「区块链信息服务备案管理系统」同步停止使用；可按主体名称或备案编号查询，并核对网信办持续更新的备案清单公告。",
    },
}

# Province abbreviations & official provincial portal codes from MIIT notice attachment
PROVINCE_PORTALS = {
    "京": "bj", "津": "tj", "沪": "sh", "渝": "cq", "冀": "he", "豫": "ha",
    "云": "yn", "辽": "ln", "黑": "hl", "湘": "hn", "皖": "ah", "鲁": "sd",
    "新": "xj", "苏": "js", "浙": "zj", "赣": "jx", "鄂": "hb", "桂": "gx",
    "甘": "gs", "晋": "sx", "蒙": "nm", "陕": "sn", "吉": "jl", "闽": "fj",
    "贵": "gz", "粤": "gd", "青": "qh", "藏": "xz", "川": "sc", "宁": "nx",
    "琼": "hi",
}
ICP_RE = re.compile(r"^(?P<prov>[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼])ICP备(?P<num>\d+)号(?:-(?P<sub>\d+))?$", re.I)
ICP_LICENSE_RE = re.compile(r"^(?P<prov>[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼])(?:ICP证\d+号|B[12]-\d+)$", re.I)
POLICE_RE = re.compile(r"^(?P<prov>[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼])公网安备(?P<num>\d+)号$", re.I)
ALGORITHM_RE = re.compile(r"^网信算备\d+号$")
UA = "pre-launch-compliance-audit/1.0 (official portal reachability check only)"


def extract_from_site_json(site_json):
    p = Path(site_json)
    if not p.is_file():
        return {"error": f"not found: {p}"}
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        return {"error": f"invalid JSON: {e}"}
    page = d.get("page", {})
    final = urllib.parse.urlparse(d.get("final_url") or d.get("target") or "")
    return {
        "domain": final.hostname or "",
        "icp": (page.get("icp_beian_numbers") or [None])[0],
        "icp_license": (page.get("icp_license_numbers") or [None])[0],
        "police": (page.get("police_beian_numbers") or [None])[0],
        "algorithm_no": (page.get("algorithm_filing_numbers") or [None])[0],
        "official_links_present": page.get("official_links_present", {}),
        "source": str(p.resolve()),
    }


def parse_official_result(path):
    """Parse a user-saved official query result (HTML/text/JSON) into structured text."""
    p = Path(path)
    if not p.is_file():
        return {"error": f"not found: {p}"}
    raw = p.read_text(encoding="utf-8", errors="ignore")
    if p.suffix.lower() == ".json":
        try:
            raw = json.dumps(json.loads(raw), ensure_ascii=False)
        except Exception:
            pass
    text = re.sub(r"<[^>]+>", " ", raw)
    text = re.sub(r"\s+", " ", text).strip()
    nums = {
        "icp": sorted(set(re.findall(r"[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼]ICP备\d+号(?:-\d+)?", text))),
        "police": sorted(set(re.findall(r"[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼]公网安备\d+号", text))),
        "algorithm_no": sorted(set(re.findall(r"网信算备\d+号", text))),
    }
    status_keywords = [k for k in ("已备案", "备案通过", "审核通过", "正常", "有效", "未备案", "注销", "无记录", "不存在") if k in text]
    return {
        "source_file": str(p.resolve()),
        "source_type": "用户导入的官方查询结果（须核对文件确系从官方系统保存）",
        "extracted_numbers": nums,
        "status_keywords": status_keywords,
        "excerpt": text[:1200],
    }


def check_number_format(kind, value):
    if not value:
        return {"provided": None, "format": "未提供", "valid": None, "note": "待官方核验"}
    if kind == "icp":
        m = ICP_RE.match(value) or ICP_LICENSE_RE.match(value)
        note = f"省简称={'ICP备案' if ICP_RE.match(value) else 'ICP许可'}，属地省级系统 {PROVINCE_PORTALS.get(m.group('prov'), '')}.beian.miit.gov.cn" if m else "格式与工信部编号规则不符，需核对"
    elif kind == "police":
        m = POLICE_RE.match(value)
        note = f"省简称匹配，属地 {m.group('prov')}" if m else "格式与公安联网备案编号规则不符，需核对"
    else:
        m = ALGORITHM_RE.match(value)
        note = "格式匹配网信部门备案编号规则" if m else "格式疑似不符，需核对"
    return {"provided": value, "format": "匹配" if m else "存疑", "valid": bool(m), "note": note}


def probe_portals(timeout=8):
    out = {}
    for key, portal in OFFICIAL_PORTALS.items():
        try:
            req = urllib.request.Request(portal["url"], headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                out[key] = {"status": resp.status, "reachable": True, "note": "仅检测可达性，未执行验证码查询"}
        except Exception as e:
            out[key] = {"status": None, "reachable": False, "note": f"{type(e).__name__}: {e}（沙箱/网络限制不代表官网不可用）"}
    return out


def main():
    ap = argparse.ArgumentParser(description="Official-source-only filing verification helper")
    ap.add_argument("--domain")
    ap.add_argument("--app-name")
    ap.add_argument("--entity")
    ap.add_argument("--icp")
    ap.add_argument("--police")
    ap.add_argument("--algorithm-no")
    ap.add_argument("--site-json", help="probe_site.py JSON output")
    ap.add_argument("--official-result", help="user-exported official query result (HTML/text/JSON)")
    ap.add_argument("--probe-official", action="store_true", help="check reachability of official portals only")
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--out", help="optional path to write JSON evidence")
    args = ap.parse_args()

    site = extract_from_site_json(args.site_json) if args.site_json else {}
    official = parse_official_result(args.official_result) if args.official_result else {}

    domain = args.domain or site.get("domain") or ""
    icp = args.icp or site.get("icp") or ""
    police = args.police or site.get("police") or ""
    algorithm = args.algorithm_no or site.get("algorithm_no") or ""

    formats = {
        "icp": check_number_format("icp", icp),
        "police": check_number_format("police", police),
        "algorithm": check_number_format("algorithm", algorithm),
    }

    comparisons = []
    if official.get("extracted_numbers"):
        for key, declared in (("icp", icp), ("police", police), ("algorithm", algorithm)):
            found = official["extracted_numbers"].get(key, [])
            if declared:
                comparisons.append({
                    "type": key,
                    "declared": declared,
                    "official_result": found,
                    "match": declared in found,
                    "status": "官方结果一致" if declared in found else ("官方结果不一致（需人工复核）" if found else "官方结果未含该编号"),
                })
    else:
        comparisons.append({"status": "待官方核验（未导入官方查询结果）"})

    checklist = [
        {
            "type": "ICP/App/小程序备案",
            "official_portal": OFFICIAL_PORTALS["icp"]["url"],
            "query_target": domain or args.app_name or args.entity or "<填写域名/App名称/主体>",
            "status": "待官方核验" if not official else "已导入官方查询结果，需人工核对截图来源",
            "official_notice": OFFICIAL_PORTALS["icp"]["official_notice"],
        },
        {
            "type": "公安联网备案",
            "official_portal": OFFICIAL_PORTALS["police"]["url"],
            "query_target": domain or args.entity or "<填写域名/主体>",
            "status": "待官方核验" if not official else "已导入官方查询结果，需人工核对截图来源",
            "official_notice": OFFICIAL_PORTALS["police"]["official_notice"],
        },
    ]
    if args.app_name or algorithm or args.entity:
        checklist.append({
            "type": "算法/生成式AI/深度合成/区块链备案（如命中相关功能）",
            "official_portal": OFFICIAL_PORTALS["algorithm"]["url"],
            "query_target": args.app_name or args.entity or algorithm or "<填写主体或备案编号>",
            "status": "待官方核验" if not official else "已导入官方查询结果，需人工核对截图来源",
            "official_notice": OFFICIAL_PORTALS["algorithm"]["official_notice"],
        })

    report = {
        "tool": "pre-launch-compliance-audit/check_filing.py",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_policy": "仅使用官方政府系统与官方公告，不调用任何第三方备案/WHOIS 查询服务；无官方证据一律标「待官方核验」。",
        "target": {"domain": domain, "app_name": args.app_name, "entity": args.entity},
        "declared_identifiers": {"icp_or_license": icp, "police": police, "algorithm": algorithm},
        "format_checks": formats,
        "site_declarations": site if site else {"note": "未提供 --site-json"},
        "official_result_import": official if official else {"note": "未提供 --official-result；备案状态未核实"},
        "consistency_checks": comparisons,
        "official_query_checklist": checklist,
        "official_portals": OFFICIAL_PORTALS,
        "portal_reachability": probe_portals(args.timeout) if args.probe_official else None,
        "disclaimer": "本工具不判定备案是否真实有效；仅做编号格式、页面声明一致性与官方查询引导。备案状态必须由人工在官方系统查询并留存截图/回执。",
    }

    if args.out:
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("# 官方备案核验助手摘要")
    print(f"- 目标域名：{domain or '(未提供)'}；主体：{args.entity or '(未提供)'}；应用：{args.app_name or '(未提供)'}")
    print(f"- 页面/输入声明：ICP={icp or '无'}；公安网备={police or '无'}；算法备案={algorithm or '无'}")
    for k, v in formats.items():
        if v["provided"]:
            print(f"- {k} 格式：{v['format']}（{v['note']}）")
    print("- 备案状态：**待官方核验**（除非已导入真实官方查询结果）")
    print("\n## 官方查询入口（必须人工完成验证码/登录查询并留存截图）")
    for c in checklist:
        print(f"- {c['type']}：{c['official_portal']}　查询对象：{c['query_target']}")
    if official.get("status_keywords"):
        print(f"- 已导入官方结果关键词：{', '.join(official['status_keywords'])}")
    for cmp in comparisons:
        if "status" in cmp and cmp.get("type"):
            print(f"- 一致性：{cmp['type']} → {cmp['status']}")
    if args.out:
        print(f"\nJSON 已写入：{Path(args.out).resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

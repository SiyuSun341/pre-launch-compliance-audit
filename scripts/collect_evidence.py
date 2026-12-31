#!/usr/bin/env python3
"""One-shot evidence bundle collector: code scan + code audit + optional live site probe + official filing helper.

Usage:
    python collect_evidence.py <PROJECT_ROOT> [--url https://example.com]
                               [--out-dir <DIR>] [--timeout 10]
                               [--domain ...] [--app-name ...] [--entity ...]
                               [--icp ...] [--police ...] [--algorithm-no ...]
                               [--official-result <file>] [--probe-official]

Writes only into the evidence output directory (default:
<PROJECT_ROOT>/docs/compliance/evidence-YYYY-MM-DD). Never modifies business code.
"""

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent


def run_tool(name, argv):
    cmd = [sys.executable, str(SCRIPTS / name)] + argv
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        return {"tool": name, "returncode": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
    except Exception as e:
        return {"tool": name, "returncode": -1, "stdout": "", "stderr": f"{type(e).__name__}: {e}"}


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return {}


def md_escape(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def main():
    ap = argparse.ArgumentParser(description="Collect pre-launch audit evidence bundle")
    ap.add_argument("root", help="project root directory")
    ap.add_argument("--url", help="optional authorized public URL to probe")
    ap.add_argument("--out-dir", help="evidence output directory")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--domain")
    ap.add_argument("--app-name")
    ap.add_argument("--entity")
    ap.add_argument("--icp")
    ap.add_argument("--police")
    ap.add_argument("--algorithm-no")
    ap.add_argument("--official-result", help="user-exported official query result (HTML/text/JSON)")
    ap.add_argument("--probe-official", action="store_true")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"ERROR: not a directory: {root}", file=sys.stderr)
        return 2
    today = datetime.now().strftime("%Y-%m-%d")
    out_dir = Path(args.out_dir).resolve() if args.out_dir else root / "docs" / "compliance" / f"evidence-{today}"
    out_dir.mkdir(parents=True, exist_ok=True)

    runs = []
    paths = {}

    scan_out = out_dir / "scan.json"
    r = run_tool("scan_project.py", [str(root), "--out", str(scan_out)])
    runs.append(r); paths["scan"] = scan_out

    code_out = out_dir / "code-audit.json"
    r = run_tool("audit_code.py", [str(root), "--out", str(code_out)])
    runs.append(r); paths["code_audit"] = code_out

    if args.url:
        probe_out = out_dir / "site-probe.json"
        r = run_tool("probe_site.py", [args.url, "--out", str(probe_out), "--timeout", str(args.timeout)])
        runs.append(r); paths["site_probe"] = probe_out

    filing_out = out_dir / "filing.json"
    fargs = ["--out", str(filing_out)]
    for k, v in (("domain", args.domain), ("app-name", args.app_name), ("entity", args.entity),
                 ("icp", args.icp), ("police", args.police), ("algorithm-no", args.algorithm_no),
                 ("official-result", args.official_result)):
        if v:
            fargs += [f"--{k}", v]
    if args.probe_official:
        fargs.append("--probe-official")
    if "site_probe" in paths:
        fargs += ["--site-json", str(paths["site_probe"])]
    r = run_tool("check_filing.py", fargs)
    runs.append(r); paths["filing"] = filing_out

    scan = load_json(paths["scan"])
    code = load_json(paths["code_audit"])
    probe = load_json(paths["site_probe"]) if "site_probe" in paths else {}
    filing = load_json(paths["filing"])

    stacks = sorted(set(scan.get("stack_markers", [])) | set(code.get("stack_markers", [])))
    profile = {
        "tool": "pre-launch-compliance-audit/collect_evidence.py",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project_root": root.as_posix(),
        "target_url": args.url,
        "out_dir": out_dir.as_posix(),
        "stack_markers": stacks,
        "files_scanned": scan.get("files_scanned"),
        "scan_findings_count": len(scan.get("findings", [])),
        "tool_runs": [{"tool": x["tool"], "returncode": x["returncode"]} for x in runs],
        "artifacts": {k: str(v) for k, v in paths.items()},
        "disclaimer": "证据线索包，不构成合规结论；法规依据与备案状态均须以官方来源核验。",
    }
    (out_dir / "bundle.json").write_text(json.dumps(profile, ensure_ascii=False, indent=2), encoding="utf-8")

    # Human-readable target profile
    lines = [
        f"# 审查对象画像与证据包 — {root.name}",
        "",
        f"- 生成时间：{profile['generated_at']}",
        f"- 项目路径：`{root.as_posix()}`",
        f"- 线上目标：{args.url or '未提供（仅本地代码证据）'}",
        f"- 识别技术栈/形态：{', '.join(stacks) or '未识别'}",
        f"- 扫描文件数：{scan.get('files_scanned', '?')}；静态线索数：{len(scan.get('findings', []))}",
        "",
        "## 证据文件",
        "",
        "| 类型 | 文件 |",
        "|---|---|",
    ]
    for k, v in paths.items():
        lines.append(f"| {k} | `{v.name}` |")
    lines += ["", "## 代码证据画像", ""]
    fp = code.get("feature_profile", {})
    lines += [
        f"- 个人信息/敏感权限 API 调用命中：{fp.get('personal_data_api_hits', '?')} 处（需逐条核对必要性与单独同意）",
        f"- AI 生成合成标识实现线索：{fp.get('ai_label_hits', '?')} 处",
        f"- 未成年人保护线索：{fp.get('minor_protection_hits', '?')} 处；投诉举报入口线索：{fp.get('reporting_entry_hits', '?')} 处",
        f"- 同意/授权机制线索：{fp.get('consent_mechanism_hits', '?')} 处；认证与存储风险线索：{fp.get('auth_risk_hits', '?')} 处",
        f"- 第三方 SDK 种类：{len(code.get('sdk_inventory', []))}；外联主机：{len(code.get('outbound_hosts', []))}",
        f"- 境外云/服务域名线索：{', '.join(code.get('overseas_host_hints', [])) or '未发现'}",
        f"- 代码内声明的备案/许可编号：{', '.join(code.get('declared_filing_numbers', [])) or '未发现'}",
    ]
    cov = code.get("privacy_element_coverage", {})
    if cov:
        miss = [k for k, v in cov.items() if not v]
        lines.append(f"- 隐私政策要素覆盖：{sum(cov.values())}/{len(cov)}；未发现：{', '.join(miss) or '无'}")
    sdl = code.get("sdk_inventory", [])
    if sdl:
        lines += ["", "### SDK / 依赖线索（前 20 项）", ""]
        for x in sdl[:20]:
            lines.append(f"- `{x['name']}` — {', '.join(x['locations'][:3])}")
    hosts = code.get("outbound_hosts", [])
    if hosts:
        lines += ["", "### 外联主机（前 20 项）", ""]
        for x in hosts[:20]:
            flag = "（境外服务线索）" if x["overseas_hint"] else ""
            lines.append(f"- `{x['host']}`{flag} — {', '.join(x['locations'][:2])}")

    if probe:
        page = probe.get("page", {})
        lines += [
            "",
            "## 线上站点探测",
            "",
            f"- 最终地址：`{probe.get('final_url', '')}`；HTTP {probe.get('http_status', '?')}；错误：{probe.get('error') or '无'}",
            f"- DNS：{', '.join(probe.get('dns', {}).get('addresses', [])) or '解析失败'}",
            f"- TLS：{probe.get('tls', {}).get('issuer') or '未获取'}；到期：{probe.get('tls', {}).get('not_after') or '未获取'}",
            f"- 页面标题：{md_escape(page.get('title', ''))}",
            f"- ICP 备案号：{', '.join(page.get('icp_beian_numbers', [])) or '未发现'}；公安网备号：{', '.join(page.get('police_beian_numbers', [])) or '未发现'}；算法备案号：{', '.join(page.get('algorithm_filing_numbers', [])) or '未发现'}",
            f"- 缺失安全响应头：{', '.join(probe.get('missing_security_headers', [])) or '无'}",
            "",
            "### 线索（需人工复核）",
            "",
        ]
        for c in probe.get("clues", []):
            lines.append(f"- {c}")

    lines += [
        "",
        "## 官方备案核验（必须人工查询）",
        "",
    ]
    for c in filing.get("official_query_checklist", []):
        lines.append(f"- {c['type']}：{c['official_portal']}（查询对象：{c['query_target']}）— **{c['status']}**")
    lines += [
        "",
        "> 本工具不调用第三方备案查询站；无官方查询结果一律记「待官方核验」，不得据此直接给出 P0 阻断结论。",
        "",
        "## 下一步",
        "",
        "1. 按 `SKILL.md` Step 2–3 复核上述线索，并用官方原文确认命中法规与条款。",
        "2. 将相关官方查询结果/截图导入 `check_filing.py --official-result` 完成一致性比对。",
        "3. 复制 `assets/report-template.md` 输出《上线前合规与安全风险报告》。",
    ]
    (out_dir / "target-profile.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"# 证据包已生成：{out_dir}")
    for r in runs:
        print(f"- {r['tool']}: exit={r['returncode']}")
    print(f"- 审查对象画像：{out_dir / 'target-profile.md'}")
    print("\n注意：证据包仅为线索汇总，备案状态与法规依据须以官方来源核验。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

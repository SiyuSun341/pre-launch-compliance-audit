# pre-launch-compliance-audit｜上线前合规与安全审查 Skill

面向**中国大陆公开发布**的代码、网站、Web 应用、App、小程序、桌面软件或 SaaS 的上线前合规与安全审查技能。在正式上线/发布/部署/上架/提审/发版之前，按产品形态与功能触发式判定适用法规，基于项目实际代码与配置取证，输出按 P0/P1/P2 分级的《上线前合规与安全风险报告》，包含可行修改方案、Go/No-Go 上线闸门结论与运营期持续义务清单。

## 硬约束：全部知识来自官方

- 法规名称、发文机关、令号、施行日期、效力状态、条款义务，**一律以政府机关官方原文为准**：`npc.gov.cn` / `flk.npc.gov.cn`、`gov.cn`、`cac.gov.cn`、`miit.gov.cn`（含属地通信管理局）、`samr.gov.cn`、`nppa.gov.cn`、`moj.gov.cn`、`chinalaw.gov.cn`、`tc260.org.cn`，以及目标平台官方公告/开发者文档。
- 禁止将百科、新闻转载、自媒体、律所文章、问答社区作为法规依据；专家解读仅作背景。
- 每条命中法规必须附**官方原文链接 + 核验日期**；查不到官方出处的标「待官方核验」，不得作为 P0 阻断依据。
- 目录基准日：**2026-12-31**；每次出正式报告前须对命中关键法规再做一次官方域名时效核验。

## 目录结构

```text
.
├── SKILL.md                          # 技能主文件：触发条件、工作流、硬约束、自检清单
├── references/
│   ├── regulation-catalog.md         # 官方来源法规目录与触发矩阵（含已废止/草案/配套条目）
│   └── review-checklists.md          # 分领域核查动作、代码检索线索与修复范式
├── assets/
│   └── report-template.md            # 《上线前合规与安全风险报告》模板
└── scripts/
    ├── collect_evidence.py           # 一键证据包编排，生成 target-profile.md 审查对象画像
    ├── scan_project.py               # 快速只读静态扫描（凭证/HTTP/权限/SDK/AI/UGC 线索）
    ├── audit_code.py                 # 深度代码证据提取（敏感 API/SDK/外联域名/隐私要素/AI 标识）
    ├── probe_site.py                 # 单目标网站只读主动探测（DNS/TLS/响应头/页面标识）
    └── check_filing.py               # 官方备案核验助手（仅三大官方系统，导入官方结果比对）
```

### 主动取证工具说明

| 工具 | 主动收集内容 | 边界 |
|---|---|---|
| `collect_evidence.py` | 一键运行全部工具并输出 `docs/compliance/evidence-YYYY-MM-DD/target-profile.md` 与各 JSON | 只写证据目录，不改业务代码 |
| `audit_code.py` | 敏感个人信息 API 调用、第三方 SDK 清单、外联主机与境外云线索、隐私政策要素覆盖、AI 标识实现、同意机制、未成年人/举报入口、备案号声明 | 启发式正则，需人工复核 |
| `probe_site.py` | DNS、TLS 证书、重定向、安全响应头、Cookie 属性、首页备案号及官方链接、隐私/协议/举报/AI 标识入口、robots/sitemap | 仅授权单目标、只读、不爬取/爆破/绕过登录验证码 |
| `check_filing.py` | 备案号格式与页面声明一致性、导入官方查询结果做比对、生成官方查询入口 | **仅官方系统** `beian.miit.gov.cn`、`beian.mps.gov.cn`、`beian.cac.gov.cn`；禁止第三方备案查询站；无官方证据一律标「待官方核验」 |

一键收集证据：

```bash
python scripts/collect_evidence.py "<PROJECT_ROOT>" --url "https://your-site.example"
```

导入官方查询结果做一致性比对：

```bash
python scripts/check_filing.py --site-json "<OUT>/site-probe.json" --official-result "<官方查询结果.html|json|txt>"
```

> 官方备案系统公开查询通常需验证码或登录，请人工查询并保存官方结果页/截图后导入；本工具不会绕过验证，也不推断备案状态。

## 安装（跨客户端通用）

本仓库根目录即是一个标准 Skill 目录（含 `SKILL.md`），可被支持 Skill 的各类 AI 客户端直接引用。

### 方式一：Git Clone

```bash
git clone https://github.com/SiyuSun341/pre-launch-compliance-audit.git
```

将整个目录放入目标客户端的 skills 目录。例如 WorkBuddy 用户级目录：

- Windows：`%USERPROFILE%\.workbuddy\skills\pre-launch-compliance-audit`
- macOS / Linux：`~/.workbuddy/skills/pre-launch-compliance-audit`

其他客户端（Claude Code、Codex、Cursor 等）的 skills 目录位置，请以各平台**官方开发者文档**为准。

### 方式二：下载 ZIP

[下载 main 分支 ZIP](https://github.com/SiyuSun341/pre-launch-compliance-audit/archive/refs/heads/main.zip)，解压后同样将整个目录放入客户端 skills 目录（目录名保持 `pre-launch-compliance-audit`）。

### 方式三：URL 直接引用

需要单文件引用时可使用原始文件地址：

```text
https://raw.githubusercontent.com/SiyuSun341/pre-launch-compliance-audit/main/SKILL.md
```

### 更新

```bash
git -C pre-launch-compliance-audit pull
```

## 使用

安装后，在准备上线时直接说明项目路径与目标平台，例如：

> 项目在 `/path/to/my-app`，准备上线微信小程序，帮我做上线前合规审查。

或显式调用技能（以客户端支持的语法为准，如 `@skill:pre-launch-compliance-audit`）。触发词包括：上线、发布、部署、上架、提审、发版、推正式环境、go-live、launch、上线前风险报告、合规审查、备案/许可判定等。

可在审查前先一键收集证据（不修改业务代码）：

```bash
python scripts/collect_evidence.py "<PROJECT_ROOT>" --url "https://your-site.example"
```

输出内容中新增「审查对象画像与主动取证」小节，汇总技术栈、功能、SDK、外联域名、敏感 API、页面备案声明与线上安全基线。

## 输出内容

1. 上线上下文与假设（产品形态、发布范围、功能开关、数据情况、目标平台）
2. 命中法规表（含官方链接、核验日期、命中原因、证据状态）
3. P0 阻断 / P1 限期 / P2 优化风险清单，每条含证据位置、官方依据、可行修改方案、验收标准、责任角色
4. Go / No-Go / 附条件上线闸门结论
5. 待人工确认清单、目标平台官方审核要求、运营期持续义务与重评触发条件

## 免责声明

本技能产出为工程合规自查与风险提示，不构成法律意见。涉及新闻、出版、游戏、宗教、直播、金融、医疗、面向公众的生成式 AI 等强监管场景，应由法务/合规负责人复核；具体监管口径以主管部门与属地机关最新官方答复为准。

## License

MIT — 见 [LICENSE](./LICENSE)。

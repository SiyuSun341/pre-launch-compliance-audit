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
    └── scan_project.py               # 纯标准库、只读项目静态扫描脚本
```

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

也可单独运行只读扫描脚本做线索发现（不修改业务代码）：

```bash
python scripts/scan_project.py "<PROJECT_ROOT>" --out "<PROJECT_ROOT>/docs/compliance/scan-YYYY-MM-DD.json"
```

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

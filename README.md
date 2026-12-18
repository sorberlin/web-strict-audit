# Web Strict Audit

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Python](https://img.shields.io/badge/Python-3.8%2B%20(stdlib%20only)-3776AB.svg)](./scripts/static_audit_scan.py)
[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-Compatible-6f42c1.svg)](./SKILL.md)

面向 **AI 生成或 AI 深度参与的 Web 应用、SaaS 平台、B 端管理后台与对外门户** 的严格全栈质量验收技能（Agent Skill）。

> **核心信条：遍历不偷懒 · 入表不凑数 · 整改不横跳**

---

## 为什么需要 `web-strict-audit`？

传统 Code Review 工具擅长检查单文件改动中的局部语法与漏洞，但 AI 生成 Web 应用时最常见、最致命的问题往往发生在**跨层缺口与系统性偷懒**：

- **菜单与页面错位**：菜单名、路由 Path、页面标题、挂载组件与后端核心 API 张冠李戴，或残留空壳占位页/幽灵孤儿页。
- **CRUD 隐性残缺**：主实体有新增没编辑/删停用，或把**详情 Tab / Modal 弹窗 / Drawer 抽屉里的子实体**做成“只生不管”；编辑漏回显、可空字段清空报 `500`。
- **前后端契约断裂与吞错**：前端传参后端静默丢弃、`catch` 吞掉异常照样弹“成功”、运行时 Mock 假数组冒充真实持久化、多租户硬编码默认租户导致串户。
- **多轮审计 A↔B 横跳**：第 1 轮 AI 把表格/弹窗从 A 改成 B，第 2 轮又判 B 有问题改回 A，越修越乱、无法收敛。

`web-strict-audit` 通过**确定性脚本 + 标准化审计 SOP + 单向终局裁决**解决上述问题，在真正无阻断问题时干净收敛为 **`0 条缺陷`**。

---

## 核心特性

1. **7+1 维度 45 条量化红线（[audit-rubric.md](./references/audit-rubric.md)）**
   - 覆盖菜单架构（`M-01~07`）、CRUD 闭环（`C-01~07`）、契约与运行时（`K-01~06`）、数据真实性与口径（`D-01~06`）、多租户与表单（`T-01~04`）、交互防呆与视口（`U-01~05`）、权限与安全（`S-01~06`）及可选 C 端官网基线（`P-01~04`）。
2. **`EQ-1 ~ EQ-10` 十大防横跳唯一终局标准**
   - 显式锁定宽表横向滚动 vs 折行、空指标显示 `—`、单角色隐藏跨模块副面板、`<200` 条小表前端全量加载、`<=4` 字段弹窗免脏检查、`403` vs `404` 状态码兼容、`1:1` 单例配置与可选凭证绑定等 10 组高频争议的唯一合规终态。
3. **四种运行模式 + 大仓纵向功能切片**
   - 支持全站初审（只读）、审核并整改、定向模块审核、上线前回归卡点（模式 4 严格锁死仅审上轮未决 + 本次 `git diff`）。
   - 页面超过 25 个时按业务域做**前后端打包的纵向切片**（每片 `<= 8` 页），并统一下发《全局上下文包》防止重复造轮子或漏检全局拦截器。
4. **双确定性 Python 引擎（零第三方依赖 · 只读安全）**
   - [static_audit_scan.py](./scripts/static_audit_scan.py)：支持 Vue / React / Next / Nuxt / Svelte / Angular + FastAPI / Flask / Django / Express / Hono / Nest / Go / Spring，线性 `O(N)` 正则与词法屏蔽注释、`audit-ignore` 校验、`DEV` 分支隔离识别、路由与写契约漂移预判。
   - [verify_audit_report.py](./scripts/verify_audit_report.py)：交付前强制编译器级校验，拦截 `file:line` 越界、行号漂移、代码片段幻觉、跨表计数错位及 `--static-only` 下的静态视觉臆测，并支持同级同模块聚类与 `附 C-2` 销号归档。

---

## 目录结构

```text
web-strict-audit/
├── SKILL.md                      # 技能主入口（触发元数据、4 种模式与 7 步 SOP）
├── references/
│   ├── audit-rubric.md           # 7+1 维度 45 条红线与 EQ-1~EQ-10 终局标准
│   └── report-templates.md       # 标准表 A~D 及 附 C-2 报告模板
├── scripts/
│   ├── static_audit_scan.py      # 跨技术栈确定性静态预扫描器
│   └── verify_audit_report.py    # 报告结构、计数、原文与行号零漂移校验器
├── README.md
├── LICENSE                       # Apache License 2.0
├── NOTICE
├── CHANGELOG.md
├── CONTRIBUTING.md
└── .gitignore
```

---

## 安装与使用

### 1. 在 AI Coding Agent 中使用
兼容 **Antigravity、Claude Code、Codex、Cursor** 等支持 [Agent Skills](https://agentskills.io) 规范的宿主：

- **本地安装**：将整个 `web-strict-audit/` 目录复制到你的 Agent 全局或项目技能目录（例如 `~/.gemini/config/skills/`、`~/.claude/skills/` 或 `<project>/.agents/skills/`）。
- **GitHub 一键安装**：
  ```bash
  npx skills add sorberlin/web-strict-audit
  ```
- **日常触发示例**：
  - `请用 web-strict-audit 对当前项目做一次全站严格审核，只出报告`
  - `上线前按模式 4 对本次 git diff 做回归验收`
  - `仅对系统管理模块做定向严格审核`

### 2. 独立运行确定性脚本（需 Python 3.8+）

```bash
# 1) 运行跨技术栈静态预扫描
python -X utf8 -B scripts/static_audit_scan.py /path/to/project
python -X utf8 -B scripts/static_audit_scan.py /path/to/project --json --out scan.json

# 2) 对生成的审计报告执行 0 行漂移与原文实锤校验（纯静态审计加 --static-only）
python -X utf8 -B scripts/verify_audit_report.py /path/to/project /path/to/audit-report.md --static-only
```

---

## 标准输出产物（表 A ~ 表 D）

| 表格 | 用途 | 核心约束 |
| :--- | :--- | :--- |
| **表 A（10 列）** | 菜单与页面内容一致性盘点 | 受检范围 100% 覆盖；核验菜单/路由/标题/组件/API 五者语义一致 |
| **表 B（14 列）** | 业务实体 CRUD 全生命周期矩阵 | 展开 Tab/弹窗/抽屉子实体；三层贯通标 `✅` / `🔍` / `⚠️` / `⛔` / `⏭️` / `N/A` |
| **表 C（8 列）** | 当前未决客观缺陷台账 | 仅收录通过「入表三问」的 `待修复` 项，按同级同模块聚类；0 缺陷保留标准空行 |
| **附 C-2（7 列）** | 本轮已验证销号归档（可选） | 模式 2/4 已闭环项移入此处，不与未决台账混排 |
| **表 D** | 提测 / 上线审核结论签署单 | 架构裁剪声明、覆盖率、P0/P1/P2 精确计数及 `>= 3` 处正面防线代码锚点 |

---

## 作者与开源协议

- **作者**：林钢 (sorber)（[34914466+sorberlin@users.noreply.github.com](mailto:34914466+sorberlin@users.noreply.github.com)）
- **开源协议**：基于 [Apache License 2.0](./LICENSE) 开源（附带 [NOTICE](./NOTICE) 声明）。

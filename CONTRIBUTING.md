# Contributing to web-strict-audit

感谢你参与共建 `web-strict-audit`！本技能的核心目标是**高精度（Precision-First）、三层贯通、单向收敛不横跳**，所有贡献需守住这一工程底线。

## 1. 贡献类型与规范

### 新增 / 修订审核细则（`references/audit-rubric.md`）
- 每条新规则必须具备**客观可验证的代码或运行时判据**，禁止引入纯主观审美/排版/文案偏好。
- 必须明确标出**最高严重度上限（`P0`/`P1`/`P2`）**与**免报边界（Do-Not-Report）**，若与现有规则存在潜在张力，需同步在 `§2 十大高频冲突唯一终局标准` 中给出唯一合规终态。
- 规则编号需同步至 `scripts/verify_audit_report.py` 的 `RULE_ALLOWED_SEVERITIES`。

### 修改扫描器与报告校验器（`scripts/*.py`）
- **零外部依赖**：仅允许使用 Python 3.8+ 标准库，不得引入第三方 pip 依赖。
- **绝对只读安全**：不得修改被审目标仓库中的任何文件，需保持路径穿越/符号链接（含 Windows Junction）防护。
- **线性复杂度底线**：所有正则与词法扫描必须保证最坏 `O(N)` 时间复杂度，禁止引入回溯炸弹或递归深度风险。
- **协议头要求**：新增或修改的 `.py` 文件顶部必须保留 `# SPDX-License-Identifier: Apache-2.0`。
- 提交前使用不生成缓存字节码的方式检查语法与帮助输出：
  ```bash
  python -X utf8 -B -c "import ast, pathlib; [ast.parse(pathlib.Path(p).read_text(encoding='utf-8')) for p in ('scripts/static_audit_scan.py','scripts/verify_audit_report.py')]; print('SYNTAX_OK')"
  python -X utf8 -B scripts/static_audit_scan.py --help
  python -X utf8 -B scripts/verify_audit_report.py --help
  ```

### 控制 `SKILL.md` 上下文体积
- `SKILL.md` 会在每次技能触发时注入宿主上下文，请保持简明、低冗余；详细细则与表格示例放在 `references/` 中按需加载。

## 2. 提交 Issue 与 Pull Request checklist

- **Bug / 误报 / 漏报反馈**：请附上最小脱敏代码片段、目标技术栈、实际输出与预期裁决。
- **Pull Request**：
  1. 描述改动动机、影响范围及对应的规则/脚本测试验证结果；
  2. 确认未残留 `__pycache__`、临时报告或私密信息。

## 3. 贡献授权声明

根据 [Apache License 2.0](./LICENSE) 第 5 条，你向本仓库有意提交的任何 Contribution，均视为按 Apache-2.0 协议授权纳入本项目。

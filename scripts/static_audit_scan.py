#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 林钢 (sorber) <34914466+sorberlin@users.noreply.github.com>
"""Deterministic static audit pre-scanner for web-strict-audit.

Scans a web codebase (Vue/React/Angular/Svelte/TS/JS frontend + Python/Node/Go/Java/Kotlin backend)
to produce:
  1. Asset inventory candidates (global guardrails/interceptors/middlewares, routes, menus, views, API clients, backend routers, DB models/migrations, docs).
  2. Redline pattern scan results synced 1:1 with audit-rubric.md IDs and severities (with comment/docstring filtering and inline `audit-ignore` support).
  3. Route/View anomaly leads (duplicate route component mounts & orphan unreferenced views, supporting Vite import.meta.glob).
  4. Write-contract drift leads (frontend write calls vs backend router endpoints across FastAPI/Flask/Django/Express/Nest/Go/Spring/Next/Nuxt/SvelteKit).
  5. Noise-filtered CRUD asymmetry leads & API HTTP verb distribution summary.

Pure Python 3.8+ standard library. Read-only. Outputs Markdown (default) or JSON.
"""

from __future__ import annotations

import argparse
from bisect import bisect_left, bisect_right
import json
import os
import posixpath
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SKIP_DIRS = {
    "node_modules",
    ".git",
    ".svn",
    "dist",
    "build",
    "out",
    "staticfiles",
    "htmlcov",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".next",
    ".nuxt",
    ".output",
    ".turbo",
    ".cache",
    "coverage",
    "target",
    "vendor",
    ".idea",
    ".vscode",
    ".pytest_cache",
    ".mypy_cache",
    "site-packages",
    "playwright-report",
    "test-results",
    "storybook-static",
    "temp",
    "tmp",
    ".temp",
    ".tmp",
}

SCAN_EXTS = {
    ".vue",
    ".svelte",
    ".tsx",
    ".jsx",
    ".ts",
    ".js",
    ".mjs",
    ".cjs",
    ".py",
    ".java",
    ".kt",
    ".go",
    ".cs",
    ".php",
    ".rb",
    ".rs",
    ".html",
    ".htm",
    ".sql",
    ".yaml",
    ".yml",
    ".properties",
}

ENV_TEMPLATE_NAMES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.test",
}

MAX_FILE_BYTES = 1_500_000
MAX_SCAN_LINE_CHARS = 4_000

def _sql_stmt_core_for_quote(excl_chars: str) -> str:
    return (
        r"(?<!cannot\s)(?<!not\s)(?<!to\s)"
        rf"(?:SELECT\b[^{excl_chars}\n]{{1,200}}?\bFROM\b"
        r"|INSERT\s+INTO\b"
        r"|UPDATE\s+[A-Za-z0-9_.\"`']+\s+SET\b"
        r"|DELETE\s+FROM\b)"
    )


_SQL_STMT_CORE = _sql_stmt_core_for_quote("")
_SQL_STMT_CORE_DQ = _sql_stmt_core_for_quote('"')
_SQL_STMT_CORE_SQ = _sql_stmt_core_for_quote("'")
_SQL_STMT_CORE_BT = _sql_stmt_core_for_quote("`")
_STR_LIT_INLINE = r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')"""
_SINGLE_LINE_DYN_TAIL = (
    rf"""(?:[ \t]*\+[ \t]*{_STR_LIT_INLINE})*[ \t]*(?:\+[ \t]*(?!["'\s])\S|%[ \t]*(?![\)\s])\S|\.format[ \t]*\()"""
)

_SINGLE_LINE_SQL_INJ_RE = re.compile(
    rf"""f"(?=[^"\n]*\{{)[^"\n]*\b{_SQL_STMT_CORE_DQ}[^"\n]*\{{"""
    rf"""|f'(?=[^'\n]*\{{)[^'\n]*\b{_SQL_STMT_CORE_SQ}[^'\n]*\{{"""
    rf"""|`(?=[^`\n]*\$\{{)[^`\n]*\b{_SQL_STMT_CORE_BT}[^`\n]*\$\{{"""
    rf"""|"(?=[^"\n]*"{_SINGLE_LINE_DYN_TAIL})[^"\n]*\b{_SQL_STMT_CORE_DQ}[^"\n]*"{_SINGLE_LINE_DYN_TAIL}"""
    rf"""|'(?=[^'\n]*'{_SINGLE_LINE_DYN_TAIL})[^"\n]*\b{_SQL_STMT_CORE_SQ}[^'\n]*'{_SINGLE_LINE_DYN_TAIL}""",
    re.IGNORECASE,
)

PATTERNS: List[Tuple[str, str, re.Pattern[str], str]] = [
    (
        "NATIVE_DIALOG",
        "P1/U-01",
        re.compile(r"(?:(?:window|globalThis|self|top)\.(?:confirm|alert|prompt)\s*\(|\b(?:confirm|alert|prompt)\s*\()"),
        "原生弹窗残留（应使用站内统一确认组件）",
    ),
    (
        "PLACEHOLDER_OR_MOCK",
        "P0/D-02,M-02",
        re.compile(
            r"\b(?:mockData|mockList|mockRows|fakeData|sampleRows|dummyData|DEMO_DATA)\b"
            r"|敬请期待|功能开发中|页面开发中|模块建设中|Coming\s+Soon"
        ),
        "运行时 Mock 假数据或用户可见空壳占位文案",
    ),
    (
        "SILENT_TRUNCATION",
        "P1/C-07",
        re.compile(
            r"""(?<![-\w])["']?(?:size|limit|pageSize|page_size|per_page)["']?\s*[:=]\s*(?:50|100|200|500|1000)\b"""
            r"""(?!\s*(?:%|px|rem|em|vh|vw))"""
        ),
        "疑似无分页写死条数拉取（核查数据基数是否 >200 且缺分页参数）",
    ),
    (
        "XSS_UNSAFE_HTML",
        "P0/S-04",
        re.compile(r"v-html\s*=|dangerouslySetInnerHTML|\.innerHTML\s*=|\beval\s*\("),
        "未转义 HTML 渲染或动态 eval 风险（核查是否经白名单清洗）",
    ),
    (
        "SQL_DYNAMIC_OR_INJECTION",
        "P0/S-04,C-04",
        _SINGLE_LINE_SQL_INJ_RE,
        "动态 SQL 拼接/插值线索（排除服务端常量白名单标识符后排查注入）",
    ),
    (
        "HARDCODED_SECRET",
        "P0/S-04",
        re.compile(
            r"""(?:\b(?:sk-(?:proj-|live-|ant-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{20,})\b)"""
            r"""|(?i:\b[A-Za-z0-9_]*(?:api_?key|secret_?key|client_?secret|access_?token|auth_?token|private_?key|db_?password|jwt_?secret|secret)\b)"""
            r"""\s*[:=]\s*["']([A-Za-z0-9_\-\./+=]{12,})["']"""
        ),
        "疑似硬编码密钥 / Token / 密码",
    ),
    (
        "HARDCODED_LOCALHOST",
        "P0/S-04",
        re.compile(r"""["']https?://(?:localhost|127\.0\.0\.1)(?::\d+)?(?:/[^"']*)?["']"""),
        "前端代码包含 localhost/127.0.0.1 地址（核查是否受 DEV 分支隔离，防生产漏配打向用户本机）",
    ),
    (
        "HARDCODED_OPERATOR_OR_DATE",
        "P0/D-03",
        re.compile(
            r"""(?i:\b(?:operator|created_by|updated_by|owner_name)\b\s*[:=]\s*["'][^"']{1,30}["'])"""
            r"""|(?:["']202[0-9]-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])["'])"""
        ),
        "疑似硬编码操作人或固定业务日期字符串",
    ),
    (
        "CODE_TODO_MARKER",
        "INFO/Note",
        re.compile(r"\b(?:TODO|FIXME)\b"),
        "源码注释 TODO/FIXME 留痕（仅作未完工线索核查，非直接缺陷）",
    ),
]

ENV_SECRET_LINE_RE = re.compile(
    r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD))\s*=\s*["']?([^\s#"']{10,})["']?""",
    re.IGNORECASE,
)

_HAS_SQL_KEYWORD_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


def _split_source_lines(text: str) -> List[str]:
    """Split text strictly on \\r\\n, \\r, or \\n (never on \\f/\\v/\\x85 like str.splitlines)."""
    if not text:
        return []
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    if norm.endswith("\n"):
        norm = norm[:-1]
    return norm.split("\n")


_MULTILINE_SQL_STMT_CORE = (
    r"(?<!cannot\s)(?<!not\s)(?<!to\s)"
    r"(?:SELECT\b[\s\S]{1,400}?\bFROM\b"
    r"|INSERT\s+INTO\b"
    r"|UPDATE\s+[A-Za-z0-9_.\"`']+\s+SET\b"
    r"|DELETE\s+FROM\b)"
)
_MULTILINE_SQL_CORE_RE = re.compile(rf"\b{_MULTILINE_SQL_STMT_CORE}", re.IGNORECASE)
_MULTILINE_INTERP_LIT_RE = re.compile(
    r"""\b[rRbBuU]*[fF][rRbBuU]*(?:\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?''')|`(?:\\.|[^`\\])*`"""
)
_SILENT_ERROR_SWALLOW_RE = re.compile(
    r"catch[ \t\r\n]*(?:\([^()\n]{0,240}\)[ \t\r\n]*)?\{(?:[ \t\r\n]|//[^\n]*(?:\n|$)|/\*(?:[^*]|\*(?!/))*\*/)*\}"
    r"|except[ \t]*(?:[^\s:\n][^:\n]{0,240})?:[ \t]*(?:pass\b|(?:#[^\n]*)?\r?\n(?:[ \t]*(?:#[^\n]*)?\r?\n)*[ \t]*pass\b)"
)

MULTILINE_PATTERNS: List[Tuple[str, str, re.Pattern[str], str]] = [
    (
        "SILENT_ERROR_SWALLOW",
        "P0/K-02",
        _SILENT_ERROR_SWALLOW_RE,
        "疑似空 catch / except: pass 静默吞错（结合全局拦截器与降级意图核实）",
    ),
    (
        "SQL_DYNAMIC_OR_INJECTION",
        "P0/S-04,C-04",
        _MULTILINE_SQL_CORE_RE,
        "动态 SQL 拼接/插值线索（排除服务端常量白名单标识符后排查注入）",
    ),
]


_SINGLE_LINE_QUOTED_RE = re.compile(r"""\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\\n])*`""")
_STR_LIT_ATOM = r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')"""
_FIRST_CONCAT_STR_LINE_RE = re.compile(rf"({_STR_LIT_ATOM})[ \t]*(\+)?[ \t]*$")
_CONT_STR_ONLY_LINE_RE = re.compile(rf"^[ \t]*(\+[ \t]*)?({_STR_LIT_ATOM})[ \t]*(\+)?[ \t]*$")
_CONT_STR_DYN_TAIL_RE = re.compile(
    rf"^[ \t]*(\+[ \t]*)?({_STR_LIT_ATOM})[ \t]*(\+[ \t]*\S|%(?![ \t]*[\),])|\.format[ \t]*\()"
)
_TAIL_DYN_OP_LINE_RE = re.compile(rf"^[ \t]*(?:\+(?![ \t]*{_STR_LIT_ATOM}[ \t]*$)|%(?![ \t]*\))|\.format[ \t]*\()")


def _iter_multiline_sql_concat(code_only_text: str) -> List[Tuple[str, str, int, str]]:
    """Single-pass O(N) multiline SQL string concatenation detector (zero regex backtracking across lines)."""
    lines = code_only_text.split("\n")
    n_lines = len(lines)
    if n_lines < 2:
        return []
    line_offsets: List[int] = [0] * n_lines
    off = 0
    for idx_l, ln in enumerate(lines):
        line_offsets[idx_l] = off
        off += len(ln) + 1

    hits: List[Tuple[str, str, int, str]] = []
    idx = 0
    while idx < n_lines:
        m_first = _FIRST_CONCAT_STR_LINE_RE.search(lines[idx])
        if m_first is None:
            idx += 1
            continue
        first_offset = line_offsets[idx] + m_first.start(1)
        run_lits: List[str] = [m_first.group(1)]
        prev_had_plus = bool(m_first.group(2))
        last_lit_idx = idx
        is_dynamic = False
        end_idx = idx
        j = idx + 1
        next_idx = idx + 1

        while j < n_lines:
            blank_j = j
            while blank_j < n_lines and not lines[blank_j].strip():
                blank_j += 1
            if blank_j >= n_lines:
                next_idx = n_lines
                break
            cand = lines[blank_j]
            m_cont = _CONT_STR_ONLY_LINE_RE.match(cand)
            if m_cont is not None:
                run_lits.append(m_cont.group(2))
                prev_had_plus = bool(m_cont.group(3))
                last_lit_idx = blank_j
                j = blank_j + 1
                next_idx = j
                continue
            m_dyn = _CONT_STR_DYN_TAIL_RE.match(cand)
            if m_dyn is not None:
                if not (_HAS_SQL_KEYWORD_RE.search(cand) and _SINGLE_LINE_SQL_INJ_RE.search(cand)):
                    run_lits.append(m_dyn.group(2))
                    is_dynamic = True
                    end_idx = blank_j
                next_idx = blank_j + 1
                break
            stripped_cand = cand.lstrip()
            if (prev_had_plus and stripped_cand and stripped_cand[0] not in (")", "]", "}", ",", ";")) or (
                _TAIL_DYN_OP_LINE_RE.match(cand) is not None
            ):
                is_dynamic = True
                end_idx = blank_j
                next_idx = blank_j + 1
                break
            next_idx = max(last_lit_idx + 1, blank_j)
            break

        if is_dynamic and end_idx > idx:
            combined_sql = " ".join(lit[1:-1] for lit in run_lits)
            if _HAS_SQL_KEYWORD_RE.search(combined_sql) and _MULTILINE_SQL_CORE_RE.search(combined_sql):
                end_char = line_offsets[end_idx] + len(lines[end_idx])
                hits.append(
                    (
                        "SQL_DYNAMIC_OR_INJECTION",
                        "P0/S-04,C-04",
                        first_offset,
                        code_only_text[first_offset:end_char],
                    )
                )
        idx = max(idx + 1, next_idx)
    return hits


def _iter_multiline_findings(code_only_text: str) -> List[Tuple[str, str, int, str]]:
    """Linear O(N) ReDoS-safe multiline finding extractor on comment-stripped `code_only_text`."""
    hits: List[Tuple[str, str, int, str]] = []
    if "catch" in code_only_text or "except" in code_only_text:
        unquoted_code = _SINGLE_LINE_QUOTED_RE.sub(lambda mm: " " * len(mm.group(0)), code_only_text)
        for m in _SILENT_ERROR_SWALLOW_RE.finditer(unquoted_code):
            hits.append(("SILENT_ERROR_SWALLOW", "P0/K-02", m.start(), code_only_text[m.start() : m.end()]))
    if _HAS_SQL_KEYWORD_RE.search(code_only_text):
        for lm in _MULTILINE_INTERP_LIT_RE.finditer(code_only_text):
            lit = lm.group(0)
            if lit.startswith("`"):
                if "\n" not in lit or "${" not in lit:
                    continue
                if _MULTILINE_SQL_CORE_RE.search(lit):
                    hits.append(("SQL_DYNAMIC_OR_INJECTION", "P0/S-04,C-04", lm.start(), lit))
            else:
                if "{" not in lit:
                    continue
                if _MULTILINE_SQL_CORE_RE.search(lit):
                    hits.append(("SQL_DYNAMIC_OR_INJECTION", "P0/S-04,C-04", lm.start(), lit))
        hits.extend(_iter_multiline_sql_concat(code_only_text))
    return hits

# Require explicit target code/rule (not ALL) AND a non-empty reason inside an actual comment
AUDIT_IGNORE_RE = re.compile(
    r"audit-ignore:\s*([A-Za-z0-9_,-]+)\s+(\S[^\n]*)",
    re.IGNORECASE,
)
TRUNCATION_FALSE_POSITIVE_LINE_RE = re.compile(
    r"(?i)(?:\b(?:ref|useState)\s*\(|pageSizes|page_sizes|max_?page_?size|max_?size|default_?page_?size"
    r"|\bQuery\s*\(|query_params\.get|request\.(?:GET|args)\.get|\bmin\s*\("
    r"|\b(?:size|limit|pageSize|page_size|per_page)\s*(?:<=|>=|<|>(?!=)))"
)
PAGINATION_WINDOW_PARAM_RE = re.compile(
    r"\b(?:serverTotal|server_total)\b"
    r"|\b(?:page|pageNum|page_no|current|currentPage)\s*(?:,|\}|:\s*(?!1\b)[a-zA-Z_$])"
    r"|\b(?:offset|cursor|skip)\s*(?:,|\}|:\s*(?!0\b)[a-zA-Z_$])"
)

CREATE_UI_RE = re.compile(
    r"新增|新建|创建(?!时间|日期|人|者|于|方式|来源)|添加|Add\s+[A-Z]|Create\s+(?!Time|Date|At|By)[A-Z]"
)
UPDATE_UI_RE = re.compile(
    r"编辑|修改(?!时间|日期|人|者|于)|(?<!最后|最近)更新(?!时间|日期|人|者|于|日志)|保存修改"
    r"|Edit\s+[A-Z]|Update\s+(?!Time|Date|At|By)[A-Z]"
)
DELETE_UI_RE = re.compile(r"删除|停用|禁用|作废|注销|移除|Delete\s+|Remove\s+|Disable\s+")

PY_PREFIX_RE = re.compile(r"""(?:APIRouter|Blueprint)\s*\([^)]*prefix\s*=\s*["']([^"']+)["']""")
PY_INCLUDE_ROUTER_RE = re.compile(
    r"""include_router\s*\(\s*([a-zA-Z_][\w.]*?)(?:\.router)?\s*,\s*[^)]*prefix\s*=\s*["']([^"']+)["']"""
)
PY_ROUTE_EP_RE = re.compile(
    r"""@(?:[a-zA-Z_]\w*)\.(get|post|put|patch|delete)\s*\(\s*(?:path\s*=\s*)?["']([^"']*)["']""",
    re.IGNORECASE,
)
PY_FLASK_ROUTE_RE = re.compile(
    r"""@(?:[a-zA-Z_]\w*)\.route\s*\(\s*(?:rule\s*=\s*)?["']([^"']+)["'](?:[^)]*methods\s*=\s*[\[(]([^\]\)]+)[\])])?""",
    re.IGNORECASE,
)
JS_BACKEND_EP_RE = re.compile(
    r"""\b(?:router|app|fastify|server|api|route|routes|hono|[a-zA-Z_]\w*(?:Router|Routes))\.(get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
JS_CHAINED_ROUTE_RE = re.compile(
    r"""\b(?:router|app|api|route|routes|[a-zA-Z_]\w*(?:Router|Routes))\.route\s*\(\s*["']([^"']+)["']\s*\)([^;]+)"""
)
JS_CHAINED_VERB_RE = re.compile(r"""\.(get|post|put|patch|delete)\s*\(""", re.IGNORECASE)
JS_MOUNT_ROUTER_RE = re.compile(
    r"""\b(?:app|api|router|server|v1|v2)\.(?:route|use)\s*\(\s*["'](/[^"']+)["']\s*,\s*([a-zA-Z_]\w*)"""
)
JS_DEFAULT_IMPORT_RE = re.compile(
    r"""import\s+([a-zA-Z_]\w*)(?:\s*,\s*\{([^}]+)\})?\s+from\s+["']([^"']+)["']"""
)
NEST_CTRL_PREFIX_RE = re.compile(r"""@Controller\s*\(\s*["']([^"']*)["']\s*\)""")
NEST_EP_RE = re.compile(
    r"""@(Get|Post|Put|Patch|Delete)\s*\(\s*(?:["']([^"']*)["'])?\s*\)"""
)
GO_EP_RE = re.compile(
    r"""\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\s*\(\s*["']([^"']+)["']"""
)
JAVA_CLASS_MAPPING_RE = re.compile(
    r"""@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?["']([^"']+)["']"""
)
JAVA_EP_RE = re.compile(
    r"""@(Get|Post|Put|Patch|Delete)Mapping\s*(?:\(\s*(?:(?:value|path)\s*=\s*)?["']?([^"')]+)?["']?\s*\))?"""
)
NEXT_HANDLER_RE = re.compile(r"""\bexport\s+(?:(?:async\s+)?function\s+|(?:const|let)\s+)(GET|POST|PUT|PATCH|DELETE)\b""")
NUXT_HANDLER_FILE_RE = re.compile(r"\.(get|post|put|patch|delete)\.(?:ts|js|mjs)$", re.IGNORECASE)
DRF_MODEL_VIEWSET_RE = re.compile(r"\bModelViewSet\b")
DRF_READONLY_VIEWSET_RE = re.compile(r"\bReadOnlyModelViewSet\b")
DRF_ACTION_DEF_RE = re.compile(
    r"@action\s*\(([^)]*)\)\s*(?:async\s+)?def\s+([a-zA-Z_]\w*)\s*\(",
    re.IGNORECASE | re.DOTALL,
)
DRF_ROUTER_REGISTER_RE = re.compile(
    r"""\.register\s*\(\s*r?["']([^"']+)["']\s*,\s*([a-zA-Z_][\w.]*)"""
)
PY_CLASS_METHOD_VERB_RE = re.compile(
    r"^\s+(?:async\s+)?def\s+(get|post|put|patch|delete|create|update|partial_update|destroy|list|retrieve)\s*\(",
    re.MULTILINE,
)
DJANGO_URL_PATH_RE = re.compile(r"""\b(?:re_)?path\s*\(\s*r?["']([^"']+)["']""")

_TS_GENERIC_OPT = r"(?:\s*<(?:[^<>;\n]{1,240}|<(?:[^<>;\n]{1,160}|<[^<>;\n]{1,120}>){1,8}>){1,8}>)?"

FRONTEND_HTTP_EP_RE = re.compile(
    rf"""\b(?:http|api|request|axios|client|[a-zA-Z_$][\w$]*(?:Api|Client|Http|Axios|Request))\.(get|post|put|patch|delete|del){_TS_GENERIC_OPT}\s*\(\s*([`'"])([^`'"]+)\2""",
    re.IGNORECASE,
)
FRONTEND_FETCH_EP_RE = re.compile(
    r"""\bfetch\s*\(\s*([`'"])([^`'"]+)\1\s*,\s*\{[^}]{0,200}method\s*:\s*["'](POST|PUT|PATCH|DELETE)["']""",
    re.IGNORECASE | re.DOTALL,
)
FRONTEND_HTTP_ANY_RE = re.compile(
    rf"""\b(?:http|api|request|axios|client|[a-zA-Z_$][\w$]*(?:Api|Client|Http|Axios|Request))\.(get|post|put|patch|delete|del){_TS_GENERIC_OPT}\s*\(""",
    re.IGNORECASE,
)

IMPORT_REF_RE = re.compile(
    r"""(?:import\s+[^;\n]{1,400}?from\s+|import\s*\(\s*|require\s*\(\s*)["']([^"']+)["']"""
)
VITE_GLOB_RE = re.compile(
    r"""import\.meta\.glob(?:Eager)?\s*(?:<[^>]*>)?\s*\(\s*(?:\[([^\]]+)\]|(["'])([^"']+)\2)"""
)
VIEW_STRING_REF_RE = re.compile(r"""["']([a-zA-Z0-9_./@-]+(?:\.(?:vue|tsx|jsx|svelte))?)["']""")

SECRET_FALSE_POSITIVE_RE = re.compile(
    r"(?i)(your[_-]|example|placeholder|changeme|dummy|test[_-]?key|xxx+|\*{3,}|<[^>]+>|\$\{|process\.env|import\.meta\.env|os\.environ)"
)
PROTOCOL_DATE_HEADER_RE = re.compile(
    r"(?i)(anthropic[-_]version|x[-_]api[-_]version|api[-_]?version|compatibilityDate|openapi|schema[-_]version|protocol[-_]?version)"
)
CUSTOM_ASYNC_DIALOG_RE = re.compile(r"\bawait\s+confirm\s*\(|\b(?:confirm|alert|prompt)\s*\(\s*\{")
DIALOG_DECL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:def|function)\s+(?:confirm|alert|prompt)\b"
    r"|\b(?:const|let|var)\s+(?:confirm|alert|prompt)\s*="
    r"|\basync\s+(?:confirm|alert|prompt)\s*\("
    r"|^\s*(?:public\s+|private\s+|protected\s+|static\s+|override\s+|abstract\s+)?(?:async\s+)?(?:confirm|alert|prompt)\s*\([^)]*\)\s*(?::\s*[^{;]+)?\{"
    r"|^\s*(?:readonly\s+|public\s+|private\s+|protected\s+|abstract\s+)?(?:confirm|alert|prompt)\s*\([^)]*\)\s*:\s*[A-Za-z_][\w<>|[\]\s,?]*;"
)
POSITIVE_DEV_ATOM_RE = re.compile(
    r"""^(?:"""
    r"""(?:Boolean\s*\(\s*)?import\.meta\.env\.DEV(?:\s*\))?(?:\s*===\s*true|\s*!==\s*false)?"""
    r"""|(?:true\s*===\s*|false\s*!==\s*)import\.meta\.env\.DEV"""
    r"""|!\s*(?:\(\s*)?import\.meta\.env\.PROD(?:\s*\))?"""
    r"""|import\.meta\.env\.PROD\s*===\s*false|false\s*===\s*import\.meta\.env\.PROD"""
    r"""|import\.meta\.env\.PROD\s*!==\s*true|true\s*!==\s*import\.meta\.env\.PROD"""
    r"""|(?:(?:process|import\.meta)\.env\.)?NODE_ENV\s*===?\s*["']development["']"""
    r"""|["']development["']\s*===?\s*(?:(?:process|import\.meta)\.env\.)?NODE_ENV"""
    r""")$"""
)
STRICT_PROD_COMPLEMENT_ATOM_RE = re.compile(
    r"""^(?:"""
    r"""!\s*(?:\(\s*)?import\.meta\.env\.DEV(?:\s*\))?"""
    r"""|import\.meta\.env\.DEV\s*===\s*false|false\s*===\s*import\.meta\.env\.DEV"""
    r"""|import\.meta\.env\.DEV\s*!==\s*true|true\s*!==\s*import\.meta\.env\.DEV"""
    r"""|(?:Boolean\s*\(\s*)?import\.meta\.env\.PROD(?:\s*\))?(?:\s*===\s*true|\s*!==\s*false)?"""
    r"""|(?:true\s*===\s*|false\s*!==\s*)import\.meta\.env\.PROD"""
    r""")$"""
)
EXPLICIT_PROD_ENV_ATOM_RE = re.compile(
    r"""^(?:"""
    r"""(?:(?:process|import\.meta)\.env\.)?NODE_ENV\s*===?\s*["']production["']"""
    r"""|["']production["']\s*===?\s*(?:(?:process|import\.meta)\.env\.)?NODE_ENV"""
    r""")$"""
)
FALSY_LITERAL_ATOMS = {"false", "0", "null", "undefined", '""', "''"}
TRUTHY_LITERAL_ATOMS = {"true", "1"}
NON_RUNTIME_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|test_[^/]+|tests_[^/]+|[^/]+_tests?|specs?|e2e|cypress|playwright|scripts|migrations|alembic|seeds?|fixtures?|mocks?|mock_servers|_out|archive|backups?)(?:/|$)"
    r"|\.(?:spec|test|e2e|stories)\."
    r"|\.d\.ts$"
    r"|(?:^|/)seed_[^/]+\.py$",
    re.IGNORECASE,
)
ARCHIVED_PATH_RE = re.compile(
    r"(?:^|/)(?:_out|archive|backups?|old|bak)(?:/|$)|\.(?:bak|orig|old)$",
    re.IGNORECASE,
)
NEXT_APP_PAGE_RE = re.compile(r"(?:^|/)app/(?:.+/)?page\.(?:tsx|jsx|ts|js)$", re.IGNORECASE)
SVELTEKIT_PAGE_RE = re.compile(r"(?:^|/)routes/(?:.+/)?\+page\.svelte$", re.IGNORECASE)
ANGULAR_PAGE_RE = re.compile(r"(?:^|/)(?:src/)?app/(?:.+/)?[a-z0-9_.-]+\.(?:component|page)\.ts$", re.IGNORECASE)
BACKEND_DIR_SEGMENTS = {"backend", "server", "manage_admin", "srv", "api-server"}
FRONTEND_DIR_SEGMENTS = {"frontend", "client", "web", "admin_web", "ui"}
HASH_COMMENT_EXTS = {".py", ".rb", ".yaml", ".yml", ".properties", ".sql", ".env"}
VIEW_SUBCOMPONENT_SEGMENTS = {
    "components",
    "component",
    "hooks",
    "composables",
    "utils",
    "helpers",
    "modals",
    "drawers",
    "dialogs",
    "widgets",
    "parts",
    "types",
}

PERM_TOKEN_RE = re.compile(r"""["']([a-z][a-z0-9_-]*(?::[a-z][a-z0-9_-]*){1,2})["']""")
FRONTEND_CAN_BLOCK_RE = re.compile(r"""\bcan(?:Any|All)?\s*\(\s*(\[[^\]]+\]|["'][^"']+["'])""")
FRONTEND_VPERM_RE = re.compile(r'''v-permission(?:\.[a-z]+)*\s*=\s*(?:"([^"]+)"|'([^']+)')''')
FRONTEND_ROUTE_PERM_BLOCK_RE = re.compile(
    r"""(?:ROUTE_PERMISSIONS|permissions?)\s*(?::[^=]+)?=\s*\{(.*?)\}""",
    re.DOTALL,
)
DATATABLE_TAG_RE = re.compile(r"<DataTable\b([^>]*)>", re.DOTALL)
PG_NAIVE_TZ_CAST_RE = re.compile(
    r"""(?:CAST\s*\(\s*:[a-zA-Z_]\w*[^)]*\)|NULLIF\s*\(\s*:[a-zA-Z_]\w*[^)]*\)|:[a-zA-Z_]\w*)\s*::\s*timestamptz\b""",
    re.IGNORECASE,
)
PG_TZ_CONTEXT_RE = re.compile(r"""AT\s+TIME\s+ZONE|["']timezone["']\s*:\s*["']UTC["']""", re.IGNORECASE)
PY_CURRENT_USER_DEF_RE = re.compile(r"^class\s+CurrentUser\b")
PY_CLASS_ATTR_RE = re.compile(r"^\s+([a-zA-Z_]\w*)\s*(?::|=)")
PY_CLASS_METHOD_RE = re.compile(r"^\s+(?:async\s+)?def\s+([a-zA-Z_]\w*)\s*\(")
PY_FUNC_START_RE = re.compile(r"^(async\s+)?def\s+[a-zA-Z_]\w*\s*\(")
PY_PARAM_CURRENT_USER_RE = re.compile(r"\b([a-zA-Z_]\w*)\s*:\s*CurrentUser\b")


def is_single_line_comment(line: str, ext: str = "") -> bool:
    s = line.strip()
    if not s:
        return True
    if s.startswith("//"):
        return True
    if s.startswith("/*"):
        rem = re.sub(r"/\*.*?\*/", "", s).strip()
        return not rem or rem.startswith(("//", "/*"))
    if s.startswith("<!--"):
        rem = re.sub(r"<!--.*?-->", "", s).strip()
        return not rem or rem.startswith(("<!--", "//"))
    if s.startswith("#") and (not ext or ext in HASH_COMMENT_EXTS or ext.startswith(".env")):
        return True
    return False


def _find_unquoted_token(line: str, token: str) -> int:
    in_q: str | None = None
    esc = False
    tlen = len(token)
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_q is not None:
            if ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = None
            continue
        if ch in ('"', "'", "`"):
            in_q = ch
            continue
        if line[i : i + tlen] == token:
            return i
    return -1


def _scan_single_line_comments(
    line: str,
    ext: str,
    in_c_block: bool = False,
    in_html_comment: bool = False,
) -> Tuple[str, str, bool, bool]:
    """Quote-aware single-line code/comment splitter preserving 1:1 column positions for block comments."""
    n = len(line)
    if not n:
        return "", "", in_c_block, in_html_comment
    is_py = ext == ".py"
    is_env = ext == ".env" or ext.startswith(".env.")
    allow_c_block = not is_py and not is_env and ext not in {".yaml", ".yml", ".properties", ".rb"}
    allow_html_block = ext in {".vue", ".svelte", ".html", ".htm", ".xml", ".md"}
    allow_annex_b_html = ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    allow_hash = ext in HASH_COMMENT_EXTS or is_env
    allow_slash = ext in {
        ".vue",
        ".svelte",
        ".tsx",
        ".jsx",
        ".ts",
        ".js",
        ".mjs",
        ".cjs",
        ".java",
        ".kt",
        ".go",
        ".cs",
        ".php",
        ".rs",
    }
    allow_sql_dash = ext == ".sql"

    code_out = list(line)
    comments: List[str] = []
    in_quote: Optional[str] = None
    i = 0

    while i < n:
        if in_c_block:
            end_c = line.find("*/", i)
            if end_c == -1:
                comments.append(line[i:])
                for k in range(i, n):
                    code_out[k] = " "
                return "".join(code_out), " ".join(comments), True, in_html_comment
            comments.append(line[i : end_c + 2])
            for k in range(i, end_c + 2):
                code_out[k] = " "
            in_c_block = False
            i = end_c + 2
            continue

        if in_html_comment:
            end_h = line.find("-->", i)
            if end_h == -1:
                comments.append(line[i:])
                for k in range(i, n):
                    code_out[k] = " "
                return "".join(code_out), " ".join(comments), in_c_block, True
            comments.append(line[i : end_h + 3])
            for k in range(i, end_h + 3):
                code_out[k] = " "
            in_html_comment = False
            i = end_h + 3
            continue

        ch = line[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch in ('"', "'"):
            if ch in line[i + 1 :]:
                in_quote = ch
            i += 1
            continue

        if ch == "`" and not is_py and not is_env:
            if "`" in line[i + 1 :] or ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
                in_quote = "`"
            i += 1
            continue

        if allow_c_block and ch == "/" and i + 1 < n and line[i + 1] == "*":
            end_c = line.find("*/", i + 2)
            if end_c == -1:
                comments.append(line[i:])
                for k in range(i, n):
                    code_out[k] = " "
                return "".join(code_out), " ".join(comments), True, in_html_comment
            comments.append(line[i : end_c + 2])
            for k in range(i, end_c + 2):
                code_out[k] = " "
            i = end_c + 2
            continue

        if ch == "<" and line[i : i + 4] == "<!--":
            is_html_c = allow_html_block or (
                allow_annex_b_html and (not "".join(code_out[:i]).strip() or "-->" in line[i + 4 :])
            )
            if is_html_c:
                end_h = line.find("-->", i + 4)
                if end_h == -1:
                    comments.append(line[i:])
                    for k in range(i, n):
                        code_out[k] = " "
                    return "".join(code_out), " ".join(comments), in_c_block, allow_html_block
                comments.append(line[i : end_h + 3])
                for k in range(i, end_h + 3):
                    code_out[k] = " "
                i = end_h + 3
                continue

        if allow_hash and ch == "#":
            comments.append(line[i:])
            return "".join(code_out[:i]), " ".join(comments), in_c_block, in_html_comment

        if allow_slash and ch == "/" and i + 1 < n and line[i + 1] == "/":
            if not (i > 0 and line[i - 1] == ":" and re.search(r"\b(?:https?|wss?|ftp):$", line[:i], re.IGNORECASE)):
                comments.append(line[i:])
                return "".join(code_out[:i]), " ".join(comments), in_c_block, in_html_comment

        if allow_sql_dash and ch == "-" and i + 1 < n and line[i + 1] == "-":
            comments.append(line[i:])
            return "".join(code_out[:i]), " ".join(comments), in_c_block, in_html_comment

        i += 1

    return "".join(code_out), " ".join(comments), in_c_block, in_html_comment


def analyze_lines_code_and_comments(lines: List[str], ext: str) -> Tuple[List[bool], List[str], List[str]]:
    """Stateful per-file pass returning `(comment_mask, code_parts, comment_parts)` across all lines."""
    mask: List[bool] = []
    code_parts: List[str] = []
    comment_parts: List[str] = []
    in_py_doc: str | None = None
    in_py_fstr: str | None = None
    in_c_block = False
    in_html_comment = False

    for raw_line in lines:
        line = raw_line if len(raw_line) <= MAX_SCAN_LINE_CHARS else raw_line[:MAX_SCAN_LINE_CHARS]
        s = line.strip()
        if ext == ".py":
            if in_py_fstr is not None:
                mask.append(False)
                code_parts.append(line)
                comment_parts.append("")
                if in_py_fstr in s and s.count(in_py_fstr) % 2 == 1:
                    in_py_fstr = None
                continue
            if in_py_doc is not None:
                mask.append(True)
                code_parts.append("")
                comment_parts.append(s)
                if in_py_doc in s and s.count(in_py_doc) % 2 == 1:
                    in_py_doc = None
                continue
            started_doc_full_line = False
            started_fstr_multiline = False
            for delim in ('"""', "'''"):
                if delim not in s:
                    continue
                pos = s.find(delim)
                prefix = s[:pos]
                # Never mask Python f-strings (`f"""..."""`) because they execute runtime interpolation (e.g. SQLi)
                if re.search(r"(?<![A-Za-z0-9_])[rRbBuU]*[fF][rRbBuU]*$", prefix):
                    if s.count(delim) % 2 == 1:
                        in_py_fstr = delim
                        started_fstr_multiline = True
                        break
                    continue
                is_doc_or_multiline_str = pos == 0 or bool(re.search(r"[:=(,\[]\s*[rRbBuU]*$", prefix))
                if not is_doc_or_multiline_str:
                    continue
                cnt = s.count(delim)
                if cnt % 2 == 1:
                    in_py_doc = delim
                    started_doc_full_line = True
                    break
                elif cnt >= 2 and pos == 0:
                    started_doc_full_line = True
                    break
            if started_fstr_multiline:
                mask.append(False)
                code_parts.append(line)
                comment_parts.append("")
                continue
            if started_doc_full_line:
                mask.append(True)
                code_parts.append("")
                comment_parts.append(s)
                continue
            c_part, c_text, _, _ = _scan_single_line_comments(line, ext)
            is_comm = not c_part.strip()
            mask.append(is_comm)
            code_parts.append("" if is_comm else c_part)
            comment_parts.append(s if is_comm else c_text)
        else:
            c_part, c_text, in_c_block, in_html_comment = _scan_single_line_comments(
                line, ext, in_c_block=in_c_block, in_html_comment=in_html_comment
            )
            is_comm = not c_part.strip()
            mask.append(is_comm)
            code_parts.append("" if is_comm else c_part)
            comment_parts.append(s if is_comm else c_text)

    return mask, code_parts, comment_parts


def build_comment_line_mask(lines: List[str], ext: str) -> List[bool]:
    """Return True for lines inside single-line comments or multi-line non-f-string docstrings/block comments."""
    mask, _, _ = analyze_lines_code_and_comments(lines, ext)
    return mask


def split_code_and_inline_comment(line: str, ext: str) -> Tuple[str, str]:
    """Split a source line outside quotes into (code_without_comments, comment_text)."""
    s = line.strip()
    if not s:
        return "", ""
    c_part, c_text, _, _ = _scan_single_line_comments(line, ext)
    if not c_part.strip():
        return "", s
    return c_part, c_text


def check_audit_ignore(
    lines: List[str],
    comment_mask: List[bool],
    line_no: int,
    inline_comment: str,
    code: str,
    rule_ref: str = "",
) -> str | None:
    """Return suppression reason if an actual comment has valid `audit-ignore: <CODE_OR_RULE_ID> <reason>`."""
    comment_sources: List[str] = []
    if inline_comment:
        comment_sources.append(inline_comment)
    if line_no >= 2 and comment_mask[line_no - 2]:
        comment_sources.append(lines[line_no - 2].strip())

    acceptable = {code.upper()}
    for r_id in re.findall(r"[A-Z]-\d{2}", rule_ref.upper()):
        acceptable.add(r_id)

    for ctext in comment_sources:
        cleaned_c = re.sub(r"(?:-->|\*/)\s*$", "", ctext).strip()
        m = AUDIT_IGNORE_RE.search(cleaned_c)
        if not m:
            continue
        raw_targets, reason = m.group(1).strip(), m.group(2).strip()
        if not raw_targets or not reason or not re.search(r"[A-Za-z0-9\u4e00-\u9fff]{2,}", reason):
            continue
        tokens = {t.strip().upper() for t in re.split(r"[,\s]+", raw_targets) if t.strip()}
        if "ALL" in tokens:
            continue
        if tokens & acceptable:
            return reason[:120]
    return None


def _split_top_level_bool_op(expr: str, op: str) -> List[str]:
    parts: List[str] = []
    depth = 0
    in_q: str | None = None
    esc = False
    last = 0
    i = 0
    n = len(expr)
    oplen = len(op)
    while i < n:
        ch = expr[i]
        if esc:
            esc = False
            i += 1
            continue
        if in_q is not None:
            if ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_q = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif depth == 0 and expr[i : i + oplen] == op:
            parts.append(expr[last:i])
            i += oplen
            last = i
            continue
        i += 1
    parts.append(expr[last:])
    return parts


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        valid = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    valid = False
                    break
        if valid and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _is_positive_dev_expr(expr: str) -> bool:
    """Return True iff `expr` being truthy strictly implies DEV mode (never truthy in production/staging)."""
    s = _strip_outer_parens(expr)
    if not s:
        return False
    or_parts = _split_top_level_bool_op(s, "||")
    if len(or_parts) > 1:
        non_falsy = [p for p in or_parts if _strip_outer_parens(p) not in FALSY_LITERAL_ATOMS]
        return bool(non_falsy) and all(_is_positive_dev_expr(p) for p in non_falsy)
    and_parts = _split_top_level_bool_op(s, "&&")
    if len(and_parts) > 1:
        if any(_strip_outer_parens(p) in FALSY_LITERAL_ATOMS or _is_explicit_non_dev_expr(p) for p in and_parts):
            return False
        return any(_is_positive_dev_expr(p) for p in and_parts)
    if s.startswith("!"):
        inner = _strip_outer_parens(s[1:])
        if _is_positive_dev_expr(inner):
            return False
        if _is_strict_prod_complement_expr(inner):
            return True
        return False
    return bool(POSITIVE_DEV_ATOM_RE.fullmatch(s))


def _is_strict_prod_complement_expr(expr: str) -> bool:
    """Return True iff `!expr` strictly implies DEV mode (strict boolean complement `PROD` / `!DEV`)."""
    s = _strip_outer_parens(expr)
    if not s:
        return False
    or_parts = _split_top_level_bool_op(s, "||")
    if len(or_parts) > 1:
        if any(_strip_outer_parens(p) in TRUTHY_LITERAL_ATOMS for p in or_parts):
            return False
        return any(_is_strict_prod_complement_expr(p) for p in or_parts)
    and_parts = _split_top_level_bool_op(s, "&&")
    if len(and_parts) > 1:
        non_truthy = [p for p in and_parts if _strip_outer_parens(p) not in TRUTHY_LITERAL_ATOMS]
        return bool(non_truthy) and all(_is_strict_prod_complement_expr(p) for p in non_truthy)
    if s.startswith("!"):
        inner = _strip_outer_parens(s[1:])
        if _is_positive_dev_expr(inner):
            return True
        return False
    return bool(STRICT_PROD_COMPLEMENT_ATOM_RE.fullmatch(s))


def _is_explicit_non_dev_expr(expr: str) -> bool:
    """Return True iff `expr` being truthy explicitly contradicts DEV mode (e.g. `PROD`, `!DEV`, `NODE_ENV==='production'`)."""
    s = _strip_outer_parens(expr)
    if not s:
        return False
    if _is_strict_prod_complement_expr(s) or EXPLICIT_PROD_ENV_ATOM_RE.fullmatch(s):
        return True
    or_parts = _split_top_level_bool_op(s, "||")
    if len(or_parts) > 1:
        non_falsy = [p for p in or_parts if _strip_outer_parens(p) not in FALSY_LITERAL_ATOMS]
        return bool(non_falsy) and all(_is_explicit_non_dev_expr(p) for p in non_falsy)
    and_parts = _split_top_level_bool_op(s, "&&")
    if len(and_parts) > 1:
        return any(_is_explicit_non_dev_expr(p) for p in and_parts)
    if s.startswith("!"):
        inner = _strip_outer_parens(s[1:])
        return _is_positive_dev_expr(inner)
    return False


def _falsification_implies_non_dev(expr: str) -> bool:
    """Return True iff `expr` being FALSE strictly implies `!DEV` (i.e. `DEV => expr`)."""
    s = _strip_outer_parens(expr)
    if not s:
        return False
    or_parts = _split_top_level_bool_op(s, "||")
    if len(or_parts) > 1:
        return any(_falsification_implies_non_dev(p) for p in or_parts)
    and_parts = _split_top_level_bool_op(s, "&&")
    if len(and_parts) > 1:
        non_truthy = [p for p in and_parts if _strip_outer_parens(p) not in TRUTHY_LITERAL_ATOMS]
        return bool(non_truthy) and all(_falsification_implies_non_dev(p) for p in non_truthy)
    if s.startswith("!"):
        inner = _strip_outer_parens(s[1:])
        return _is_explicit_non_dev_expr(inner)
    return bool(POSITIVE_DEV_ATOM_RE.fullmatch(s))


_REGEX_PRECEDING_KEYWORDS = {
    "return",
    "case",
    "throw",
    "typeof",
    "void",
    "delete",
    "in",
    "instanceof",
    "yield",
    "await",
    "else",
    "do",
    "new",
}
_CONTROL_PAREN_KEYWORDS = {"if", "while", "for", "with"}


def _extract_unaccessed_js_keyword(buf: Sequence[str], word_end_incl: int) -> Tuple[str, int]:
    """Extract identifier ending at `word_end_incl`; return `('', idx)` if preceded by `.` or `#` (property/private)."""
    q = word_end_incl
    while q >= 0 and (buf[q].isalnum() or buf[q] in ("_", "$")):
        q -= 1
    word = "".join(buf[q + 1 : word_end_incl + 1])
    if q >= 0 and buf[q] == "#":
        return "", q
    p = q
    while p >= 0 and buf[p].isspace():
        p -= 1
    if p >= 0 and buf[p] in (".", "#"):
        return "", q + 1
    return word, q + 1


def _scan_js_regex_end(src: str, slash_idx: int) -> int:
    """If `src[slash_idx]` starts a single-line `/.../` RegExp literal, return closing `/` index; else -1."""
    n = len(src)
    if slash_idx + 1 >= n or src[slash_idx + 1] in ("/", "*", "\n", "\r"):
        return -1
    in_class = False
    k = slash_idx + 1
    while k < n and src[k] not in ("\n", "\r"):
        ch = src[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        elif ch == "/" and not in_class:
            return k
        k += 1
    return -1


_SIMPLE_STR_COMMENT_STRIP_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`",
    re.DOTALL,
)
_JS_LINE_TERMINATORS = ("\n", "\r", "\u2028", "\u2029")
_VALID_REGEX_FLAG_CHARS = set("dgimsuvy")


def _is_ident_start_at(src: str, pos: int) -> bool:
    if pos >= len(src):
        return False
    ch = src[pos]
    return ch.isalpha() or ch in ("_", "$") or (ch == "\\" and pos + 1 < len(src) and src[pos + 1] == "u")


def _scan_ident_end(src: str, start_idx: int) -> int:
    n = len(src)
    j = start_idx
    while j < n:
        c = src[j]
        if c.isalnum() or c in ("_", "$"):
            j += 1
            continue
        if c == "\\" and j + 1 < n and src[j + 1] == "u":
            if j + 2 < n and src[j + 2] == "{":
                end_b = src.find("}", j + 3)
                j = (end_b + 1) if end_b != -1 else (j + 2)
            else:
                j = min(n, j + 6)
            continue
        break
    return j


def _skip_ws_and_comments(src: str, pos: int, *, allow_newlines: bool) -> int:
    """Skip ECMAScript whitespace and comments; when `allow_newlines=False`, stop before any newline or multiline comment."""
    n = len(src)
    k = pos
    while k < n:
        c = src[k]
        if c in _JS_LINE_TERMINATORS:
            if not allow_newlines:
                break
            k += 1
            continue
        if c.isspace() or c == "\ufeff":
            k += 1
            continue
        if c == "/" and k + 1 < n:
            if src[k + 1] == "/":
                if not allow_newlines:
                    break
                nl = src.find("\n", k + 2)
                k = (nl + 1) if nl != -1 else n
                continue
            if src[k + 1] == "*":
                ec = src.find("*/", k + 2)
                if ec == -1:
                    return n if allow_newlines else k
                if not allow_newlines and any(lt in src[k + 2 : ec] for lt in _JS_LINE_TERMINATORS):
                    break
                k = ec + 2
                continue
        break
    return k


_EXTENDS_NO_EQ_RE = re.compile(r"\bextends\s+(?!=)")
_EXTENDS_TAIL_RE = re.compile(r"\bextends\s*$")
_TS_ANGLE_ABORT_NL_KW_RE = re.compile(
    r"(?:const|let|var|return|throw|if|for|while|switch|try|debugger|break|continue|function|class)\b"
)
_TS_ANGLE_AFTER_GT_KW_RE = re.compile(r"(?:extends|implements|as|satisfies)\b")
_TS_ANGLE_STMT_START_KW_RE = re.compile(
    r"(?:const|let|var|function|class|interface|type|enum|export|import|return|throw|if|for|while|switch|try|debugger)\b|\}"
)
_TS_ANGLE_BIN_TYPE_KW_RE = re.compile(r"(?:in|instanceof|as|satisfies)\b")
_ASI_IMPORT_CONT_KW_RE = re.compile(r"(?:from|with|assert|as)\b")
_ASI_AS_SATISFIES_KW_RE = re.compile(r"(?:as|satisfies)\b")
_ASI_BIN_CONT_KW_RE = re.compile(r"(?:in|instanceof|as|satisfies)\b")
_ASI_TYPE_CONT_KW_RE = re.compile(r"(?:extends|keyof)\b")
_REGEX_MEMBER_AFTER_RE = re.compile(
    r"\.(?:test|exec|compile|source|flags|global|ignoreCase|multiline|sticky|unicode|dotAll|hasIndices)\b"
)
_OF_OR_IN_KW_RE = re.compile(r"(?:of|in)\b")
_FUNCTION_KW_RE = re.compile(r"function\b")


def _find_jsx_open_tag_end(
    src: str,
    lt_idx: int,
    has_later_jsx_close: bool,
    has_jsx_close_after_fn: Optional[Callable[[int], bool]] = None,
    last_frag_close_idx: int = -2,
) -> str:
    """Classify `<...` at `lt_idx` (when `can_start_expr` is True) as `'fragment'`, `'open'`, `'self'`, or `'none'`."""
    n = len(src)
    if lt_idx + 1 >= n:
        return "none"
    nxt = src[lt_idx + 1]
    if nxt == ">":
        if has_later_jsx_close:
            return "fragment"
        if last_frag_close_idx != -2:
            return "fragment" if last_frag_close_idx >= lt_idx + 2 else "none"
        return "fragment" if src.rfind("</>") >= lt_idx + 2 else "none"
    if not (nxt.isalpha() or nxt in ("_", "$")):
        return "none"
    # Read JSX tag identifier (`div`, `Foo.Bar`, `ns:tag`, `my-el`)
    k = lt_idx + 2
    while k < n and (src[k].isalnum() or src[k] in ("_", "$", ".", ":", "-")):
        k += 1
    first_tok_after_name = _skip_ws_and_comments(src, k, allow_newlines=True)
    # `<T = unknown>(x: T) => x` has `=` directly after the single identifier `T` (illegal in JSX `<Tag attr=...>`)
    if first_tok_after_name < n and src[first_tok_after_name] == "=":
        return "none"
    brace_d = 0
    angle_d = 0
    allow_tag_generics = first_tok_after_name < n and src[first_tok_after_name] == "<"
    in_q: Optional[str] = None
    in_tpl_s = False
    depth0_buf: List[str] = []
    while k < n:
        c = src[k]
        if in_q is not None:
            if c == "\\":
                k += 2
                continue
            if c == in_q:
                in_q = None
            k += 1
            continue
        if in_tpl_s:
            if c == "\\":
                k += 2
                continue
            if c == "`":
                in_tpl_s = False
            k += 1
            continue
        if c == "/" and k + 1 < n and src[k + 1] == "/":
            nl = src.find("\n", k + 2)
            depth0_buf.append(" ")
            k = (nl + 1) if nl != -1 else n
            continue
        if c == "/" and k + 1 < n and src[k + 1] == "*":
            ec = src.find("*/", k + 2)
            depth0_buf.append(" ")
            k = (ec + 2) if ec != -1 else n
            continue
        if c in ('"', "'"):
            in_q = c
            k += 1
            continue
        if c == "`":
            in_tpl_s = True
            k += 1
            continue
        if c == "{":
            brace_d += 1
            k += 1
            continue
        if c == "}":
            if brace_d == 0:
                return "none"
            brace_d -= 1
            k += 1
            continue
        if brace_d == 0:
            if allow_tag_generics and c == "<":
                angle_d += 1
                k += 1
                continue
            if angle_d > 0:
                if c == ">" and (k == 0 or src[k - 1] != "="):
                    angle_d -= 1
                    if angle_d == 0:
                        allow_tag_generics = False
                elif c == ";":
                    return "none"
                k += 1
                continue
            if not c.isspace():
                allow_tag_generics = False
            # Disallow `,` (`<T,>`), TS generic constraints (`<T extends Foo>`), and non-JSX punctuators
            if c in (";", "<", "(", ")", "[", "]", ",", "|", "&", "?"):
                return "none"
            if c == "/" and k + 1 < n and src[k + 1] == ">":
                d0_str = "".join(depth0_buf)
                if _EXTENDS_NO_EQ_RE.search(d0_str):
                    return "none"
                return "self"
            if c == ">":
                d0_str = "".join(depth0_buf)
                if _EXTENDS_NO_EQ_RE.search(d0_str):
                    return "none"
                if has_later_jsx_close:
                    return "open"
                if has_jsx_close_after_fn is not None:
                    return "open" if has_jsx_close_after_fn(k + 1) else "none"
                rest_clean = _SIMPLE_STR_COMMENT_STRIP_RE.sub(" ", src[k + 1 :])
                return "open" if "</" in rest_clean else "none"
            depth0_buf.append(c)
        k += 1
    if brace_d > 0 and angle_d == 0 and not _EXTENDS_TAIL_RE.search("".join(depth0_buf)):
        return "open"
    return "open" if has_later_jsx_close else "none"


def _is_ts_generic_angle_at_expr_end(
    src: str,
    lt_idx: int,
    skip_ws_fn: Optional[Callable[[int], int]] = None,
) -> bool:
    """Return True if `<` at `lt_idx` (when `can_start_expr` is False) opens TS generic type params/args `<...>`."""
    n = len(src)
    if lt_idx + 1 >= n or src[lt_idx : lt_idx + 2] in ("<=", "<<"):
        return False
    max_scan = min(n, lt_idx + 2048)
    angle_d = 1
    brace_d = 0
    paren_d = 0
    brack_d = 0
    in_q: Optional[str] = None
    in_tpl_s = False
    k = lt_idx + 1
    while k < max_scan:
        c = src[k]
        if in_q is not None:
            if c == "\\":
                k += 2
                continue
            if c == in_q or c == "\n":
                in_q = None
            k += 1
            continue
        if in_tpl_s:
            if c == "\\":
                k += 2
                continue
            if c == "`":
                in_tpl_s = False
            k += 1
            continue
        if c == "/" and k + 1 < n and src[k + 1] == "/":
            nl = src.find("\n", k + 2)
            k = (nl + 1) if nl != -1 else n
            continue
        if c == "/" and k + 1 < n and src[k + 1] == "*":
            end_c = src.find("*/", k + 2)
            k = (end_c + 2) if end_c != -1 else n
            continue
        if c in ('"', "'"):
            in_q = c
            k += 1
            continue
        if c == "`":
            in_tpl_s = True
            k += 1
            continue
        if c == "=" and k + 1 < n and src[k + 1] == ">":
            k += 2
            continue
        if c == "{":
            brace_d += 1
            k += 1
            continue
        if c == "}":
            if brace_d == 0:
                return False
            brace_d -= 1
            k += 1
            continue
        if c == "(":
            paren_d += 1
            k += 1
            continue
        if c == ")":
            if paren_d == 0:
                return False
            paren_d -= 1
            k += 1
            continue
        if c == "[":
            brack_d += 1
            k += 1
            continue
        if c == "]":
            if brack_d == 0:
                return False
            brack_d -= 1
            k += 1
            continue
        if brace_d == 0 and paren_d == 0 and brack_d == 0:
            if c in ("\n", "\r"):
                la_nl = skip_ws_fn(k + 1) if skip_ws_fn is not None else _skip_ws_and_comments(src, k + 1, allow_newlines=True)
                if la_nl < n and _TS_ANGLE_ABORT_NL_KW_RE.match(src, la_nl):
                    return False
            if c == ";" or src[k : k + 2] in ("&&", "||", "??", "==", "!=", "++", "--", "+=", "-=", "*=", "/=", "<<"):
                return False
            if c == "=" and src[k : k + 2] != "=>":
                return False
            if c in ("+", "*", "%", "!"):
                return False
            if c == "<":
                if src[k : k + 2] == "<=":
                    return False
                angle_d += 1
                if angle_d > 16:
                    return False
                k += 1
                continue
            if c == ">":
                angle_d -= 1
                if angle_d == 0:
                    m = k + 1
                    crossed_nl = False
                    while m < n:
                        if src[m].isspace():
                            if src[m] == "\n":
                                crossed_nl = True
                            m += 1
                        elif src[m : m + 2] == "//":
                            nl = src.find("\n", m + 2)
                            crossed_nl = True
                            m = (nl + 1) if nl != -1 else n
                        elif src[m : m + 2] == "/*":
                            ec = src.find("*/", m + 2)
                            if ec != -1 and "\n" in src[m : ec + 2]:
                                crossed_nl = True
                            m = (ec + 2) if ec != -1 else n
                        else:
                            break
                    if m >= n:
                        return False
                    mc = src[m]
                    if mc in ("(", "{", "`", ";", ",", ")", "]", "?", ":"):
                        return True
                    if mc == "=" and src[m : m + 2] != "==":
                        return True
                    if _TS_ANGLE_AFTER_GT_KW_RE.match(src, m):
                        return True
                    if crossed_nl and mc != "/" and _TS_ANGLE_STMT_START_KW_RE.match(src, m):
                        return True
                    if mc == "/" and src[m : m + 2] not in ("//", "/*"):
                        rx_try = _scan_js_regex_end(src, m)
                        if rx_try == -1:
                            return True
                        # Validate adjacent RegExp flags (`dgimsuvy` without duplicates)
                        af = rx_try + 1
                        seen_flags: Set[str] = set()
                        while af < n and (src[af].isalnum() or src[af] in ("_", "$")):
                            fch = src[af]
                            if fch not in _VALID_REGEX_FLAG_CHARS or fch in seen_flags:
                                return True
                            seen_flags.add(fch)
                            af += 1
                        raw_after_flags = af
                        af = _skip_ws_and_comments(src, af, allow_newlines=False)
                        if af < n:
                            ac = src[af]
                            if ac in ("{", '"', "'", "`", "~"):
                                return True
                            if ac == "/" and seen_flags and af == raw_after_flags and not src[m + 1 : rx_try].strip():
                                return True
                            if ac.isdigit() or _is_ident_start_at(src, af):
                                if not _TS_ANGLE_BIN_TYPE_KW_RE.match(src, af):
                                    return True
                        return False
                    return False
        k += 1
    return False


def _is_control_header_close_paren(buf: Sequence[str], close_paren_idx: int) -> bool:
    """Return True if `buf[close_paren_idx] == ')'` closes `if (...)`, `while (...)`, `for [await] (...)`, or `with (...)`."""
    if close_paren_idx < 0 or buf[close_paren_idx] != ")":
        return False
    depth = 0
    po = -1
    for k in range(close_paren_idx, -1, -1):
        if buf[k] == ")":
            depth += 1
        elif buf[k] == "(":
            depth -= 1
            if depth == 0:
                po = k
                break
    if po == -1:
        return False
    q = po - 1
    while q >= 0 and buf[q].isspace():
        q -= 1
    if q < 0 or not (buf[q].isalnum() or buf[q] in ("_", "$")):
        return False
    kw, kw_s = _extract_unaccessed_js_keyword(buf, q)
    if kw in _CONTROL_PAREN_KEYWORDS:
        return True
    if kw == "await":
        q2 = kw_s - 1
        while q2 >= 0 and buf[q2].isspace():
            q2 -= 1
        if q2 >= 0 and (buf[q2].isalnum() or buf[q2] in ("_", "$")):
            kw2, _ = _extract_unaccessed_js_keyword(buf, q2)
            return kw2 == "for"
    return False


def _is_postfix_bang(buf: Sequence[str], bang_idx: int) -> bool:
    """Return True if `buf[bang_idx] == '!'` in masked ASI buffer is a TS postfix non-null assertion rather than prefix `!`."""
    q = bang_idx - 1
    while q >= 0 and buf[q].isspace():
        q -= 1
    if q < 0:
        return False
    if buf[q] in ("]", '"', "'"):
        return True
    if buf[q] == ")":
        return not _is_control_header_close_paren(buf, q)
    if buf[q].isalnum() or buf[q] in ("_", "$"):
        if buf[q].isdigit():
            return True
        kw, _ = _extract_unaccessed_js_keyword(buf, q)
        if not kw:
            return True
        return kw not in _REGEX_PRECEDING_KEYWORDS
    return False


def _mask_js_strings_and_comments(src: str, has_later_jsx_close: bool = False, allow_jsx: bool = True) -> str:
    """Single-pass forward JS/TS/JSX lexer blanking string, template, regex, and comment interiors to spaces."""
    out = list(src)
    i = 0
    n = len(src)
    in_q: Optional[str] = None
    in_q_multiline = False
    in_q_blank_quotes = False
    in_tpl = False
    in_line_c = False
    in_block_c = False
    in_block_c_had_nl = False
    in_html_c = False

    stack: List[Dict[str, Any]] = []
    ts_angle_frames = 0
    pending_decl_stack: List[Dict[str, Any]] = []
    top_ternary_q = 0

    can_start_expr = True
    at_stmt_start = True
    after_control_header = False
    prev_was_arrow = False
    prev_was_export_default = False
    just_closed_fn_params = False
    just_closed_non_ctrl_paren = False
    just_saw_label_ident = False
    awaiting_jump_label = False
    in_import_export_stmt = False
    in_var_stmt_depth: Optional[int] = None
    var_decl_no_init_depth: Optional[int] = None
    ts_type_alias_depth: Optional[int] = None
    ts_type_saw_eq = False
    ts_return_type_depth: Optional[int] = None
    prev_kw = ""
    prev_prev_kw = ""
    prev_punc = ""

    ws_memo_from = -1
    ws_memo_to = -1
    next_jsx_close_pos = -2  # -2 = uninitialized, -1 = none to EOF, >= 0 = cached `</` offset
    last_frag_close_idx = src.rfind("</>") if allow_jsx else -1

    def _skip_ws_comments_cached(pos: int) -> int:
        nonlocal ws_memo_from, ws_memo_to
        if ws_memo_from <= pos <= ws_memo_to:
            return ws_memo_to
        res = _skip_ws_and_comments(src, pos, allow_newlines=True)
        ws_memo_from = pos
        ws_memo_to = res
        return res

    def _has_unquoted_jsx_close_after(start_pos: int) -> bool:
        nonlocal next_jsx_close_pos
        if has_later_jsx_close:
            return True
        if next_jsx_close_pos == -1:
            return False
        if next_jsx_close_pos >= start_pos:
            return True
        p = start_pos
        while p < n - 1:
            ch_p = src[p]
            if ch_p == "<" and src[p + 1] == "/":
                next_jsx_close_pos = p
                return True
            if ch_p == "/" and src[p + 1] == "/":
                nl_p = src.find("\n", p + 2)
                p = (nl_p + 1) if nl_p != -1 else n
                continue
            if ch_p == "/" and src[p + 1] == "*":
                ec_p = src.find("*/", p + 2)
                p = (ec_p + 2) if ec_p != -1 else n
                continue
            if ch_p in ('"', "'"):
                nl_p = src.find("\n", p + 1)
                lim_p = nl_p if nl_p != -1 else n
                q_end = p + 1
                closed_q = False
                while q_end < lim_p:
                    qc = src[q_end]
                    if qc == "\\":
                        q_end += 2
                        continue
                    if qc == ch_p:
                        closed_q = True
                        p = q_end + 1
                        break
                    q_end += 1
                if not closed_q:
                    p += 1
                continue
            if ch_p == "`":
                q_end = p + 1
                while q_end < n:
                    qc = src[q_end]
                    if qc == "\\":
                        q_end += 2
                        continue
                    if qc == "`":
                        q_end += 1
                        break
                    q_end += 1
                p = q_end
                continue
            p += 1
        next_jsx_close_pos = -1
        return False

    def _check_newline_asi(nl_idx: int) -> None:
        nonlocal can_start_expr, at_stmt_start, var_decl_no_init_depth, in_var_stmt_depth
        nonlocal ts_type_alias_depth, ts_type_saw_eq, awaiting_jump_label, in_import_export_stmt
        if awaiting_jump_label:
            awaiting_jump_label = False
            can_start_expr = True
            at_stmt_start = True
        if can_start_expr:
            return
        cur_d = len(stack)
        need_import_asi = in_import_export_stmt and cur_d == 0
        need_fn_asi = bool(
            pending_decl_stack
            and pending_decl_stack[-1]["stack_depth"] == cur_d
            and pending_decl_stack[-1]["kind"] == "function"
            and pending_decl_stack[-1]["wait_type_or_heritage"]
            and not pending_decl_stack[-1]["is_expr"]
        )
        need_var_no_init_asi = var_decl_no_init_depth is not None and var_decl_no_init_depth == cur_d
        need_var_stmt_asi = in_var_stmt_depth is not None and in_var_stmt_depth == cur_d and var_decl_no_init_depth is None
        need_type_asi = ts_type_alias_depth is not None and ts_type_alias_depth == cur_d and ts_type_saw_eq
        if not (need_import_asi or need_fn_asi or need_var_no_init_asi or need_var_stmt_asi or need_type_asi):
            return
        la = _skip_ws_comments_cached(nl_idx + 1)
        if need_import_asi and not can_start_expr:
            if la < n and src[la] != "," and not _ASI_IMPORT_CONT_KW_RE.match(src, la):
                in_import_export_stmt = False
                can_start_expr = True
                at_stmt_start = True
        if need_fn_asi and not can_start_expr:
            if la < n and src[la] not in ("{", "|", "&", "?", ":", "[", ".") and src[la : la + 2] != "=>":
                pending_decl_stack.pop()
                can_start_expr = True
                at_stmt_start = True
        if need_var_no_init_asi and not can_start_expr:
            if la < n and src[la] not in ("=", ",", ":", "<", "|", "&", "?", ".") and not _ASI_AS_SATISFIES_KW_RE.match(
                src, la
            ):
                var_decl_no_init_depth = None
                in_var_stmt_depth = None
                can_start_expr = True
                at_stmt_start = True
        elif need_var_stmt_asi and not can_start_expr:
            if (
                la < n
                and src[la] not in (",", ".", "?", ":", "[", "(", "`", "+", "-", "*", "/", "%", "=", "<", ">", "|", "&", "^", "!")
                and not _ASI_BIN_CONT_KW_RE.match(src, la)
            ):
                in_var_stmt_depth = None
        if need_type_asi and not can_start_expr:
            if (
                la < n
                and src[la] not in ("|", "&", "?", ":", "[", ".")
                and src[la : la + 2] != "=>"
                and not _ASI_TYPE_CONT_KW_RE.match(src, la)
            ):
                ts_type_alias_depth = None
                ts_type_saw_eq = False
                can_start_expr = True
                at_stmt_start = True

    while i < n:
        ch = src[i]

        if in_line_c:
            if ch == "\n":
                in_line_c = False
                _check_newline_asi(i)
            else:
                out[i] = " "
            i += 1
            continue

        if in_html_c:
            if ch == "-" and src[i : i + 3] == "-->":
                out[i] = " "
                out[i + 1] = " "
                out[i + 2] = " "
                in_html_c = False
                i += 3
            else:
                if ch != "\n":
                    out[i] = " "
                i += 1
            continue

        if in_block_c:
            if ch == "*" and i + 1 < n and src[i + 1] == "/":
                out[i] = " "
                out[i + 1] = " "
                in_block_c = False
                if in_block_c_had_nl:
                    in_block_c_had_nl = False
                    _check_newline_asi(i + 1)
                i += 2
            else:
                if ch in _JS_LINE_TERMINATORS:
                    in_block_c_had_nl = True
                if ch != "\n":
                    out[i] = " "
                i += 1
            continue

        if in_q is not None:
            if ch == "\n" and not in_q_multiline:
                in_q = None
                can_start_expr = False
                at_stmt_start = False
                after_control_header = False
                just_closed_fn_params = False
                just_closed_non_ctrl_paren = False
                just_saw_label_ident = False
                prev_kw = ""
                prev_punc = ""
                i += 1
                continue
            if ch == "\\" and i + 1 < n:
                out[i] = " "
                if src[i + 1] != "\n":
                    out[i + 1] = " "
                i += 2
                continue
            if ch == in_q:
                if in_q_blank_quotes:
                    out[i] = " "
                in_q = None
                in_q_multiline = False
                in_q_blank_quotes = False
                can_start_expr = False
                at_stmt_start = False
                after_control_header = False
                just_closed_fn_params = False
                just_closed_non_ctrl_paren = False
                just_saw_label_ident = False
                prev_kw = ""
                prev_punc = ""
            elif ch != "\n":
                out[i] = " "
            i += 1
            continue

        if in_tpl:
            if ch == "\\" and i + 1 < n:
                out[i] = " "
                if src[i + 1] != "\n":
                    out[i + 1] = " "
                i += 2
                continue
            if ch == "$" and i + 1 < n and src[i + 1] == "{":
                out[i] = " "
                out[i + 1] = "("
                stack.append(
                    {
                        "kind": "brace",
                        "is_stmt_body": False,
                        "closes_as_expr": True,
                        "is_jsx_interp": False,
                        "is_tpl_interp": True,
                        "ternary_q": 0,
                        "in_switch_case": False,
                    }
                )
                in_tpl = False
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                just_closed_fn_params = False
                just_closed_non_ctrl_paren = False
                just_saw_label_ident = False
                prev_kw = ""
                prev_punc = ""
                i += 2
                continue
            if ch == "`":
                out[i] = " "
                in_tpl = False
                can_start_expr = False
                at_stmt_start = False
                after_control_header = False
                just_closed_fn_params = False
                just_closed_non_ctrl_paren = False
                just_saw_label_ident = False
                prev_kw = ""
                prev_punc = ""
            elif ch != "\n":
                out[i] = " "
            i += 1
            continue

        # JSX open-tag mode (`<Tag<T> attr="val" expr={...}>`)
        if stack and stack[-1]["kind"] == "jsx_open_tag":
            jframe = stack[-1]
            if ch == "/" and i + 1 < n and src[i + 1] == "/":
                out[i] = " "
                out[i + 1] = " "
                in_line_c = True
                i += 2
                continue
            if ch == "/" and i + 1 < n and src[i + 1] == "*":
                out[i] = " "
                out[i + 1] = " "
                in_block_c = True
                in_block_c_had_nl = False
                i += 2
                continue
            if ch in ('"', "'"):
                out[i] = " "
                in_q = ch
                in_q_multiline = src.find(ch, i + 1) != -1
                in_q_blank_quotes = True
                i += 1
                continue
            if ch == "{":
                out[i] = "("
                stack.append(
                    {
                        "kind": "brace",
                        "is_stmt_body": False,
                        "closes_as_expr": True,
                        "is_jsx_interp": True,
                        "is_tpl_interp": False,
                        "ternary_q": 0,
                        "in_switch_case": False,
                    }
                )
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                just_closed_non_ctrl_paren = False
                prev_kw = ""
                prev_punc = "{"
                i += 1
                continue
            if ch == "<" and jframe.get("angle_d", 0) >= 0 and not jframe.get("past_tag_name"):
                out[i] = " "
                jframe["angle_d"] = jframe.get("angle_d", 0) + 1
                i += 1
                continue
            if jframe.get("angle_d", 0) > 0:
                if ch != "\n":
                    out[i] = " "
                if ch == ">" and (i == 0 or src[i - 1] != "="):
                    jframe["angle_d"] -= 1
                    if jframe["angle_d"] == 0:
                        jframe["past_tag_name"] = True
                i += 1
                continue
            if ch.isspace():
                jframe["past_tag_name"] = True
                i += 1
                continue
            if ch == "/" and i + 1 < n and src[i + 1] == ">":
                out[i] = " "
                stack.pop()
                if not (stack and stack[-1]["kind"] == "jsx_children"):
                    out[i + 1] = "_"
                    can_start_expr = False
                    at_stmt_start = False
                    after_control_header = False
                    just_closed_non_ctrl_paren = False
                    prev_kw = ""
                    prev_punc = "/>"
                else:
                    out[i + 1] = " "
                i += 2
                continue
            if ch == ">":
                out[i] = " "
                stack[-1] = {"kind": "jsx_children"}
                i += 1
                continue
            out[i] = " "
            i += 1
            continue

        # JSX children mode (`<div> ... {expr} ... <Child/> ... </div>`)
        if stack and stack[-1]["kind"] == "jsx_children":
            if ch == "{":
                out[i] = "("
                stack.append(
                    {
                        "kind": "brace",
                        "is_stmt_body": False,
                        "closes_as_expr": True,
                        "is_jsx_interp": True,
                        "is_tpl_interp": False,
                        "ternary_q": 0,
                        "in_switch_case": False,
                    }
                )
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                just_closed_non_ctrl_paren = False
                prev_kw = ""
                prev_punc = "{"
                i += 1
                continue
            if ch == "<" and i + 1 < n:
                nxt = src[i + 1]
                if nxt == "/":
                    gt = src.find(">", i + 2)
                    end_pos = (gt + 1) if gt != -1 else n
                    for k in range(i, end_pos):
                        if src[k] != "\n":
                            out[k] = " "
                    stack.pop()
                    if not (stack and stack[-1]["kind"] == "jsx_children"):
                        if gt != -1:
                            out[gt] = "_"
                        can_start_expr = False
                        at_stmt_start = False
                        after_control_header = False
                        just_closed_fn_params = False
                        just_closed_non_ctrl_paren = False
                        just_saw_label_ident = False
                        prev_kw = ""
                        prev_punc = ">"
                    i = end_pos
                    continue
                if nxt == ">":
                    out[i] = " "
                    out[i + 1] = " "
                    stack.append({"kind": "jsx_children"})
                    i += 2
                    continue
                if nxt.isalpha() or nxt in ("_", "$"):
                    out[i] = " "
                    stack.append({"kind": "jsx_open_tag"})
                    i += 1
                    continue
            if ch != "\n":
                out[i] = " "
            i += 1
            continue

        # Normal JS / TS mode
        if ch == "<" and src[i : i + 4] == "<!--":
            for k in range(i, i + 4):
                out[k] = " "
            in_html_c = True
            i += 4
            continue

        if ch.isspace() or ch == "\ufeff":
            if ch in _JS_LINE_TERMINATORS:
                _check_newline_asi(i)
            i += 1
            continue

        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            out[i] = " "
            out[i + 1] = " "
            in_line_c = True
            i += 2
            continue

        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            in_block_c = True
            in_block_c_had_nl = False
            i += 2
            continue

        if ch in ('"', "'"):
            in_q = ch
            in_q_multiline = False
            i += 1
            continue

        if ch == "`":
            out[i] = " "
            in_tpl = True
            i += 1
            continue

        if ch == "/":
            is_regex_here = can_start_expr
            if not is_regex_here:
                prev_nl = src.rfind("\n", 0, i)
                if (prev_nl == -1 and not src[:i].strip()) or (prev_nl != -1 and not src[prev_nl + 1 : i].strip()):
                    rx_nl = _scan_js_regex_end(src, i)
                    if rx_nl != -1:
                        body_nl = src[i + 1 : rx_nl]
                        af_nl = rx_nl + 1
                        seen_fl: Set[str] = set()
                        valid_fl = True
                        while af_nl < n and (src[af_nl].isalnum() or src[af_nl] in ("_", "$")):
                            fch = src[af_nl]
                            if fch not in _VALID_REGEX_FLAG_CHARS or fch in seen_fl:
                                valid_fl = False
                                break
                            seen_fl.add(fch)
                            af_nl += 1
                        if valid_fl:
                            af_tok = _skip_ws_and_comments(src, af_nl, allow_newlines=False)
                            unbalanced_brace = ("{" in body_nl) != ("}" in body_nl)
                            if (
                                src[i + 1] in ("}", ")", "]", "?", "*", "^", "\\")
                                or unbalanced_brace
                                or af_tok >= n
                                or src[af_tok] in ("\n", "\r", ";", ",", ")", "]", "}")
                                or bool(_REGEX_MEMBER_AFTER_RE.match(src, af_tok))
                            ):
                                is_regex_here = True
            if is_regex_here:
                rx_end = _scan_js_regex_end(src, i)
                if rx_end != -1:
                    for k in range(i, rx_end + 1):
                        out[k] = " "
                    i = rx_end + 1
                    while i < n and src[i].isalpha():
                        out[i] = " "
                        i += 1
                    can_start_expr = False
                    at_stmt_start = False
                    after_control_header = False
                    just_closed_fn_params = False
                    just_closed_non_ctrl_paren = False
                    just_saw_label_ident = False
                    prev_kw = ""
                    prev_punc = ""
                    continue
            # Division `/` or `/=`
            if stack and stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] in ("LHS", "EXPECT_OF"):
                stack[-1]["for_stage"] = "DONE"
            step = 2 if (i + 1 < n and src[i + 1] == "=") else 1
            can_start_expr = True
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = "/"
            i += step
            continue

        if ch == "<":
            if stack and stack[-1]["kind"] == "ts_angle" and src[i : i + 2] not in ("<=", "<<"):
                stack[-1]["angle_d"] += 1
                i += 1
                continue
            if can_start_expr and allow_jsx:
                jkind = _find_jsx_open_tag_end(
                    src,
                    i,
                    has_later_jsx_close,
                    has_jsx_close_after_fn=_has_unquoted_jsx_close_after,
                    last_frag_close_idx=last_frag_close_idx,
                )
                if jkind == "fragment":
                    out[i] = " "
                    out[i + 1] = " "
                    stack.append({"kind": "jsx_children"})
                    i += 2
                    continue
                if jkind in ("open", "self"):
                    out[i] = " "
                    stack.append({"kind": "jsx_open_tag"})
                    i += 1
                    continue
            if not can_start_expr and _is_ts_generic_angle_at_expr_end(src, i, skip_ws_fn=_skip_ws_comments_cached):
                stack.append({"kind": "ts_angle", "angle_d": 1})
                ts_angle_frames += 1
                i += 1
                continue
            if stack and stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] in ("LHS", "EXPECT_OF"):
                stack[-1]["for_stage"] = "DONE"
            if src[i : i + 3] == "<<=":
                step = 3
            elif src[i : i + 2] in ("<<", "<="):
                step = 2
            else:
                step = 1
            can_start_expr = True
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = "<"
            i += step
            continue

        if ch.isdigit() or (ch == "." and i + 1 < n and src[i + 1].isdigit()):
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in (".", "_")):
                if src[j] in ("e", "E") and j + 1 < n and src[j + 1] in ("+", "-"):
                    j += 2
                    continue
                j += 1
            can_start_expr = False
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = ""
            i = j
            continue

        if ch == "#" or _is_ident_start_at(src, i):
            is_priv = ch == "#"
            j = _scan_ident_end(src, i + 1 if is_priv else i)
            word = src[i:j]
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            if is_priv or prev_punc == ".":
                awaiting_jump_label = False
                can_start_expr = False
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                just_saw_label_ident = False
                prev_kw = ""
                prev_punc = ""
                i = j
                continue

            if awaiting_jump_label:
                awaiting_jump_label = False
                can_start_expr = True
                at_stmt_start = True
                after_control_header = False
                prev_was_arrow = False
                just_saw_label_ident = False
                prev_kw = ""
                prev_punc = ""
                i = j
                continue

            in_ts_angle = ts_angle_frames > 0
            if in_ts_angle:
                can_start_expr = False
                at_stmt_start = False
                prev_kw = ""
                prev_punc = ""
                i = j
                continue

            # Check active `for (...)` header top-level token state machine
            if stack and stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] not in ("", "DONE"):
                fs = stack[-1]["for_stage"]
                if fs == "START":
                    if word in ("const", "let", "var"):
                        stack[-1]["for_stage"] = "AFTER_DECL"
                        can_start_expr = True
                        at_stmt_start = False
                        prev_prev_kw = prev_kw
                        prev_kw = word
                        prev_punc = ""
                        i = j
                        continue
                    if word == "await":
                        can_start_expr = True
                        at_stmt_start = False
                        prev_prev_kw = prev_kw
                        prev_kw = word
                        prev_punc = ""
                        i = j
                        continue
                    if word == "using":
                        la = _skip_ws_comments_cached(j)
                        if la < n and (
                            src[la] in ("[", "{")
                            or (_is_ident_start_at(src, la) and not _OF_OR_IN_KW_RE.match(src, la))
                        ):
                            stack[-1]["for_stage"] = "AFTER_DECL"
                            can_start_expr = True
                        else:
                            stack[-1]["for_stage"] = "LHS"
                            can_start_expr = False
                        at_stmt_start = False
                        prev_prev_kw = prev_kw
                        prev_kw = word if can_start_expr else ""
                        prev_punc = ""
                        i = j
                        continue
                    stack[-1]["for_stage"] = "LHS"
                    can_start_expr = False
                    at_stmt_start = False
                    prev_prev_kw = prev_kw
                    prev_kw = ""
                    prev_punc = ""
                    i = j
                    continue
                if fs == "AFTER_DECL":
                    stack[-1]["for_stage"] = "EXPECT_OF"
                    can_start_expr = False
                    at_stmt_start = False
                    prev_prev_kw = prev_kw
                    prev_kw = ""
                    prev_punc = ""
                    i = j
                    continue
                if fs in ("LHS", "EXPECT_OF"):
                    if word in ("of", "in"):
                        stack[-1]["for_stage"] = "DONE"
                        can_start_expr = True
                        at_stmt_start = False
                        prev_prev_kw = prev_kw
                        prev_kw = word
                        prev_punc = ""
                        i = j
                        continue
                    stack[-1]["for_stage"] = "DONE"

            # Standard JS / TS keyword vs identifier transitions
            if word in ("function", "class"):
                while pending_decl_stack and pending_decl_stack[-1]["stack_depth"] > len(stack):
                    pending_decl_stack.pop()
                is_expr_d = can_start_expr and not at_stmt_start and not prev_was_export_default
                pending_decl_stack.append(
                    {
                        "kind": word,
                        "is_expr": is_expr_d,
                        "stack_depth": len(stack),
                        "wait_type_or_heritage": False,
                    }
                )
                can_start_expr = False
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                prev_was_export_default = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            if word in ("declare", "abstract") and (at_stmt_start or prev_kw in ("export", "declare")):
                can_start_expr = True
                at_stmt_start = True
                after_control_header = False
                prev_was_arrow = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            if word == "import" and at_stmt_start:
                la = _skip_ws_comments_cached(j)
                if la < n and src[la] not in (".", "("):
                    in_import_export_stmt = True
                    can_start_expr = True
                    at_stmt_start = False
                    prev_prev_kw = prev_kw
                    prev_kw = "import"
                    prev_punc = ""
                    i = j
                    continue

            if word == "from" and len(stack) == 0 and (in_import_export_stmt or prev_punc in ("}", "*")):
                in_import_export_stmt = True
                can_start_expr = True
                at_stmt_start = False
                prev_prev_kw = prev_kw
                prev_kw = "from"
                prev_punc = ""
                i = j
                continue

            if word in ("interface", "enum", "namespace") and (
                at_stmt_start or prev_kw in ("export", "declare", "const")
            ):
                la = _skip_ws_comments_cached(j)
                if _is_ident_start_at(src, la):
                    while pending_decl_stack and pending_decl_stack[-1]["stack_depth"] > len(stack):
                        pending_decl_stack.pop()
                    pending_decl_stack.append(
                        {
                            "kind": "interface",
                            "is_expr": False,
                            "stack_depth": len(stack),
                            "wait_type_or_heritage": False,
                        }
                    )
                    in_var_stmt_depth = None
                    var_decl_no_init_depth = None
                    can_start_expr = False
                    at_stmt_start = False
                    after_control_header = False
                    prev_was_arrow = False
                    prev_was_export_default = False
                    just_saw_label_ident = False
                    prev_prev_kw = prev_kw
                    prev_kw = word
                    prev_punc = ""
                    i = j
                    continue

            if word == "type" and (at_stmt_start or prev_kw in ("export", "declare")):
                la = _skip_ws_and_comments(src, j, allow_newlines=False)
                if _is_ident_start_at(src, la):
                    ts_type_alias_depth = len(stack)
                    ts_type_saw_eq = False
                    can_start_expr = False
                    at_stmt_start = False
                    after_control_header = False
                    prev_was_arrow = False
                    prev_was_export_default = False
                    just_saw_label_ident = False
                    prev_prev_kw = prev_kw
                    prev_kw = "type"
                    prev_punc = ""
                    i = j
                    continue

            if word in ("let", "var", "const") and (at_stmt_start or prev_kw in ("export", "declare")):
                in_var_stmt_depth = len(stack)
                var_decl_no_init_depth = len(stack)
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                prev_was_export_default = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            if word == "debugger":
                can_start_expr = True
                at_stmt_start = True
                after_control_header = False
                prev_was_arrow = False
                prev_was_export_default = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            if word in ("break", "continue"):
                la = _skip_ws_and_comments(src, j, allow_newlines=False)
                if _is_ident_start_at(src, la):
                    awaiting_jump_label = True
                    can_start_expr = True
                    at_stmt_start = False
                else:
                    can_start_expr = True
                    at_stmt_start = True
                after_control_header = False
                prev_was_arrow = False
                prev_was_export_default = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            if word in ("extends", "implements"):
                if pending_decl_stack and pending_decl_stack[-1]["kind"] in ("class", "interface"):
                    pending_decl_stack[-1]["wait_type_or_heritage"] = True
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            if word == "export":
                can_start_expr = True
                at_stmt_start = True
                after_control_header = False
                prev_was_arrow = False
                prev_was_export_default = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = "export"
                prev_punc = ""
                i = j
                continue

            if word == "default":
                if prev_kw == "export":
                    can_start_expr = True
                    at_stmt_start = False
                    prev_was_export_default = True
                else:
                    if stack and stack[-1]["kind"] == "brace" and stack[-1]["is_stmt_body"]:
                        stack[-1]["in_switch_case"] = True
                    can_start_expr = True
                    at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = "default"
                prev_punc = ""
                i = j
                continue

            if word == "case":
                if stack and stack[-1]["kind"] == "brace" and stack[-1]["is_stmt_body"]:
                    stack[-1]["in_switch_case"] = True
                    stack[-1]["ternary_q"] = 0
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = "case"
                prev_punc = ""
                i = j
                continue

            if word in ("else", "do", "try", "finally"):
                can_start_expr = True
                at_stmt_start = True
                after_control_header = False
                prev_was_arrow = False
                prev_was_export_default = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            if word in ("if", "while", "for", "with", "switch", "catch"):
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                prev_was_export_default = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            in_ts_return_or_alias_type = (
                (ts_type_alias_depth is not None and ts_type_saw_eq)
                or (ts_return_type_depth is not None and ts_return_type_depth == len(stack))
                or bool(
                    pending_decl_stack
                    and pending_decl_stack[-1]["kind"] == "function"
                    and pending_decl_stack[-1]["wait_type_or_heritage"]
                    and pending_decl_stack[-1]["stack_depth"] == len(stack)
                )
            )
            if in_ts_return_or_alias_type and word in ("keyof", "readonly", "unique", "infer", "asserts"):
                la_t = _skip_ws_comments_cached(j)
                if word != "asserts" or _is_ident_start_at(src, la_t):
                    can_start_expr = True
                    at_stmt_start = False
                    after_control_header = False
                    prev_was_arrow = False
                    just_saw_label_ident = False
                    prev_prev_kw = prev_kw
                    prev_kw = word
                    prev_punc = ""
                    i = j
                    continue
            if in_ts_return_or_alias_type and word == "void":
                can_start_expr = False
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = ""
                prev_punc = ""
                i = j
                continue

            if word in ("return", "throw", "typeof", "void", "delete", "in", "instanceof", "yield", "await", "new"):
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                prev_was_export_default = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            if word == "async":
                la = _skip_ws_and_comments(src, j, allow_newlines=False)
                if _FUNCTION_KW_RE.match(src, la):
                    prev_prev_kw = prev_kw
                    prev_kw = "async"
                    prev_punc = ""
                    i = j
                    continue

            if word in ("as", "satisfies") and not can_start_expr:
                # TypeScript binary type-cast (`expr as Type`, `expr satisfies Type`)
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                just_saw_label_ident = False
                prev_prev_kw = prev_kw
                prev_kw = word
                prev_punc = ""
                i = j
                continue

            # Ordinary variable / type identifier (including contextual `of`, `using`, `async`)
            just_saw_label_ident = at_stmt_start
            can_start_expr = False
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            prev_was_export_default = False
            prev_prev_kw = prev_kw
            prev_kw = ""
            prev_punc = ""
            i = j
            continue

        # Braces, parens, brackets, and punctuation
        if ch == "{":
            while pending_decl_stack and pending_decl_stack[-1]["stack_depth"] > len(stack):
                pending_decl_stack.pop()
            if ts_return_type_depth is not None and ts_return_type_depth == len(stack) and not can_start_expr:
                ts_return_type_depth = None
            if (
                pending_decl_stack
                and pending_decl_stack[-1]["stack_depth"] == len(stack)
                and (not pending_decl_stack[-1]["wait_type_or_heritage"] or not can_start_expr)
            ):
                decl = pending_decl_stack.pop()
                is_stmt_body = True
                closes_as_expr = decl["is_expr"]
            elif stack and stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] in ("START", "AFTER_DECL"):
                stack[-1]["for_stage"] = "LHS_PATTERN"
                is_stmt_body = False
                closes_as_expr = True
            else:
                is_obj_or_type = (
                    can_start_expr
                    and not at_stmt_start
                    and not after_control_header
                    and prev_kw not in ("try", "else", "do", "finally", "switch", "catch")
                    and not prev_was_arrow
                )
                is_stmt_body = not is_obj_or_type
                closes_as_expr = is_obj_or_type
            if not is_stmt_body:
                out[i] = "("
            stack.append(
                {
                    "kind": "brace",
                    "is_stmt_body": is_stmt_body,
                    "closes_as_expr": closes_as_expr,
                    "is_jsx_interp": False,
                    "is_tpl_interp": False,
                    "ternary_q": 0,
                    "in_switch_case": False,
                }
            )
            can_start_expr = True
            at_stmt_start = is_stmt_body
            after_control_header = False
            prev_was_arrow = False
            prev_was_export_default = False
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = "{"
            i += 1
            continue

        if ch == "}":
            while pending_decl_stack and pending_decl_stack[-1]["stack_depth"] >= len(stack):
                pending_decl_stack.pop()
            if ts_return_type_depth is not None and ts_return_type_depth >= len(stack):
                ts_return_type_depth = None
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            if stack and stack[-1]["kind"] == "brace":
                bf = stack.pop()
                if not bf["is_stmt_body"]:
                    out[i] = ")"
                if bf["is_tpl_interp"]:
                    in_tpl = True
                    i += 1
                    continue
                if bf["is_jsx_interp"]:
                    can_start_expr = False
                    at_stmt_start = False
                    i += 1
                    continue
                if stack and stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] == "LHS_PATTERN":
                    stack[-1]["for_stage"] = "EXPECT_OF"
                if bf["closes_as_expr"]:
                    can_start_expr = False
                    at_stmt_start = False
                else:
                    can_start_expr = True
                    at_stmt_start = True
            else:
                can_start_expr = True
                at_stmt_start = True
            after_control_header = False
            prev_was_arrow = False
            prev_was_export_default = False
            prev_kw = ""
            prev_punc = "}"
            i += 1
            continue

        if ch in ("(", "["):
            if stack and stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] not in ("", "DONE"):
                pfs = stack[-1]["for_stage"]
                if ch == "[" and pfs in ("START", "AFTER_DECL"):
                    stack[-1]["for_stage"] = "LHS_PATTERN"
                elif ch == "[" and pfs == "LHS":
                    stack[-1]["for_stage"] = "LHS_MEMBER"
                else:
                    stack[-1]["for_stage"] = "DONE"
            is_ctrl_p = (ch == "(") and (
                prev_kw in ("if", "while", "for", "with", "switch", "catch")
                or (prev_kw == "await" and prev_prev_kw == "for")
            )
            is_fn_p = (ch == "(") and bool(
                pending_decl_stack
                and pending_decl_stack[-1]["kind"] == "function"
                and pending_decl_stack[-1]["stack_depth"] == len(stack)
                and not pending_decl_stack[-1]["wait_type_or_heritage"]
            )
            for_st = (
                "START"
                if ((ch == "(") and (prev_kw == "for" or (prev_kw == "await" and prev_prev_kw == "for")))
                else ""
            )
            stack.append(
                {
                    "kind": "paren",
                    "close_ch": ")" if ch == "(" else "]",
                    "is_control": is_ctrl_p,
                    "is_fn_params": is_fn_p,
                    "for_stage": for_st,
                    "ternary_q": 0,
                }
            )
            can_start_expr = True
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = ch
            i += 1
            continue

        if ch in (")", "]"):
            while pending_decl_stack and pending_decl_stack[-1]["stack_depth"] >= len(stack):
                pending_decl_stack.pop()
            if ts_return_type_depth is not None and ts_return_type_depth >= len(stack):
                ts_return_type_depth = None
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            if stack and stack[-1]["kind"] == "paren":
                pf = stack.pop()
                if stack and stack[-1]["kind"] == "paren":
                    if stack[-1]["for_stage"] == "LHS_PATTERN":
                        stack[-1]["for_stage"] = "EXPECT_OF"
                    elif stack[-1]["for_stage"] == "LHS_MEMBER":
                        stack[-1]["for_stage"] = "LHS"
                if ch == ")" and not pf["is_control"]:
                    just_closed_non_ctrl_paren = True
                if pf["is_fn_params"]:
                    can_start_expr = False
                    at_stmt_start = False
                    after_control_header = False
                    just_closed_fn_params = True
                elif pf["is_control"]:
                    can_start_expr = True
                    at_stmt_start = True
                    after_control_header = True
                else:
                    can_start_expr = False
                    at_stmt_start = False
                    after_control_header = False
            else:
                can_start_expr = False
                at_stmt_start = False
                after_control_header = False
            prev_was_arrow = False
            prev_kw = ""
            prev_punc = ch
            i += 1
            continue

        if ch == ";":
            if stack and stack[-1]["kind"] == "paren":
                if stack[-1]["for_stage"]:
                    stack[-1]["for_stage"] = "DONE"
                can_start_expr = True
                at_stmt_start = False
            else:
                while pending_decl_stack and pending_decl_stack[-1]["stack_depth"] == len(stack):
                    pending_decl_stack.pop()
                if in_var_stmt_depth is not None and in_var_stmt_depth >= len(stack):
                    in_var_stmt_depth = None
                    var_decl_no_init_depth = None
                if ts_type_alias_depth is not None and ts_type_alias_depth >= len(stack):
                    ts_type_alias_depth = None
                    ts_type_saw_eq = False
                if ts_return_type_depth is not None and ts_return_type_depth >= len(stack):
                    ts_return_type_depth = None
                if len(stack) == 0:
                    in_import_export_stmt = False
                if stack and stack[-1]["kind"] == "brace":
                    stack[-1]["ternary_q"] = 0
                else:
                    top_ternary_q = 0
                can_start_expr = True
                at_stmt_start = True
            awaiting_jump_label = False
            after_control_header = False
            prev_was_arrow = False
            prev_was_export_default = False
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = ";"
            i += 1
            continue

        if ch == "?":
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            if i + 1 < n and src[i + 1] == "." and not (i + 2 < n and src[i + 2].isdigit()):
                can_start_expr = False
                at_stmt_start = False
                prev_punc = "."
                i += 2
                continue
            if i + 1 < n and src[i + 1] == "?":
                if stack and stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] in ("LHS", "EXPECT_OF"):
                    stack[-1]["for_stage"] = "DONE"
                step = 3 if (i + 2 < n and src[i + 2] == "=") else 2
                can_start_expr = True
                at_stmt_start = False
                prev_punc = "??"
                i += step
                continue
            if i + 1 < n and src[i + 1] == ":":
                can_start_expr = True
                at_stmt_start = False
                prev_punc = ":"
                i += 2
                continue
            if stack and stack[-1]["kind"] in ("brace", "paren"):
                stack[-1]["ternary_q"] = stack[-1].get("ternary_q", 0) + 1
                if stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] in ("LHS", "EXPECT_OF"):
                    stack[-1]["for_stage"] = "DONE"
            else:
                top_ternary_q += 1
            can_start_expr = True
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            prev_kw = ""
            prev_punc = "?"
            i += 1
            continue

        if ch == ":":
            if (
                just_closed_fn_params
                and pending_decl_stack
                and pending_decl_stack[-1]["kind"] == "function"
                and pending_decl_stack[-1]["stack_depth"] == len(stack)
            ):
                pending_decl_stack[-1]["wait_type_or_heritage"] = True
            cur_tq = stack[-1]["ternary_q"] if (stack and stack[-1]["kind"] in ("brace", "paren")) else top_ternary_q
            in_sw_case = bool(
                stack and stack[-1]["kind"] == "brace" and stack[-1]["is_stmt_body"] and stack[-1].get("in_switch_case")
            )
            if just_closed_non_ctrl_paren and cur_tq == 0 and not in_sw_case:
                ts_return_type_depth = len(stack)
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            if cur_tq > 0:
                if stack and stack[-1]["kind"] in ("brace", "paren"):
                    stack[-1]["ternary_q"] -= 1
                else:
                    top_ternary_q -= 1
                can_start_expr = True
                at_stmt_start = False
            elif (
                stack
                and stack[-1]["kind"] == "brace"
                and stack[-1]["is_stmt_body"]
                and (stack[-1].get("in_switch_case") or just_saw_label_ident)
            ):
                stack[-1]["in_switch_case"] = False
                can_start_expr = True
                at_stmt_start = True
            elif not stack and just_saw_label_ident:
                can_start_expr = True
                at_stmt_start = True
            else:
                can_start_expr = True
                at_stmt_start = False
            just_saw_label_ident = False
            after_control_header = False
            prev_was_arrow = False
            prev_kw = ""
            prev_punc = ":"
            i += 1
            continue

        if ch == ".":
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            if src[i : i + 3] == "...":
                can_start_expr = True
                at_stmt_start = False
                prev_punc = "..."
                i += 3
            else:
                can_start_expr = False
                at_stmt_start = False
                prev_punc = "."
                i += 1
            after_control_header = False
            prev_was_arrow = False
            prev_kw = ""
            continue

        if ch == "=" and i + 1 < n and src[i + 1] == ">":
            in_fn_or_alias_type_arrow = (ts_type_alias_depth is not None and ts_type_saw_eq) or bool(
                pending_decl_stack
                and pending_decl_stack[-1]["kind"] == "function"
                and pending_decl_stack[-1]["wait_type_or_heritage"]
                and pending_decl_stack[-1]["stack_depth"] == len(stack)
            )
            if ts_return_type_depth is not None and ts_return_type_depth == len(stack) and not in_fn_or_alias_type_arrow:
                ts_return_type_depth = None
            can_start_expr = True
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = not in_fn_or_alias_type_arrow
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = "=>"
            i += 2
            continue

        if ch == "!":
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            if i + 1 < n and src[i + 1] == "=":
                if stack and stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] in ("LHS", "EXPECT_OF"):
                    stack[-1]["for_stage"] = "DONE"
                step = 3 if (i + 2 < n and src[i + 2] == "=") else 2
                can_start_expr = True
                at_stmt_start = False
                after_control_header = False
                prev_was_arrow = False
                prev_kw = ""
                prev_punc = "!="
                i += step
                continue
            # Single `!`: preserves `can_start_expr` (prefix `!` when True, TS postfix `!` when False)
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            prev_kw = ""
            prev_punc = "!"
            i += 1
            continue

        if ch in ("+", "-") and i + 1 < n and src[i + 1] == ch:
            # `++` / `--`: preserves `can_start_expr` (prefix keeps True, postfix keeps False)
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = ch * 2
            i += 2
            continue

        if ch == ">" and stack and stack[-1]["kind"] == "ts_angle":
            stack[-1]["angle_d"] -= 1
            if stack[-1]["angle_d"] <= 0:
                stack.pop()
                ts_angle_frames = max(0, ts_angle_frames - 1)
            can_start_expr = False
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = ">"
            i += 1
            continue

        if ch == "," and in_var_stmt_depth is not None and in_var_stmt_depth == len(stack):
            var_decl_no_init_depth = len(stack)
            can_start_expr = True
            at_stmt_start = False
            after_control_header = False
            prev_was_arrow = False
            just_closed_fn_params = False
            just_closed_non_ctrl_paren = False
            just_saw_label_ident = False
            prev_kw = ""
            prev_punc = ","
            i += 1
            continue

        if ch == "=" and (i + 1 >= n or src[i + 1] not in ("=", ">")):
            if var_decl_no_init_depth is not None and var_decl_no_init_depth == len(stack):
                var_decl_no_init_depth = None
            if ts_type_alias_depth is not None and ts_type_alias_depth == len(stack):
                ts_type_saw_eq = True

        # Any other operator / punctuator
        if stack and stack[-1]["kind"] == "paren" and stack[-1]["for_stage"] in ("LHS", "EXPECT_OF"):
            stack[-1]["for_stage"] = "DONE"
        can_start_expr = True
        at_stmt_start = False
        after_control_header = False
        prev_was_arrow = False
        prev_was_export_default = False
        just_closed_fn_params = False
        just_closed_non_ctrl_paren = False
        just_saw_label_ident = False
        prev_kw = ""
        prev_punc = ch
        i += 1

    return "".join(out)


def _find_matching_open_paren(masked: str, close_idx: int) -> int:
    depth = 0
    for pos in range(close_idx, -1, -1):
        if masked[pos] == ")":
            depth += 1
        elif masked[pos] == "(":
            depth -= 1
            if depth == 0:
                return pos
    return -1


def _find_matching_open_brace(masked: str, close_idx: int) -> int:
    depth = 0
    for pos in range(close_idx, -1, -1):
        if masked[pos] == "}":
            depth += 1
        elif masked[pos] == "{":
            depth -= 1
            if depth == 0:
                return pos
    return -1


def _inspect_falsified_if_chain(masked_prefix: str, raw_prefix: str, else_kw_idx: int) -> Tuple[bool, bool]:
    """Walk backwards across all falsified `if (...) { ... } [else if (...) { ... }]*` branches preceding `else`."""
    chain_dev = False
    chain_non_dev = False
    cur_else = else_kw_idx
    while cur_else >= 0:
        j = cur_else - 1
        while j >= 0 and masked_prefix[j].isspace():
            j -= 1
        if j < 0 or masked_prefix[j] != "}":
            break
        prev_open_b = _find_matching_open_brace(masked_prefix, j)
        if prev_open_b == -1:
            break
        m_end = prev_open_b - 1
        while m_end >= 0 and masked_prefix[m_end].isspace():
            m_end -= 1
        if m_end < 0 or masked_prefix[m_end] != ")":
            break
        p_open = _find_matching_open_paren(masked_prefix, m_end)
        if p_open == -1:
            break
        prev_cond = raw_prefix[p_open + 1 : m_end]
        if _falsification_implies_non_dev(prev_cond):
            chain_non_dev = True
        elif _is_strict_prod_complement_expr(prev_cond):
            chain_dev = True
        kw_start = max(0, p_open - 25)
        kw_p = masked_prefix[kw_start:p_open]
        m = re.search(r"\belse\s+if\s*$", kw_p)
        if m:
            cur_else = kw_start + m.start()
        else:
            break
    return chain_dev, chain_non_dev


_ASI_TRAILING_KW_RE = re.compile(
    r"(?P<kw>export\s+default|else|export|const|let|var|await|typeof|void|delete|new|in|instanceof|case)\s*$"
)
_ASI_NEXT_CONTINUATION_RE = re.compile(
    r"(?:\.(?!\d)|\?|:|,|\)|\]|\(|\[|&&|\|\||[+\-*/%&|^]=?(?![+\-])|===?|!==?|<=?|>=?|=>|(?:in|instanceof)\b)"
)
_ASI_NEW_STMT_START_RE = re.compile(
    r"(?:const|let|var|import|export|return|throw|if|for|while|switch|try|debugger)\b"
)
_LEADING_EXPR_KW_RE = re.compile(r"\s*(?:(?:export|default|return|throw|yield|await|case)\b\s*)+")


def _trailing_undotted_keyword(cur_m: str) -> Optional[str]:
    m = _ASI_TRAILING_KW_RE.search(cur_m)
    if not m:
        return None
    ks = m.start("kw")
    if ks > 0 and (cur_m[ks - 1].isalnum() or cur_m[ks - 1] in ("_", "$", "#")):
        return None
    prefix = cur_m[:ks].rstrip()
    if prefix.endswith((".", "#")):
        return None
    return re.sub(r"\s+", " ", m.group("kw").strip())


def _is_bare_control_header(cur_m: str) -> bool:
    return cur_m.endswith(")") and _is_control_header_close_paren(cur_m, len(cur_m) - 1)


def _split_asi_statements(block_m: str, block_r: str) -> List[Tuple[str, str]]:
    """Split a semicolon-free block tail on JS Automatic Semicolon Insertion (ASI) boundaries at depth 0."""
    stmts: List[Tuple[str, str]] = []
    stmt_start = 0
    depth = 0
    for idx, ch in enumerate(block_m):
        if ch in ("(", "["):
            depth += 1
        elif ch in (")", "]"):
            depth = max(0, depth - 1)
        elif ch == "\n" and depth == 0:
            cur_m = block_m[stmt_start:idx].strip()
            if not cur_m:
                continue
            next_m = block_m[idx + 1 :].lstrip()
            trailing_kw = _trailing_undotted_keyword(cur_m)
            is_ctrl_hdr = _is_bare_control_header(cur_m)
            if next_m and _ASI_NEW_STMT_START_RE.match(next_m):
                can_host_stmt = (
                    is_ctrl_hdr
                    or trailing_kw == "else"
                    or (trailing_kw in ("export", "export default") and next_m.startswith(("const", "let", "var")))
                )
                if can_host_stmt:
                    continue
                stmts.append((block_m[stmt_start:idx], block_r[stmt_start:idx]))
                stmt_start = idx + 1
                continue
            is_prefix_bang = cur_m.endswith("!") and not _is_postfix_bang(cur_m, len(cur_m) - 1)
            if (
                cur_m.endswith(("=", "?", ":", ",", ".", "~", "*", "/", "%", "&", "|", "^", "(", "["))
                or is_prefix_bang
                or (cur_m.endswith(("+", "-")) and not cur_m.endswith(("++", "--")))
                or trailing_kw is not None
                or is_ctrl_hdr
            ):
                continue
            if next_m and _ASI_NEXT_CONTINUATION_RE.match(next_m):
                continue
            stmts.append((block_m[stmt_start:idx], block_r[stmt_start:idx]))
            stmt_start = idx + 1
    stmts.append((block_m[stmt_start:], block_r[stmt_start:]))
    return stmts


def _strip_leading_expr_kw(sub_m: str, sub_r: str) -> Tuple[str, str]:
    kw_m = _LEADING_EXPR_KW_RE.match(sub_m)
    if kw_m:
        return sub_m[kw_m.end() :], sub_r[kw_m.end() :]
    return sub_m, sub_r


def _extract_active_subexpr_levels(stmt_m: str, stmt_r: str) -> List[Tuple[str, str]]:
    """Extract active expression slices from innermost enclosing `(`/`[` outward, isolating `,` and assignment `=`."""
    levels: List[Tuple[str, str]] = []
    cur_end = len(stmt_m)
    pos = cur_end - 1
    depth = 0
    while pos >= 0:
        ch = stmt_m[pos]
        if ch in (")", "]"):
            depth += 1
            pos -= 1
            continue
        if ch in ("(", "["):
            if depth > 0:
                depth -= 1
                pos -= 1
                continue
            levels.append(_strip_leading_expr_kw(stmt_m[pos + 1 : cur_end], stmt_r[pos + 1 : cur_end]))
            cur_end = pos
            pos -= 1
            continue
        if depth == 0:
            is_comma = ch == ","
            is_assign = False
            if ch == "=":
                prev_c = stmt_m[pos - 1] if pos > 0 else ""
                next_c = stmt_m[pos + 1] if pos + 1 < len(stmt_m) else ""
                if prev_c not in ("=", "!", "<", ">") and next_c not in ("=", ">"):
                    is_assign = True
            if is_comma or is_assign:
                levels.append(_strip_leading_expr_kw(stmt_m[pos + 1 : cur_end], stmt_r[pos + 1 : cur_end]))
                # Skip backwards to any enclosing unmatched `(` / `[` so sibling declarators/args before `,` are ignored
                k = pos - 1
                sk_depth = 0
                enclosing_open = -1
                while k >= 0:
                    if stmt_m[k] in (")", "]"):
                        sk_depth += 1
                    elif stmt_m[k] in ("(", "["):
                        if sk_depth > 0:
                            sk_depth -= 1
                        else:
                            enclosing_open = k
                            break
                    k -= 1
                if enclosing_open == -1:
                    return levels
                cur_end = enclosing_open
                pos = enclosing_open - 1
                depth = 0
                continue
        pos -= 1
    levels.append(_strip_leading_expr_kw(stmt_m[:cur_end], stmt_r[:cur_end]))
    return levels


def _find_top_level_ternary(expr_m: str) -> Tuple[int, int]:
    """Find top-level ternary `(q_pos, c_pos)` at depth 0, ignoring optional chaining `?.`, nullish `??`, and TS `?:`."""
    depth = 0
    q_pos = -1
    nested_q = 0
    n = len(expr_m)
    i = 0
    while i < n:
        ch = expr_m[i]
        if ch in ("(", "["):
            depth += 1
        elif ch in (")", "]"):
            depth = max(0, depth - 1)
        elif depth == 0:
            if ch == "?":
                prev_c = expr_m[i - 1] if i > 0 else ""
                next_c = expr_m[i + 1] if i + 1 < n else ""
                next2_c = expr_m[i + 2] if i + 2 < n else ""
                is_nullish = prev_c == "?" or next_c == "?"
                is_opt_chain = next_c == "." and not next2_c.isdigit()
                is_ts_opt = next_c == ":"
                if not (is_nullish or is_opt_chain or is_ts_opt):
                    if q_pos == -1:
                        q_pos = i
                    else:
                        nested_q += 1
            elif ch == ":" and q_pos != -1:
                if nested_q > 0:
                    nested_q -= 1
                else:
                    return q_pos, i
        i += 1
    return q_pos, -1


def _eval_expr_dev_guards(expr_m: str, expr_r: str) -> Tuple[bool, bool]:
    """Evaluate active expression guards (`? :`, `||` / `??`, `&&`) at depth 0."""
    e_dev = False
    e_non_dev = False
    q_pos, c_pos = _find_top_level_ternary(expr_m)
    if q_pos != -1:
        cond_raw = expr_r[:q_pos]
        if c_pos == -1:
            if _is_positive_dev_expr(cond_raw):
                e_dev = True
            elif _is_explicit_non_dev_expr(cond_raw):
                e_non_dev = True
            sub_d, sub_nd = _eval_expr_dev_guards(expr_m[q_pos + 1 :], expr_r[q_pos + 1 :])
        else:
            if _is_strict_prod_complement_expr(cond_raw):
                e_dev = True
            elif _falsification_implies_non_dev(cond_raw):
                e_non_dev = True
            sub_d, sub_nd = _eval_expr_dev_guards(expr_m[c_pos + 1 :], expr_r[c_pos + 1 :])
        return e_dev or sub_d, e_non_dev or sub_nd

    # Split at depth 0 on `||` and `??` (lower precedence than `&&`)
    or_segs: List[Tuple[str, str, str]] = []
    depth = 0
    last = 0
    i = 0
    n = len(expr_m)
    while i < n:
        ch = expr_m[i]
        if ch in ("(", "["):
            depth += 1
        elif ch in (")", "]"):
            depth = max(0, depth - 1)
        elif depth == 0 and i + 1 < n and expr_m[i : i + 2] in ("||", "??"):
            op = expr_m[i : i + 2]
            or_segs.append((expr_m[last:i], expr_r[last:i], op))
            i += 2
            last = i
            continue
        i += 1
    tail_m, tail_r = expr_m[last:], expr_r[last:]

    for _, seg_r, op in or_segs:
        if op == "||":
            if _is_strict_prod_complement_expr(seg_r):
                e_dev = True
            elif _falsification_implies_non_dev(seg_r):
                e_non_dev = True

    # Within `tail_m` / `tail_r`, inspect completed `&&` prefixes at depth 0
    depth = 0
    last = 0
    i = 0
    tn = len(tail_m)
    while i < tn:
        ch = tail_m[i]
        if ch in ("(", "["):
            depth += 1
        elif ch in (")", "]"):
            depth = max(0, depth - 1)
        elif depth == 0 and i + 1 < tn and tail_m[i : i + 2] == "&&":
            conj_r = tail_r[last:i]
            if _is_positive_dev_expr(conj_r):
                e_dev = True
            elif _is_explicit_non_dev_expr(conj_r):
                e_non_dev = True
            i += 2
            last = i
            continue
        i += 1

    return e_dev, e_non_dev


def _extract_leading_if_cond(stmt_m: str, stmt_r: str) -> Optional[Tuple[str, int, bool]]:
    """If statement starts with `[else] if (cond)`, return `(cond_raw, close_paren_idx, is_else_if)`."""
    m = re.match(r"^\s*(else\s+)?if\s*\(", stmt_m)
    if not m:
        return None
    po = stmt_m.find("(", m.start())
    depth = 0
    pc = -1
    for k in range(po, len(stmt_m)):
        if stmt_m[k] == "(":
            depth += 1
        elif stmt_m[k] == ")":
            depth -= 1
            if depth == 0:
                pc = k
                break
    if pc == -1:
        return None
    return stmt_r[po + 1 : pc], pc, bool(m.group(1))


_ELSE_ONLY_HEAD_RE = re.compile(r"else\b(?!\s+if\b)")
_LEADING_IF_HEAD_RE = re.compile(r"(else\s+)?if\s*\(")
_ELSE_IF_SUFFIX_RE = re.compile(r"\belse\s+if\s*$")
_IF_SUFFIX_RE = re.compile(r"\bif\s*$")
_ELSE_SUFFIX_RE = re.compile(r"\belse$")
_SCRIPT_OPEN_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE)
_SCRIPT_CLOSE_RE = re.compile(r"</script\s*>", re.IGNORECASE)
_LANG_TS_RE = re.compile(r"""lang\s*=\s*["']?ts\b""", re.IGNORECASE)


class _ScriptBlockDevCtx:
    """Precomputed O(N) JS/TS lexer + bracket/ASI/brace-guard index for O(log N) DEV-guard checks per file."""

    def __init__(
        self,
        lines: List[str],
        start_ln: int,
        end_ln: int,
        first_line_col: int,
        last_line_end_col: int,
        allow_jsx: bool,
    ) -> None:
        self.start_ln = start_ln
        self.end_ln = end_ln
        self.first_line_col = first_line_col
        self.last_line_end_col = last_line_end_col

        block_lines: List[str] = []
        self.line_offsets: List[int] = []
        off = 0
        for li in range(start_ln, end_ln + 1):
            ln_s = lines[li]
            if li == end_ln and last_line_end_col >= 0:
                ln_s = ln_s[:last_line_end_col]
            if li == start_ln and first_line_col > 0:
                ln_s = (" " * first_line_col) + ln_s[first_line_col:]
            self.line_offsets.append(off)
            block_lines.append(ln_s)
            off += len(ln_s) + 1

        self.full_raw = "\n".join(block_lines)
        self.full_masked = _mask_js_strings_and_comments(
            self.full_raw,
            has_later_jsx_close=False,
            allow_jsx=allow_jsx,
        )
        n = len(self.full_masked)
        fm = self.full_masked

        self.sep_positions: List[int] = []
        self.enclosing_brace: List[int] = [-1] * (n + 1)
        self.close_to_open_brace: Dict[int, int] = {}
        self.open_to_close_paren: Dict[int, int] = {}
        self.close_to_open_paren: Dict[int, int] = {}
        self.enclosing_pb: List[int] = [-1] * (n + 1)
        self.close_to_open_pb: Dict[int, int] = {}

        brace_stack: List[int] = []
        paren_stack: List[int] = []
        pb_stack: List[Tuple[str, int]] = []

        for p, ch in enumerate(fm):
            self.enclosing_brace[p] = brace_stack[-1] if brace_stack else -1
            self.enclosing_pb[p] = pb_stack[-1][1] if (pb_stack and pb_stack[-1][0] in ("(", "[")) else -1

            if ch == ";":
                self.sep_positions.append(p)
            elif ch == "{":
                self.sep_positions.append(p)
                brace_stack.append(p)
                pb_stack.append(("{", p))
            elif ch == "}":
                self.sep_positions.append(p)
                if brace_stack:
                    ob = brace_stack.pop()
                    self.close_to_open_brace[p] = ob
                while pb_stack and pb_stack[-1][0] != "{":
                    pb_stack.pop()
                if pb_stack and pb_stack[-1][0] == "{":
                    pb_stack.pop()
            elif ch == "(":
                paren_stack.append(p)
                pb_stack.append(("(", p))
            elif ch == ")":
                if paren_stack:
                    op = paren_stack.pop()
                    self.open_to_close_paren[op] = p
                    self.close_to_open_paren[p] = op
                if pb_stack and pb_stack[-1][0] in ("(", "["):
                    _, opb = pb_stack.pop()
                    self.close_to_open_pb[p] = opb
            elif ch == "[":
                pb_stack.append(("[", p))
            elif ch == "]":
                if pb_stack and pb_stack[-1][0] in ("(", "["):
                    _, opb = pb_stack.pop()
                    self.close_to_open_pb[p] = opb

        self.enclosing_brace[n] = brace_stack[-1] if brace_stack else -1
        top_pb_end = -1
        if pb_stack and pb_stack[-1][0] in ("(", "["):
            top_pb_end = pb_stack[-1][1]
        self.enclosing_pb[n] = top_pb_end

        self.else_positions: List[int] = [m.start() for m in re.finditer(r"\belse\b", fm)]
        self._brace_guard_cache: Dict[int, Tuple[bool, bool]] = {}
        self._falsified_chain_cache: Dict[int, Tuple[bool, bool]] = {}
        self._segment_asi_cache: Dict[Tuple[int, int], List[int]] = {}
        self._level_eval_cache: Dict[Tuple[int, int], Tuple[bool, bool]] = {}

    def _is_ctrl_header_close_paren_fast(self, stmt_s: int, close_paren_idx: int) -> bool:
        po = self.close_to_open_paren.get(close_paren_idx, -1)
        if po < stmt_s:
            return False
        fm = self.full_masked
        q = po - 1
        while q >= stmt_s and fm[q].isspace():
            q -= 1
        if q < stmt_s or not (fm[q].isalnum() or fm[q] in ("_", "$")):
            return False
        win_s = max(stmt_s, q - 32)
        sub = fm[win_s : q + 1]
        kw, kw_s_rel = _extract_unaccessed_js_keyword(sub, len(sub) - 1)
        if kw in _CONTROL_PAREN_KEYWORDS:
            return True
        if kw == "await":
            q2 = (win_s + kw_s_rel) - 1
            while q2 >= stmt_s and fm[q2].isspace():
                q2 -= 1
            if q2 >= stmt_s and (fm[q2].isalnum() or fm[q2] in ("_", "$")):
                win2_s = max(stmt_s, q2 - 16)
                sub2 = fm[win2_s : q2 + 1]
                kw2, _ = _extract_unaccessed_js_keyword(sub2, len(sub2) - 1)
                return kw2 == "for"
        return False

    def _is_postfix_bang_fast(self, stmt_s: int, bang_idx: int) -> bool:
        fm = self.full_masked
        q = bang_idx - 1
        while q >= stmt_s and fm[q].isspace():
            q -= 1
        if q < stmt_s:
            return False
        ch_q = fm[q]
        if ch_q in ("]", '"', "'"):
            return True
        if ch_q == ")":
            return not self._is_ctrl_header_close_paren_fast(stmt_s, q)
        if ch_q.isalnum() or ch_q in ("_", "$"):
            if ch_q.isdigit():
                return True
            win_s = max(stmt_s, q - 32)
            sub = fm[win_s : q + 1]
            kw, _ = _extract_unaccessed_js_keyword(sub, len(sub) - 1)
            if not kw:
                return True
            return kw not in _REGEX_PRECEDING_KEYWORDS
        return False

    def _can_asi_split_at_eol(self, stmt_s: int, last_nw: int, nw_after: int, seg_end: int) -> bool:
        fm = self.full_masked
        tail_win = fm[max(stmt_s, last_nw - 40) : last_nw + 1]
        trailing_kw = _trailing_undotted_keyword(tail_win)
        is_ctrl_hdr = fm[last_nw] == ")" and self._is_ctrl_header_close_paren_fast(stmt_s, last_nw)
        if nw_after < seg_end and _ASI_NEW_STMT_START_RE.match(fm, nw_after):
            can_host_stmt = (
                is_ctrl_hdr
                or trailing_kw == "else"
                or (
                    trailing_kw in ("export", "export default")
                    and fm[nw_after : nw_after + 6].startswith(("const", "let", "var"))
                )
            )
            return not can_host_stmt
        last_ch = fm[last_nw]
        last_two = fm[max(stmt_s, last_nw - 1) : last_nw + 1]
        is_prefix_bang = last_ch == "!" and not self._is_postfix_bang_fast(stmt_s, last_nw)
        if (
            last_ch in ("=", "?", ":", ",", ".", "~", "*", "/", "%", "&", "|", "^", "(", "[")
            or is_prefix_bang
            or (last_ch in ("+", "-") and last_two not in ("++", "--"))
            or trailing_kw is not None
            or is_ctrl_hdr
        ):
            return False
        if nw_after < seg_end and _ASI_NEXT_CONTINUATION_RE.match(fm, nw_after):
            return False
        return True

    def get_segment_asi_starts(self, seg_start: int, seg_end: int) -> List[int]:
        key = (seg_start, seg_end)
        cached = self._segment_asi_cache.get(key)
        if cached is not None:
            return cached
        fm = self.full_masked
        seg_len = max(0, seg_end - seg_start)
        starts = [seg_start]
        if seg_len == 0:
            self._segment_asi_cache[key] = starts
            return starts
        next_nw = [seg_end] * (seg_len + 1)
        cur_nw = seg_end
        for p in range(seg_end - 1, seg_start - 1, -1):
            if not fm[p].isspace():
                cur_nw = p
            next_nw[p - seg_start] = cur_nw

        stmt_s = seg_start
        depth = 0
        last_nw = -1
        for p in range(seg_start, seg_end):
            ch = fm[p]
            if ch in ("(", "["):
                depth += 1
                last_nw = p
            elif ch in (")", "]"):
                depth = max(0, depth - 1)
                last_nw = p
            elif ch == "\n" and depth == 0:
                if last_nw < stmt_s:
                    continue
                nw_after = next_nw[p + 1 - seg_start]
                if self._can_asi_split_at_eol(stmt_s, last_nw, nw_after, seg_end):
                    stmt_s = p + 1
                    starts.append(stmt_s)
            elif not ch.isspace():
                last_nw = p
        self._segment_asi_cache[key] = starts
        return starts

    def _inspect_falsified_if_chain_fast(self, else_kw_idx: int) -> Tuple[bool, bool]:
        cached = self._falsified_chain_cache.get(else_kw_idx)
        if cached is not None:
            return cached
        fm = self.full_masked
        fr = self.full_raw
        trail: List[Tuple[int, bool, bool]] = []
        cur_idx = else_kw_idx
        base_d, base_nd = False, False
        while cur_idx >= 0:
            hit = self._falsified_chain_cache.get(cur_idx)
            if hit is not None:
                base_d, base_nd = hit
                break
            j = cur_idx - 1
            while j >= 0 and fm[j].isspace():
                j -= 1
            if j < 0 or fm[j] != "}":
                trail.append((cur_idx, False, False))
                break
            prev_open_b = self.close_to_open_brace.get(j, -1)
            if prev_open_b == -1:
                trail.append((cur_idx, False, False))
                break
            m_end = prev_open_b - 1
            while m_end >= 0 and fm[m_end].isspace():
                m_end -= 1
            if m_end < 0 or fm[m_end] != ")":
                trail.append((cur_idx, False, False))
                break
            p_open = self.close_to_open_paren.get(m_end, -1)
            if p_open == -1:
                trail.append((cur_idx, False, False))
                break
            prev_cond = fr[p_open + 1 : m_end]
            step_d = False
            step_nd = False
            if _falsification_implies_non_dev(prev_cond):
                step_nd = True
            elif _is_strict_prod_complement_expr(prev_cond):
                step_d = True
            trail.append((cur_idx, step_d, step_nd))
            kw_start = max(0, p_open - 25)
            kw_p = fm[kw_start:p_open]
            m = _ELSE_IF_SUFFIX_RE.search(kw_p)
            if m:
                cur_idx = kw_start + m.start()
            else:
                break
        acc_d, acc_nd = base_d, base_nd
        for idx_t, sd, snd in reversed(trail):
            acc_d = acc_d or sd
            acc_nd = acc_nd or snd
            self._falsified_chain_cache[idx_t] = (acc_d, acc_nd)
        return acc_d, acc_nd

    def get_brace_chain_guards(self, brace_idx: int) -> Tuple[bool, bool]:
        if brace_idx < 0:
            return False, False
        cached = self._brace_guard_cache.get(brace_idx)
        if cached is not None:
            return cached
        chain_unvisited: List[int] = []
        cur_b = brace_idx
        while cur_b >= 0 and cur_b not in self._brace_guard_cache:
            chain_unvisited.append(cur_b)
            cur_b = self.enclosing_brace[cur_b]
        acc_d, acc_nd = self._brace_guard_cache.get(cur_b, (False, False)) if cur_b >= 0 else (False, False)
        fm = self.full_masked
        fr = self.full_raw
        for b_pos in reversed(chain_unvisited):
            own_d = False
            own_nd = False
            k = b_pos - 1
            while k >= 0 and fm[k].isspace():
                k -= 1
            if k >= 0 and fm[k] == ")":
                p_open = self.close_to_open_paren.get(k, -1)
                if p_open != -1:
                    kw_start = max(0, p_open - 25)
                    kw_prefix = fm[kw_start:p_open]
                    cond_raw = fr[p_open + 1 : k]
                    m_elif = _ELSE_IF_SUFFIX_RE.search(kw_prefix)
                    if m_elif:
                        if _is_explicit_non_dev_expr(cond_raw):
                            own_nd = True
                        elif _is_positive_dev_expr(cond_raw):
                            own_d = True
                        cd, cnd = self._inspect_falsified_if_chain_fast(kw_start + m_elif.start())
                        own_d = own_d or cd
                        own_nd = own_nd or cnd
                    elif _IF_SUFFIX_RE.search(kw_prefix):
                        if _is_explicit_non_dev_expr(cond_raw):
                            own_nd = True
                        elif _is_positive_dev_expr(cond_raw):
                            own_d = True
            elif k >= 3 and _ELSE_SUFFIX_RE.search(fm[max(0, k - 10) : k + 1]):
                else_start = fm.rfind("else", max(0, k - 10), k + 1)
                cd, cnd = self._inspect_falsified_if_chain_fast(else_start)
                own_d = own_d or cd
                own_nd = own_nd or cnd
            acc_d = acc_d or own_d
            acc_nd = acc_nd or own_nd
            self._brace_guard_cache[b_pos] = (acc_d, acc_nd)
        return acc_d, acc_nd

    def _extract_leading_if_range(self, r_start: int, r_end: int) -> Optional[Tuple[str, int, bool]]:
        fm = self.full_masked
        ws = r_start
        while ws < r_end and fm[ws].isspace():
            ws += 1
        m = _LEADING_IF_HEAD_RE.match(fm, ws, r_end)
        if m is None:
            return None
        po = m.end() - 1
        pc = self.open_to_close_paren.get(po, -1)
        if pc == -1 or pc >= r_end:
            return None
        return self.full_raw[po + 1 : pc], pc, bool(m.group(1))

    def _eval_slice_level(self, s_start: int, s_end: int) -> Tuple[bool, bool]:
        if s_start >= s_end:
            return False, False
        key = (s_start, s_end)
        cached = self._level_eval_cache.get(key)
        if cached is not None:
            return cached
        fm = self.full_masked
        km = _LEADING_EXPR_KW_RE.match(fm, s_start, s_end)
        eff_s = km.end() if km is not None else s_start
        if eff_s >= s_end:
            self._level_eval_cache[key] = (False, False)
            return False, False
        res = _eval_expr_dev_guards(fm[eff_s:s_end], self.full_raw[eff_s:s_end])
        self._level_eval_cache[key] = res
        return res

    def is_guarded_at(self, idx_1b: int, loc_start: int) -> bool:
        li = idx_1b - 1
        prefix_len = self.line_offsets[li - self.start_ln] + loc_start
        fm = self.full_masked
        if prefix_len <= 0 or prefix_len > len(fm):
            return False

        any_dev, any_non_dev = self.get_brace_chain_guards(self.enclosing_brace[prefix_len])

        k_sep = bisect_left(self.sep_positions, prefix_len) - 1
        last_sep = self.sep_positions[k_sep] if k_sep >= 0 else -1
        next_sep = self.sep_positions[k_sep + 1] if (k_sep + 1) < len(self.sep_positions) else len(fm)

        asi_starts = self.get_segment_asi_starts(last_sep + 1, next_sep)
        si = bisect_right(asi_starts, prefix_len) - 1
        stmt_s = asi_starts[si]

        prev_stmt_range: Optional[Tuple[int, int]] = None
        # Check if trailing whitespace before `prefix_len` contains a depth-0 ASI newline when truncated at `prefix_len`
        tail_k = prefix_len - 1
        first_nl_after_nw = -1
        while tail_k >= stmt_s and fm[tail_k].isspace():
            if fm[tail_k] == "\n":
                first_nl_after_nw = tail_k
            tail_k -= 1
        if (
            first_nl_after_nw != -1
            and tail_k >= stmt_s
            and self.enclosing_pb[tail_k] < stmt_s
            and fm[tail_k] not in ("(", "[")
            and self._can_asi_split_at_eol(stmt_s, tail_k, next_sep, next_sep)
        ):
            prev_stmt_range = (stmt_s, first_nl_after_nw)
            stmt_s = first_nl_after_nw + 1
        elif si >= 1:
            prev_stmt_range = (asi_starts[si - 1], stmt_s - 1)
        elif last_sep >= 0 and fm[last_sep] == ";":
            prev_sep = self.sep_positions[k_sep - 1] if k_sep >= 1 else -1
            prev_asi = self.get_segment_asi_starts(prev_sep + 1, last_sep)
            prev_stmt_range = (prev_asi[-1], last_sep)

        expr_s = stmt_s
        ws = stmt_s
        while ws < prefix_len and fm[ws].isspace():
            ws += 1
        m_else = _ELSE_ONLY_HEAD_RE.match(fm, ws, prefix_len)
        if m_else is not None:
            expr_s = m_else.end()
            if prev_stmt_range is not None:
                p_if = self._extract_leading_if_range(prev_stmt_range[0], prev_stmt_range[1])
                if p_if is not None:
                    p_cond, _, _ = p_if
                    if _falsification_implies_non_dev(p_cond):
                        any_non_dev = True
                    elif _is_strict_prod_complement_expr(p_cond):
                        any_dev = True
        else:
            cur_if = self._extract_leading_if_range(stmt_s, prefix_len)
            if cur_if is not None:
                s_cond, pc, is_elif = cur_if
                ei = bisect_left(self.else_positions, pc + 1)
                has_else_in_stmt = ei < len(self.else_positions) and self.else_positions[ei] < prefix_len
                if not has_else_in_stmt:
                    if _is_positive_dev_expr(s_cond):
                        any_dev = True
                    elif _is_explicit_non_dev_expr(s_cond):
                        any_non_dev = True
                    if is_elif and prev_stmt_range is not None:
                        p_if = self._extract_leading_if_range(prev_stmt_range[0], prev_stmt_range[1])
                        if p_if is not None:
                            p_cond, _, _ = p_if
                            if _falsification_implies_non_dev(p_cond):
                                any_non_dev = True
                            elif _is_strict_prod_complement_expr(p_cond):
                                any_dev = True
                    expr_s = pc + 1

        # Extract active subexpression slices from `prefix_len` back to `expr_s` in O(active_chars)
        cur_end = prefix_len
        pos = cur_end - 1
        depth = 0
        reached_top = False
        while pos >= expr_s:
            ch = fm[pos]
            if ch in (")", "]"):
                if depth == 0:
                    op_idx = self.close_to_open_pb.get(pos, -1)
                    if op_idx >= expr_s:
                        pos = op_idx - 1
                        continue
                depth += 1
                pos -= 1
                continue
            if ch in ("(", "["):
                if depth > 0:
                    depth -= 1
                    pos -= 1
                    continue
                ed, end_nd = self._eval_slice_level(pos + 1, cur_end)
                any_dev = any_dev or ed
                any_non_dev = any_non_dev or end_nd
                cur_end = pos
                pos -= 1
                continue
            if depth == 0:
                is_comma = ch == ","
                is_assign = False
                if ch == "=":
                    prev_c = fm[pos - 1] if pos > expr_s else ""
                    next_c = fm[pos + 1] if (pos + 1) < cur_end else ""
                    if prev_c not in ("=", "!", "<", ">") and next_c not in ("=", ">"):
                        is_assign = True
                if is_comma or is_assign:
                    ed, end_nd = self._eval_slice_level(pos + 1, cur_end)
                    any_dev = any_dev or ed
                    any_non_dev = any_non_dev or end_nd
                    enc = self.enclosing_pb[pos]
                    if enc < expr_s:
                        reached_top = True
                        break
                    cur_end = enc
                    pos = enc - 1
                    depth = 0
                    continue
            pos -= 1

        if not reached_top:
            ed, end_nd = self._eval_slice_level(expr_s, cur_end)
            any_dev = any_dev or ed
            any_non_dev = any_non_dev or end_nd

        return any_dev and not any_non_dev


class DevGuardFileContext:
    """Lazy per-file cache of `_ScriptBlockDevCtx` instances so 2,000 localhost URLs lex the file only once."""

    def __init__(self, lines: List[str], comment_mask: List[bool], ext: str) -> None:
        self.lines = lines
        self.comment_mask = comment_mask
        self.ext = ext
        self._blocks_meta: Optional[List[Tuple[int, int, int, int, bool]]] = None
        self._built_blocks: Dict[int, _ScriptBlockDevCtx] = {}

    def _init_blocks_meta(self) -> List[Tuple[int, int, int, int, bool]]:
        if self._blocks_meta is not None:
            return self._blocks_meta
        meta: List[Tuple[int, int, int, int, bool]] = []
        if not self.lines:
            self._blocks_meta = meta
            return meta
        if self.ext not in {".vue", ".svelte"}:
            meta.append((0, 0, len(self.lines) - 1, -1, self.ext != ".ts"))
            self._blocks_meta = meta
            return meta

        cur_open: Optional[Tuple[int, int, bool]] = None
        for li, ln_txt in enumerate(self.lines):
            if li < len(self.comment_mask) and self.comment_mask[li]:
                continue
            pos = 0
            while pos <= len(ln_txt):
                if cur_open is None:
                    m_sc = _SCRIPT_OPEN_RE.search(ln_txt, pos)
                    if m_sc is None:
                        break
                    attrs = m_sc.group(1)
                    allow_jsx = not bool(_LANG_TS_RE.search(attrs))
                    cur_open = (li, m_sc.end(), allow_jsx)
                    pos = m_sc.end()
                else:
                    m_cl = _SCRIPT_CLOSE_RE.search(ln_txt, pos)
                    if m_cl is None:
                        break
                    s_ln, s_col, a_jsx = cur_open
                    meta.append((s_ln, s_col, li, m_cl.start(), a_jsx))
                    cur_open = None
                    pos = m_cl.end()
        if cur_open is not None:
            s_ln, s_col, a_jsx = cur_open
            meta.append((s_ln, s_col, len(self.lines) - 1, -1, a_jsx))
        self._blocks_meta = meta
        return meta

    def is_guarded(self, idx_1b: int, loc_start: int) -> bool:
        meta = self._init_blocks_meta()
        li = idx_1b - 1
        for bi, (s_ln, s_col, e_ln, e_col, a_jsx) in enumerate(meta):
            if li < s_ln or li > e_ln:
                continue
            if li == s_ln and loc_start < s_col:
                continue
            if li == e_ln and e_col >= 0 and loc_start >= e_col:
                continue
            b_ctx = self._built_blocks.get(bi)
            if b_ctx is None:
                b_ctx = _ScriptBlockDevCtx(self.lines, s_ln, e_ln, s_col, e_col, a_jsx)
                self._built_blocks[bi] = b_ctx
            return b_ctx.is_guarded_at(idx_1b, loc_start)
        return False


def is_dev_guarded_localhost(
    lines: List[str],
    comment_mask: List[bool],
    idx_1b: int,
    target_text: str,
    loc_start: int,
    ext: str = "",
    file_ctx: Optional[DevGuardFileContext] = None,
) -> bool:
    """Return True ONLY when active statement + enclosing block conditions strictly imply DEV and never contradict DEV."""
    if file_ctx is not None:
        return file_ctx.is_guarded(idx_1b, loc_start)
    return DevGuardFileContext(lines, comment_mask, ext).is_guarded(idx_1b, loc_start)


def classify_scope(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/")
    if NON_RUNTIME_PATH_RE.search(norm):
        return "non_runtime"
    return "runtime"


def is_archived_or_backup(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    return bool(ARCHIVED_PATH_RE.search(norm))


def is_backend_path(rel_low: str) -> bool:
    segs = [s for s in rel_low.split("/") if s]
    if any(s in BACKEND_DIR_SEGMENTS or s.endswith("-backend") or s.endswith("_backend") for s in segs[:-1]):
        return True
    return rel_low.endswith((".py", ".go", ".java", ".kt", ".cs", ".php", ".rb", ".rs"))


def is_frontend_only_dir(rel_low: str) -> bool:
    segs = [s for s in rel_low.split("/") if s]
    return any(s in FRONTEND_DIR_SEGMENTS or s.endswith("-frontend") or s.endswith("_frontend") for s in segs[:-1])


def is_top_level_view_page(rel: str, rel_low: str) -> bool:
    if NEXT_APP_PAGE_RE.search(rel_low) or SVELTEKIT_PAGE_RE.search(rel_low):
        return True
    if is_backend_path(rel_low):
        return False
    if ANGULAR_PAGE_RE.search(rel_low):
        sub_after_app = rel_low.split("app/", 1)[-1]
        sub_segs_ng = sub_after_app.split("/")
        if fname_is_root_ng := (sub_segs_ng[-1] in {"app.component.ts"}):
            return False
        if any(s in VIEW_SUBCOMPONENT_SEGMENTS or s == "shared" for s in sub_segs_ng[:-1]):
            return False
        return True
    if not any(rel_low.endswith(ext) for ext in (".vue", ".tsx", ".jsx", ".svelte")):
        return False
    markers: Tuple[str, ...] = (
        ("src/views/", "src/pages/", "app/pages/", "views/", "pages/", "screens/", "src/routes/")
        if rel_low.endswith(".svelte")
        else ("src/views/", "src/pages/", "app/pages/", "views/", "pages/", "screens/")
    )
    matched_after = ""
    for marker in markers:
        if marker in rel_low:
            matched_after = rel.split(marker, 1)[1] if marker in rel else rel_low.split(marker, 1)[1]
            break
    if not matched_after:
        return False
    sub_segs = matched_after.replace("\\", "/").split("/")
    if any(s.lower() in VIEW_SUBCOMPONENT_SEGMENTS for s in sub_segs[:-1]):
        return False
    fname = sub_segs[-1]
    stem = fname.rsplit(".", 1)[0]
    stem_low = stem.lower()
    if re.match(r"^use[A-Z_]", stem):
        return False
    if stem_low in {"shared", "types", "constants", "theme", "utils", "helpers", "api", "context"}:
        return False
    if stem_low.endswith(("helper", "helpers", "context", "provider", "modal", "drawer", "dialog")):
        return False
    return True


def normalize_api_path(raw: str) -> str:
    p = raw.split("?", 1)[0].strip()
    p = re.sub(r"\$\{[^}]+\}", ":p", p)
    p = re.sub(r"\{[^}]+\}", ":p", p)
    p = re.sub(r":[a-zA-Z_]\w*", ":p", p)
    for prefix in ("/api/v1", "/api/v2", "/api"):
        if p.startswith(prefix + "/") or p == prefix:
            p = p[len(prefix) :] or "/"
            break
    p = re.sub(r"/{2,}", "/", p)
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    if p and not p.startswith("/"):
        p = "/" + p
    return p or "/"


def has_concrete_segment(norm_path: str) -> bool:
    segs = [s for s in norm_path.strip("/").split("/") if s]
    return any(s != ":p" for s in segs)


def glob_pattern_to_regex(glob_rel: str) -> re.Pattern[str]:
    norm = glob_rel.replace("\\", "/").lstrip("/")
    parts: List[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        if norm[i : i + 3] == "**/":
            parts.append("(?:.+/)?")
            i += 3
        elif norm[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif norm[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif norm[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(norm[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def resolve_import_target(source_rel: str, spec: str, src_root_prefix: str = "src/") -> str:
    spec = spec.split("?", 1)[0]
    if spec.startswith("/"):
        norm_src = "/" + source_rel.replace("\\", "/").lstrip("/")
        if "/src/" in norm_src:
            pkg_root = norm_src[1 : norm_src.index("/src/") + 1]
        elif "/app/" in norm_src:
            pkg_root = norm_src[1 : norm_src.index("/app/") + 1]
        else:
            pkg_root = ""
        return (pkg_root + spec.lstrip("/")).lstrip("/")
    if spec.startswith(("@/", "~/")):
        tail = spec[2:]
        norm_src = "/" + source_rel.replace("\\", "/").lstrip("/")
        if "/src/" in norm_src:
            idx = norm_src.index("/src/") + len("/src/")
            local_prefix = norm_src[1:idx]
        elif "/app/" in norm_src:
            idx = norm_src.index("/app/") + len("/app/")
            local_prefix = norm_src[1:idx]
        else:
            local_prefix = src_root_prefix
        return (local_prefix + tail).lstrip("/")
    if spec.startswith("."):
        base_dir = posixpath.dirname(source_rel)
        return posixpath.normpath(posixpath.join(base_dir, spec))
    return ""


def _is_link_or_reparse(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
        if hasattr(p, "is_junction") and p.is_junction():
            return True
        st = os.lstat(p)
        if getattr(st, "st_file_attributes", 0) & 0x0400:  # FILE_ATTRIBUTE_REPARSE_POINT
            return True
    except OSError:
        return True
    return False


def _is_confined_path(p: Path, root_resolved: Path) -> bool:
    try:
        p.resolve().relative_to(root_resolved)
        return True
    except (OSError, ValueError):
        return False


def collect_files(root: Path) -> Tuple[List[Path], Dict[str, List[str]], Dict[str, bool]]:
    root_resolved = root.resolve()
    visited_real_dirs: Set[Path] = {root_resolved}
    files: List[Path] = []
    inventory: Dict[str, List[str]] = {
        "global_infra": [],
        "routes": [],
        "menus_nav": [],
        "views_pages": [],
        "frontend_api": [],
        "backend_routers": [],
        "db_models_migrations": [],
        "project_docs": [],
    }
    framework_flags = {
        "has_nuxt": False,
        "has_next": False,
        "has_sveltekit": False,
        "has_uniapp": False,
    }

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        fname_set_low = {f.lower() for f in filenames}
        if any(f.startswith("nuxt.config.") for f in fname_set_low):
            framework_flags["has_nuxt"] = True
        if any(f.startswith("next.config.") for f in fname_set_low):
            framework_flags["has_next"] = True
        if any(f.startswith("svelte.config.") for f in fname_set_low):
            framework_flags["has_sveltekit"] = True
        if "pages.json" in fname_set_low and ("manifest.json" in fname_set_low or "uni.scss" in fname_set_low):
            framework_flags["has_uniapp"] = True

        # In JS/TS monorepo packages that have both package.json and src/, skip compiled output dirs (lib/esm/cjs/umd/types)
        is_pkg_with_src = "package.json" in fname_set_low and "src" in {d.lower() for d in dirnames}
        compiled_pkg_dirs = {"lib", "esm", "cjs", "umd", "types"} if is_pkg_with_src else set()

        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            if (
                d in SKIP_DIRS
                or d.lower() in compiled_pkg_dirs
                or d.lower().startswith((".venv", "venv"))
                or (d.startswith(".") and d != ".well-known")
            ):
                continue
            dpath = Path(dirpath) / d
            if _is_link_or_reparse(dpath) or not _is_confined_path(dpath, root_resolved):
                continue
            try:
                real_d = dpath.resolve()
            except OSError:
                continue
            if real_d in visited_real_dirs:
                continue
            visited_real_dirs.add(real_d)
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fname_low = fname.lower()
            if (
                fname_low.endswith((".d.ts", ".min.js", ".bundle.js", ".min.css", ".map", ".lock"))
                or fname_low in {"package-lock.json", "pnpm-lock.yaml", "yarn.lock"}
            ):
                continue

            fpath = Path(dirpath) / fname
            ext_low = fpath.suffix.lower()
            is_env_file = (
                (fname_low == ".env" or fname_low.startswith(".env."))
                and fname_low not in ENV_TEMPLATE_NAMES
                and not fname_low.endswith((".example", ".sample", ".template", ".dist"))
            )
            is_md_file = ext_low == ".md"
            if not is_env_file and not is_md_file and ext_low not in SCAN_EXTS:
                continue

            if _is_link_or_reparse(fpath) or not _is_confined_path(fpath, root_resolved):
                continue
            rel = fpath.relative_to(root).as_posix()
            low = rel.lower()

            if is_md_file and not is_archived_or_backup(rel) and (
                "docs/" in low
                or any(k in low for k in ("避坑", "自检", "audit", "checklist", "guide", "规范", "readme", "baseline"))
            ):
                inventory["project_docs"].append(rel)

            if not is_env_file and ext_low not in SCAN_EXTS:
                continue

            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue

            files.append(fpath)

            if is_archived_or_backup(rel) or is_env_file:
                continue

            is_runtime = classify_scope(rel) == "runtime"
            is_backend = is_backend_path(low)

            if is_runtime and any(
                k in low
                for k in (
                    "interceptor",
                    "middleware",
                    "http.ts",
                    "http.js",
                    "request.ts",
                    "request.js",
                    "axios",
                    "guard",
                    "permission",
                    "auth.py",
                    "auth.ts",
                    "auth.js",
                    "basemodal",
                    "appmodal",
                    "confirmdialog",
                )
            ):
                inventory["global_infra"].append(rel)

            is_next_app_page = bool(NEXT_APP_PAGE_RE.search(low))
            if (
                is_runtime
                and not is_backend
                and fname_low not in {"server.ts", "server.js", "server.mjs"}
                and (
                    is_next_app_page
                    or fname_low in {"app.vue", "app.tsx", "app.jsx", "pages.json", "app.routes.ts"}
                    or fname_low.endswith("-routing.module.ts")
                    or any(
                        k in low
                        for k in ("router/index", "routes.", "/router.", "router/", "src/routes/", "app/layout", "layouts/")
                    )
                )
            ):
                if any(low.endswith(ext) for ext in (".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte")):
                    inventory["routes"].append(rel)
            if is_runtime and not is_backend and any(k in low for k in ("sidebar", "menu", "navbar", "nav.", "navigation")):
                if any(low.endswith(ext) for ext in (".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte")):
                    inventory["menus_nav"].append(rel)
            if is_runtime and is_top_level_view_page(rel, low):
                inventory["views_pages"].append(rel)
            if (
                is_runtime
                and not is_backend
                and fname_low not in {"server.ts", "server.js", "server.mjs"}
                and (
                    any(k in low for k in ("src/api/", "/api/", "services/"))
                    or fname_low in {"api.ts", "api.js", "http.ts", "http.js", "request.ts", "request.js", "client.ts"}
                )
                and any(low.endswith(ext) for ext in (".ts", ".js", ".mjs"))
                and "server/api/" not in low
                and not low.endswith(("/route.ts", "/route.js", "/+server.ts", "/+server.js"))
            ):
                inventory["frontend_api"].append(rel)
            is_py_backend_route_or_view = (
                is_runtime
                and low.endswith(".py")
                and (
                    fname_low
                    in {
                        "views.py",
                        "viewsets.py",
                        "urls.py",
                        "routes.py",
                        "router.py",
                        "api.py",
                        "main.py",
                        "app.py",
                        "server.py",
                    }
                    or any(k in low for k in ("routers/", "views/", "controllers/", "controller/", "endpoints/", "handlers/", "/api/"))
                )
            )
            is_js_or_other_backend_router = (
                is_runtime
                and (
                    any(
                        k in low
                        for k in (
                            "routers/",
                            "router.",
                            "controllers/",
                            "controller/",
                            "controller.",
                            "endpoints/",
                            "handlers/",
                            "handler.",
                            "server/api/",
                            "server/routes/",
                        )
                    )
                    or (is_backend and ("routes/" in low or fname_low in {"index.ts", "index.js", "app.ts", "app.js", "server.ts", "server.js"}))
                    or (not is_frontend_only_dir(low) and fname_low in {"server.ts", "server.js", "server.mjs", "main.go", "server.go"})
                    or fname_low.endswith(("controller.java", "controller.kt", "controller.ts", "controller.go"))
                    or low.endswith(("/route.ts", "/route.js", "/+server.ts", "/+server.js"))
                )
                and any(low.endswith(ext) for ext in (".py", ".ts", ".js", ".mjs", ".go", ".java", ".kt", ".cs", ".php"))
            )
            if is_py_backend_route_or_view or is_js_or_other_backend_router:
                inventory["backend_routers"].append(rel)
            if (
                any(k in low for k in ("migrations/", "alembic/", "prisma/", "models/", "schema"))
                and not re.search(r"(?:^|/)tests?(?:_[^/]+)?/|test_[^/]+\.py$|\.(?:test|spec)\.", low)
                and any(low.endswith(ext) for ext in (".sql", ".py", ".ts", ".prisma"))
            ):
                inventory["db_models_migrations"].append(rel)

    return files, inventory, framework_flags


def scan_repo(root: Path, max_samples: int) -> Dict[str, Any]:
    files, inventory, framework_flags = collect_files(root)

    findings: Dict[str, Dict[str, Any]] = {}
    for code, rule_ref, _, desc in PATTERNS + MULTILINE_PATTERNS:
        findings[code] = {
            "rule_ref": rule_ref,
            "description": desc,
            "runtime_count": 0,
            "non_runtime_count": 0,
            "samples": [],
        }

    crud_asymmetry: List[Dict[str, Any]] = []
    backend_verbs: Dict[str, Dict[str, int]] = {}
    frontend_verbs: Dict[str, Dict[str, int]] = {}

    included_prefixes: Dict[str, List[str]] = defaultdict(list)
    raw_backend_routes: List[Tuple[str, str, str, str]] = []  # (rel, verb, router_prefix, route_path)
    backend_endpoints: Set[Tuple[str, str]] = set()
    frontend_write_calls: List[Tuple[str, str, str]] = []  # (file, METHOD, norm_path)

    view_set: Set[str] = set(inventory["views_pages"])
    view_stem_map: Dict[str, List[str]] = defaultdict(list)
    view_rel_stem_map: Dict[str, List[str]] = defaultdict(list)
    for vp in inventory["views_pages"]:
        stem = vp.rsplit(".", 1)[0]
        view_stem_map[stem].append(vp)
        for prefix in ("src/views/", "src/pages/", "views/", "pages/", "screens/"):
            if stem.startswith(prefix):
                view_rel_stem_map[stem[len(prefix) :]].append(vp)
                view_rel_stem_map[vp[len(prefix) :]].append(vp)

    route_mount_counts: Dict[str, List[str]] = defaultdict(list)
    referenced_views: Set[str] = set()
    src_root_prefix = "src/" if any(v.startswith("src/") for v in inventory["views_pages"] + inventory["routes"]) else ""

    backend_perms: Set[str] = set()
    frontend_perm_refs: List[Tuple[str, int, str]] = []
    current_user_attrs: Set[str] = set()
    backend_py_cache: List[Tuple[str, str, List[str], List[bool]]] = []
    has_pg_tz_context = False
    pg_tz_naive_leads: List[str] = []
    paginated_no_reset_leads: List[str] = []
    raw_datatable_candidates: List[str] = []
    repo_defines_datatable_reset_key = False
    suppressed_ignores: List[str] = []
    model_viewset_classes: Set[str] = set()
    pending_drf_registers: List[Tuple[str, str]] = []

    for vp in inventory["views_pages"]:
        vp_low = vp.lower()
        if NEXT_APP_PAGE_RE.search(vp_low) or SVELTEKIT_PAGE_RE.search(vp_low):
            referenced_views.add(vp)
        elif (framework_flags["has_nuxt"] or "/app/pages/" in vp_low) and "pages/" in vp_low and vp_low.endswith(".vue"):
            referenced_views.add(vp)
        elif framework_flags["has_next"] and "pages/" in vp_low and "src/pages/" not in vp_low:
            referenced_views.add(vp)
        elif framework_flags["has_uniapp"] and "pages/" in vp_low and vp_low.endswith(".vue"):
            referenced_views.add(vp)

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        scope = classify_scope(rel)
        fname_low = fpath.name.lower()
        is_env_file = fname_low == ".env" or fname_low.startswith(".env.")
        ext = ".env" if is_env_file else fpath.suffix.lower()
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if fname_low == "datatable.vue" and ("resetKey" in text or "reset-key" in text):
            repo_defines_datatable_reset_key = True

        lines = _split_source_lines(text)
        if not is_env_file and len(lines) <= 5 and len(text) > 20_000:
            # Skip minified single-line bundled assets
            continue
        comment_mask, line_code_parts, line_comment_parts = analyze_lines_code_and_comments(lines, ext)

        if is_env_file:
            for idx, line in enumerate(lines, start=1):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                code_part, inline_c = line_code_parts[idx - 1], line_comment_parts[idx - 1]
                em = ENV_SECRET_LINE_RE.match(code_part)
                if not em:
                    continue
                key_name, secret_val = em.group(1), em.group(2)
                if SECRET_FALSE_POSITIVE_RE.search(secret_val):
                    continue
                ignore_reason = check_audit_ignore(lines, comment_mask, idx, inline_c, "HARDCODED_SECRET", "P0/S-04")
                if ignore_reason:
                    suppressed_ignores.append(f"{rel}:{idx} [HARDCODED_SECRET] — {ignore_reason}")
                    continue
                bucket = findings["HARDCODED_SECRET"]
                bucket["runtime_count"] += 1
                if len(bucket["samples"]) < max_samples:
                    masked_val = secret_val[:4] + "***" if len(secret_val) > 6 else "***"
                    bucket["samples"].append(f"{rel}:{idx}: {key_name}={masked_val}")
            continue

        dev_guard_ctx: Optional[DevGuardFileContext] = None
        for idx, line in enumerate(lines, start=1):
            is_comment = comment_mask[idx - 1]
            code_part = line_code_parts[idx - 1]
            inline_comment = line_comment_parts[idx - 1]
            for code, rule_ref, pat, _ in PATTERNS:
                if code == "CODE_TODO_MARKER":
                    target_text = inline_comment
                    if not target_text:
                        continue
                else:
                    if is_comment or not code_part.strip():
                        continue
                    target_text = code_part

                if code == "SQL_DYNAMIC_OR_INJECTION" and not _HAS_SQL_KEYWORD_RE.search(target_text):
                    continue
                if code == "NATIVE_DIALOG":
                    if (
                        ext not in {".vue", ".svelte", ".tsx", ".jsx", ".ts", ".js", ".mjs", ".cjs", ".html", ".htm"}
                        or DIALOG_DECL_RE.search(target_text)
                        or CUSTOM_ASYNC_DIALOG_RE.search(target_text)
                    ):
                        continue
                if code == "SILENT_TRUNCATION":
                    if TRUNCATION_FALSE_POSITIVE_LINE_RE.search(target_text):
                        continue
                    if PAGINATION_WINDOW_PARAM_RE.search(target_text):
                        continue
                    # Expand to enclosing multi-line object/call only when current line is not a self-contained call
                    is_self_contained = (
                        "(" in target_text
                        and target_text.count("(") == target_text.count(")")
                        and target_text.count("{") == target_text.count("}")
                    )
                    if not is_self_contained:
                        win_lines: List[str] = [target_text]
                        for up in range(idx - 2, max(-1, idx - 5), -1):
                            prev_l = lines[up]
                            win_lines.insert(0, prev_l)
                            if any(k in prev_l for k in ("def ", "function ", "const ", "let ", "return ", "(")):
                                break
                        for dn in range(idx, min(len(lines), idx + 3)):
                            if ";" in lines[dn - 1] and dn > idx:
                                break
                            nxt_l = lines[dn]
                            if any(k in nxt_l for k in ("def ", "function ", "export const ", "const ")):
                                break
                            win_lines.append(nxt_l)
                        if PAGINATION_WINDOW_PARAM_RE.search("\n".join(win_lines)):
                            continue
                if code == "HARDCODED_LOCALHOST":
                    if ext not in {".vue", ".svelte", ".tsx", ".jsx", ".ts", ".js", ".mjs", ".cjs"}:
                        continue
                    if is_backend_path(rel.lower()):
                        continue
                    if any(
                        cfg in fname_low
                        for cfg in (
                            "vite.config.",
                            "webpack.config.",
                            "next.config.",
                            "nuxt.config.",
                            "playwright.config.",
                            "cypress.config.",
                        )
                    ):
                        continue
                if code == "HARDCODED_OPERATOR_OR_DATE" and (
                    ext == ".sql" or PROTOCOL_DATE_HEADER_RE.search(target_text)
                ):
                    continue
                has_unexempted_match = False
                for m in pat.finditer(target_text):
                    if code == "HARDCODED_LOCALHOST":
                        if dev_guard_ctx is None:
                            dev_guard_ctx = DevGuardFileContext(lines, comment_mask, ext)
                        if is_dev_guarded_localhost(
                            lines,
                            comment_mask,
                            idx,
                            target_text,
                            m.start(),
                            ext=ext,
                            file_ctx=dev_guard_ctx,
                        ):
                            continue
                    if code == "HARDCODED_SECRET":
                        secret_val = m.group(1) if (m.lastindex and m.group(1)) else m.group(0)
                        if SECRET_FALSE_POSITIVE_RE.search(secret_val):
                            continue
                    if code == "NATIVE_DIALOG" and m.group(0).startswith(("confirm", "alert", "prompt")):
                        before = target_text[: m.start()].rstrip()
                        if before.endswith(".") and not re.search(r"\b(?:window|globalThis|self|top)\.$", before):
                            continue
                        # Multi-line TS/JS class or interface method signature: `prompt(\n  param: Type,\n): ReturnType`
                        if target_text.strip() in {"confirm(", "alert(", "prompt("} and idx < len(lines):
                            nxt_nonempty = next((ln.strip() for ln in lines[idx : min(len(lines), idx + 5)] if ln.strip()), "")
                            if re.match(r"^[A-Za-z_$][\w$]*\??\s*:", nxt_nonempty):
                                continue
                    has_unexempted_match = True
                    break
                if not has_unexempted_match:
                    continue
                ignore_reason = check_audit_ignore(lines, comment_mask, idx, inline_comment, code, rule_ref)
                if ignore_reason:
                    if scope == "runtime":
                        suppressed_ignores.append(f"{rel}:{idx} [{code}] — {ignore_reason}")
                    continue
                bucket = findings[code]
                if scope == "runtime":
                    bucket["runtime_count"] += 1
                else:
                    bucket["non_runtime_count"] += 1
                if len(bucket["samples"]) < max_samples and scope == "runtime":
                    bucket["samples"].append(f"{rel}:{idx}: {target_text.strip()[:140]}")

        code_only_text = "\n".join(line_code_parts)
        for code, rule_ref, m_start, m_text in _iter_multiline_findings(code_only_text):
            line_no = code_only_text.count("\n", 0, m_start) + 1
            if line_no <= len(comment_mask) and comment_mask[line_no - 1]:
                continue
            inline_c = line_comment_parts[line_no - 1] if line_no <= len(line_comment_parts) else ""
            ignore_reason = check_audit_ignore(lines, comment_mask, line_no, inline_c, code, rule_ref)
            if ignore_reason:
                if scope == "runtime":
                    suppressed_ignores.append(f"{rel}:{line_no} [{code}] — {ignore_reason}")
                continue
            bucket = findings[code]
            if scope == "runtime":
                bucket["runtime_count"] += 1
            else:
                bucket["non_runtime_count"] += 1
            if len(bucket["samples"]) < max_samples and scope == "runtime":
                snippet = " -> ".join(ln.strip() for ln in _split_source_lines(m_text) if ln.strip())[:140]
                bucket["samples"].append(f"{rel}:{line_no}: {snippet}")

        # Collect FastAPI include_router & Express/Hono sub-router mount prefix hints
        if scope == "runtime" and ext == ".py":
            for m in PY_INCLUDE_ROUTER_RE.finditer(text):
                mod_key = m.group(1).split(".")[-1]
                included_prefixes[mod_key].append(m.group(2))
        elif scope == "runtime" and ext in {".ts", ".js", ".mjs"} and rel in inventory["backend_routers"]:
            js_import_stem_map: Dict[str, str] = {}
            for im in JS_DEFAULT_IMPORT_RE.finditer(text):
                default_id, named_ids, imp_path = im.group(1), im.group(2), im.group(3)
                imp_stem = Path(imp_path).stem
                if imp_stem.endswith((".js", ".ts")):
                    imp_stem = Path(imp_stem).stem
                js_import_stem_map[default_id] = imp_stem
                if named_ids:
                    for tok in named_ids.split(","):
                        alias = tok.strip().split(" as ")[-1].strip()
                        if alias:
                            js_import_stem_map[alias] = imp_stem
            for mm in JS_MOUNT_ROUTER_RE.finditer(text):
                mount_prefix, var_name = mm.group(1), mm.group(2)
                target_stem = js_import_stem_map.get(var_name, var_name)
                included_prefixes[target_stem].append(mount_prefix)

        # Track view references across routes & runtime UI/TS/JS files (deduped per line + Vite import.meta.glob expansion)
        if scope == "runtime" and ext in {".vue", ".tsx", ".jsx", ".ts", ".js", ".svelte"}:
            is_route_file = rel in inventory["routes"]
            has_glob = "import.meta.glob" in text
            if has_glob:
                for gm in VITE_GLOB_RE.finditer(text):
                    g_line_no = text.count("\n", 0, gm.start())
                    if g_line_no < len(comment_mask) and comment_mask[g_line_no]:
                        continue
                    raw_globs: List[str] = []
                    if gm.group(1):
                        raw_globs.extend(re.findall(r"""["']([^"']+)["']""", gm.group(1)))
                    elif gm.group(3):
                        raw_globs.append(gm.group(3))
                    for g_spec in raw_globs:
                        if g_spec.startswith("!"):
                            continue
                        resolved_glob = resolve_import_target(rel, g_spec, src_root_prefix=src_root_prefix)
                        if not resolved_glob:
                            continue
                        glob_rx = glob_pattern_to_regex(resolved_glob)
                        for vp in view_set:
                            if glob_rx.match(vp):
                                referenced_views.add(vp)
            matched_in_file: List[str] = []
            for idx, line in enumerate(lines):
                if comment_mask[idx]:
                    continue
                line_hits: Set[str] = set()
                line_scan = line if len(line) <= MAX_SCAN_LINE_CHARS else line[:MAX_SCAN_LINE_CHARS]
                for m in IMPORT_REF_RE.finditer(line_scan):
                    spec = m.group(1)
                    resolved = resolve_import_target(rel, spec, src_root_prefix=src_root_prefix)
                    if not resolved:
                        continue
                    if resolved in view_set:
                        line_hits.add(resolved)
                    elif resolved in view_stem_map:
                        line_hits.update(view_stem_map[resolved])
                    elif (resolved + "/index") in view_stem_map:
                        line_hits.update(view_stem_map[resolved + "/index"])
                if has_glob and "import.meta.glob" not in line:
                    for m in VIEW_STRING_REF_RE.finditer(line):
                        tok = m.group(1)
                        # Only strip relative/alias view prefixes; NEVER strip bare leading "/" (URL route paths)
                        if tok.startswith("@/views/"):
                            tok = tok[len("@/views/") :]
                        elif tok.startswith("../views/"):
                            tok = tok[len("../views/") :]
                        elif tok.startswith("./views/"):
                            tok = tok[len("./views/") :]
                        elif tok.startswith("views/"):
                            tok = tok[len("views/") :]
                        elif tok.startswith("./"):
                            tok = tok[2:]
                        elif tok.startswith("/"):
                            continue
                        if tok in view_rel_stem_map:
                            line_hits.update(view_rel_stem_map[tok])
                matched_in_file.extend(sorted(line_hits))
            for target_view in matched_in_file:
                referenced_views.add(target_view)
                if is_route_file:
                    route_mount_counts[target_view].append(rel)

        # Dynamically register non-standard Python/Go backend route files (e.g. `backend/flask_app.py`)
        if scope == "runtime" and rel not in inventory["backend_routers"]:
            if ext == ".py" and "@" in text and (
                PY_ROUTE_EP_RE.search(text) or PY_FLASK_ROUTE_RE.search(text) or DRF_MODEL_VIEWSET_RE.search(text)
            ):
                inventory["backend_routers"].append(rel)
            elif ext == ".go" and GO_EP_RE.search(text):
                inventory["backend_routers"].append(rel)

        # Backend route verb summary & endpoint extraction
        if scope == "runtime" and rel in inventory["backend_routers"]:
            vc: Dict[str, int] = defaultdict(int)
            if ext == ".py":
                prefix_m = PY_PREFIX_RE.search(text)
                router_prefix = prefix_m.group(1) if prefix_m else ""
                for m in PY_ROUTE_EP_RE.finditer(text):
                    verb = m.group(1).upper()
                    vc[verb] += 1
                    raw_backend_routes.append((rel, verb, router_prefix, m.group(2)))
                for m in PY_FLASK_ROUTE_RE.finditer(text):
                    r_path, r_methods = m.group(1), m.group(2)
                    verbs_f = (
                        [v.upper() for v in re.findall(r"(get|post|put|patch|delete)", r_methods, re.IGNORECASE)]
                        if r_methods
                        else ["GET"]
                    )
                    for v_up in verbs_f:
                        vc[v_up] += 1
                        raw_backend_routes.append((rel, v_up, router_prefix, r_path))
                for cm in re.finditer(r"class\s+([A-Za-z_]\w*)\s*\(([^)]*)\)", text):
                    cls_name, bases = cm.group(1), cm.group(2)
                    if "ModelViewSet" in bases:
                        model_viewset_classes.add(cls_name)
                if DRF_MODEL_VIEWSET_RE.search(text):
                    for v_name in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                        vc[v_name] += 1
                elif DRF_READONLY_VIEWSET_RE.search(text):
                    vc["GET"] += 1
                for m in DRF_ACTION_DEF_RE.finditer(text):
                    act_args, func_name = m.group(1), m.group(2)
                    methods_m = re.search(r"methods\s*=\s*\[([^\]]+)\]", act_args, re.IGNORECASE)
                    verbs_found = (
                        [v.upper() for v in re.findall(r"(get|post|put|patch|delete)", methods_m.group(1), re.IGNORECASE)]
                        if methods_m
                        else ["GET"]
                    )
                    for v_up in verbs_found:
                        vc[v_up] += 1
                    url_path_m = re.search(r"""url_path\s*=\s*r?["']([^"']+)["']""", act_args)
                    seg = url_path_m.group(1) if url_path_m else func_name.replace("_", "-")
                    ep = normalize_api_path("/" + seg.lstrip("/"))
                    if has_concrete_segment(ep):
                        for v_up in verbs_found:
                            backend_endpoints.add((v_up, ep))
                            backend_endpoints.add((v_up, "/:p" + ep))
                method_to_verb = {
                    "get": "GET",
                    "list": "GET",
                    "retrieve": "GET",
                    "post": "POST",
                    "create": "POST",
                    "put": "PUT",
                    "update": "PUT",
                    "patch": "PATCH",
                    "partial_update": "PATCH",
                    "delete": "DELETE",
                    "destroy": "DELETE",
                }
                for m in PY_CLASS_METHOD_VERB_RE.finditer(text):
                    mapped_v = method_to_verb.get(m.group(1).lower())
                    if mapped_v:
                        vc[mapped_v] += 1
                if fname_low == "urls.py":
                    for m in DRF_ROUTER_REGISTER_RE.finditer(text):
                        reg_prefix, viewset_ref = m.group(1), m.group(2).split(".")[-1]
                        pending_drf_registers.append((reg_prefix, viewset_ref))
                    for m in DJANGO_URL_PATH_RE.finditer(text):
                        raw_u = re.sub(r"<[^>]+>", ":p", m.group(1))
                        ep = normalize_api_path(raw_u)
                        # Record explicit Django URL paths only when paired with known view references; do not stamp fake verbs blindly
                        if has_concrete_segment(ep) and ".as_view" in line:
                            pass
            elif ext in {".java", ".kt"}:
                cls_m = JAVA_CLASS_MAPPING_RE.search(text)
                cls_prefix = cls_m.group(1) if cls_m else ""
                for m in JAVA_EP_RE.finditer(text):
                    verb = m.group(1).upper()
                    vc[verb] += 1
                    sub_p = m.group(2) or ""
                    combined = "/".join(p.strip("/") for p in (cls_prefix, sub_p) if p.strip("/"))
                    if combined:
                        ep = normalize_api_path("/" + combined)
                        if has_concrete_segment(ep):
                            backend_endpoints.add((verb, ep))
            else:
                nest_m = NEST_CTRL_PREFIX_RE.search(text)
                nest_prefix = nest_m.group(1) if nest_m else ""
                for pat in (JS_BACKEND_EP_RE, GO_EP_RE):
                    for m in pat.finditer(text):
                        verb = m.group(1).upper()
                        vc[verb] += 1
                        if len(m.groups()) >= 2 and m.group(2):
                            raw_backend_routes.append((rel, verb, "", m.group(2)))
                for cm in JS_CHAINED_ROUTE_RE.finditer(text):
                    chained_path, chained_tail = cm.group(1), cm.group(2)
                    for vm in JS_CHAINED_VERB_RE.finditer(chained_tail):
                        verb = vm.group(1).upper()
                        vc[verb] += 1
                        raw_backend_routes.append((rel, verb, "", chained_path))
                for m in NEST_EP_RE.finditer(text):
                    verb = m.group(1).upper()
                    vc[verb] += 1
                    sub_p = m.group(2) or ""
                    combined = "/".join(p.strip("/") for p in (nest_prefix, sub_p) if p.strip("/"))
                    if combined:
                        ep = normalize_api_path("/" + combined)
                        if has_concrete_segment(ep):
                            backend_endpoints.add((verb, ep))
                if rel.endswith(("/route.ts", "/route.js", "/+server.ts", "/+server.js")):
                    fs_p = rel
                    for marker in ("src/app/", "app/", "src/routes/"):
                        if marker in fs_p:
                            fs_p = fs_p.split(marker, 1)[1]
                            break
                    fs_p = re.sub(r"/(?:route|\+server)\.(?:ts|js)$", "", fs_p)
                    fs_p = re.sub(r"\[[^\]]+\]", ":p", fs_p)
                    ep = normalize_api_path("/" + fs_p)
                    for m in NEXT_HANDLER_RE.finditer(text):
                        verb = m.group(1).upper()
                        vc[verb] += 1
                        if has_concrete_segment(ep):
                            backend_endpoints.add((verb, ep))
                nuxt_m = NUXT_HANDLER_FILE_RE.search(rel)
                if nuxt_m:
                    verb = nuxt_m.group(1).upper()
                    vc[verb] += 1
                    fs_p = rel.split("server/", 1)[-1] if "server/" in rel else rel
                    fs_p = re.sub(r"\.(?:get|post|put|patch|delete)\.(?:ts|js|mjs)$", "", fs_p, flags=re.IGNORECASE)
                    fs_p = re.sub(r"\[[^\]]+\]", ":p", fs_p)
                    ep = normalize_api_path("/" + fs_p)
                    if has_concrete_segment(ep):
                        backend_endpoints.add((verb, ep))
            if vc and fname_low != "urls.py":
                backend_verbs[rel] = dict(vc)
                if vc.get("POST", 0) > 0 and (vc.get("PUT", 0) + vc.get("PATCH", 0) == 0 or vc.get("DELETE", 0) == 0):
                    crud_asymmetry.append(
                        {"file": rel, "layer": "backend_router", "detail": f"verbs={dict(vc)}"}
                    )

        # Frontend API verb summary & write-endpoint extraction
        if scope == "runtime" and rel in inventory["frontend_api"]:
            vc = defaultdict(int)
            for m in FRONTEND_HTTP_ANY_RE.finditer(text):
                verb = m.group(1).upper()
                if verb == "DEL":
                    verb = "DELETE"
                vc[verb] += 1
            for m in FRONTEND_HTTP_EP_RE.finditer(text):
                verb = m.group(1).upper()
                if verb == "DEL":
                    verb = "DELETE"
                raw_path = m.group(3)
                if verb in {"POST", "PUT", "PATCH", "DELETE"} and "/" in raw_path:
                    frontend_write_calls.append((rel, verb, normalize_api_path(raw_path)))
            for m in FRONTEND_FETCH_EP_RE.finditer(text):
                raw_path = m.group(2)
                verb = m.group(3).upper()
                vc[verb] += 1
                if "/" in raw_path:
                    frontend_write_calls.append((rel, verb, normalize_api_path(raw_path)))
            if vc:
                frontend_verbs[rel] = dict(vc)
                if vc.get("POST", 0) > 0 and (vc.get("PUT", 0) + vc.get("PATCH", 0) == 0 or vc.get("DELETE", 0) == 0):
                    crud_asymmetry.append(
                        {"file": rel, "layer": "frontend_api", "detail": f"verbs={dict(vc)}"}
                    )

        # Frontend View UI CRUD heuristic (non-comment text only; excludes metadata labels like 创建时间/更新时间)
        if scope == "runtime" and rel in inventory["views_pages"]:
            non_comment_text = "\n".join(ln for ln, is_c in zip(lines, comment_mask) if not is_c)
            c_hits = len(CREATE_UI_RE.findall(non_comment_text))
            u_hits = len(UPDATE_UI_RE.findall(non_comment_text))
            d_hits = len(DELETE_UI_RE.findall(non_comment_text))
            if c_hits > 0 and (u_hits == 0 or d_hits == 0):
                crud_asymmetry.append(
                    {
                        "file": rel,
                        "layer": "frontend_view",
                        "detail": f"ui_signals(C={c_hits}, U={u_hits}, D={d_hits})",
                    }
                )
            for m in DATATABLE_TAG_RE.finditer(text):
                attrs = m.group(1)
                if (":page-size=" in attrs or "page-size=" in attrs) and not (
                    ":server-total" in attrs
                    or "server-total" in attrs
                    or ":total=" in attrs
                    or ":reset-key=" in attrs
                    or "reset-key=" in attrs
                ):
                    line_no = text.count("\n", 0, m.start()) + 1
                    raw_datatable_candidates.append(f"{rel}:{line_no}: <DataTable> paginated without :reset-key")

        # High-signal deterministic collectors (permissions, CurrentUser, PG UTC->timestamptz)
        if scope == "runtime" and ext in {".vue", ".svelte", ".tsx", ".jsx", ".ts", ".js"} and rel not in inventory["backend_routers"]:
            for m in FRONTEND_CAN_BLOCK_RE.finditer(text):
                block = m.group(1)
                line_no = text.count("\n", 0, m.start()) + 1
                for pm in PERM_TOKEN_RE.finditer(block):
                    frontend_perm_refs.append((rel, line_no, pm.group(1)))
            for m in FRONTEND_VPERM_RE.finditer(text):
                block = m.group(1) or m.group(2) or ""
                line_no = text.count("\n", 0, m.start()) + 1
                for pm in PERM_TOKEN_RE.finditer(block):
                    frontend_perm_refs.append((rel, line_no, pm.group(1)))
                raw_inner = block.strip().strip("\"'")
                if re.fullmatch(r"[a-z][a-z0-9_-]*(?::[a-z][a-z0-9_-]*){1,2}", raw_inner):
                    frontend_perm_refs.append((rel, line_no, raw_inner))
            if rel in inventory["routes"]:
                for m in FRONTEND_ROUTE_PERM_BLOCK_RE.finditer(text):
                    block_start = m.start(1)
                    for pm in PERM_TOKEN_RE.finditer(m.group(1)):
                        line_no = text.count("\n", 0, block_start + pm.start()) + 1
                        frontend_perm_refs.append((rel, line_no, pm.group(1)))

        if scope == "runtime" and (
            ext in {".py", ".sql", ".java", ".kt", ".go"}
            or (ext in {".ts", ".js"} and rel in inventory["backend_routers"])
        ):
            is_auth_or_perm_file = "auth" in fname_low or "perm" in fname_low or ext == ".sql"
            for idx, line in enumerate(lines, start=1):
                if comment_mask[idx - 1]:
                    continue
                if (
                    is_auth_or_perm_file
                    or "permission" in line.lower()
                    or "require_" in line
                    or "PreAuthorize" in line
                    or "RequiresPermissions" in line
                ):
                    for pm in PERM_TOKEN_RE.finditer(line):
                        tok = pm.group(1)
                        if not tok.startswith(("http:", "https:")):
                            backend_perms.add(tok)

        if scope == "runtime" and ext == ".py":
            backend_py_cache.append((rel, text, lines, comment_mask))
            if PG_TZ_CONTEXT_RE.search(text):
                has_pg_tz_context = True
            for idx, line in enumerate(lines):
                if PY_CURRENT_USER_DEF_RE.match(line):
                    for body_line in lines[idx + 1 :]:
                        if body_line.strip() and not body_line.startswith((" ", "\t", "#", "@")):
                            break
                        mm = PY_CLASS_METHOD_RE.match(body_line)
                        if mm:
                            current_user_attrs.add(mm.group(1))
                            continue
                        am = PY_CLASS_ATTR_RE.match(body_line)
                        if am and not body_line.strip().startswith(("#", '"', "'")):
                            current_user_attrs.add(am.group(1))

    for reg_prefix, viewset_cls in pending_drf_registers:
        reg_p = normalize_api_path(reg_prefix)
        if not has_concrete_segment(reg_p):
            continue
        verbs_to_add = ("GET", "POST", "PUT", "PATCH", "DELETE") if viewset_cls in model_viewset_classes else ("GET",)
        for v_name in verbs_to_add:
            backend_endpoints.add((v_name, reg_p))
            backend_endpoints.add((v_name, reg_p.rstrip("/") + "/:p"))

    # Resolve Python backend endpoints with router_prefix & include_router prefixes
    for rel, verb, router_prefix, route_path in raw_backend_routes:
        mod_stem = Path(rel).stem
        ext_prefixes = included_prefixes.get(mod_stem, []) or [""]
        for inc_pref in ext_prefixes:
            combined = "/".join(p.strip("/") for p in (inc_pref, router_prefix, route_path) if p.strip("/"))
            norm_full = normalize_api_path("/" + combined)
            if has_concrete_segment(norm_full):
                backend_endpoints.add((verb, norm_full))
        if router_prefix:
            norm_pref = normalize_api_path(router_prefix + "/" + route_path)
            if has_concrete_segment(norm_pref):
                backend_endpoints.add((verb, norm_pref))
        norm_raw = normalize_api_path(route_path)
        if has_concrete_segment(norm_raw):
            backend_endpoints.add((verb, norm_raw))

    duplicate_route_mounts = [
        {"view": v, "count": len(locs), "route_files": sorted(set(locs))}
        for v, locs in sorted(route_mount_counts.items())
        if len(locs) >= 2
    ]
    orphan_views = sorted(v for v in view_set if v not in referenced_views)

    contract_drift_leads: List[Dict[str, str]] = []
    if backend_endpoints:
        for f_rel, verb, norm_p in frontend_write_calls:
            if not has_concrete_segment(norm_p):
                continue
            matched = any(
                b_verb == verb
                and (
                    b_path == norm_p
                    or norm_p.endswith("/" + b_path.lstrip("/"))
                    or b_path.endswith("/" + norm_p.lstrip("/"))
                )
                for b_verb, b_path in backend_endpoints
            )
            if not matched:
                contract_drift_leads.append({"file": f_rel, "method": verb, "path": norm_p})

    perm_vocab_drift_leads: List[str] = []
    if backend_perms:
        seen_perm_drift: Set[Tuple[str, int, str]] = set()
        for f_rel, line_no, pcode in frontend_perm_refs:
            if pcode not in backend_perms and (f_rel, line_no, pcode) not in seen_perm_drift:
                seen_perm_drift.add((f_rel, line_no, pcode))
                perm_vocab_drift_leads.append(f"{f_rel}:{line_no}: '{pcode}' not in backend permissions")

    user_invalid_attr_leads: List[str] = []
    for py_rel, py_text, py_lines, py_mask in backend_py_cache:
        if has_pg_tz_context:
            for idx, line in enumerate(py_lines, start=1):
                if py_mask[idx - 1]:
                    continue
                if "::timestamptz" in line.lower() and "AT TIME ZONE" not in line.upper():
                    if PG_NAIVE_TZ_CAST_RE.search(line):
                        pg_tz_naive_leads.append(f"{py_rel}:{idx}: {line.strip()[:120]}")
        if current_user_attrs:
            cur_params: Set[str] = set()
            sig_buf: List[str] = []
            in_sig = False
            for idx, line in enumerate(py_lines, start=1):
                if py_mask[idx - 1]:
                    continue
                if PY_FUNC_START_RE.match(line):
                    cur_params = set()
                    sig_buf = [line]
                    in_sig = "):" not in line and ") ->" not in line
                    if not in_sig:
                        cur_params = set(PY_PARAM_CURRENT_USER_RE.findall(line))
                    continue
                if in_sig:
                    sig_buf.append(line)
                    if "):" in line or ") ->" in line or line.rstrip().endswith(":"):
                        in_sig = False
                        cur_params = set(PY_PARAM_CURRENT_USER_RE.findall(" ".join(sig_buf)))
                    continue
                if line and not line[0].isspace():
                    cur_params = set()
                    continue
                if cur_params:
                    for p in cur_params:
                        for am in re.finditer(rf"\b{re.escape(p)}\.([a-zA-Z_]\w*)\b", line):
                            attr = am.group(1)
                            if attr not in current_user_attrs:
                                user_invalid_attr_leads.append(f"{py_rel}:{idx}: {p}.{attr} not on CurrentUser")

    if repo_defines_datatable_reset_key:
        paginated_no_reset_leads = raw_datatable_candidates

    return {
        "root": str(root),
        "scanned_files": len(files),
        "inventory": inventory,
        "findings": findings,
        "route_view_anomalies": {
            "duplicate_route_mounts": duplicate_route_mounts,
            "orphan_views": orphan_views,
        },
        "contract_drift_leads": contract_drift_leads,
        "backend_endpoint_count": len(backend_endpoints),
        "frontend_write_call_count": len(frontend_write_calls),
        "crud_asymmetry_leads": crud_asymmetry,
        "deterministic_leads": {
            "PERM_VOCAB_DRIFT": perm_vocab_drift_leads,
            "USER_INVALID_ATTR": user_invalid_attr_leads,
            "PG_TZ_NAIVE_CAST": pg_tz_naive_leads,
            "PAGINATED_TABLE_NO_RESET_KEY": paginated_no_reset_leads,
        },
        "suppressed_ignores": suppressed_ignores,
        "backend_verbs": backend_verbs,
        "frontend_verbs": frontend_verbs,
    }


def render_markdown(data: Dict[str, Any]) -> str:
    out: List[str] = []
    out.append("# Static Audit Pre-Scan Report")
    out.append(f"- Target: `{data['root']}`")
    out.append(f"- Scanned source/SQL files: **{data['scanned_files']}**\n")

    out.append("## 1. Asset Inventory Candidates")
    inv = data["inventory"]
    for key, label in [
        ("project_docs", "Project Docs / Baselines"),
        ("global_infra", "Global Guardrails / Interceptors / Middlewares"),
        ("routes", "Route Configs"),
        ("menus_nav", "Menus / Sidebar / Nav"),
        ("views_pages", "Page / View Files"),
        ("frontend_api", "Frontend API Clients"),
        ("backend_routers", "Backend Routers / Views / Controllers"),
        ("db_models_migrations", "DB Models / Migrations"),
    ]:
        items = inv[key]
        out.append(
            f"- **{label}** ({len(items)}): "
            + (", ".join(f"`{p}`" for p in items[:15]) if items else "*(none detected)*")
        )
        if len(items) > 15:
            out.append(f"  - ... and {len(items) - 15} more")

    out.append("\n## 2. Redline Pattern Scan")
    out.append("| Pattern | Rule | Runtime Hits | Non-Runtime Hits | Description |")
    out.append("| :--- | :--- | ---: | ---: | :--- |")
    for code, info in data["findings"].items():
        out.append(
            f"| `{code}` | `{info['rule_ref']}` | {info['runtime_count']} | {info['non_runtime_count']} | {info['description']} |"
        )

    out.append("\n### Runtime Hit Samples (for manual verification)")
    any_samples = False
    for code, info in data["findings"].items():
        if info["samples"]:
            any_samples = True
            out.append(f"- **{code}** (`{info['rule_ref']}`):")
            for s in info["samples"]:
                out.append(f"  - `{s}`")
    if not any_samples:
        out.append("- *(No runtime redline pattern hits)*")

    suppressed = data.get("suppressed_ignores") or []
    if suppressed:
        out.append("\n### Suppressed via `audit-ignore` (Auditor Must Verify Premise)")
        for item in suppressed[:30]:
            out.append(f"- `{item}`")
        if len(suppressed) > 30:
            out.append(f"- ... and {len(suppressed) - 30} more")

    out.append("\n## 3. Route / View Anomaly Leads (`M-01`, `M-02`)")
    rva = data["route_view_anomalies"]
    dups = rva["duplicate_route_mounts"]
    orphans = rva["orphan_views"]
    out.append(f"- **Duplicate Route Component Mounts** ({len(dups)}):")
    for item in dups[:20]:
        out.append(f"  - `{item['view']}` mounted {item['count']}x in {item['route_files']}")
    if not dups:
        out.append("  - *(none)*")
    out.append(f"- **Unreferenced / Orphan View Files** ({len(orphans)}):")
    for vp in orphans[:25]:
        out.append(f"  - `{vp}`")
    if len(orphans) > 25:
        out.append(f"  - ... and {len(orphans) - 25} more")
    if not orphans:
        out.append("  - *(none)*")

    out.append("\n## 4. Write-Contract Drift Leads (`K-01`, Heuristic)")
    drifts = data["contract_drift_leads"]
    if drifts:
        for d in drifts[:30]:
            out.append(f"- `{d['file']}` -> `{d['method']} {d['path']}` (no exact/concrete-suffix match in scanned backend routers)")
        if len(drifts) > 30:
            out.append(f"- ... and {len(drifts) - 30} more")
    elif data.get("backend_endpoint_count", 0) == 0 and data.get("frontend_write_call_count", 0) > 0:
        out.append(
            f"- *(Skipped: 0 backend endpoints statically extracted to compare against {data['frontend_write_call_count']} frontend write calls — verify manually)*"
        )
    else:
        out.append("- *(No write-endpoint mismatch detected)*")

    out.append("\n## 5. CRUD Asymmetry Leads (`C-01`, `C-02`, Heuristic)")
    leads = data["crud_asymmetry_leads"]
    if leads:
        for item in leads[:40]:
            out.append(f"- [{item['layer']}] `{item['file']}` — {item['detail']}")
        if len(leads) > 40:
            out.append(f"- ... and {len(leads) - 40} more")
    else:
        out.append("- *(No obvious single-file CRUD asymmetry hints)*")

    out.append("\n## 6. API Verb Distribution Summary")
    if data["backend_verbs"]:
        out.append("- **Backend Routers**:")
        for f, vc in list(data["backend_verbs"].items())[:25]:
            out.append(f"  - `{f}`: {vc}")
    if data["frontend_verbs"]:
        out.append("- **Frontend API Clients**:")
        for f, vc in list(data["frontend_verbs"].items())[:25]:
            out.append(f"  - `{f}`: {vc}")

    det = data.get("deterministic_leads") or {}
    out.append("\n## 7. High-Signal Deterministic Leads (`S-02` / `S-06` / `K-05` / `K-04`)")
    for key, label in [
        ("PERM_VOCAB_DRIFT", "Permission Vocabulary Drift (`S-02`)"),
        ("USER_INVALID_ATTR", "Undefined CurrentUser Attribute (`S-06`)"),
        ("PG_TZ_NAIVE_CAST", "Bound Param ::timestamptz Without AT TIME ZONE (`K-05`)"),
        ("PAGINATED_TABLE_NO_RESET_KEY", "Client-Paginated DataTable Missing :reset-key (`K-04`)"),
    ]:
        items = det.get(key) or []
        out.append(f"- **{label}** ({len(items)}):")
        for item in items[:30]:
            out.append(f"  - `{item}`")
        if len(items) > 30:
            out.append(f"  - ... and {len(items) - 30} more")
        if not items:
            out.append("  - *(none)*")

    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description="Static pre-scanner for web-strict-audit.")
    parser.add_argument("target", help="Target project root directory")
    parser.add_argument("--max-samples", type=int, default=10, help="Max runtime sample lines per pattern")
    parser.add_argument("--json", action="store_true", help="Output raw JSON instead of Markdown")
    parser.add_argument("--out", help="Optional output file path (written in UTF-8)")
    args = parser.parse_args()

    root = Path(args.target).resolve()
    if not root.exists() or not root.is_dir():
        print(f"Error: target directory does not exist: {root}", file=sys.stderr)
        return 2

    result = scan_repo(root, max_samples=max(1, args.max_samples))
    rendered = json.dumps(result, ensure_ascii=False, indent=2) if args.json else render_markdown(result)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

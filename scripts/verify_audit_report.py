#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 林钢 (sorber) <34914466+sorberlin@users.noreply.github.com>
"""Deterministic post-audit report & citation verifier for web-strict-audit.

Validates a generated Markdown audit report against the target codebase (<target_root>):
  1. Structural completeness: Tables A, B, C, D must all be present.
  2. Table C <-> Table D count consistency: Unresolved P0 / P1 / P2 row counts in Table C
     must match the P0 / P1 / P2 summary counts declared in Table D 100%.
  3. Static-only honesty gate (--static-only): Forbids `✅ 实测通过` in Tables A/B and
     forbids unmeasured visual viewport rules (`U-05`, `P-02`) in Table C.
  4. Table A consistency check: Warns when `五者语义一致` is `是` yet `菜单架构病症` is filled
     with a menu-disorder label instead of `无`.
  5. File & line-bounds verification: Resolves every `path:line` / `path:start-end` citation
     in Table C and Table D's positive guardrail section; flags missing files or out-of-bounds lines.
  6. Verbatim code-anchor & position-drift verification (Ground-A disproof): Checks positive
     code/HTML quotes (`写死 / 直出 / 输出 / 执行 / 裸调 ... \`snippet\``) paired with `file:line`;
     detects hallucinated snippets absent from the file or drifted line numbers (auto-locating the real line),
     and prints compact verbatim source snapshots for Table C primary citations.

Pure Python 3.8+ standard library. Read-only on target codebase. Exit 0 on pass, Exit 1 on errors.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SKIP_INDEX_DIRS = {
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
    "coverage",
    "target",
    "vendor",
    "site-packages",
}

HEADING_RE = re.compile(r"^[ \t]{0,3}(?:>[ \t]*)*(#{1,6})(?:[ \t]+([^\r\n]*?))?[ \t]*$", re.MULTILINE)
SETEXT_HEADING_RE = re.compile(
    r"^[ \t]{0,3}(?:>[ \t]*)*(?!(?:[-*+]|\d+[.)])[ \t])([^\s#|>=-][^\r\n|]*?)[ \t]*\n[ \t]{0,3}(?:>[ \t]*)*(={3,}|-{3,})[ \t]*$",
    re.MULTILINE,
)
_SEC_A_RE = re.compile(r"表\s*A(?![A-Za-z0-9-])", re.IGNORECASE)
_SEC_B_RE = re.compile(r"表\s*B(?![A-Za-z0-9-])", re.IGNORECASE)
_SEC_C2_RE = re.compile(r"附\s*C\s*[-–]?\s*2|已验证销号", re.IGNORECASE)
_SEC_C_RE = re.compile(r"表\s*C(?![A-Za-z0-9-])", re.IGNORECASE)
_SEC_D_RE = re.compile(r"表\s*D(?![A-Za-z0-9-])", re.IGNORECASE)

# Matches `path/to/file.ext:12`, `pages/orders/[id]/[itemId].vue:118`, `app/(auth)/login/page.tsx:10`,
# `src/routes/+page.svelte:5`, `.github/workflows/ci.yml:12-34`, `.gitignore:18-26`, `.env:3, 20`, `Dockerfile:44-45`
# Deterministic O(N) zero-backtracking segment grammar (no overlapping `\.?` + `[.]` branches)
_PATH_ATOM = r"(?:\[\[[A-Za-z0-9_.=-]+\]\]|\[[A-Za-z0-9_.=-]+\]|[A-Za-z0-9_.+-])+"
_DIR_SEG = rf"(?:\([A-Za-z0-9_.-]+\)|{_PATH_ATOM})"
CITATION_GROUP_RE = re.compile(
    r"(?<![A-Za-z0-9_/:.\[\]+-])"
    rf"((?:{_DIR_SEG}/)*(?:{_PATH_ATOM}\.[A-Za-z][A-Za-z0-9_-]*|\.env(?:\.[A-Za-z0-9_-]+)*|\.gitignore|Dockerfile(?:\.[A-Za-z0-9_-]+)*|Makefile|Jenkinsfile))"
    r":(\d+(?:\s*[-–~]\s*\d+)?(?:\s*,\s*\d+(?:\s*[-–~]\s*\d+)?)*)"
)

RANGE_TOKEN_RE = re.compile(r"(\d+)(?:\s*[-–~]\s*(\d+))?")

# Positive assertion verbs preceding a backticked literal that claim the literal EXISTS verbatim in source code
_STRONG_VERBATIM_VERBS_PAT = r"写死|写成|写为|直出|裸出|定义为|赋值为|硬编码为|硬编码了|包含字面量|源码为"
_CALL_EXEC_VERBS_PAT = r"裸调|(?<!控制台)(?<!日志)(?<!报错)(?<!响应)(?<!终端)输出|执行|调用"
_DIRECT_CODE_VERBS_PAT = r"(?<!点)(?<!点击)(?<!跳转)(?<!详情)(?<!页面)(?<!路由)返回了?|声明了?|引用了?|存在|包含|含有"
POSITIVE_VERB_HEAD_RE = re.compile(
    rf"(?:(?P<verb>{_STRONG_VERBATIM_VERBS_PAT}|{_CALL_EXEC_VERBS_PAT})(?P<gap>[^`\n，,；;。]{{0,60}}?)"
    rf"|(?P<dverb>{_DIRECT_CODE_VERBS_PAT})(?P<dgap>[ \t]*(?:代码|函数|方法|变量|常量|字段|属性|表达式|语句|符号|字面量|调用)?[ \t]*))"
    r"(?<!`)(?P<ticks>`+)(?!`)"
)
CHAINED_CONJ_HEAD_RE = re.compile(
    r"^\s*(?:和|与|及|以及|或|或者|、|and|or)\s*(?<!`)(?P<ticks>`+)(?!`)",
    re.IGNORECASE,
)
STRONG_VERBATIM_VERB_RE = re.compile(rf"^(?:{_STRONG_VERBATIM_VERBS_PAT})$")
RULE_ID_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9-])([A-Z]-\d{2})(?![A-Za-z0-9-])")
_ADVERSATIVE_TURN_RE = re.compile(
    r"(?:但是|然而|不过|实则|实际上|实际却|反而在|反而|而是|但(?![未不没无])|却(?![未不没无]))"
)
NEGATION_PREFIX_RE = re.compile(
    r"(?:并非|不是|并未|未|不|没|无|缺|漏|禁止|严禁|避免|而非|而不是|改为|替换为)[^\n，,；;。]{0,24}$"
)
NEGATION_IN_GAP_RE = re.compile(
    r"(?:并非|不是|并未|但未|却未|而未|而非|而不是|没有调用|未调用|未执行|未输出|未写|漏调|漏写)"
)
_CONCEPTUAL_ACRONYM_RE = re.compile(
    r"^(?:IDOR|XSS|CSRF|SSRF|SQLi|RBAC|ABAC|CORS|JWT|OIDC|OAuth2?|SSO|HTML|JSON|YAML|TOML|UUID|ULID|UTC|GMT|CSS|DOM|API|REST|RPC|URL|URI|SQL|ORM|DDL|DML|N\+1|CRUD|SPA|SSR|CSR|SSE|WebSocket|TCP|UDP|TLS|HTTPS?)$",
    re.IGNORECASE,
)

_SUB_CONTAINER_TOKEN_RE = re.compile(
    r"(?:(?:详情|内嵌|主从|子|行内)[^\n|，,；;。（(]{0,6})?"
    r"(?:(?<![A-Za-z])Tab(?![A-Za-z])|子页签|内嵌页签|详情页签|页签|抽屉|弹窗|Modal|Drawer)",
    re.IGNORECASE,
)
_STRICT_SUB_CONTAINER_TOKEN_RE = re.compile(
    r"(?:详情|内嵌|主从|子|行内)[^\n|，,；;。（(]{0,6}(?:(?<![A-Za-z])Tab(?![A-Za-z])|页签|抽屉|弹窗|Modal|Drawer)"
    r"|(?<![A-Za-z])Tab(?![A-Za-z])|子页签|内嵌页签|详情页签|Modal|Drawer"
    r"|(?:页签|抽屉|弹窗)(?:子表|子实体|组件|内嵌|切换)",
    re.IGNORECASE,
)
_UNIFIED_NEG_WORDS = (
    r"(?:并非|不是|不属于|不存在|不涉及|不包含|不含有|不使用|不采用|不会|未发现|未见|未设|未配|未用|未使用|未采用"
    r"|未发生|未出现|并未|并无|毫无|没有|不含|无此|非|无|零)"
)
_CONTAINER_NEG_PREFIX_RE = re.compile(rf"{_UNIFIED_NEG_WORDS}[^，,；;。（(但却]{{0,18}}$")
_EXPLICIT_CONTAINER_DENIAL_RE = re.compile(
    rf"{_UNIFIED_NEG_WORDS}[^，,；;。|\n但却]{{0,12}}(?:(?<![A-Za-z])Tab(?![A-Za-z])|子页签|内嵌页签|详情页签|页签|抽屉|弹窗|Modal|Drawer)",
    re.IGNORECASE,
)
_EXPLICIT_TAB_DENIAL_RE = re.compile(
    rf"{_UNIFIED_NEG_WORDS}[^，,；;。|\n但却]{{0,12}}(?:(?<![A-Za-z])Tab(?![A-Za-z])|子页签|内嵌页签|详情页签|页签)",
    re.IGNORECASE,
)
_M06_MISSING_CLEAN_RE = re.compile(r"(?<!并)(?:未|漏|缺)(?:能|及时|同步)?(?:清空|重置|刷新|清理|销毁)")
_M06_DOUBLE_NEG_CLEAN_RE = re.compile(r"(?:并非|不是|不存在|未发现|并无|没有)[^，,；;。但却]{0,10}$")
_M06_BAD_SYMPTOM_RE = re.compile(r"残留|滞留|串数|串台|错乱|污染|竞态")
_M06_SYMPTOM_NEG_PREFIX_RE = re.compile(
    rf"(?:{_UNIFIED_NEG_WORDS}|已消除|已避免|防止|避免)[^，,；;。但却]{{0,18}}$"
)


def _has_affirmative_sub_container(text: str, *, strict_only: bool) -> bool:
    rx = _STRICT_SUB_CONTAINER_TOKEN_RE if strict_only else _SUB_CONTAINER_TOKEN_RE
    for m in rx.finditer(text):
        pre = text[max(0, m.start() - 20) : m.start()]
        pre = _ADVERSATIVE_TURN_RE.split(pre)[-1]
        if not _CONTAINER_NEG_PREFIX_RE.search(pre):
            return True
    return False


def _cell_has_unoverridden_denial(cell_txt: str, denial_rx: re.Pattern[str]) -> bool:
    m_den = denial_rx.search(cell_txt)
    if m_den is None:
        return False
    tail_after = cell_txt[m_den.end() :]
    turn_parts = _ADVERSATIVE_TURN_RE.split(tail_after)
    if len(turn_parts) <= 1:
        return True
    return not _has_affirmative_sub_container(" ".join(turn_parts[1:]), strict_only=True)


def _has_affirmative_m06_bleed_anomaly(anomaly_text: str) -> bool:
    clauses = re.split(r"[，,；;。\n]", anomaly_text)
    for cl in clauses:
        for seg in _ADVERSATIVE_TURN_RE.split(cl):
            s = seg.strip()
            if not s:
                continue
            for m1 in _M06_MISSING_CLEAN_RE.finditer(s):
                pre1 = s[max(0, m1.start() - 12) : m1.start()]
                if not _M06_DOUBLE_NEG_CLEAN_RE.search(pre1):
                    return True
            for m2 in _M06_BAD_SYMPTOM_RE.finditer(s):
                pre2 = s[max(0, m2.start() - 18) : m2.start()]
                if not _M06_SYMPTOM_NEG_PREFIX_RE.search(pre2):
                    return True
    return False
MENU_ONLY_DISORDERS = {"张冠李戴", "名词错位", "1:1碎片", "1:1 碎片", "1:1碎片化", "多头副本", "幽灵死链", "层级倒挂"}
ZERO_PLACEHOLDER_IDS = {"—", "-", "–", "无", "N/A", "NONE"}
ZERO_SCOPE_RE = re.compile(
    r"^[`*\s]*(?:当前(?:模式)?|本轮|全站|指定(?:子)?模块)受检范围[`*\s]*$",
    re.IGNORECASE,
)
ZERO_EVIDENCE_RE = re.compile(
    r"^[`*\s]*(?:本轮|当前(?:模式)?受检范围(?:内)?|全站)未发现(?:符合入表门禁的|未决)?(?:客观)?缺陷[（(]0\s*条[)）][。.`*\s]*$"
)
CLI_CMD_PREFIX_RE = re.compile(
    r"^(?:npm|pnpm|yarn|npx|bun|node|python3?|pip3?|uv|poetry|pytest|vitest|jest|playwright|cargo|go|mvn|gradle|gradlew|docker|kubectl|git|curl|wget|tsc|vue-tsc|eslint|ruff|sh|bash|pwsh|powershell)\s+",
    re.IGNORECASE,
)
HTTP_STATUS_LITERAL_RE = re.compile(r"^(?:HTTP(?:/\d(?:\.\d)?)?\s+)?[1-5]\d{2}(?:\s+[A-Za-z][A-Za-z0-9\s_-]*)?$")
CONTRAST_CLAIM_RE = re.compile(r"对比度|对比不足|颜色对比|字色过浅|色差|WCAG|contrast", re.IGNORECASE)
VIEWPORT_OVERFLOW_GUESS_RE = re.compile(
    r"横向溢出|横向滚动条|1280\s*[×x*]\s*800|375\s*[×x*]\s*812|超出视口|超出屏幕|溢出屏幕|不可点击|无法点击|点击不到|遮挡按钮|按钮被遮挡|元素被遮挡|被遮挡[^\n；;。]{0,12}(?:无法|不可|点击|按钮|操作)|按钮被裁切|文字被裁切|列宽拥挤|按钮拥挤|视觉拥挤|文字折行|标题折行|(?:列宽|排版|窄屏|视口)[^\n；;。]{0,12}折行",
    re.IGNORECASE,
)
ACTIVE_BUG_STATUS_RE = re.compile(
    r"^(?:待修复|未修复|仍未修复|待整改|待处理|开放|仍存在|未闭环|复测未过|Open|Pending)$",
    re.IGNORECASE,
)
RESOLVED_ARCHIVE_STATUS_RE = re.compile(
    r"^(?:已销号|已修复|已完成|已解决|已闭环|已验证销号|验证通过|Resolved|Closed|Fixed)$",
    re.IGNORECASE,
)
_D_P0_RE = re.compile(r"(?<![A-Za-z0-9])P0[`*_]*\s*(?:=|：|:)\s*[`*_]*\s*(\d+)\s*[`*_]*\s*条", re.IGNORECASE)
_D_P1_RE = re.compile(r"(?<![A-Za-z0-9])P1[`*_]*\s*(?:=|：|:)\s*[`*_]*\s*(\d+)\s*[`*_]*\s*条", re.IGNORECASE)
_D_P2_RE = re.compile(r"(?<![A-Za-z0-9])P2[`*_]*\s*(?:=|：|:)\s*[`*_]*\s*(\d+)\s*[`*_]*\s*条", re.IGNORECASE)
SEV_RANK: Dict[str, int] = {"P0": 0, "P1": 1, "P2": 2}
HARD_P0_SECURITY_RULES: Set[str] = {"S-01", "S-04", "S-05", "T-02"}
HARD_P1_SECURITY_RULES: Set[str] = {"S-02", "S-03"}
RULE_ALLOWED_SEVERITIES: Dict[str, Set[str]] = {
    "M-01": {"P0"},
    "M-02": {"P0"},
    "M-03": {"P0"},
    "M-04": {"P1"},
    "M-05": {"P1"},
    "M-06": {"P1"},
    "M-07": {"P2"},
    "C-01": {"P0"},
    "C-02": {"P0", "P1"},
    "C-03": {"P0"},
    "C-04": {"P0"},
    "C-05": {"P0"},
    "C-06": {"P1", "P2"},
    "C-07": {"P1"},
    "K-01": {"P0"},
    "K-02": {"P0"},
    "K-03": {"P1"},
    "K-04": {"P1", "P2"},
    "K-05": {"P1", "P2"},
    "K-06": {"P1"},
    "D-01": {"P0"},
    "D-02": {"P0"},
    "D-03": {"P0", "P2"},
    "D-04": {"P1"},
    "D-05": {"P1"},
    "D-06": {"P1"},
    "T-01": {"P1", "P2"},
    "T-02": {"P0"},
    "T-03": {"P1"},
    "T-04": {"P1"},
    "U-01": {"P1"},
    "U-02": {"P1"},
    "U-03": {"P1"},
    "U-04": {"P1", "P2"},
    "U-05": {"P1", "P2"},
    "S-01": {"P0"},
    "S-02": {"P1"},
    "S-03": {"P0", "P1"},
    "S-04": {"P0"},
    "S-05": {"P0"},
    "S-06": {"P0"},
    "P-01": {"P1"},
    "P-02": {"P1"},
    "P-03": {"P2"},
    "P-04": {"P1"},
}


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


def _is_confined_regular_file(fpath: Path, root_resolved: Path) -> bool:
    try:
        resolved = fpath.resolve()
        resolved.relative_to(root_resolved)
        return resolved.is_file()
    except (OSError, ValueError):
        return False


def _is_confined_dir(dpath: Path, root_resolved: Path) -> bool:
    try:
        resolved = dpath.resolve()
        resolved.relative_to(root_resolved)
        return resolved.is_dir()
    except (OSError, ValueError):
        return False


_REPO_INDEX_CACHE: Dict[str, Tuple[Set[str], Dict[str, List[str]]]] = {}


def build_repo_file_index(root: Path) -> Tuple[Set[str], Dict[str, List[str]]]:
    root_resolved = root.resolve()
    cache_key = str(root_resolved)
    cached = _REPO_INDEX_CACHE.get(cache_key)
    if cached is not None:
        return cached
    visited_real_dirs: Set[Path] = {root_resolved}
    rel_set: Set[str] = set()
    basename_map: Dict[str, List[str]] = defaultdict(list)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            if d in SKIP_INDEX_DIRS or d == ".git":
                continue
            dpath = Path(dirpath) / d
            if _is_link_or_reparse(dpath) or not _is_confined_dir(dpath, root_resolved):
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
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if _is_link_or_reparse(fpath) or not _is_confined_regular_file(fpath, root_resolved):
                continue
            rel = fpath.relative_to(root).as_posix()
            rel_set.add(rel)
            basename_map[fname].append(rel)
    if len(rel_set) >= 50:
        _REPO_INDEX_CACHE[cache_key] = (rel_set, basename_map)
    return rel_set, basename_map


def resolve_repo_file(
    raw_path: str,
    root: Path,
    rel_set: Set[str],
    basename_map: Dict[str, List[str]],
) -> Tuple[Optional[str], Optional[str]]:
    """Return (resolved_rel_path, error_reason) strictly confined within `root` (blocks `..` and external symlinks)."""
    cleaned = raw_path.strip().strip("`\"'").replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned or cleaned.startswith(("http:", "https:")):
        return None, None
    if ".." in cleaned.split("/"):
        return None, f"Path traversal outside target repo is forbidden: '{raw_path}'"
    root_resolved = root.resolve()
    cand_path = root / cleaned
    if cand_path.exists() or cand_path.is_symlink():
        if not _is_confined_regular_file(cand_path, root_resolved):
            return None, f"Path or symlink resolves outside target repo: '{raw_path}'"
        return cand_path.resolve().relative_to(root_resolved).as_posix(), None
    if cleaned in rel_set:
        if not _is_confined_regular_file(cand_path, root_resolved):
            return None, f"Path or symlink resolves outside target repo: '{raw_path}'"
        return cleaned, None
    # Suffix match (e.g. `apps/orders/views.py` -> `backend/apps/orders/views.py`)
    suffix_hits = [r for r in rel_set if r.endswith("/" + cleaned)]
    if len(suffix_hits) == 1:
        return suffix_hits[0], None
    if len(suffix_hits) > 1:
        # Prefer runtime (non-test/non-snapshot) paths; fail explicitly if still ambiguous across runtime files
        runtime_hits = sorted(
            r for r in suffix_hits if not any(seg.startswith(".") or seg in {"tests", "test", "archive"} for seg in r.split("/"))
        )
        if len(runtime_hits) == 1:
            return runtime_hits[0], None
        candidates = runtime_hits if len(runtime_hits) > 1 else sorted(suffix_hits)
        return None, f"Ambiguous relative path '{cleaned}' matches multiple files: {candidates[:4]}"
    # Basename match if unique
    bname = posixpath_basename(cleaned)
    bhits = basename_map.get(bname, [])
    if "/" not in cleaned:
        runtime_bhits = [
            r for r in bhits if not any(seg.startswith(".") or seg in {"tests", "test", "archive"} for seg in r.split("/"))
        ]
        if len(runtime_bhits) == 1:
            return runtime_bhits[0], None
        if len(bhits) == 1:
            return bhits[0], None
        if len(runtime_bhits) > 1:
            return None, f"Ambiguous basename '{cleaned}' matches multiple files: {runtime_bhits[:4]}"
    return None, f"Referenced file not found in target repo: '{raw_path}'"


def posixpath_basename(p: str) -> str:
    return p.rsplit("/", 1)[-1]


def _split_md_lines(text: str) -> List[str]:
    """Split Markdown lines strictly on \\r\\n, \\r, or \\n (never splitting on \\f or \\v)."""
    if not text:
        return []
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    if norm.endswith("\n"):
        norm = norm[:-1]
    return norm.split("\n")


def split_markdown_sections(md_text: str) -> Dict[str, str]:
    """Partition document ATX & Setext headings into 'A', 'B', 'C', 'C2', 'D' with zero dropped sub-sections."""
    heading_spans: List[Tuple[int, int, int, str]] = []
    for m in HEADING_RE.finditer(md_text):
        heading_spans.append((m.start(), m.end(), len(m.group(1)), (m.group(2) or "").strip()))
    for sm in SETEXT_HEADING_RE.finditer(md_text):
        lvl = 1 if sm.group(2).startswith("=") else 2
        heading_spans.append((sm.start(), sm.end(), lvl, sm.group(1).strip()))
    heading_spans.sort(key=lambda x: x[0])

    sections: Dict[str, str] = {}

    def _add_sec(key: str, val: str) -> None:
        if key in sections:
            sections[key] = sections[key] + "\n" + val
        else:
            sections[key] = val

    current_major: Optional[str] = None
    current_major_level = 0
    c2_sub_level: Optional[int] = None

    for idx, (h_start, h_end, level, title) in enumerate(heading_spans):
        chunk_end = heading_spans[idx + 1][0] if idx + 1 < len(heading_spans) else len(md_text)
        chunk = md_text[h_end:chunk_end]

        if c2_sub_level is not None and level <= c2_sub_level:
            c2_sub_level = None

        if _SEC_C2_RE.search(title):
            if current_major == "C" and level > current_major_level:
                c2_sub_level = level
            else:
                current_major = "C2"
                current_major_level = level
            _add_sec("C2", chunk)
        elif _SEC_A_RE.search(title):
            current_major = "A"
            current_major_level = level
            c2_sub_level = None
            _add_sec("A", chunk)
        elif _SEC_B_RE.search(title):
            current_major = "B"
            current_major_level = level
            c2_sub_level = None
            _add_sec("B", chunk)
        elif _SEC_C_RE.search(title):
            current_major = "C"
            current_major_level = level
            c2_sub_level = None
            _add_sec("C", chunk)
        elif _SEC_D_RE.search(title):
            current_major = "D"
            current_major_level = level
            c2_sub_level = None
            _add_sec("D", chunk)
        else:
            sub_chunk = md_text[h_start:chunk_end]
            if c2_sub_level is not None:
                _add_sec("C2", sub_chunk)
            elif current_major is not None:
                _add_sec(current_major, sub_chunk)
    return sections


def is_gfm_separator_cells(cells: Sequence[str]) -> bool:
    non_empty = [c.replace(" ", "") for c in cells if c.strip()]
    return len(non_empty) >= 1 and len(non_empty) == len(cells) and all(
        re.fullmatch(r":?-+?:?", c) for c in non_empty
    )


def _strip_blockquote_prefix(line: str) -> Tuple[str, int]:
    """Strip leading Markdown `>` blockquote markers and return `(unquoted_stripped, bq_depth)`."""
    s = line.strip()
    depth = 0
    while s.startswith(">"):
        depth += 1
        s = s[1:].lstrip()
    return s, depth


def parse_all_md_tables(section_text: str) -> List[Tuple[List[str], List[List[str]]]]:
    """Parse ALL GFM pipe tables (including blockquoted and 1-column tables) in section_text."""
    raw_lines = _split_md_lines(section_text)
    blocks: List[List[str]] = []
    cur_block: List[str] = []
    in_table = False
    table_bq_depth = 0
    for idx, raw_line in enumerate(raw_lines):
        s, bq_d = _strip_blockquote_prefix(raw_line)
        exp_ln = raw_line.expandtabs(4)
        lead_sp = len(exp_ln) - len(exp_ln.lstrip(" "))
        if not in_table:
            if (bq_d == 0 and lead_sp >= 4) or "|" not in s or s.startswith("#"):
                continue
            if idx + 1 < len(raw_lines):
                nxt_s, nxt_bq = _strip_blockquote_prefix(raw_lines[idx + 1])
                if nxt_bq == bq_d and "|" in nxt_s and is_gfm_separator_cells(split_pipe_row(nxt_s)):
                    in_table = True
                    table_bq_depth = bq_d
                    cur_block = [s]
        else:
            if not s or s.startswith("#") or bq_d != table_bq_depth or "|" not in s:
                if len(cur_block) >= 2:
                    blocks.append(cur_block)
                cur_block = []
                in_table = False
                if "|" in s and not s.startswith("#") and idx + 1 < len(raw_lines):
                    nxt_s, nxt_bq = _strip_blockquote_prefix(raw_lines[idx + 1])
                    if nxt_bq == bq_d and "|" in nxt_s and is_gfm_separator_cells(split_pipe_row(nxt_s)):
                        in_table = True
                        table_bq_depth = bq_d
                        cur_block = [s]
                continue
            cur_block.append(s)
    if in_table and len(cur_block) >= 2:
        blocks.append(cur_block)

    parsed: List[Tuple[List[str], List[List[str]]]] = []
    for table_lines in blocks:
        header_cells = [c.strip() for c in split_pipe_row(table_lines[0])]
        rows: List[List[str]] = []
        has_sep = False
        for idx, line in enumerate(table_lines[1:], start=1):
            cells = [c.strip() for c in split_pipe_row(line)]
            if idx == 1 and is_gfm_separator_cells(cells):
                has_sep = True
                continue
            rows.append(cells)
        if has_sep:
            parsed.append((header_cells, rows))
    return parsed


def parse_md_table(section_text: str) -> Tuple[List[str], List[List[str]]]:
    """Parse all GFM pipe tables in section_text, returning first header and combined rows."""
    tables = parse_all_md_tables(section_text)
    if not tables:
        return [], []
    all_rows: List[List[str]] = []
    for _, rws in tables:
        all_rows.extend(rws)
    return tables[0][0], all_rows


def parse_md_table_rows(section_text: str) -> List[List[str]]:
    return parse_md_table(section_text)[1]


def _ends_with_unescaped_pipe(s: str) -> bool:
    if not s.endswith("|"):
        return False
    bs = 0
    k = len(s) - 2
    while k >= 0 and s[k] == "\\":
        bs += 1
        k -= 1
    return bs % 2 == 0


def split_pipe_row(line: str) -> List[str]:
    """Split a GFM table row on unescaped pipes outside code spans and unescape GFM `\\|` cell escapes."""
    inner = line.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if _ends_with_unescaped_pipe(inner):
        inner = inner[:-1]
    cells: List[str] = []
    buf: List[str] = []
    tick_fence_len = 0
    escaped = False
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if escaped:
            if ch == "|":
                buf.append("|")
            else:
                buf.append("\\")
                buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\":
            if tick_fence_len == 0:
                escaped = True
                i += 1
                continue
            # Inside GFM table code spans, `\|` escapes the table pipe delimiter to literal `|`
            if i + 1 < n and inner[i + 1] == "|":
                buf.append("|")
                i += 2
                continue
            if (
                tick_fence_len == 1
                and i + 1 < n
                and inner[i + 1] == "`"
                and i > 0
                and inner[i - 1] != "`"
                and "`" in inner[i + 2 :]
            ):
                buf.append("\\`")
                i += 2
                continue
        if ch == "`":
            run = 1
            while i + run < n and inner[i + run] == "`":
                run += 1
            buf.append("`" * run)
            if tick_fence_len == 0:
                tick_fence_len = run
            elif run == tick_fence_len:
                tick_fence_len = 0
            i += run
            continue
        if ch == "|" and tick_fence_len == 0:
            cells.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    if escaped:
        buf.append("\\")
    cells.append("".join(buf))
    return cells


_ASCII_PUNCT_CHARS = set("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})([^\r\n]*)$")


def _find_matching_backtick_closer(text: str, start_after_open: int, tick_len: int) -> int:
    """Find matching closing backtick run of exact length `tick_len` within the current paragraph, or -1."""
    n = len(text)
    i = start_after_open
    while i < n:
        ch = text[i]
        if ch == "\n":
            # Inline code spans cannot cross a blank line paragraph break
            k = i + 1
            while k < n and text[k] in (" ", "\t", "\r"):
                k += 1
            if k < n and text[k] == "\n":
                return -1
            i += 1
            continue
        if ch == "`":
            run = 1
            while i + run < n and text[i + run] == "`":
                run += 1
            if run == tick_len:
                return i
            i += run
            continue
        i += 1
    return -1


def _strip_html_comments_outside_code(md_text: str) -> str:
    """Blank CommonMark fenced code blocks and unescaped `<!-- ... -->` HTML comments while preserving newlines."""
    norm = md_text.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = norm.split("\n")
    fence_char: Optional[str] = None
    fence_len = 0
    fence_bq = 0
    masked_lines: List[str] = []

    for ln in raw_lines:
        unq_raw = ln
        bq_d = 0
        probe = ln.lstrip(" \t")
        if len(ln) - len(probe) <= 3:
            while probe.startswith(">"):
                bq_d += 1
                probe = probe[1:]
                if probe.startswith((" ", "\t")):
                    probe = probe[1:]
            if bq_d > 0:
                unq_raw = probe

        if fence_char is None:
            m_open = _FENCE_OPEN_RE.match(unq_raw)
            if m_open is not None:
                f_seq, info = m_open.group(1), m_open.group(2)
                # Per CommonMark §4.5, backtick fence info strings cannot contain backticks
                if f_seq[0] == "~" or "`" not in info:
                    fence_char = f_seq[0]
                    fence_len = len(f_seq)
                    fence_bq = bq_d
                    masked_lines.append(" " * len(ln))
                    continue
            masked_lines.append(ln)
        else:
            if bq_d < fence_bq:
                fence_char = None
                fence_len = 0
                masked_lines.append(ln)
                continue
            close_pat = rf"^[ \t]{{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$"
            if re.match(close_pat, unq_raw):
                fence_char = None
                fence_len = 0
            masked_lines.append(" " * len(ln))

    stage1 = "\n".join(masked_lines)
    out = list(stage1)
    i = 0
    n = len(stage1)
    while i < n:
        ch = stage1[i]
        if ch == "\\" and i + 1 < n and stage1[i + 1] in _ASCII_PUNCT_CHARS:
            # CommonMark backslash escape (`\<!--`, `\`...`): skip both chars as literal text
            i += 2
            continue
        if ch == "`":
            run = 1
            while i + run < n and stage1[i + run] == "`":
                run += 1
            closer = _find_matching_backtick_closer(stage1, i + run, run)
            if closer != -1:
                i = closer + run
            else:
                i += run
            continue
        if ch == "<" and stage1[i : i + 4] == "<!--":
            end_c = stage1.find("-->", i + 4)
            stop = (end_c + 3) if end_c != -1 else n
            for k in range(i, stop):
                if out[k] != "\n":
                    out[k] = " "
            i = stop
            continue
        i += 1
    return "".join(out)


def _split_clauses_outside_backticks(text: str) -> List[str]:
    """Split on `<br>`, newline, `;`, `；`, or `。` only outside Markdown backtick code spans."""
    clauses: List[str] = []
    buf: List[str] = []
    tick_len = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and tick_len == 1 and i + 1 < n and text[i + 1] in ("`", "\\"):
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch == "`":
            run = 1
            while i + run < n and text[i + run] == "`":
                run += 1
            if tick_len == 0:
                tick_len = run
            elif run == tick_len:
                tick_len = 0
            buf.append(text[i : i + run])
            i += run
            continue
        if tick_len == 0:
            if ch in ("\n", ";", "；", "。"):
                clauses.append("".join(buf))
                buf = []
                i += 1
                continue
            if ch == "<":
                m_br = re.match(r"^<br\s*/?>", text[i:], re.IGNORECASE)
                if m_br:
                    clauses.append("".join(buf))
                    buf = []
                    i += m_br.end()
                    continue
        buf.append(ch)
        i += 1
    clauses.append("".join(buf))
    return clauses


def _split_comma_subsegments(clause: str) -> List[Tuple[int, int, str]]:
    """Split a sentence on top-level `，` or non-numeric `,` outside backticks and parentheses `(...)`/`（...）`."""
    segs: List[Tuple[int, int, str]] = []
    tick_len = 0
    paren_d = 0
    seg_start = 0
    i = 0
    n = len(clause)
    while i < n:
        ch = clause[i]
        if ch == "`":
            run = 1
            while i + run < n and clause[i + run] == "`":
                run += 1
            if tick_len == 0:
                tick_len = run
            elif run == tick_len:
                tick_len = 0
            i += run
            continue
        if tick_len == 0:
            if ch in ("(", "（"):
                paren_d += 1
            elif ch in (")", "）") and paren_d > 0:
                paren_d -= 1
            elif paren_d == 0 and (
                ch == "，"
                or (
                    ch == ","
                    and not (
                        i > 0
                        and clause[i - 1].isdigit()
                        and i + 1 < n
                        and re.match(r"^\s*\d", clause[i + 1 :])
                    )
                )
            ):
                segs.append((seg_start, i, clause[seg_start:i]))
                seg_start = i + 1
        i += 1
    segs.append((seg_start, n, clause[seg_start:n]))
    return segs


def _extract_guardrail_checklist_block(sec_d: str) -> Optional[str]:
    """Extract lines belonging strictly to Table D's `核心防线正面核验清单` block, stopping at any sibling/heading."""
    raw_lines = _split_md_lines(sec_d)
    start_idx = -1
    base_indent = 0
    base_bq = 0
    header_is_list_item = False
    for idx, ln in enumerate(raw_lines):
        unq, bq_d = _strip_blockquote_prefix(ln)
        if "核心防线正面核验清单" in unq:
            start_idx = idx
            if bq_d > 0:
                after_bq = re.sub(r"^[ \t]*(?:>[ \t]?)+", "", ln)
                base_indent = len(after_bq) - len(after_bq.lstrip(" \t"))
            else:
                stripped_lead = ln.lstrip(" \t")
                base_indent = len(ln) - len(stripped_lead)
            base_bq = bq_d
            header_is_list_item = bool(re.match(r"^(?:[-*+]|\d+[.)])\s+", unq))
            break
    if start_idx == -1:
        return None

    collected: List[str] = []
    saw_indented_item = False
    saw_any_item = False
    for idx in range(start_idx + 1, len(raw_lines)):
        ln = raw_lines[idx]
        unq, bq_d = _strip_blockquote_prefix(ln)
        if not unq:
            collected.append(ln)
            continue
        # Stop at any GFM ATX heading (0..3 spaces or blockquoted)
        if re.match(r"^#{1,6}(?:\s|$)", unq):
            break
        # Stop before any GFM Setext heading (`Title\n---` or `Title\n===`)
        if idx + 1 < len(raw_lines):
            nxt_unq, _ = _strip_blockquote_prefix(raw_lines[idx + 1])
            if re.match(r"^(?:={3,}|-{3,})\s*$", nxt_unq) and not re.match(r"^(?:[-*+]|\d+[.)])\s+", unq):
                break
        # Stop at horizontal thematic break
        if re.match(r"^(?:-\s*){3,}$|^(?:\*\s*){3,}$|^(?:_\s*){3,}$", unq):
            break
        # Stop at explicit next Table D section marker
        if re.search(
            r"工程与安全门禁|上轮缺陷销号汇总|准出结论|审核结论|签署结论|最终结论|分批整改路线图|合理豁免|未实测盲区|受检覆盖率|当前未决客观缺陷",
            unq,
        ):
            break
        if bq_d != base_bq:
            break
        if base_bq > 0:
            after_bq_ln = re.sub(r"^[ \t]*(?:>[ \t]?)+", "", ln)
            cur_indent = len(after_bq_ln) - len(after_bq_ln.lstrip(" \t"))
        else:
            cur_indent = len(ln) - len(ln.lstrip(" \t"))
        # When `核心防线正面核验清单` is itself a list item (`- **核心防线...**`), ANY non-empty line at `<= base_indent`
        # (including column-0 `1. ...` or `- ...` siblings) terminates that list item in CommonMark!
        if header_is_list_item and cur_indent <= base_indent:
            break
        if cur_indent <= base_indent and re.match(r"^[-*+]\s+", unq):
            break
        if saw_indented_item and cur_indent <= base_indent:
            break
        if cur_indent > base_indent:
            saw_indented_item = True
            saw_any_item = True
        elif re.match(r"^\d+[.)]\s+", unq):
            saw_any_item = True
        elif saw_any_item and cur_indent <= base_indent:
            break
        collected.append(ln)
    return "\n".join(collected)


def parse_line_ranges(spec: str) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    for m in RANGE_TOKEN_RE.finditer(spec):
        s_line = int(m.group(1))
        e_line = int(m.group(2)) if m.group(2) else s_line
        ranges.append((s_line, e_line))
    return ranges


def _extract_inline_backtick_at(text: str, ticks_end_pos: int, tick_len: int) -> Optional[Tuple[str, int]]:
    """Given opening backtick fence of length `tick_len` ending at `ticks_end_pos`, return `(lit, end_pos)` with NO length cap."""
    n = len(text)
    i = ticks_end_pos
    while i < n:
        ch = text[i]
        if ch == "\n":
            return None
        if ch == "`":
            run = 1
            while i + run < n and text[i + run] == "`":
                run += 1
            if run == tick_len:
                lit = text[ticks_end_pos:i].strip()
                return (lit, i + run) if lit else None
            i += run
            continue
        i += 1
    return None


def _iter_positive_quote_spans(seg_txt: str) -> List[Tuple[int, int, str, str, str, bool]]:
    """Extract `(start, end, verb, gap, primary_lit, is_direct_verb)` spans of arbitrary literal length in O(N)."""
    results: List[Tuple[int, int, str, str, str, bool]] = []
    pos = 0
    n = len(seg_txt)
    while pos < n:
        m = POSITIVE_VERB_HEAD_RE.search(seg_txt, pos)
        if m is None:
            break
        tick_len = len(m.group("ticks"))
        extracted = _extract_inline_backtick_at(seg_txt, m.end("ticks"), tick_len)
        if extracted is None:
            pos = m.end("ticks")
            continue
        lit, close_end = extracted
        is_direct = m.group("dverb") is not None
        verb_s = m.group("dverb") if is_direct else m.group("verb")
        gap_s = (m.group("dgap") if is_direct else m.group("gap")) or ""
        results.append((m.start(), close_end, verb_s, gap_s, lit, is_direct))
        pos = close_end
    return results


def is_likely_code_snippet(snippet: str, *, is_strong_verbatim: bool = False, is_direct_verb: bool = False) -> bool:
    s = snippet.strip()
    min_len = 1 if is_strong_verbatim else 4
    if len(s) < min_len:
        return False
    if CLI_CMD_PREFIX_RE.match(s) or HTTP_STATUS_LITERAL_RE.match(s):
        return False
    if re.fullmatch(r"(?:P[0-3]|EQ-\d+|[MCKDTUSP]-0\d|BUG-\d+)", s):
        return False
    if re.fullmatch(r"[\w./\[\]()+-]+:\d+(?:\s*[-–~,]\s*\d+)*", s):
        return False
    if not is_strong_verbatim:
        # For call/exec and direct verbs, skip HTTP verb+route, bare URLs/routes, file paths, pure numbers/booleans/acronyms
        if re.match(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/", s):
            return False
        if re.match(r"^(?:https?://\S+|/[A-Za-z0-9_/{}:?=&.*-]+)$", s):
            return False
        if re.fullmatch(r"(?:[\w.-]+/)+[\w.-]+\.[A-Za-z0-9]+", s):
            return False
        if re.fullmatch(r"(?:\d+|true|false|null|None|undefined|\[\]|\{\})", s):
            return False
        if _CONCEPTUAL_ACRONYM_RE.fullmatch(s):
            return False
        if is_direct_verb:
            # For `返回`/`存在`/`包含`/`声明`/`引用`, require code identifier/expression syntax (skip prose/JSON schema summaries like `{code, message}`)
            if s.startswith("{") and s.endswith("}") and ":" not in s and "=" not in s:
                return False
            if re.search(r"[\u4e00-\u9fff]", s) and not re.search(r"[A-Za-z_$][\w$]*\s*\(", s):
                return False
            if not re.search(r"[A-Za-z_$][\w$]*", s):
                return False
    return True


def snippet_present_in_lines(snippet: str, file_lines: Sequence[str], start_1b: int, end_1b: int) -> bool:
    lo = max(0, start_1b - 1)
    hi = min(len(file_lines), end_1b)
    window = "\n".join(file_lines[lo:hi])
    s = snippet.strip()
    # Strip trailing `(...)` if citing function call shorthand like `int(...)`
    s_clean = re.sub(r"\(\.\.\.\)$", "(", s)
    if s_clean in window:
        return True
    # Normalize whitespace comparison
    norm_s = re.sub(r"\s+", " ", s_clean)
    norm_w = re.sub(r"\s+", " ", window)
    return norm_s in norm_w


def find_snippet_line(snippet: str, file_lines: Sequence[str]) -> Optional[int]:
    s_clean = re.sub(r"\(\.\.\.\)$", "(", snippet.strip())
    for idx, ln in enumerate(file_lines, start=1):
        if s_clean in ln:
            return idx
    return None


def verify_report(target_root: Path, report_text: str, *, static_only: bool = False) -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []
    snapshots: List[str] = []

    report_text = _strip_html_comments_outside_code(report_text)
    sections = split_markdown_sections(report_text)
    for req_key, label in [("A", "表 A"), ("B", "表 B"), ("C", "表 C"), ("D", "表 D")]:
        if req_key not in sections:
            errors.append(f"MISSING_SECTION: Report is missing required section '{label}'.")

    rel_set, basename_map = build_repo_file_index(target_root)
    file_cache: Dict[str, List[str]] = {}

    def get_lines(rel_p: str) -> List[str]:
        if rel_p not in file_cache:
            try:
                raw_txt = (target_root / rel_p).read_text(encoding="utf-8", errors="replace")
                if not raw_txt:
                    file_cache[rel_p] = []
                else:
                    norm_txt = raw_txt.replace("\r\n", "\n").replace("\r", "\n")
                    if norm_txt.endswith("\n"):
                        norm_txt = norm_txt[:-1]
                    file_cache[rel_p] = norm_txt.split("\n")
            except OSError:
                file_cache[rel_p] = []
        return file_cache[rel_p]

    # 1. Check Table A (exact 10 columns required across all tables in section A)
    tables_a = parse_all_md_tables(sections.get("A", ""))
    rows_a = [r for _, rws in tables_a for r in rws]
    if "A" in sections:
        for t_idx, (hdr_a, _) in enumerate(tables_a, start=1):
            if len(hdr_a) != 10:
                errors.append(
                    f"MALFORMED_TABLE_A_HEADER: Table A (table #{t_idx}) header has {len(hdr_a)} columns (expected exact 10 columns)."
                )
        if not rows_a:
            errors.append("EMPTY_TABLE_A: Table A contains 0 data rows.")
    for r_idx, row in enumerate(rows_a, start=1):
        if len(row) != 10 or sum(1 for c in row if c.strip()) < 6:
            errors.append(
                f"MALFORMED_TABLE_A_ROW: Table A row #{r_idx} has {len(row)} columns / insufficient non-empty cells (expected exact 10 columns)."
            )
            continue
        status_tail = " | ".join(row[8:]) if len(row) >= 9 else " | ".join(row)
        if static_only and ("✅ 实测" in " | ".join(row) or "✅" in status_tail):
            errors.append(f"STATIC_HONESTY_VIOLATION: Table A row #{r_idx} contains '✅' evidence status under --static-only mode.")
        if len(row) >= 8:
            norm_cons = re.sub(r"[`*_~✅✔☑️\s]+", "", row[6])
            is_consistent_yes = norm_cons == "是" or bool(
                re.search(r"(?:^|[^不非否])是(?![A-Za-z0-9\u4e00-\u9fff])", norm_cons)
            )
            disorder_col = row[7].strip("` *_")
            if is_consistent_yes and any(d in disorder_col for d in MENU_ONLY_DISORDERS):
                errors.append(
                    f"TABLE_A_TYPE_CONTRADICTION: Row #{r_idx} ('{row[3]}') marks 五者语义一致='是' "
                    f"but sets 菜单架构病症='{disorder_col}' (must be '无' when menu architecture matches)."
                )
            route_cell_clean = row[3].strip("` *_")
            is_standalone_route = route_cell_clean.startswith("/") and not bool(
                re.search(r"(?<![A-Za-z])tab(?![A-Za-z])|modal|drawer|#|页签|抽屉|弹窗", route_cell_clean, re.IGNORECASE)
            )
            meta_cells = [row[1], row[2], row[8], row[9]]
            has_unoverridden_tab_denial = any(
                _cell_has_unoverridden_denial(c, _EXPLICIT_TAB_DENIAL_RE) for c in meta_cells
            )
            has_unoverridden_any_container_denial = any(
                _cell_has_unoverridden_denial(c, _EXPLICIT_CONTAINER_DENIAL_RE) for c in meta_cells
            )
            if has_unoverridden_tab_denial:
                has_sub_container_ctx = False
            elif is_standalone_route:
                has_sub_container_ctx = _has_affirmative_sub_container(
                    " | ".join([row[1], row[2], row[4]]),
                    strict_only=True,
                )
            else:
                strict_non_route_ctx = _has_affirmative_sub_container(
                    " | ".join([row[1], row[2], row[4], row[8], row[9]]),
                    strict_only=True,
                )
                url_or_name_ctx = (not has_unoverridden_any_container_denial) and _has_affirmative_sub_container(
                    " | ".join([row[1], row[2], row[3]]),
                    strict_only=False,
                )
                has_sub_container_ctx = strict_non_route_ctx or url_or_name_ctx
            has_concrete_bleed_anomaly = _has_affirmative_m06_bleed_anomaly(row[8])
            status_cell_a = row[9]
            status_reflects_defect = bool(
                re.search(r"⛔|不通过|残缺|存疑|⚠️\s*(?!🔍|✅|静态确认|实测通过)\S", status_cell_a)
            ) and not bool(re.search(r"✅\s*实测通过|🔍\s*静态确认", status_cell_a))
            if is_consistent_yes and "Tab串台" in disorder_col and not (
                has_sub_container_ctx and has_concrete_bleed_anomaly and status_reflects_defect
            ):
                errors.append(
                    f"TABLE_A_TAB_LABEL_MISUSE: Row #{r_idx} ('{row[3]}') marks 五者语义一致='是' and 'Tab串台' — "
                    f"set column 8 to '无' unless documenting true master-detail sub-tab data bleed (M-06) with concrete anomaly details and ⚠️残缺/⛔不通过 status."
                )

    # 2. Check Table B (exact 14 columns required across all tables in section B)
    tables_b = parse_all_md_tables(sections.get("B", ""))
    rows_b = [r for _, rws in tables_b for r in rws]
    if "B" in sections:
        for t_idx, (hdr_b, _) in enumerate(tables_b, start=1):
            if len(hdr_b) != 14:
                errors.append(
                    f"MALFORMED_TABLE_B_HEADER: Table B (table #{t_idx}) header has {len(hdr_b)} columns (expected exact 14 columns)."
                )
        if not rows_b:
            errors.append("EMPTY_TABLE_B: Table B contains 0 data rows.")
    for r_idx, row in enumerate(rows_b, start=1):
        if len(row) != 14 or sum(1 for c in row if c.strip()) < 8:
            errors.append(
                f"MALFORMED_TABLE_B_ROW: Table B row #{r_idx} has {len(row)} columns / insufficient non-empty cells (expected exact 14 columns)."
            )
            continue
        crud_tail = " | ".join(row[4:]) if len(row) >= 5 else " | ".join(row)
        if static_only and ("✅ 实测" in " | ".join(row) or "✅" in crud_tail):
            errors.append(f"STATIC_HONESTY_VIOLATION: Table B row #{r_idx} contains '✅' evidence status under --static-only mode.")

    # 3. Check Table C counts, static visual bans, cross-severity mixing, and citations (exact 8 columns required)
    tables_c = parse_all_md_tables(sections.get("C", ""))
    rows_c = [r for _, rws in tables_c for r in rws]
    if "C" in sections:
        for t_idx, (hdr_c, _) in enumerate(tables_c, start=1):
            if len(hdr_c) != 8:
                errors.append(
                    f"MALFORMED_TABLE_C_HEADER: Table C (table #{t_idx}) header has {len(hdr_c)} columns (expected exact 8 columns)."
                )
        if not rows_c:
            errors.append(
                "EMPTY_TABLE_C: Table C contains 0 data rows (include the standard 0-defect placeholder row when 0 bugs are found)."
            )
    c_counts = {"P0": 0, "P1": 0, "P2": 0}
    saw_zero_placeholder = False
    for r_idx, row in enumerate(rows_c, start=1):
        if len(row) != 8:
            errors.append(
                f"MALFORMED_TABLE_C_ROW: Table C row #{r_idx} has {len(row)} columns (expected exact 8 columns)."
            )
            continue
        bug_id = row[0].strip("` *")
        sev = row[1].strip("` *").upper()
        rules_cell = row[2]
        repro_cell = row[3]
        evidence_cell = row[4]
        loc_cell = row[5]
        fix_cell = row[6]
        status_cell = row[7].strip("` *")

        if bug_id.upper() in ZERO_PLACEHOLDER_IDS:
            is_valid_zero_row = (
                sev in ZERO_PLACEHOLDER_IDS
                and rules_cell.strip("` *").upper() in ZERO_PLACEHOLDER_IDS
                and bool(ZERO_SCOPE_RE.fullmatch(repro_cell))
                and bool(ZERO_EVIDENCE_RE.fullmatch(evidence_cell))
                and not CITATION_GROUP_RE.search(repro_cell)
                and not CITATION_GROUP_RE.search(evidence_cell)
                and loc_cell.strip("` *").upper() in ZERO_PLACEHOLDER_IDS
                and fix_cell.strip("` *").upper() in ZERO_PLACEHOLDER_IDS
                and status_cell.upper() in ZERO_PLACEHOLDER_IDS
            )
            if not is_valid_zero_row:
                errors.append(
                    f"INVALID_ZERO_PLACEHOLDER_ROW: Table C row #{r_idx} uses placeholder ID '{bug_id}' "
                    f"but carries non-standard or defect-bearing cells (scope='{repro_cell[:40]}', evidence='{evidence_cell[:60]}')."
                )
            saw_zero_placeholder = True
            continue

        if sev not in c_counts:
            errors.append(f"INVALID_SEVERITY: Table C row '{bug_id}' has invalid severity '{sev}' (must be P0/P1/P2).")
        else:
            c_counts[sev] += 1

        if not status_cell or not ACTIVE_BUG_STATUS_RE.fullmatch(status_cell):
            errors.append(
                f"RESOLVED_OR_INVALID_STATUS_IN_TABLE_C: '{bug_id}' has status '{status_cell}' inside active Table C "
                f"(active Table C only accepts unresolved statuses like '待修复'; move resolved items to '附 C-2')."
            )

        cited_rules = RULE_ID_TOKEN_RE.findall(rules_cell.upper())
        if not cited_rules:
            errors.append(f"MISSING_RULE_ID [{bug_id}]: Column 3 ('{rules_cell}') must cite at least one official rubric rule ID.")
        else:
            unknown_rules = [r for r in cited_rules if r not in RULE_ALLOWED_SEVERITIES]
            if unknown_rules:
                errors.append(f"UNKNOWN_RULE_ID [{bug_id}]: Unknown rubric rule ID(s) {unknown_rules} in column 3.")
            elif sev in c_counts:
                violated_ceilings = [
                    (r, min(SEV_RANK[s] for s in RULE_ALLOWED_SEVERITIES[r]))
                    for r in cited_rules
                    if SEV_RANK[sev] < min(SEV_RANK[s] for s in RULE_ALLOWED_SEVERITIES[r])
                ]
                if violated_ceilings:
                    r_bad, r_ceil = violated_ceilings[0]
                    errors.append(
                        f"RULE_SEVERITY_INFLATION [{bug_id}]: Severity '{sev}' exceeds rubric ceiling "
                        f"'P{r_ceil}' for cited rule '{r_bad}' (split different severities into separate rows)."
                    )
                elif any(r in HARD_P0_SECURITY_RULES for r in cited_rules) and sev != "P0":
                    p0_rules = [r for r in cited_rules if r in HARD_P0_SECURITY_RULES]
                    errors.append(
                        f"SECURITY_FLOOR_DOWNGRADE_FORBIDDEN [{bug_id}]: Hard P0 security/isolation rule(s) {p0_rules} "
                        f"cannot be downgraded to '{sev}' (must be 'P0')."
                    )
                elif any(r in HARD_P1_SECURITY_RULES for r in cited_rules) and SEV_RANK[sev] > 1:
                    p1_rules = [r for r in cited_rules if r in HARD_P1_SECURITY_RULES]
                    errors.append(
                        f"SECURITY_FLOOR_DOWNGRADE_FORBIDDEN [{bug_id}]: Security rule(s) {p1_rules} "
                        f"cannot be downgraded below 'P1' (got '{sev}')."
                    )

        if static_only:
            combined_row_text = "\n".join(row)
            if any(r in {"U-05", "P-02"} for r in cited_rules):
                errors.append(
                    f"STATIC_VISUAL_GUESS_FORBIDDEN: '{bug_id}' reports viewport/visual rule '{rules_cell}' "
                    f"under --static-only mode without live browser measurement."
                )
            elif CONTRAST_CLAIM_RE.search(combined_row_text) or VIEWPORT_OVERFLOW_GUESS_RE.search(combined_row_text):
                errors.append(
                    f"STATIC_VISUAL_GUESS_FORBIDDEN: '{bug_id}' reports unmeasured visual contrast/viewport claim under --static-only mode."
                )

        # Validate every file:line citation in Repro Path (col 4), Evidence (col 5), and Root-Cause Locations (col 6)
        row_resolved_citations: List[Tuple[str, int, int]] = []
        for cell_name, cell_text in [("repro_path", repro_cell), ("evidence", evidence_cell), ("locations", loc_cell)]:
            for cm in CITATION_GROUP_RE.finditer(cell_text):
                raw_f, range_spec = cm.group(1), cm.group(2)
                resolved_rel, err_msg = resolve_repo_file(raw_f, target_root, rel_set, basename_map)
                if err_msg or not resolved_rel:
                    errors.append(f"FILE_NOT_FOUND [{bug_id} {cell_name}]: {err_msg or raw_f}")
                    continue
                flines = get_lines(resolved_rel)
                total_l = len(flines)
                for s_l, e_l in parse_line_ranges(range_spec):
                    if s_l < 1 or e_l < s_l or e_l > total_l:
                        errors.append(
                            f"LINE_OUT_OF_BOUNDS [{bug_id}]: '{resolved_rel}:{s_l}-{e_l}' exceeds file length ({total_l} lines)."
                        )
                    else:
                        row_resolved_citations.append((resolved_rel, s_l, e_l))

        if not row_resolved_citations:
            errors.append(f"MISSING_CODE_CITATION [{bug_id}]: Table C entry contains 0 verifiable `file:line` citations.")
        else:
            distinct_files = list(dict.fromkeys(rp for rp, _, _ in row_resolved_citations))
            if len(distinct_files) > 8:
                warnings.append(
                    f"OVER_BROAD_CLUSTER [{bug_id}]: Cites {len(distinct_files)} distinct files ({distinct_files[:5]}...). "
                    f"Keep each Table C entry scoped to one shared root cause or <= 5 files in the same module."
                )
            # Record compact verbatim snapshot of the first 3 primary locations for auditor sanity check
            seen_snap: Set[Tuple[str, int]] = set()
            for rel_p, s_l, _ in row_resolved_citations[:3]:
                if (rel_p, s_l) in seen_snap:
                    continue
                seen_snap.add((rel_p, s_l))
                flines = get_lines(rel_p)
                if 1 <= s_l <= len(flines):
                    snapshots.append(f"[{bug_id}] {rel_p}:{s_l} => {flines[s_l - 1].strip()[:120]}")

        # Ground-A positive literal quote check across repro_cell, evidence_cell, and loc_cell
        clauses = (
            _split_clauses_outside_backticks(repro_cell)
            + _split_clauses_outside_backticks(evidence_cell)
            + _split_clauses_outside_backticks(loc_cell)
        )
        if repro_cell.strip() and evidence_cell.strip() and not repro_cell.rstrip().endswith(("。", "；", ";")):
            rep_tail = _split_clauses_outside_backticks(repro_cell)[-1]
            evi_head = _split_clauses_outside_backticks(evidence_cell)[0]
            clauses.append(f"{rep_tail} {evi_head}")
        if evidence_cell.strip() and loc_cell.strip() and not evidence_cell.rstrip().endswith(("。", "；", ";")):
            evi_tail = _split_clauses_outside_backticks(evidence_cell)[-1]
            loc_head = _split_clauses_outside_backticks(loc_cell)[0]
            clauses.append(f"{evi_tail} {loc_head}")
        def _extract_cites_in_span(span_txt: str) -> List[Tuple[str, int, int]]:
            out_c: List[Tuple[str, int, int]] = []
            for cm_s in CITATION_GROUP_RE.finditer(span_txt):
                res_r, _ = resolve_repo_file(cm_s.group(1), target_root, rel_set, basename_map)
                if res_r:
                    for s_l, e_l in parse_line_ranges(cm_s.group(2)):
                        out_c.append((res_r, s_l, e_l))
            return out_c

        seen_quote_checks: Set[Tuple[str, bool, Tuple[Tuple[str, int, int], ...]]] = set()
        for clause in clauses:
            clause_cites = _extract_cites_in_span(clause)
            if not (clause_cites or row_resolved_citations):
                continue
            sub_segs = _split_comma_subsegments(clause)
            seg_cites_list = [_extract_cites_in_span(seg_txt) for _, _, seg_txt in sub_segs]

            for seg_idx, (_, _, seg_txt) in enumerate(sub_segs):
                p_matches = _iter_positive_quote_spans(seg_txt)
                if not p_matches:
                    continue
                # Resolve fallback citations for this comma sub-segment if it lacks its own citation
                fallback_seg_cites = seg_cites_list[seg_idx]
                if not fallback_seg_cites:
                    for back_i in range(seg_idx - 1, -1, -1):
                        if seg_cites_list[back_i]:
                            fallback_seg_cites = seg_cites_list[back_i]
                            break
                if not fallback_seg_cites:
                    for fwd_i in range(seg_idx + 1, len(seg_cites_list)):
                        if seg_cites_list[fwd_i]:
                            fallback_seg_cites = seg_cites_list[fwd_i]
                            break
                if not fallback_seg_cites:
                    fallback_seg_cites = clause_cites or row_resolved_citations

                for pm_i, (pm_start, pm_end, verb_txt, gap_txt, primary_lit, is_direct_v) in enumerate(p_matches):
                    prev_pm_end = p_matches[pm_i - 1][1] if pm_i > 0 else 0
                    raw_pre_ctx = seg_txt[max(prev_pm_end, pm_start - 28) : pm_start]
                    # Adversative turns (`但`/`但是`/`却`/`而是`/`然而`) terminate any earlier negation scope
                    pre_ctx = _ADVERSATIVE_TURN_RE.split(raw_pre_ctx)[-1]
                    if NEGATION_PREFIX_RE.search(pre_ctx) or NEGATION_IN_GAP_RE.search(gap_txt):
                        continue
                    is_strong = bool(STRONG_VERBATIM_VERB_RE.match(verb_txt))

                    # Collect primary quoted literal + any chained `和`/`与`/`或`/`、` literals (`写死 \`A\` 和 \`B\``)
                    quoted_items = [primary_lit]
                    scan_pos = pm_end
                    while scan_pos < len(seg_txt):
                        cm_chain = CHAINED_CONJ_HEAD_RE.match(seg_txt[scan_pos:])
                        if not cm_chain:
                            break
                        chain_tick_len = len(cm_chain.group("ticks"))
                        chain_ext = _extract_inline_backtick_at(
                            seg_txt,
                            scan_pos + cm_chain.end("ticks"),
                            chain_tick_len,
                        )
                        if chain_ext is None:
                            break
                        c_lit, c_end = chain_ext
                        quoted_items.append(c_lit)
                        scan_pos = c_end

                    # Isolate local citations when multiple quotes + citations coexist inside one comma sub-segment
                    local_cites: List[Tuple[str, int, int]] = []
                    next_pm_start = p_matches[pm_i + 1][0] if pm_i + 1 < len(p_matches) else len(seg_txt)
                    after_quote_slice = seg_txt[scan_pos:next_pm_start]
                    m_trail_paren = re.match(r"^\s*[（(]([^）)]+)[）)]", after_quote_slice)
                    if m_trail_paren:
                        local_cites = _extract_cites_in_span(m_trail_paren.group(1))
                    if not local_cites and len(p_matches) > 1:
                        before_quote_slice = seg_txt[prev_pm_end : pm_start + len(verb_txt) + len(gap_txt)]
                        local_cites = _extract_cites_in_span(before_quote_slice) or _extract_cites_in_span(after_quote_slice)
                    target_cites = local_cites or fallback_seg_cites
                    if not target_cites:
                        continue

                    is_attributive_fn_ref = verb_txt in ("调用", "执行") and gap_txt.lstrip().startswith("的")
                    for quoted in quoted_items:
                        if not is_likely_code_snippet(
                            quoted,
                            is_strong_verbatim=is_strong,
                            is_direct_verb=is_direct_v,
                        ):
                            continue
                        q_key = (quoted, is_strong, tuple(target_cites))
                        if q_key in seen_quote_checks:
                            continue
                        seen_quote_checks.add(q_key)
                        matched_exact = any(
                            snippet_present_in_lines(quoted, get_lines(rp), sl, el)
                            or (
                                is_attributive_fn_ref
                                and re.fullmatch(r"[A-Za-z_$][\w$]*", quoted.strip())
                                and snippet_present_in_lines(quoted, get_lines(rp), max(1, sl - 25), el)
                            )
                            for rp, sl, el in target_cites
                        )
                        if not matched_exact:
                            drift_locs: List[str] = []
                            for rp in dict.fromkeys(rp for rp, _, _ in target_cites):
                                found_ln = find_snippet_line(quoted, get_lines(rp))
                                if found_ln is not None:
                                    drift_locs.append(f"{rp}:{found_ln}")
                            if drift_locs:
                                errors.append(
                                    f"POSITION_DRIFT [{bug_id}]: Quoted code `{quoted[:60]}` not on exact cited line(s) "
                                    f"{[(rp, sl, el) for rp, sl, el in target_cites[:3]]}, found instead at {drift_locs}."
                                )
                            else:
                                errors.append(
                                    f"HALLUCINATED_SNIPPET [{bug_id}]: Positively claimed literal `{quoted[:80]}` "
                                    f"was NOT found anywhere in cited file(s) {[rp for rp, _, _ in target_cites[:3]]}!"
                                )

    if saw_zero_placeholder and sum(c_counts.values()) > 0:
        errors.append(
            "MIXED_ZERO_PLACEHOLDER_WITH_BUGS: Table C contains both a 0-defect placeholder row and active bug rows."
        )

    # 3b. Validate optional `附 C-2` resolved archive section (forbid hiding unresolved `待修复` bugs inside C-2)
    if "C2" in sections:
        tables_c2 = parse_all_md_tables(sections.get("C2", ""))
        for t_idx, (hdr_c2, rows_c2) in enumerate(tables_c2, start=1):
            if len(hdr_c2) != 7:
                errors.append(
                    f"MALFORMED_TABLE_C2_HEADER: Appendix C-2 (table #{t_idx}) header has {len(hdr_c2)} columns (expected exact 7 columns)."
                )
            for r_idx, r2 in enumerate(rows_c2, start=1):
                if len(r2) != 7:
                    errors.append(
                        f"MALFORMED_TABLE_C2_ROW: Appendix C-2 row #{r_idx} has {len(r2)} columns (expected exact 7 columns)."
                    )
                    continue
                arch_id = r2[0].strip("` *")
                arch_sev = r2[1].strip("` *").upper()
                arch_rule = r2[2].strip("` *").upper()
                arch_loc = r2[4].strip("` *").upper()
                arch_evi = r2[5].strip("` *").upper()
                arch_status = r2[6].strip("` *")
                empty_or_ph = ZERO_PLACEHOLDER_IDS | {""}
                is_pure_c2_placeholder = (
                    arch_id.upper() in ZERO_PLACEHOLDER_IDS
                    and arch_sev in empty_or_ph
                    and arch_rule in empty_or_ph
                    and not RULE_ID_TOKEN_RE.search(arch_rule)
                    and arch_loc in empty_or_ph
                    and not CITATION_GROUP_RE.search(r2[4])
                    and arch_evi in empty_or_ph
                    and not CITATION_GROUP_RE.search(r2[5])
                    and arch_status.upper() in empty_or_ph
                )
                if is_pure_c2_placeholder:
                    continue
                if arch_id.upper() in empty_or_ph:
                    errors.append(
                        f"INVALID_C2_PLACEHOLDER_ROW: Appendix C-2 row #{r_idx} uses placeholder ID '{arch_id}' "
                        f"while carrying defect data ('{r2[1]}' / '{r2[2]}' / '{r2[3][:30]}')."
                    )
                if not arch_status or not RESOLVED_ARCHIVE_STATUS_RE.fullmatch(arch_status):
                    errors.append(
                        f"UNRESOLVED_BUG_HIDDEN_IN_C2 [{arch_id}]: Appendix C-2 only accepts verified resolved items "
                        f"(e.g. '已销号'), got status '{arch_status}'."
                    )
                for c2_cell in (r2[4], r2[5]):
                    for cm in CITATION_GROUP_RE.finditer(c2_cell):
                        resolved_rel, err_msg = resolve_repo_file(cm.group(1), target_root, rel_set, basename_map)
                        if err_msg or not resolved_rel:
                            errors.append(f"C2_FILE_NOT_FOUND [{arch_id}]: {err_msg or cm.group(1)}")
                            continue
                        flines = get_lines(resolved_rel)
                        for s_l, e_l in parse_line_ranges(cm.group(2)):
                            if s_l < 1 or e_l < s_l or e_l > len(flines):
                                errors.append(
                                    f"C2_LINE_OUT_OF_BOUNDS [{arch_id}]: '{resolved_rel}:{s_l}-{e_l}' exceeds file length ({len(flines)} lines)."
                                )

    # 4. Check Table D counts & positive guardrail citations
    if "D" in sections:
        sec_d = sections.get("D", "")
        unified_summary_tuples: List[Dict[str, int]] = []
        all_active_p_tokens: List[Tuple[str, int]] = []
        for ln in _split_md_lines(sec_d):
            is_hist_note = bool(re.search(r"上轮缺陷销号汇总|上轮复核记录|上轮未决", ln)) and not bool(
                re.search(r"当前未决|缺陷统计|缺陷汇总", ln)
            )
            if is_hist_note:
                continue
            m0 = _D_P0_RE.findall(ln)
            m1 = _D_P1_RE.findall(ln)
            m2 = _D_P2_RE.findall(ln)
            if m0 and m1 and m2:
                unified_summary_tuples.append({"P0": int(m0[0]), "P1": int(m1[0]), "P2": int(m2[0])})
            for v in m0:
                all_active_p_tokens.append(("P0", int(v)))
            for v in m1:
                all_active_p_tokens.append(("P1", int(v)))
            for v in m2:
                all_active_p_tokens.append(("P2", int(v)))

        if not unified_summary_tuples:
            errors.append(
                "TABLE_D_COUNTS_MISSING: Could not parse unified active `P0 = X 条` / `P1 = Y 条` / `P2 = Z 条` summary line in Table D."
            )
        else:
            mismatch_found = False
            for d_counts in unified_summary_tuples:
                if d_counts != c_counts:
                    errors.append(
                        f"COUNT_MISMATCH: Table C row counts {c_counts} != Table D active summary counts {d_counts}."
                    )
                    mismatch_found = True
                    break
            if not mismatch_found:
                for sev_k, val_k in all_active_p_tokens:
                    if c_counts[sev_k] != val_k:
                        errors.append(
                            f"COUNT_MISMATCH: Conflicting active Table D count `{sev_k} = {val_k} 条` != Table C `{sev_k} = {c_counts[sev_k]}`."
                        )
                        break

        # Verify unique file:line citations strictly inside Core Guardrails checklist block of Table D
        guard_block = _extract_guardrail_checklist_block(sec_d)
        if guard_block is None:
            errors.append("MISSING_POSITIVE_GUARDRAILS: Table D is missing required '核心防线正面核验清单'.")
        else:
            seen_guardrail_anchors: Set[Tuple[str, int, int]] = set()
            for cm in CITATION_GROUP_RE.finditer(guard_block):
                raw_f, range_spec = cm.group(1), cm.group(2)
                resolved_rel, err_msg = resolve_repo_file(raw_f, target_root, rel_set, basename_map)
                if err_msg or not resolved_rel:
                    errors.append(f"GUARDRAIL_FILE_NOT_FOUND [Table D]: {err_msg or raw_f}")
                    continue
                flines = get_lines(resolved_rel)
                for s_l, e_l in parse_line_ranges(range_spec):
                    if s_l < 1 or e_l < s_l or e_l > len(flines):
                        errors.append(
                            f"GUARDRAIL_LINE_OUT_OF_BOUNDS [Table D]: '{resolved_rel}:{s_l}-{e_l}' > {len(flines)} lines."
                        )
                    else:
                        seen_guardrail_anchors.add((resolved_rel, s_l, e_l))
            if len(seen_guardrail_anchors) < 3:
                errors.append(
                    f"SPARSE_POSITIVE_GUARDRAILS: Table D positive guardrail checklist only has {len(seen_guardrail_anchors)} unique verified `file:line` anchors (required >= 3)."
                )

    return {
        "ok": len(errors) == 0,
        "table_a_rows": len(rows_a),
        "table_b_rows": len(rows_b),
        "table_c_counts": c_counts,
        "errors": errors,
        "warnings": warnings,
        "snapshots": snapshots,
    }


def render_verification(res: Dict[str, Any]) -> str:
    status = "AUDIT_REPORT_VERIFIED_OK" if res["ok"] else "AUDIT_REPORT_VERIFICATION_FAILED"
    lines = [
        f"# Audit Report Deterministic Verification: **{status}**",
        f"- Table A rows: **{res['table_a_rows']}** | Table B rows: **{res['table_b_rows']}** | Table C counts: **{res['table_c_counts']}**",
        f"- Errors: **{len(res['errors'])}** | Warnings: **{len(res['warnings'])}**",
    ]
    if res["errors"]:
        lines.append("\n## Blocking Errors (MUST FIX BEFORE DELIVERING REPORT)")
        for e in res["errors"]:
            lines.append(f"- [ERROR] {e}")
    if res["warnings"]:
        lines.append("\n## Warnings (Review & Refine)")
        for w in res["warnings"]:
            lines.append(f"- [WARN] {w}")
    if res["snapshots"]:
        lines.append("\n## Table C Primary Citation Verbatim Snapshots")
        for s in res["snapshots"][:25]:
            lines.append(f"- `{s}`")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic audit report & citation verifier for web-strict-audit.")
    parser.add_argument("target_root", help="Target audited project root directory")
    parser.add_argument("report_file", help="Path to draft/final Markdown audit report (use '-' for stdin)")
    parser.add_argument("--static-only", action="store_true", help="Enforce static-only audit honesty gates")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    root = Path(args.target_root).resolve()
    if not root.is_dir():
        print(f"Error: target_root does not exist: {root}", file=sys.stderr)
        return 2

    if args.report_file == "-":
        report_text = sys.stdin.read()
    else:
        rpath = Path(args.report_file)
        if not rpath.is_file():
            print(f"Error: report_file does not exist: {rpath}", file=sys.stderr)
            return 2
        report_text = rpath.read_text(encoding="utf-8", errors="replace")

    result = verify_report(root, report_text, static_only=args.static_only)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(render_verification(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

# Changelog

All notable changes to `web-strict-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-18

### Added
- **Core Audit Workflow (`SKILL.md`)**: Precision-First full-stack Web/SaaS QA SOP supporting 4 modes (Full Audit, Audit & Fix, Scoped Module, Pre-Release Re-Audit/Convergence Gate), vertical feature slicing (`<= 8` pages per slice) with Global Context Packet, 3-Question Admission Gate (`入表三问`), and same-module non-conflicting root-cause clustering (`<= 5` files).
- **45 Quantitative Rules & Anti-Oscillation Standards (`references/audit-rubric.md`)**: 7+1 dimensions (`M-01..07`, `C-01..07`, `K-01..06`, `D-01..06`, `T-01..04`, `U-01..05`, `S-01..06`, `P-01..04`) paired with `EQ-1 ~ EQ-10` Single-Equilibrium Standards to eliminate A↔B audit flip-flopping.
- **Standardized Report Templates (`references/report-templates.md`)**: Tables A (10 columns), B (14 columns), C (8 columns active backlog + standard 0-defect row), optional `附 C-2` resolved archive (7 columns), and Table D release sign-off with `>= 3` positive guardrail code anchors.
- **Deterministic Static Pre-Scanner (`scripts/static_audit_scan.py`)**: Pure Python 3.8+ stdlib, read-only, linear `O(N)` scanner across Vue/React/Next/Nuxt/Svelte/Angular + FastAPI/Flask/Django/Express/Hono/Nest/Go/Spring, featuring comment/docstring masking, `audit-ignore` validation, JS/TS `DEV`-branch `localhost` isolation analysis, route/view anomaly detection, write-contract drift hints, and CRUD asymmetry leads.
- **Deterministic Report Verifier (`scripts/verify_audit_report.py`)**: Compiler-grade Markdown report validator verifying structural completeness, cross-table P0/P1/P2 counts, `--static-only` visual/DOM guess prevention, exact `file:line` bounds, Ground-A verbatim snippet & zero-line-drift assertions, and Table A/C2/D integrity checks.
- **Open-Source Packaging**: Added `Apache-2.0` `LICENSE`, `NOTICE`, `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `.gitignore`, and author attribution (`林钢 (sorber) <34914466+sorberlin@users.noreply.github.com>`).

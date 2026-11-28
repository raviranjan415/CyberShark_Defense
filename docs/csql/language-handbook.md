# CyberShark Search Language (CSQL) — Language Handbook (v2.0)

Downloadable PDF available via `GET /api/v1/search/handbook.pdf`.
- **Architecture:** Quote-aware Lexer (`tokenize_csql`) $\rightarrow$ Recursive-Descent Boolean AST (`BoolExprParser`) $\rightarrow$ Validator (`SUPPORTED_COMMANDS`) $\rightarrow$ Tenant-Isolated Executor (`CSQLEngine.execute`).
- **Supported Commands:** `search`, `where`, `fields`, `table`, `stats`, `sort`, `head`, `limit`, `tail`, `dedup`, `timechart`, `eval`, `rename`, `lookup`.
- **Unknown commands or unmatched parentheses/quotes fail explicitly with descriptive errors and never silently execute.**

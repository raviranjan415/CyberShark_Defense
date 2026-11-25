# CSQL Error Reference

| Error Message | Cause | Resolution |
| :--- | :--- | :--- |
| `Unterminated string literal starting at position N` | Missing closing `"` or `'` | Close the quoted string literal |
| `Unmatched '(' at position N` | Missing closing `)` in Boolean expression | Balance parentheses |
| `Unknown CSQL command '<cmd>'` | Unsupported pipe command | Use a documented command from `SUPPORTED_COMMANDS` |
| `Unsupported stats function '<fn>'` | Invalid aggregation function | Use `count`, `sum`, `avg`, `min`, `max`, or `dc` |

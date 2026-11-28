# CyberShark Search Language (CSQL) — Formal Grammar

```ebnf
Query      ::= Stage ( '|' Stage )*
Stage      ::= Command Args
Command    ::= 'search' | 'where' | 'fields' | 'table' | 'stats' | 'sort' | 'head' | 'limit' | 'tail' | 'dedup' | 'timechart' | 'eval' | 'rename' | 'lookup'
BoolExpr   ::= OrExpr
OrExpr     ::= AndExpr ( 'OR' AndExpr )*
AndExpr    ::= NotExpr ( [ 'AND' ] NotExpr )*
NotExpr    ::= 'NOT' NotExpr | Primary
Primary    ::= '(' OrExpr ')' | 'exists' '(' Ident ')' | 'missing' '(' Ident ')' | Ident Op Value | '*' | Term
Op         ::= '=' | '==' | '!=' | '>' | '<' | '>=' | '<=' | 'contains' | 'regex'
```

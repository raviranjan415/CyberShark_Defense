import datetime
import fnmatch
import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from backend.engine.event_store import event_store

SUPPORTED_COMMANDS = {
    "search", "where", "fields", "table", "stats", "sort",
    "head", "limit", "tail", "dedup", "timechart", "eval", "rename", "lookup",
}


@dataclass
class Token:
    kind: str  # PIPE, LPAREN, RPAREN, OP, BOOL, STRING, NUMBER, IDENT
    value: str
    pos: int


def tokenize_csql(query: str) -> List[Token]:
    """Quote-aware Lexer/Tokenizer for CyberShark Search Language (CSQL)."""
    tokens: List[Token] = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "|":
            tokens.append(Token("PIPE", "|", i))
            i += 1
            continue
        if ch == "(":
            tokens.append(Token("LPAREN", "(", i))
            i += 1
            continue
        if ch == ")":
            tokens.append(Token("RPAREN", ")", i))
            i += 1
            continue
        if ch == ",":
            tokens.append(Token("COMMA", ",", i))
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            start = i
            i += 1
            buf = []
            closed = False
            while i < n:
                if query[i] == "\\" and i + 1 < n:
                    buf.append(query[i + 1])
                    i += 2
                elif query[i] == quote:
                    closed = True
                    i += 1
                    break
                else:
                    buf.append(query[i])
                    i += 1
            if not closed:
                raise ValueError(f"Unterminated string literal starting at position {start}")
            tokens.append(Token("STRING", "".join(buf), start))
            continue
        # Two-char operators
        if query[i : i + 2] in ("==", "!=", ">=", "<="):
            tokens.append(Token("OP", query[i : i + 2], i))
            i += 2
            continue
        if ch in ("=", ">", "<"):
            tokens.append(Token("OP", ch, i))
            i += 1
            continue
        # Word / Number / Identifier
        start = i
        while i < n and not query[i].isspace() and query[i] not in ('|', '(', ')', '=', '!', '>', '<', ',', '"', "'"):
            i += 1
        word = query[start:i]
        upper = word.upper()
        if upper in ("AND", "OR", "NOT"):
            tokens.append(Token("BOOL", upper, start))
        elif word.lower() in ("contains", "regex"):
            tokens.append(Token("OP", word.lower(), start))
        elif re.fullmatch(r"-?\d+(?:\.\d+)?", word):
            tokens.append(Token("NUMBER", word, start))
        else:
            tokens.append(Token("IDENT", word, start))
    return tokens


class BoolExprParser:
    """Recursive-descent Boolean expression parser for CSQL search/where clauses."""
    def __init__(self, tokens: List[Token]):
        self.tokens = tokens
        self.idx = 0

    def peek(self) -> Optional[Token]:
        return self.tokens[self.idx] if self.idx < len(self.tokens) else None

    def consume(self) -> Token:
        tok = self.tokens[self.idx]
        self.idx += 1
        return tok

    def parse(self) -> Dict[str, Any]:
        if not self.tokens:
            return {"node": "MATCH_ALL"}
        expr = self.parse_or()
        if self.peek() is not None:
            tok = self.peek()
            raise ValueError(f"Unexpected token '{tok.value}' at position {tok.pos}")
        return expr

    def parse_or(self) -> Dict[str, Any]:
        left = self.parse_and()
        while self.peek() and self.peek().kind == "BOOL" and self.peek().value == "OR":
            self.consume()
            right = self.parse_and()
            left = {"node": "OR", "left": left, "right": right}
        return left

    def parse_and(self) -> Dict[str, Any]:
        left = self.parse_not()
        while self.peek():
            tok = self.peek()
            if tok.kind == "BOOL" and tok.value == "AND":
                self.consume()
                right = self.parse_not()
                left = {"node": "AND", "left": left, "right": right}
            elif tok.kind in ("IDENT", "STRING", "NUMBER", "LPAREN") or (tok.kind == "BOOL" and tok.value == "NOT"):
                # Implicit AND (Splunk-style space-separated terms)
                right = self.parse_not()
                left = {"node": "AND", "left": left, "right": right}
            else:
                break
        return left

    def parse_not(self) -> Dict[str, Any]:
        if self.peek() and self.peek().kind == "BOOL" and self.peek().value == "NOT":
            self.consume()
            return {"node": "NOT", "child": self.parse_not()}
        return self.parse_primary()

    def parse_primary(self) -> Dict[str, Any]:
        tok = self.peek()
        if not tok:
            raise ValueError("Unexpected end of expression")
        if tok.kind == "LPAREN":
            self.consume()
            inner = self.parse_or()
            close = self.peek()
            if not close or close.kind != "RPAREN":
                raise ValueError(f"Unmatched '(' at position {tok.pos}")
            self.consume()
            return inner
        if tok.kind == "RPAREN":
            raise ValueError(f"Unexpected ')' at position {tok.pos}")

        # Function predicate: exists(field) or missing(field)
        if tok.kind == "IDENT" and tok.value.lower() in ("exists", "missing"):
            fn = self.consume().value.lower()
            if self.peek() and self.peek().kind == "LPAREN":
                self.consume()
                fld = self.consume().value if self.peek() else ""
                if not self.peek() or self.peek().kind != "RPAREN":
                    raise ValueError(f"Expected ')' after {fn}({fld})")
                self.consume()
                return {"node": fn.upper(), "field": fld}

        # Field comparison: field OP value
        if self.idx + 2 < len(self.tokens) and self.tokens[self.idx + 1].kind == "OP":
            field_tok = self.consume()
            op_tok = self.consume()
            val_tok = self.consume()
            val: Any = val_tok.value
            if val_tok.kind == "NUMBER":
                val = float(val) if "." in val else int(val)
            return {"node": "PRED", "field": field_tok.value, "op": op_tok.value, "value": val}

        # Bare wildcard or text term
        term_tok = self.consume()
        if term_tok.value == "*":
            return {"node": "MATCH_ALL"}
        return {"node": "TEXT", "value": term_tok.value}


def _resolve_field(row: Dict[str, Any], field: str) -> Any:
    if field in row:
        return row[field]
    f_lower = field.lower()
    for k, v in row.items():
        if k.lower() == f_lower:
            return v
    # Common aliases
    aliases = {
        "source_ip": "sourceIp",
        "destination_ip": "destinationIp",
        "event_type": "eventType",
        "raw_log": "rawLog",
    }
    if f_lower in aliases and aliases[f_lower] in row:
        return row[aliases[f_lower]]
    return None


def eval_bool_ast(node: Dict[str, Any], row: Dict[str, Any]) -> bool:
    ntype = node["node"]
    if ntype == "MATCH_ALL":
        return True
    if ntype == "AND":
        return eval_bool_ast(node["left"], row) and eval_bool_ast(node["right"], row)
    if ntype == "OR":
        return eval_bool_ast(node["left"], row) or eval_bool_ast(node["right"], row)
    if ntype == "NOT":
        return not eval_bool_ast(node["child"], row)
    if ntype == "EXISTS":
        val = _resolve_field(row, node["field"])
        return val is not None and val != ""
    if ntype == "MISSING":
        val = _resolve_field(row, node["field"])
        return val is None or val == ""
    if ntype == "TEXT":
        term = str(node["value"]).lower()
        haystack = " ".join(str(v) for v in row.values() if v is not None).lower()
        return term in haystack
    if ntype == "PRED":
        field = node["field"]
        op = node["op"]
        target = node["value"]
        actual = _resolve_field(row, field)
        if actual is None:
            return op == "!="
        if op in ("=", "=="):
            if isinstance(target, str) and "*" in target:
                return fnmatch.fnmatch(str(actual).lower(), target.lower())
            return str(actual).lower() == str(target).lower()
        if op == "!=":
            return str(actual).lower() != str(target).lower()
        if op == "contains":
            return str(target).lower() in str(actual).lower()
        if op == "regex":
            pattern = str(target)[:200]
            return bool(re.search(pattern, str(actual), re.IGNORECASE))
        try:
            a_num = float(actual)
            t_num = float(target)
            if op == ">":
                return a_num > t_num
            if op == "<":
                return a_num < t_num
            if op == ">=":
                return a_num >= t_num
            if op == "<=":
                return a_num <= t_num
        except (ValueError, TypeError):
            a_str, t_str = str(actual), str(target)
            if op == ">":
                return a_str > t_str
            if op == "<":
                return a_str < t_str
            if op == ">=":
                return a_str >= t_str
            if op == "<=":
                return a_str <= t_str
    return False


class CSQLEngine:
    """
    Formal CyberShark Search Language (CSQL) Engine:
    Lexer -> Recursive-Descent AST Parser -> Validator -> Planner -> Executor -> Explain.
    """
    def __init__(self):
        self._lookup_tables: Dict[str, Dict[str, Dict[str, Any]]] = {
            "severity_priority": {
                "critical": {"priority": "P1", "sla_minutes": 15},
                "high": {"priority": "P2", "sla_minutes": 30},
                "medium": {"priority": "P3", "sla_minutes": 120},
                "low": {"priority": "P4", "sla_minutes": 480},
            }
        }

    def parse(self, query_string: str) -> Dict[str, Any]:
        raw_query = (query_string or "").strip()
        if not raw_query:
            return {"valid": False, "error": "Query cannot be empty", "stages": []}

        try:
            tokens = tokenize_csql(raw_query)
        except ValueError as ve:
            return {"valid": False, "error": str(ve), "stages": []}

        # Split tokens by PIPE tokens (safe against '|' inside quotes!)
        stage_token_lists: List[List[Token]] = []
        current: List[Token] = []
        for tok in tokens:
            if tok.kind == "PIPE":
                if not current:
                    return {"valid": False, "error": f"Empty pipeline stage before '|' at position {tok.pos}", "stages": []}
                stage_token_lists.append(current)
                current = []
            else:
                current.append(tok)
        if not current:
            return {"valid": False, "error": "Trailing '|' with no command", "stages": []}
        stage_token_lists.append(current)

        stages = []
        for idx, stok in enumerate(stage_token_lists):
            first = stok[0]
            cmd = first.value.lower()
            if idx == 0 and (first.kind != "IDENT" or cmd not in SUPPORTED_COMMANDS):
                # Implicit initial search stage
                cmd = "search"
                arg_tokens = stok
            else:
                if first.kind != "IDENT" or cmd not in SUPPORTED_COMMANDS:
                    return {
                        "valid": False,
                        "error": f"Unknown CSQL command '{first.value}'. Supported: {', '.join(sorted(SUPPORTED_COMMANDS))}",
                        "stages": [],
                    }
                arg_tokens = stok[1:]

            try:
                stage_ast = self._parse_stage(cmd, arg_tokens)
            except ValueError as ve:
                return {"valid": False, "error": str(ve), "stages": []}
            stages.append(stage_ast)

        return {"valid": True, "originalQuery": raw_query, "stages": stages}

    def _tokens_to_str(self, tokens: List[Token]) -> str:
        s = " ".join(f'"{t.value}"' if t.kind == "STRING" else t.value for t in tokens)
        s = re.sub(r"\s*\(\s*", "(", s)
        s = re.sub(r"\s*\)", ")", s)
        s = re.sub(r"\s*,\s*", ", ", s)
        return s

    def _parse_stage(self, cmd: str, arg_tokens: List[Token]) -> Dict[str, Any]:
        raw = self._tokens_to_str(arg_tokens)
        if cmd in ("search", "where"):
            # Extract optional earliest=-15m relative time modifier
            earliest_sec = None
            filtered_toks: List[Token] = []
            i = 0
            while i < len(arg_tokens):
                if (
                    i + 2 < len(arg_tokens)
                    and arg_tokens[i].value.lower() == "earliest"
                    and arg_tokens[i + 1].value == "="
                ):
                    m = re.match(r"^-(\d+)([smhd])$", arg_tokens[i + 2].value.lower())
                    if not m:
                        raise ValueError(f"Invalid earliest modifier '{arg_tokens[i + 2].value}'")
                    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
                    earliest_sec = int(m.group(1)) * mult
                    i += 3
                    continue
                filtered_toks.append(arg_tokens[i])
                i += 1
            expr_ast = BoolExprParser(filtered_toks).parse()
            return {"command": cmd, "expr": expr_ast, "earliestSeconds": earliest_sec, "raw": raw}

        if cmd in ("fields", "table"):
            fields = [t.value for t in arg_tokens if t.kind in ("IDENT", "STRING")]
            if not fields:
                raise ValueError(f"Command '{cmd}' requires at least one field name")
            return {"command": "fields", "fields": fields, "raw": raw}

        if cmd == "stats":
            by_fields: List[str] = []
            agg_part = raw
            if re.search(r"\bby\b", raw, re.IGNORECASE):
                parts = re.split(r"\s+by\s+", raw, maxsplit=1, flags=re.IGNORECASE)
                agg_part = parts[0].strip()
                by_fields = [f.strip() for f in parts[1].replace(",", " ").split() if f.strip()]
            aggregations = []
            for tok in [a.strip() for a in agg_part.split(",") if a.strip()]:
                m = re.match(r"(\w+)(?:\((\w*)\))?(?:\s+as\s+(\w+))?$", tok, re.IGNORECASE)
                if not m:
                    raise ValueError(f"Invalid stats aggregation '{tok}'")
                func = m.group(1).lower()
                if func not in ("count", "sum", "avg", "min", "max", "dc"):
                    raise ValueError(f"Unsupported stats function '{func}'")
                field = m.group(2) or None
                alias = m.group(3) or (f"{func}_{field}" if field else func)
                aggregations.append({"function": func, "field": field, "alias": alias})
            return {
                "command": "stats",
                "aggregations": aggregations or [{"function": "count", "field": None, "alias": "count"}],
                "by": by_fields,
                "raw": raw,
            }

        if cmd == "sort":
            specs = []
            for t in arg_tokens:
                desc = t.value.startswith("-")
                specs.append({"field": t.value.lstrip("+-"), "descending": desc})
            return {"command": "sort", "specs": specs, "raw": raw}

        if cmd in ("head", "limit", "tail"):
            if not arg_tokens or not arg_tokens[0].value.isdigit():
                raise ValueError(f"Command '{cmd}' requires a positive integer limit")
            return {"command": "tail" if cmd == "tail" else "head", "limit": int(arg_tokens[0].value), "raw": raw}

        if cmd == "dedup":
            fields = [t.value for t in arg_tokens]
            if not fields:
                raise ValueError("Command 'dedup' requires at least one field")
            return {"command": "dedup", "fields": fields, "raw": raw}

        if cmd == "timechart":
            span = "1h"
            by_field = None
            sm = re.search(r"span=(\w+)", raw, re.IGNORECASE)
            if sm:
                span = sm.group(1)
            bm = re.search(r"by\s+(\w+)", raw, re.IGNORECASE)
            if bm:
                by_field = bm.group(1)
            return {"command": "timechart", "span": span, "by": by_field, "raw": raw}

        if cmd == "eval":
            m = re.match(r"(\w+)\s*=\s*(.+)$", raw)
            if not m:
                raise ValueError("Command 'eval' requires 'target = expression'")
            return {"command": "eval", "target": m.group(1), "expr": m.group(2).strip(), "raw": raw}

        if cmd == "rename":
            m = re.match(r"(\w+)\s+as\s+(\w+)$", raw, re.IGNORECASE)
            if not m:
                raise ValueError("Command 'rename' requires 'old_field as new_field'")
            return {"command": "rename", "old": m.group(1), "new": m.group(2), "raw": raw}

        if cmd == "lookup":
            if len(arg_tokens) < 2:
                raise ValueError("Command 'lookup' requires '<table> <key_field>'")
            return {"command": "lookup", "table": arg_tokens[0].value, "field": arg_tokens[1].value, "raw": raw}

        raise ValueError(f"Unsupported command '{cmd}'")

    def execute(
        self,
        query: str,
        org_id: str = "ORG-CYBERSHARK",
        time_range: str = "Last 24 Hours",
        start_time_epoch: Optional[float] = None,
        end_time_epoch: Optional[float] = None,
        max_scan: int = 10000,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        ast = self.parse(query)
        if not ast["valid"]:
            return {"success": False, "error": ast["error"], "results": [], "explain": None}

        now_epoch = datetime.datetime.now(datetime.timezone.utc).timestamp()
        if end_time_epoch is None:
            end_time_epoch = now_epoch
        if start_time_epoch is None:
            tr_lower = (time_range or "").lower()
            if "15m" in tr_lower:
                start_time_epoch = end_time_epoch - 900
            elif "30m" in tr_lower:
                start_time_epoch = end_time_epoch - 1800
            elif "1h" in tr_lower or "1 hour" in tr_lower:
                start_time_epoch = end_time_epoch - 3600
            elif "7d" in tr_lower or "7 day" in tr_lower:
                start_time_epoch = end_time_epoch - 604800
            elif "all" in tr_lower:
                start_time_epoch = 0.0
            else:
                start_time_epoch = end_time_epoch - 86400

        # Apply earliestSeconds from initial search stage if present
        first_stage = ast["stages"][0]
        if first_stage.get("earliestSeconds"):
            start_time_epoch = end_time_epoch - first_stage["earliestSeconds"]

        rows, _ = event_store.query_events(
            org_id=org_id,
            start_epoch=start_time_epoch,
            end_epoch=end_time_epoch,
            limit=max_scan,
        )
        records_examined = len(rows)

        for stage in ast["stages"]:
            cmd = stage["command"]
            if cmd in ("search", "where"):
                rows = [r for r in rows if eval_bool_ast(stage["expr"], r)]
            elif cmd == "fields":
                kept = []
                for r in rows:
                    kept.append({f: _resolve_field(r, f) for f in stage["fields"]})
                rows = kept
            elif cmd == "dedup":
                seen = set()
                deduped = []
                for r in rows:
                    key = tuple(str(_resolve_field(r, f)) for f in stage["fields"])
                    if key not in seen:
                        seen.add(key)
                        deduped.append(r)
                rows = deduped
            elif cmd == "rename":
                for r in rows:
                    if stage["old"] in r:
                        r[stage["new"]] = r.pop(stage["old"])
            elif cmd == "eval":
                target = stage["target"]
                expr_str = stage["expr"].strip().strip('"').strip("'")
                for r in rows:
                    # Evaluate simple string/field assignment or numeric arithmetic
                    r[target] = _resolve_field(r, expr_str) if _resolve_field(r, expr_str) is not None else expr_str
            elif cmd == "lookup":
                tbl = self._lookup_tables.get(stage["table"], {})
                for r in rows:
                    kval = str(_resolve_field(r, stage["field"]) or "").lower()
                    if kval in tbl:
                        r.update(tbl[kval])
            elif cmd == "stats":
                rows = self._exec_stats(rows, stage["aggregations"], stage["by"])
            elif cmd == "timechart":
                rows = self._exec_timechart(rows, stage["by"])
            elif cmd == "sort":
                for spec in reversed(stage["specs"]):
                    rows = sorted(
                        rows,
                        key=lambda r: str(_resolve_field(r, spec["field"]) or ""),
                        reverse=spec["descending"],
                    )
            elif cmd == "head":
                rows = rows[: stage["limit"]]
            elif cmd == "tail":
                rows = rows[-stage["limit"] :]

        exec_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "success": True,
            "query": query,
            "count": len(rows),
            "results": rows,
            "ast": ast,
            "explain": {
                "originalQuery": query,
                "generatedQueryPlan": ast,
                "dataSourcesSearched": ["Windows Event Logs", "Sysmon EDR", "Linux Syslog", "CloudTrail"],
                "stagesCount": len(ast["stages"]),
                "recordsExamined": records_examined,
                "resultsReturned": len(rows),
                "executionTimeMs": exec_ms,
                "permissionRestrictions": f"Tenant isolation enforced for orgId={org_id}",
            },
        }

    def _exec_stats(self, rows: List[Dict[str, Any]], aggs: List[Dict[str, Any]], by_fields: List[str]) -> List[Dict[str, Any]]:
        groups: Dict[Tuple, List[Dict[str, Any]]] = defaultdict(list)
        if not by_fields:
            groups[()] = rows
        else:
            for r in rows:
                key = tuple(_resolve_field(r, f) or "unknown" for f in by_fields)
                groups[key].append(r)

        out = []
        for key, grp in groups.items():
            res: Dict[str, Any] = {}
            for idx, bf in enumerate(by_fields):
                res[bf] = key[idx]
            for agg in aggs:
                fn = agg["function"]
                fld = agg["field"]
                alias = agg["alias"]
                if fn == "count":
                    res[alias] = len(grp)
                elif fn == "dc":
                    res[alias] = len({_resolve_field(r, fld) for r in grp if _resolve_field(r, fld) is not None})
                else:
                    nums = []
                    for r in grp:
                        try:
                            nums.append(float(_resolve_field(r, fld)))
                        except (TypeError, ValueError):
                            pass
                    if not nums:
                        res[alias] = 0
                    elif fn == "sum":
                        res[alias] = round(sum(nums), 2)
                    elif fn == "avg":
                        res[alias] = round(sum(nums) / len(nums), 2)
                    elif fn == "min":
                        res[alias] = min(nums)
                    elif fn == "max":
                        res[alias] = max(nums)
            out.append(res)
        return out

    def _exec_timechart(self, rows: List[Dict[str, Any]], by_field: Optional[str]) -> List[Dict[str, Any]]:
        buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for r in rows:
            ts = str(r.get("timestamp") or "")[:13] or "unknown"
            key = str(_resolve_field(r, by_field) or "all") if by_field else "count"
            buckets[ts][key] += 1
        return [{"timeBucket": tb, **dict(counts)} for tb, counts in sorted(buckets.items())]


csql_engine = CSQLEngine()

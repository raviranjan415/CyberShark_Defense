"""
CyberShark Search Language (CSQL) Compiler & Pipeline Engine
Compiles CSQL AST -> OpenSearch DSL (with mandatory org_id & @timestamp filters) and executes
full Splunk-parity piped analytics (`where`, `stats`, `timechart`, `top`, `rare`, `sort`, `head`,
`tail`, `dedup`, `eval`, `rename`, `fields`, `table`, `lookup`) plus dynamic facets & histograms.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass
import datetime
import fnmatch
import ipaddress
import json
import math
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.config import settings
from backend.engine.event_store import event_store
from backend.infrastructure.index_manager import LOGS_INDEX_PATTERN, UNIFIED_SEARCH_INDEX_PATTERN
from backend.infrastructure.opensearch import opensearch_service

SUPPORTED_COMMANDS = {
    "search",
    "where",
    "fields",
    "table",
    "stats",
    "sort",
    "head",
    "limit",
    "tail",
    "dedup",
    "timechart",
    "top",
    "rare",
    "eval",
    "rename",
    "lookup",
}

GRAMMAR_VERSION = "2.1.0"
MAX_QUERY_LENGTH = 4096
MAX_NESTING_DEPTH = 12
MAX_AGGREGATIONS = 8
MAX_RESULT_LIMIT = 5000
QUERY_TIMEOUT_SECONDS = 10.0

ACTIVE_CANCELLED_QUERIES: set = set()

SEVERITY_LEVEL_RANGES: Dict[str, Tuple[int, int]] = {
    "low": (0, 3),
    "medium": (4, 7),
    "high": (8, 11),
    "critical": (12, 15),
    "info": (0, 3),
}

SEVERITY_LEVEL_MIDPOINTS: Dict[str, int] = {
    "critical": 12,
    "high": 8,
    "medium": 5,
    "low": 2,
    "info": 1,
}

FIELD_ALIASES: Dict[str, Tuple[str, ...]] = {
    "host": ("host", "agent.name", "hostname", "Computer", "host.name"),
    "host.name": ("host", "agent.name", "hostname", "Computer", "host.name"),
    "hostname": ("hostname", "host", "agent.name", "Computer", "host.name"),
    "host_ip": ("host_ip", "agent.ip", "hostIp", "host.ip"),
    "agent_id": ("agent_id", "agent.id", "forwarderId", "agentId"),
    "severity": ("severity", "severity_raw", "rule.level", "event.severity"),
    "rule_id": ("rule_id", "rule.id"),
    "rule_level": ("rule_level", "rule.level"),
    "rule": ("rule.description", "rule_name", "ruleName", "rule"),
    "mitre": ("mitre", "rule.mitre.id", "mitre_technique", "technique_id", "techniqueId"),
    "tactic": ("tactic", "rule.mitre.tactic", "mitre_tactic", "mitreTactics"),
    "category": ("category", "event.category", "eventCategory"),
    "event.category": ("category", "event.category", "eventCategory"),
    "outcome": ("outcome", "event.outcome"),
    "event.outcome": ("outcome", "event.outcome"),
    "action": ("action", "event.action"),
    "event.action": ("action", "event.action"),
    "src_ip": ("src_ip", "data.srcip", "source_ip", "sourceIp", "IpAddress", "source.ip"),
    "source.ip": ("src_ip", "data.srcip", "source_ip", "sourceIp", "source.ip"),
    "source_ip": ("src_ip", "data.srcip", "source_ip", "sourceIp"),
    "sourceip": ("src_ip", "data.srcip", "sourceIp", "source_ip"),
    "dst_ip": ("dst_ip", "data.dstip", "destination_ip", "destinationIp", "dest_ip", "destination.ip"),
    "destination.ip": ("dst_ip", "data.dstip", "destination_ip", "destinationIp", "destination.ip"),
    "dest_ip": ("dst_ip", "data.dstip", "destination_ip", "destinationIp"),
    "destination_ip": ("dst_ip", "data.dstip", "destination_ip", "destinationIp"),
    "destinationip": ("dst_ip", "data.dstip", "destinationIp", "destination_ip"),
    "user": ("user", "user.name", "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName", "TargetUserName"),
    "user.name": ("user", "user.name", "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName", "TargetUserName"),
    "src_port": ("src_port", "sourcePort", "data.srcport"),
    "dst_port": ("dst_port", "destinationPort", "data.dstport"),
    "event_type": ("event_type", "eventType", "rule.description"),
    "eventtype": ("eventType", "event_type", "rule.description"),
    "process": ("process", "process_name", "processName", "process.name", "data.win.eventdata.image", "image"),
    "process.name": ("process_name", "processName", "process", "process.name", "data.win.eventdata.image", "image"),
    "process_name": ("process_name", "processName", "process", "process.name", "data.win.eventdata.image", "image"),
    "process_cmd": ("process_cmd", "commandLine", "command_line", "CommandLine"),
    "command_line": ("process_cmd", "commandLine", "CommandLine"),
    "file": ("file", "file_path", "file.path", "syscheck.path", "path"),
    "file.path": ("file_path", "file", "file.path", "syscheck.path", "path"),
    "file_path": ("file_path", "file", "syscheck.path", "path"),
    "message": ("message", "full_log", "rule.description", "raw_event", "rawLog", "raw_message"),
    "batch_id": ("batch_id", "upload_batch_id", "uploadBatchId"),
    "upload_batch_id": ("upload_batch_id", "batch_id", "uploadBatchId"),
    "raw_log": ("raw_event", "rawLog", "raw_message", "full_log"),
    "raw_event": ("raw_event", "rawLog", "raw_message", "full_log"),
    "log_source": ("source", "source_type", "sourceType"),
    "source_type": ("source_type", "sourceType"),
    "timestamp": ("@timestamp", "timestamp"),
}

_CSQL_TO_ES_FIELDS: Dict[str, List[str]] = {
    "host": ["host", "agent.name", "hostname"],
    "host.name": ["host", "agent.name", "hostname"],
    "hostname": ["hostname", "host", "agent.name"],
    "host_ip": ["host_ip", "agent.ip"],
    "agent_id": ["agent_id", "agent.id", "forwarderId"],
    "rule_id": ["rule_id", "rule.id"],
    "rule_level": ["rule.level", "rule_level"],
    "rule": ["rule.description", "rule_name", "ruleName"],
    "mitre": ["mitre", "rule.mitre.id", "mitre_technique", "technique_id"],
    "tactic": ["tactic", "rule.mitre.tactic", "mitre_tactic"],
    "category": ["category", "event.category"],
    "event.category": ["category", "event.category"],
    "outcome": ["outcome", "event.outcome"],
    "event.outcome": ["outcome", "event.outcome"],
    "src_ip": ["src_ip", "data.srcip", "source_ip"],
    "source.ip": ["src_ip", "data.srcip", "source_ip"],
    "source_ip": ["src_ip", "data.srcip", "source_ip"],
    "sourceip": ["src_ip", "data.srcip", "source_ip"],
    "dst_ip": ["dst_ip", "data.dstip", "destination_ip"],
    "destination.ip": ["dst_ip", "data.dstip", "destination_ip"],
    "dest_ip": ["dst_ip", "data.dstip", "destination_ip"],
    "destination_ip": ["dst_ip", "data.dstip", "destination_ip"],
    "destinationip": ["dst_ip", "data.dstip", "destination_ip"],
    "user": ["user", "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName"],
    "user.name": ["user", "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName"],
    "process": ["process_name", "process", "data.win.eventdata.image"],
    "process.name": ["process_name", "process", "data.win.eventdata.image"],
    "process_name": ["process_name", "process", "data.win.eventdata.image"],
    "process_cmd": ["process_cmd", "commandLine"],
    "command_line": ["process_cmd", "commandLine"],
    "file": ["file_path", "syscheck.path", "file"],
    "file.path": ["file_path", "syscheck.path", "file"],
    "file_path": ["file_path", "syscheck.path", "file"],
    "message": ["message", "full_log", "rule.description", "raw_event"],
    "batch_id": ["upload_batch_id", "batch_id"],
    "upload_batch_id": ["upload_batch_id", "batch_id"],
    "eventtype": ["event_type"],
    "sourcetype": ["source_type"],
    "rawlog": ["raw_event", "full_log"],
    "raw_log": ["raw_event", "full_log"],
    "timestamp": ["@timestamp"],
}

FACET_FIELDS = (
    "host",
    "user",
    "src_ip",
    "dst_ip",
    "severity",
    "rule_id",
    "mitre",
    "tactic",
    "source_type",
    "category",
    "action",
    "outcome",
    "process_name",
    "file",
    "batch_id",
)


@dataclass
class Token:
    kind: str  # PIPE, LPAREN, RPAREN, COMMA, OP, BOOL, IN, STRING, NUMBER, IDENT
    value: str
    pos: int


def tokenize_csql(query: str) -> List[Token]:
    """Quote-aware Lexer/Tokenizer for CSQL."""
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
        if query[i : i + 2] in ("==", "!=", ">=", "<="):
            tokens.append(Token("OP", query[i : i + 2], i))
            i += 2
            continue
        if ch in ("=", ">", "<", "+", "-", "*", "/"):
            # Keep +/- attached to identifier/number when leading a signed literal or sort spec
            if ch in ("+", "-") and (not tokens or tokens[-1].kind in ("PIPE", "IDENT", "COMMA", "LPAREN", "OP")):
                start = i
                i += 1
                while i < n and not query[i].isspace() and query[i] not in ("|", "(", ")", ",", '"', "'", "="):
                    i += 1
                word = query[start:i]
                kind = "NUMBER" if re.fullmatch(r"-\d+(?:\.\d+)?", word) else "IDENT"
                tokens.append(Token(kind, word, start))
                continue
            kind = "OP" if ch in ("=", ">", "<") else "ARITH"
            tokens.append(Token(kind, ch, i))
            i += 1
            continue
        start = i
        while i < n and not query[i].isspace() and query[i] not in ("|", "(", ")", "=", "!", ">", "<", ",", '"', "'"):
            i += 1
        word = query[start:i]
        upper = word.upper()
        if upper in ("AND", "OR", "NOT"):
            tokens.append(Token("BOOL", upper, start))
        elif upper == "IN":
            tokens.append(Token("OP", "in", start))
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
        expr = self.parse_or(depth=0)
        if self.peek() is not None:
            tok = self.peek()
            raise ValueError(f"Unexpected token '{tok.value}' at position {tok.pos}")
        return expr

    def parse_or(self, depth: int = 0) -> Dict[str, Any]:
        if depth >= MAX_NESTING_DEPTH:
            raise ValueError(f"Maximum query nesting depth ({MAX_NESTING_DEPTH}) exceeded")
        left = self.parse_and(depth)
        while self.peek() and self.peek().kind == "BOOL" and self.peek().value == "OR":
            self.consume()
            right = self.parse_and(depth)
            left = {"node": "OR", "left": left, "right": right}
        return left

    def parse_and(self, depth: int = 0) -> Dict[str, Any]:
        if depth >= MAX_NESTING_DEPTH:
            raise ValueError(f"Maximum query nesting depth ({MAX_NESTING_DEPTH}) exceeded")
        left = self.parse_not(depth)
        while self.peek():
            tok = self.peek()
            if tok.kind == "BOOL" and tok.value == "AND":
                self.consume()
                right = self.parse_not(depth)
                left = {"node": "AND", "left": left, "right": right}
            elif tok.kind in ("IDENT", "STRING", "NUMBER", "LPAREN") or (tok.kind == "BOOL" and tok.value == "NOT"):
                right = self.parse_not(depth)
                left = {"node": "AND", "left": left, "right": right}
            else:
                break
        return left

    def parse_not(self, depth: int = 0) -> Dict[str, Any]:
        if depth >= MAX_NESTING_DEPTH:
            raise ValueError(f"Maximum query nesting depth ({MAX_NESTING_DEPTH}) exceeded")
        if self.peek() and self.peek().kind == "BOOL" and self.peek().value == "NOT":
            self.consume()
            return {"node": "NOT", "child": self.parse_not(depth + 1)}
        return self.parse_primary(depth)

    def parse_primary(self, depth: int = 0) -> Dict[str, Any]:
        if depth >= MAX_NESTING_DEPTH:
            raise ValueError(f"Maximum query nesting depth ({MAX_NESTING_DEPTH}) exceeded")
        tok = self.peek()
        if not tok:
            raise ValueError("Unexpected end of expression")
        if tok.kind == "LPAREN":
            self.consume()
            inner = self.parse_or(depth + 1)
            close = self.peek()
            if not close or close.kind != "RPAREN":
                raise ValueError(f"Unmatched '(' at position {tok.pos}")
            self.consume()
            return inner
        if tok.kind == "RPAREN":
            raise ValueError(f"Unexpected ')' at position {tok.pos}")

        if tok.kind == "IDENT" and tok.value.lower() in ("exists", "missing") and self.idx + 1 < len(self.tokens) and self.tokens[self.idx + 1].kind == "LPAREN":
            fn = self.consume().value.lower()
            self.consume()
            fld = self.consume().value if self.peek() else ""
            if not self.peek() or self.peek().kind != "RPAREN":
                raise ValueError(f"Expected ')' after {fn}({fld})")
            self.consume()
            return {"node": fn.upper(), "field": fld}

        # cidrmatch("10.0.0.0/8", src_ip)
        if tok.kind == "IDENT" and tok.value.lower() == "cidrmatch" and self.idx + 1 < len(self.tokens) and self.tokens[self.idx + 1].kind == "LPAREN":
            self.consume()  # cidrmatch
            self.consume()  # (
            cidr_tok = self.consume() if self.peek() else None
            if self.peek() and self.peek().kind == "COMMA":
                self.consume()
            fld_tok = self.consume() if self.peek() else None
            if not cidr_tok or not fld_tok or not self.peek() or self.peek().kind != "RPAREN":
                raise ValueError("Invalid cidrmatch syntax; expected cidrmatch(\"cidr\", field)")
            self.consume()  # )
            return {"node": "PRED", "field": fld_tok.value, "op": "=", "value": cidr_tok.value}

        # field IN (v1, v2, ...)
        if self.idx + 2 < len(self.tokens) and self.tokens[self.idx + 1].kind == "OP" and self.tokens[self.idx + 1].value == "in":
            field_tok = self.consume()
            self.consume()  # 'in'
            if not self.peek() or self.peek().kind != "LPAREN":
                raise ValueError(f"Expected '(' after '{field_tok.value} IN'")
            self.consume()
            vals: List[Any] = []
            while self.peek() and self.peek().kind != "RPAREN":
                vt = self.consume()
                if vt.kind == "COMMA":
                    continue
                if vt.kind == "NUMBER":
                    vals.append(float(vt.value) if "." in vt.value else int(vt.value))
                else:
                    vals.append(vt.value)
            if not self.peek() or self.peek().kind != "RPAREN":
                raise ValueError(f"Expected ')' closing IN list for '{field_tok.value}'")
            self.consume()
            return {"node": "IN", "field": field_tok.value, "values": vals}

        if self.idx + 2 < len(self.tokens) and self.tokens[self.idx + 1].kind == "OP":
            field_tok = self.consume()
            op_tok = self.consume()
            val_tok = self.consume()
            val: Any = val_tok.value
            if val_tok.kind == "NUMBER":
                val = float(val) if "." in val else int(val)
            return {"node": "PRED", "field": field_tok.value, "op": op_tok.value, "value": val}

        term_tok = self.consume()
        if term_tok.value == "*":
            return {"node": "MATCH_ALL"}
        return {"node": "TEXT", "value": term_tok.value}


def _get_nested_value_exact(row: Dict[str, Any], parts: Tuple[str, ...]) -> Any:
    cur: Any = row
    for part in parts:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _get_nested_value(row: Dict[str, Any], path: str) -> Any:
    cur: Any = row
    for part in path.split("."):
        if isinstance(cur, dict):
            if part in cur:
                cur = cur[part]
            else:
                low = part.lower()
                found = False
                for k, v in cur.items():
                    if k.lower() == low:
                        cur = v
                        found = True
                        break
                if not found:
                    return None
        else:
            return None
    return cur


_PRE_ALIASES: Dict[str, Tuple[Tuple[str, Tuple[str, ...]], ...]] = {
    k: tuple((cand, tuple(cand.split("."))) if "." in cand else (cand, ()) for cand in cands)
    for k, cands in FIELD_ALIASES.items()
}


def _level_to_severity(level: Any) -> Optional[str]:
    try:
        lvl = int(float(level))
    except (TypeError, ValueError):
        return None
    if lvl >= 12:
        return "critical"
    if lvl >= 8:
        return "high"
    if lvl >= 4:
        return "medium"
    return "low"


def _resolve_field_fast(row: Dict[str, Any], field: str, f_lower: str) -> Any:
    # Fast exact O(1) dictionary lookups covering 99% of normalized and engine documents without .lower() scans
    if "." in field:
        v = row.get(field)
        if v is not None:
            return v
        v = _get_nested_value_exact(row, tuple(field.split(".")))
        if v is not None:
            return v

    if f_lower == "rule":
        for cand, parts in _PRE_ALIASES["rule"]:
            val = _get_nested_value_exact(row, parts) if parts else row.get(cand)
            if val is not None and not isinstance(val, dict):
                return val

    v_direct = row.get(field)
    if v_direct is not None and not (f_lower == "rule" and isinstance(v_direct, dict)):
        return v_direct

    if f_lower == "severity":
        raw_sev = row.get("severity") or row.get("severity_raw")
        if raw_sev:
            return raw_sev
        r_obj = row.get("rule")
        lvl = r_obj.get("level") if isinstance(r_obj, dict) else row.get("rule_level")
        if lvl is not None:
            return _level_to_severity(lvl)
        return None

    for cand, parts in _PRE_ALIASES.get(f_lower, ()):
        if parts:
            if parts[0] in row:
                val = _get_nested_value_exact(row, parts)
                if val is not None and not (cand == "rule" and isinstance(val, dict)):
                    return val
        else:
            val = row.get(cand)
            if val is not None and not (cand == "rule" and isinstance(val, dict)):
                return val
    return None


def _resolve_field(row: Dict[str, Any], field: str) -> Any:
    if not field or not isinstance(row, dict):
        return None
    f_lower = field.lower()

    fast = _resolve_field_fast(row, field, f_lower)
    if fast is not None:
        return fast

    # Rare mixed-case / dynamically nested fallback (zero cost when fast path resolves or field missing on flat schema)
    if "." in field:
        nested = _get_nested_value(row, field)
        if nested is not None:
            return nested

    for k, v in row.items():
        if k.lower() == f_lower and v is not None and not (f_lower == "rule" and isinstance(v, dict)):
            return v

    if f_lower in ("rule.level", "rule_level"):
        lvl = _get_nested_value(row, "rule.level")
        if lvl is None:
            lvl = row.get("rule_level")
        if lvl is not None:
            return lvl
        sev_val = str(row.get("severity") or "").lower()
        return SEVERITY_LEVEL_MIDPOINTS.get(sev_val)

    for candidate in FIELD_ALIASES.get(f_lower, ()):
        if "." in candidate:
            first_low = candidate.split(".", 1)[0].lower()
            if any(rk.lower() == first_low for rk in row):
                val = _get_nested_value(row, candidate)
                if val is not None and not (candidate == "rule" and isinstance(val, dict)):
                    return val
    return None


def _is_cidr(val: str) -> bool:
    if "/" not in val:
        return False
    try:
        ipaddress.ip_network(val.strip(), strict=False)
        return True
    except ValueError:
        return False


def _matches_cidr(actual: Any, cidr_str: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr_str.strip(), strict=False)
        addr = ipaddress.ip_address(str(actual).strip())
        return addr in net
    except ValueError:
        return False


def _es_field_candidates(field: str) -> List[str]:
    low = field.lower()
    if low in _CSQL_TO_ES_FIELDS:
        return _CSQL_TO_ES_FIELDS[low]
    return [field]


def _es_field_name(field: str) -> str:
    return _es_field_candidates(field)[0]


def _es_multi_should(fields: List[str], make_clause) -> Dict[str, Any]:
    if len(fields) == 1:
        return make_clause(fields[0])
    return {"bool": {"should": [make_clause(f) for f in fields], "minimum_should_match": 1}}


def _severity_es_clause(val: Any) -> Dict[str, Any]:
    sev_str = str(val).lower().strip()
    clauses: List[Dict[str, Any]] = [{"term": {"severity": sev_str}}]
    if sev_str in SEVERITY_LEVEL_RANGES:
        lo, hi = SEVERITY_LEVEL_RANGES[sev_str]
        clauses.append({"range": {"rule.level": {"gte": lo, "lte": hi}}})
    return {"bool": {"should": clauses, "minimum_should_match": 1}} if len(clauses) > 1 else clauses[0]


def compile_ast_to_opensearch_filter(node: Dict[str, Any]) -> Dict[str, Any]:
    """Compile a CSQL BoolExpr AST node into an authentic OpenSearch DSL query clause."""
    ntype = node["node"]
    if ntype == "MATCH_ALL":
        return {"match_all": {}}
    if ntype == "AND":
        return {"bool": {"must": [compile_ast_to_opensearch_filter(node["left"]), compile_ast_to_opensearch_filter(node["right"])]}}
    if ntype == "OR":
        return {"bool": {"should": [compile_ast_to_opensearch_filter(node["left"]), compile_ast_to_opensearch_filter(node["right"])], "minimum_should_match": 1}}
    if ntype == "NOT":
        return {"bool": {"must_not": [compile_ast_to_opensearch_filter(node["child"])]}}
    if ntype == "EXISTS":
        return _es_multi_should(_es_field_candidates(node["field"]), lambda f: {"exists": {"field": f}})
    if ntype == "MISSING":
        return {"bool": {"must_not": [_es_multi_should(_es_field_candidates(node["field"]), lambda f: {"exists": {"field": f}})]}}
    if ntype == "IN":
        f_low = node["field"].lower()
        if f_low == "severity":
            return {"bool": {"should": [_severity_es_clause(v) for v in node["values"]], "minimum_should_match": 1}}
        cands = _es_field_candidates(node["field"])
        return _es_multi_should(cands, lambda f: {"terms": {f: node["values"]}})
    if ntype == "TEXT":
        return {
            "simple_query_string": {
                "query": str(node["value"]),
                "fields": [
                    "raw_event",
                    "full_log",
                    "message",
                    "rule.description",
                    "host",
                    "agent.name",
                    "user",
                    "data.dstuser",
                    "event_type",
                    "event_id",
                    "upload_batch_id",
                ],
                "default_operator": "AND",
            }
        }
    if ntype == "PRED":
        f_low = node["field"].lower()
        cands = _es_field_candidates(node["field"])
        op = node["op"]
        val = node["value"]
        if f_low == "severity" and op in ("=", "=="):
            return _severity_es_clause(val)
        if f_low == "severity" and op == "!=":
            return {"bool": {"must_not": [_severity_es_clause(val)]}}
        if op in ("=", "=="):
            if isinstance(val, str) and "*" in val:
                return _es_multi_should(cands, lambda f: {"wildcard": {f: {"value": val, "case_insensitive": True}}})
            return _es_multi_should(cands, lambda f: {"term": {f: val}})
        if op == "!=":
            if isinstance(val, str) and "*" in val:
                inner = _es_multi_should(cands, lambda f: {"wildcard": {f: {"value": val, "case_insensitive": True}}})
            else:
                inner = _es_multi_should(cands, lambda f: {"term": {f: val}})
            return {"bool": {"must_not": [inner]}}
        if op == "contains":
            return _es_multi_should(cands, lambda f: {"wildcard": {f: {"value": f"*{val}*", "case_insensitive": True}}})
        if op == "regex":
            return _es_multi_should(cands, lambda f: {"regexp": {f: str(val)}})
        range_op = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}.get(op)
        if range_op:
            return _es_multi_should(cands, lambda f: {"range": {f: {range_op: val}}})
    return {"match_all": {}}


def compile_to_opensearch_dsl(
    first_expr_ast: Any,
    org_id: str,
    start_iso: Optional[str] = None,
    end_iso: Optional[str] = None,
    size: int = 1000,
    allow_untagged_default_org: bool = False,
) -> Dict[str, Any]:
    """Produce a full OpenSearch DSL request body enforcing tenant isolation and time bounds."""
    if isinstance(first_expr_ast, str):
        parsed = csql_engine.parse(first_expr_ast)
        if not parsed.get("valid"):
            raise ValueError(parsed.get("error") or "Invalid CSQL query")
        stages = parsed.get("stages", [])
        first_expr_ast = stages[0]["expr"] if stages and stages[0].get("command") in ("search", "where") else {"node": "MATCH_ALL"}

    if allow_untagged_default_org and org_id == "ORG-CYBERSHARK":
        tenant_clause: Dict[str, Any] = {
            "bool": {
                "should": [
                    {"term": {"org_id": org_id}},
                    {"bool": {"must_not": [{"exists": {"field": "org_id"}}]}},
                ],
                "minimum_should_match": 1,
            }
        }
    else:
        tenant_clause = {"term": {"org_id": org_id}}

    filters: List[Dict[str, Any]] = [tenant_clause]
    if start_iso or end_iso:
        rng: Dict[str, Any] = {}
        if start_iso:
            rng["gte"] = start_iso
        if end_iso:
            rng["lte"] = end_iso
        filters.append({"range": {"@timestamp": rng}})

    expr_clause = compile_ast_to_opensearch_filter(first_expr_ast)
    if expr_clause != {"match_all": {}}:
        filters.append(expr_clause)

    return {
        "size": size,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": filters}},
        "aggs": {
            "timeline": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": "1h",
                    "min_doc_count": 0,
                }
            }
        },
    }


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
    if ntype == "IN":
        actual = _resolve_field(row, node["field"])
        if actual is None:
            return False
        a_low = str(actual).lower()
        return any(a_low == str(v).lower() for v in node["values"])
    if ntype == "TEXT":
        term = str(node["value"]).lower()
        parts: List[str] = []
        for k, v in row.items():
            if v is None:
                continue
            if isinstance(v, (dict, list)):
                parts.append(json.dumps(v, default=str))
            else:
                parts.append(str(v))
        return term in " ".join(parts).lower()
    if ntype == "PRED":
        field = node["field"]
        op = node["op"]
        target = node["value"]
        actual = _resolve_field(row, field)
        if actual is None:
            return op == "!="
        if isinstance(actual, list):
            if op in ("=", "==", "contains"):
                return any(str(target).lower() in str(item).lower() for item in actual)
            if op == "!=":
                return all(str(target).lower() != str(item).lower() for item in actual)
        if op in ("=", "=="):
            if isinstance(target, str) and _is_cidr(target):
                return _matches_cidr(actual, target)
            if isinstance(target, str) and "*" in target:
                return fnmatch.fnmatch(str(actual).lower(), target.lower())
            return str(actual).lower() == str(target).lower()
        if op == "!=":
            if isinstance(target, str) and _is_cidr(target):
                return not _matches_cidr(actual, target)
            if isinstance(target, str) and "*" in target:
                return not fnmatch.fnmatch(str(actual).lower(), target.lower())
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


def _split_top_level_args(expr: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    quote: Optional[str] = None
    for ch in expr:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _eval_expression(expr_str: str, row: Dict[str, Any]) -> Any:
    """Safely evaluate CSQL eval expressions: strings, field math, cidrmatch, lower, upper, len, coalesce, if."""
    expr = expr_str.strip()
    if (expr.startswith('"') and expr.endswith('"')) or (expr.startswith("'") and expr.endswith("'")):
        return expr[1:-1]

    m_cidr = re.match(r"cidrmatch\(\s*['\"]([^'\"]+)['\"]\s*,\s*([^)]+)\s*\)$", expr, re.IGNORECASE)
    if m_cidr:
        val = _resolve_field(row, m_cidr.group(2).strip())
        return _matches_cidr(val, m_cidr.group(1)) if val else False

    m_fn = re.match(r"(lower|upper|len)\(\s*([^)]+)\s*\)$", expr, re.IGNORECASE)
    if m_fn:
        fn, fld = m_fn.group(1).lower(), m_fn.group(2).strip().strip('"').strip("'")
        val = _resolve_field(row, fld)
        val_s = "" if val is None else str(val)
        if fn == "lower":
            return val_s.lower()
        if fn == "upper":
            return val_s.upper()
        if fn == "len":
            return len(val_s)

    m_coal = re.match(r"coalesce\((.+)\)$", expr, re.IGNORECASE)
    if m_coal:
        for cand in _split_top_level_args(m_coal.group(1)):
            v = _eval_expression(cand, row)
            if v is not None and v != "":
                return v
        return None

    m_if = re.match(r"if\((.+)\)$", expr, re.IGNORECASE)
    if m_if:
        if_args = _split_top_level_args(m_if.group(1))
        if len(if_args) >= 3:
            cond_s, t_branch, f_branch = if_args[0], if_args[1], if_args[2]
            cond_ast = BoolExprParser(tokenize_csql(cond_s)).parse()
            return _eval_expression(t_branch if eval_bool_ast(cond_ast, row) else f_branch, row)

    # Numeric arithmetic over fields/constants (e.g., bytes / 1024, risk + 10)
    m_arith = re.match(r"([A-Za-z0-9_.]+)\s*([\+\-\*/])\s*([A-Za-z0-9_.]+)$", expr)
    if m_arith:
        lhs_s, op, rhs_s = m_arith.groups()
        def _num(tok: str) -> Optional[float]:
            v = _resolve_field(row, tok)
            if v is None:
                v = tok
            try:
                return float(v)
            except (TypeError, ValueError):
                return None

        lv, rv = _num(lhs_s), _num(rhs_s)
        if lv is not None and rv is not None:
            if op == "+":
                return round(lv + rv, 4)
            if op == "-":
                return round(lv - rv, 4)
            if op == "*":
                return round(lv * rv, 4)
            if op == "/":
                return round(lv / rv, 4) if rv != 0 else 0

    resolved = _resolve_field(row, expr)
    return resolved if resolved is not None else expr


def _parse_span_seconds(span: str) -> int:
    m = re.match(r"^(\d+)([smhd])$", (span or "1h").strip().lower())
    if not m:
        return 3600
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    return max(1, int(m.group(1)) * mult)


def _compute_facets(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute top-10 value facets and coverage % per discovered normalized field in a fast single pass."""
    total = len(rows)
    if total == 0:
        return {}
    counters: Dict[str, Counter] = {f: Counter() for f in FACET_FIELDS}
    present_counts: Dict[str, int] = {f: 0 for f in FACET_FIELDS}
    facet_specs = tuple((f, f.lower()) for f in FACET_FIELDS)
    for r in rows:
        if not isinstance(r, dict):
            continue
        for f, fl in facet_specs:
            val = _resolve_field_fast(r, f, fl)
            if val is not None and val != "" and val != []:
                present_counts[f] += 1
                c = counters[f]
                if isinstance(val, list):
                    for item in val:
                        c[str(item)] += 1
                else:
                    c[str(val)] += 1
    facets: Dict[str, Any] = {}
    for f in FACET_FIELDS:
        present = present_counts[f]
        if present > 0:
            facets[f] = {
                "coverage": round((present / total) * 100.0, 1),
                "totalWithField": present,
                "topValues": [{"value": k, "count": v, "percent": round((v / total) * 100.0, 1)} for k, v in counters[f].most_common(10)],
            }
    return facets


def _compute_histogram(rows: List[Dict[str, Any]], span_seconds: int = 3600) -> List[Dict[str, Any]]:
    buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: {"count": 0, "critical": 0, "high": 0})
    now_fallback_label: Optional[str] = None
    is_hourly = span_seconds == 3600
    for r in rows:
        ts_raw = r.get("@timestamp") or r.get("timestamp")
        label: Optional[str] = None
        if is_hourly and isinstance(ts_raw, str) and len(ts_raw) >= 16 and ts_raw[10] in ("T", " "):
            if ts_raw.endswith("Z") or ts_raw.endswith("+00:00"):
                label = f"{ts_raw[:10]} {ts_raw[11:13]}:00"
        if label is None:
            try:
                dt = datetime.datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=datetime.timezone.utc)
                ep = dt.timestamp()
            except Exception:
                if now_fallback_label is None:
                    now_ep = datetime.datetime.now(datetime.timezone.utc).timestamp()
                    now_fallback_label = datetime.datetime.fromtimestamp(
                        math.floor(now_ep / span_seconds) * span_seconds,
                        tz=datetime.timezone.utc,
                    ).strftime("%Y-%m-%d %H:%M")
                label = now_fallback_label
            if label is None:
                bucket_ep = math.floor(ep / span_seconds) * span_seconds
                label = datetime.datetime.fromtimestamp(bucket_ep, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
        b = buckets[label]
        b["count"] += 1
        sev = str(r.get("severity") or "").lower()
        if sev == "critical":
            b["critical"] += 1
        elif sev == "high":
            b["high"] += 1
    return [{"start": k, "timestamp": k, **v} for k, v in sorted(buckets.items())]


def _normalize_csql_event(row: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure every event row exposes unified CSQL top-level fields alongside raw_event."""
    if not isinstance(row, dict):
        return row
    out = dict(row)
    alias_keys = (
        "host",
        "host_ip",
        "agent_id",
        "severity",
        "rule_id",
        "rule",
        "mitre",
        "tactic",
        "src_ip",
        "dst_ip",
        "user",
        "process",
        "file",
        "message",
        "batch_id",
    )
    for k in alias_keys:
        val = _resolve_field(out, k)
        if val is not None and val != "":
            if k == "rule" and isinstance(out.get("rule"), dict):
                out.setdefault("rule_name", val)
            else:
                out.setdefault(k, val)
    if not out.get("timestamp"):
        ts = out.get("@timestamp")
        if ts:
            out["timestamp"] = ts
    raw_ev = out.get("raw_event") or out.get("rawLog") or out.get("raw_message") or out.get("full_log")
    if not raw_ev:
        raw_ev = json.dumps(out, default=str)[:4000]
    out["raw_event"] = raw_ev
    return out


def _translate_sql_from_syntax(raw_query: str) -> str:
    """
    Adapt CyberShark v2 SQL-style queries (`FROM events WHERE ... GROUP BY ... COUNT()`)
    into canonical pipeline syntax (`search ... | stats ...`) so all search modes produce
    one unified AST and identical execution plan.
    """
    q = (raw_query or "").strip()
    m = re.match(r"^FROM\s+(?:events|logs|alerts|telemetry)\b(.*)$", q, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        return q
    rest = m.group(1).strip()
    # Extract trailing LIMIT N / ORDER BY ... / GROUP BY ... clauses cleanly
    limit_val = None
    m_lim = re.search(r"\s+LIMIT\s+(\d+)\s*$", rest, flags=re.IGNORECASE)
    if m_lim:
        limit_val = int(m_lim.group(1))
        rest = rest[: m_lim.start()].strip()

    order_clause = ""
    m_ord = re.search(r"\s+ORDER\s+BY\s+([A-Za-z0-9_.]+)(?:\s+(ASC|DESC))?\s*$", rest, flags=re.IGNORECASE)
    if m_ord:
        ofld = m_ord.group(1)
        odir = "-" if (m_ord.group(2) or "").upper() == "DESC" else "+"
        order_clause = f" | sort {odir}{ofld}"
        rest = rest[: m_ord.start()].strip()

    stats_clause = ""
    m_grp = re.search(r"\s+GROUP\s+BY\s+(.+)$", rest, flags=re.IGNORECASE | re.DOTALL)
    if m_grp:
        grp_body = m_grp.group(1).strip()
        rest = rest[: m_grp.start()].strip()
        # Separate group-by field list and trailing aggregate expressions like COUNT(), SUM(bytes)
        aggs = re.findall(r"(?:count|sum|avg|min|max|dc|values)\([A-Za-z0-9_.*]*\)(?:\s+as\s+\w+)?", grp_body, flags=re.IGNORECASE)
        fields_only = re.sub(r"(?:count|sum|avg|min|max|dc|values)\([A-Za-z0-9_.*]*\)(?:\s+as\s+\w+)?", "", grp_body, flags=re.IGNORECASE)
        by_fields = [f.strip().rstrip(",") for f in fields_only.replace(",", " ").split() if f.strip()]
        agg_str = ", ".join(a.replace("(*)", "()") for a in aggs) if aggs else "count()"
        by_str = (", ".join(by_fields)) if by_fields else ""
        stats_clause = f" | stats {agg_str}" + (f" by {by_str}" if by_str else "")

    where_expr = "*"
    if rest:
        m_where = re.match(r"^WHERE\s+(.+)$", rest, flags=re.IGNORECASE | re.DOTALL)
        if m_where:
            where_expr = m_where.group(1).strip()
        else:
            # Handle standalone COUNT() without GROUP BY if present
            m_agg_only = re.match(r"^((?:count|sum|avg|min|max|dc|values)\([^)]*\))$", rest, flags=re.IGNORECASE)
            if m_agg_only and not stats_clause:
                stats_clause = f" | stats {m_agg_only.group(1)}"
            else:
                where_expr = rest

    head_clause = f" | head {min(MAX_RESULT_LIMIT, max(1, limit_val))}" if limit_val else ""
    return f"search {where_expr}{stats_clause}{order_clause}{head_clause}".strip()


class CSQLEngine:
    """Formal CSQL v2.1 Compiler -> OpenSearch DSL + Multi-Stage Analytics Engine."""

    def __init__(self):
        self._agg_cache: Dict[Tuple[Any, ...], Tuple[Dict[str, Any], List[Dict[str, Any]]]] = {}
        self._agg_cache_lock = threading.Lock()
        self._lookup_tables: Dict[str, Dict[str, Dict[str, Any]]] = {
            "severity_priority": {
                "critical": {"priority": "P1", "sla_minutes": 15},
                "high": {"priority": "P2", "sla_minutes": 30},
                "medium": {"priority": "P3", "sla_minutes": 120},
                "low": {"priority": "P4", "sla_minutes": 480},
            }
        }

    def compile_visual_filters(
        self,
        filters: Optional[Dict[str, Any]] = None,
        *,
        group_by: Optional[str] = None,
        agg_function: str = "count",
        agg_field: Optional[str] = None,
        sort_by: Optional[str] = None,
        limit: Optional[int] = None,
        extra_query: Optional[str] = None,
    ) -> str:
        """Compile structured Visual Query Builder inputs into canonical validated CSQL."""
        parts: List[str] = []
        for k, v in (filters or {}).items():
            if v is not None and str(v).strip() != "":
                safe_v = str(v).replace('"', '\\"').strip()
                parts.append(f'{k}="{safe_v}"')
        if extra_query and extra_query.strip() and extra_query.strip() != "*":
            base = f"search {' AND '.join(parts)} AND ({extra_query.strip()})" if parts else f"search {extra_query.strip()}"
        else:
            base = f"search {' AND '.join(parts)}" if parts else "search *"
        if group_by and group_by.strip():
            fn = (agg_function or "count").strip().lower()
            if agg_field and agg_field.strip():
                base += f" | stats {fn}({agg_field.strip()}) by {group_by.strip()}"
            else:
                base += f" | stats {fn}() by {group_by.strip()}"
        if sort_by and sort_by.strip():
            base += f" | sort {sort_by.strip()}"
        if limit and int(limit) > 0:
            base += f" | head {min(MAX_RESULT_LIMIT, int(limit))}"
        return base

    def parse(self, query_string: str) -> Dict[str, Any]:
        raw_query = (query_string or "").strip()
        if not raw_query:
            return {"valid": False, "error": "Query cannot be empty", "grammarVersion": GRAMMAR_VERSION, "stages": []}
        if len(raw_query) > MAX_QUERY_LENGTH:
            return {"valid": False, "error": f"Query exceeds maximum complexity length ({MAX_QUERY_LENGTH} chars)", "grammarVersion": GRAMMAR_VERSION, "stages": []}

        canonical_query = _translate_sql_from_syntax(raw_query)
        try:
            tokens = tokenize_csql(canonical_query)
        except ValueError as ve:
            return {"valid": False, "error": str(ve), "grammarVersion": GRAMMAR_VERSION, "stages": []}

        stage_token_lists: List[List[Token]] = []
        current: List[Token] = []
        for tok in tokens:
            if tok.kind == "PIPE":
                if not current:
                    return {"valid": False, "error": f"Empty pipeline stage before '|' at position {tok.pos}", "grammarVersion": GRAMMAR_VERSION, "stages": []}
                stage_token_lists.append(current)
                current = []
            else:
                current.append(tok)
        if not current:
            return {"valid": False, "error": "Trailing '|' with no command", "grammarVersion": GRAMMAR_VERSION, "stages": []}
        stage_token_lists.append(current)

        if len(stage_token_lists) > 16:
            return {"valid": False, "error": "Maximum pipeline depth (16 stages) exceeded", "grammarVersion": GRAMMAR_VERSION, "stages": []}

        stages = []
        for idx, stok in enumerate(stage_token_lists):
            first = stok[0]
            cmd = first.value.lower()
            if idx == 0 and (first.kind != "IDENT" or cmd not in SUPPORTED_COMMANDS):
                cmd = "search"
                arg_tokens = stok
            else:
                if first.kind != "IDENT" or cmd not in SUPPORTED_COMMANDS:
                    return {
                        "valid": False,
                        "error": f"Unknown CSQL command '{first.value}'. Supported: {', '.join(sorted(SUPPORTED_COMMANDS))}",
                        "grammarVersion": GRAMMAR_VERSION,
                        "stages": [],
                    }
                arg_tokens = stok[1:]

            try:
                stage_ast = self._parse_stage(cmd, arg_tokens)
            except ValueError as ve:
                return {"valid": False, "error": str(ve), "grammarVersion": GRAMMAR_VERSION, "stages": []}
            stages.append(stage_ast)

        return {
            "valid": True,
            "grammarVersion": GRAMMAR_VERSION,
            "originalQuery": raw_query,
            "canonicalCsql": canonical_query,
            "stages": stages,
        }

    def _tokens_to_str(self, tokens: List[Token]) -> str:
        s = " ".join(f'"{t.value}"' if t.kind == "STRING" else t.value for t in tokens)
        s = re.sub(r"\s*\(\s*", "(", s)
        s = re.sub(r"\s*\)", ")", s)
        s = re.sub(r"\s*,\s*", ", ", s)
        return s

    def _parse_stage(self, cmd: str, arg_tokens: List[Token]) -> Dict[str, Any]:
        raw = self._tokens_to_str(arg_tokens)
        if cmd in ("search", "where"):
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
            exclude_fields = [f[1:] for f in fields if f.startswith("-") and len(f) > 1]
            include_fields = [f.lstrip("+") for f in fields if not f.startswith("-")]
            return {
                "command": "fields",
                "fields": include_fields,
                "excludeFields": exclude_fields,
                "raw": raw,
            }

        if cmd == "stats":
            by_fields: List[str] = []
            agg_part = raw
            if re.search(r"\bby\b", raw, re.IGNORECASE):
                parts = re.split(r"\s+by\s+", raw, maxsplit=1, flags=re.IGNORECASE)
                agg_part = parts[0].strip()
                by_fields = [f.strip() for f in parts[1].replace(",", " ").split() if f.strip()]
            aggregations = []
            for tok in [a.strip() for a in agg_part.split(",") if a.strip()]:
                m = re.match(r"(\w+)(?:\(([\w\.]*)\))?(?:\s+as\s+(\w+))?$", tok, re.IGNORECASE)
                if not m:
                    raise ValueError(f"Invalid stats aggregation '{tok}'")
                func = m.group(1).lower()
                if func not in ("count", "sum", "avg", "min", "max", "dc", "values"):
                    raise ValueError(f"Unsupported stats function '{func}'")
                field = m.group(2) or None
                alias = m.group(3) or (f"{func}_{field}" if field else func)
                aggregations.append({"function": func, "field": field, "alias": alias})
            if len(aggregations) > MAX_AGGREGATIONS:
                raise ValueError(f"Maximum stats aggregations ({MAX_AGGREGATIONS}) exceeded")
            return {
                "command": "stats",
                "aggregations": aggregations or [{"function": "count", "field": None, "alias": "count"}],
                "by": by_fields,
                "raw": raw,
            }

        if cmd in ("top", "rare"):
            limit = 10
            toks = [t.value for t in arg_tokens if t.kind in ("IDENT", "NUMBER", "STRING")]
            if toks and toks[0].isdigit():
                limit = max(1, int(toks[0]))
                toks = toks[1:]
            if not toks:
                raise ValueError(f"Command '{cmd}' requires a field name")
            return {"command": cmd, "limit": limit, "field": toks[0], "raw": raw}

        if cmd == "sort":
            specs = []
            for t in arg_tokens:
                if t.kind == "COMMA":
                    continue
                desc = t.value.startswith("-")
                specs.append({"field": t.value.lstrip("+-"), "descending": desc})
            return {"command": "sort", "specs": specs, "raw": raw}

        if cmd in ("head", "limit", "tail"):
            if not arg_tokens or not arg_tokens[0].value.isdigit():
                raise ValueError(f"Command '{cmd}' requires a positive integer limit")
            return {"command": "tail" if cmd == "tail" else "head", "limit": int(arg_tokens[0].value), "raw": raw}

        if cmd == "dedup":
            fields = [t.value for t in arg_tokens if t.kind != "COMMA"]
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
            toks = [t.value for t in arg_tokens if t.kind != "COMMA"]
            if len(toks) < 2:
                raise ValueError("Command 'lookup' requires '<table> <key_field>'")
            return {"command": "lookup", "table": toks[0], "field": toks[1], "raw": raw}

        raise ValueError(f"Unsupported command '{cmd}'")

    def _resolve_watchlist_lookup(self, org_id: str, table_name: str) -> Dict[str, Dict[str, Any]]:
        if table_name in self._lookup_tables:
            return self._lookup_tables[table_name]
        try:
            from backend.database.session import SessionLocal
            from backend.database.models import WatchlistModel, WatchlistEntryModel
            db = SessionLocal()
            try:
                now = datetime.datetime.now(datetime.timezone.utc)
                wl = db.query(WatchlistModel).filter(
                    WatchlistModel.org_id == org_id,
                    (WatchlistModel.name == table_name) | (WatchlistModel.category == table_name) | (WatchlistModel.id == table_name),
                ).first()
                if not wl:
                    return {}
                entries = db.query(WatchlistEntryModel).filter(WatchlistEntryModel.watchlist_id == wl.id).all()
                tbl: Dict[str, Dict[str, Any]] = {}
                for e in entries:
                    exp = e.expires_at
                    if exp:
                        if exp.tzinfo is None:
                            exp = exp.replace(tzinfo=datetime.timezone.utc)
                        if exp <= now:
                            continue
                    tbl[(e.value or "").strip().lower()] = {
                        "watchlist_matched": True,
                        "watchlist_name": wl.name,
                        "watchlist_category": wl.category,
                        "watchlist_severity": e.severity,
                        "watchlist_label": e.label or "",
                    }
                return tbl
            finally:
                db.close()
        except Exception:
            return {}

    def execute(
        self,
        query: str,
        org_id: str = "ORG-CYBERSHARK",
        time_range: str = "Last 24 Hours",
        start_time_epoch: Optional[float] = None,
        end_time_epoch: Optional[float] = None,
        max_scan: int = 10000,
        index: Optional[str] = None,
        query_id: Optional[str] = None,
        cursor: Optional[str] = None,
        page_size: Optional[int] = None,
        timeout_seconds: float = QUERY_TIMEOUT_SECONDS,
    ) -> Dict[str, Any]:
        import base64
        t0 = time.perf_counter()
        capped_scan = min(MAX_RESULT_LIMIT, max(1, int(max_scan)))
        ast = self.parse(query)
        if not ast["valid"]:
            return {
                "success": False,
                "error": ast["error"],
                "grammarVersion": GRAMMAR_VERSION,
                "results": [],
                "total": 0,
                "total_hits": 0,
                "took_ms": 0.0,
                "histogram": [],
                "timeline": [],
                "facets": {},
                "field_facets": {},
                "compiled_dsl": None,
                "indexer_connected": False,
                "indexer_error": None,
                "explain": None,
            }

        def _check_limits():
            if query_id and query_id in ACTIVE_CANCELLED_QUERIES:
                raise InterruptedError(f"Query '{query_id}' cancelled by operator")
            if (time.perf_counter() - t0) > float(timeout_seconds or QUERY_TIMEOUT_SECONDS):
                raise TimeoutError(f"CSQL execution exceeded timeout of {timeout_seconds}s")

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

        first_stage = ast["stages"][0]
        if first_stage.get("earliestSeconds"):
            start_time_epoch = end_time_epoch - first_stage["earliestSeconds"]

        start_iso = (
            datetime.datetime.fromtimestamp(start_time_epoch, tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")
            if start_time_epoch > 0
            else None
        )
        end_iso = datetime.datetime.fromtimestamp(end_time_epoch, tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        has_live_indexer = bool(settings.WAZUH_INDEXER_URL.strip())
        target_index = index or (UNIFIED_SEARCH_INDEX_PATTERN if has_live_indexer else LOGS_INDEX_PATTERN)
        compiled_dsl = compile_to_opensearch_dsl(
            first_stage.get("expr", {"node": "MATCH_ALL"}),
            org_id=org_id,
            start_iso=start_iso,
            end_iso=end_iso,
            size=min(max_scan, 5000),
            allow_untagged_default_org=has_live_indexer,
        )

        indexer_connected = False
        indexer_error: Optional[str] = None
        if settings.OPENSEARCH_ENABLED or has_live_indexer:
            try:
                os_res = opensearch_service.execute_raw_dsl(
                    compiled_dsl,
                    index=target_index,
                    org_id=org_id,
                )
                rows = os_res["events"]
                indexer_connected = True
            except Exception as exc:
                rows = []
                indexer_connected = False
                indexer_error = f"CyberShark Indexer unreachable: {exc}"
        else:
            indexer_connected = False
            indexer_error = "CyberShark Indexer disabled; queried local EventStore"
            rows, _ = event_store.query_events(
                org_id=org_id,
                start_epoch=start_time_epoch,
                end_epoch=end_time_epoch,
                limit=max_scan,
            )
        records_examined = len(rows)

        try:
            _check_limits()
            # Compute base filter hits (for accurate total count, facets & histogram before aggregations)
            if first_stage["command"] == "search":
                expr = first_stage.get("expr")
                if isinstance(expr, dict) and expr.get("node") == "MATCH_ALL":
                    filtered_base = rows
                else:
                    filtered_base = []
                    for idx_r, r in enumerate(rows):
                        if idx_r % 250 == 0:
                            _check_limits()
                        if eval_bool_ast(expr, r):
                            filtered_base.append(r)
                remaining_stages = ast["stages"][1:]
            else:
                filtered_base = rows
                remaining_stages = ast["stages"]
        except (InterruptedError, TimeoutError) as limit_exc:
            if query_id:
                ACTIVE_CANCELLED_QUERIES.discard(query_id)
            return {
                "success": False,
                "cancelled": isinstance(limit_exc, InterruptedError),
                "timedOut": isinstance(limit_exc, TimeoutError),
                "error": str(limit_exc),
                "grammarVersion": GRAMMAR_VERSION,
                "results": [],
                "total": 0,
                "total_hits": 0,
                "took_ms": round((time.perf_counter() - t0) * 1000, 2),
                "histogram": [],
                "timeline": [],
                "facets": {},
                "field_facets": {},
                "compiled_dsl": compiled_dsl,
                "indexer_connected": indexer_connected,
                "indexer_error": indexer_error,
                "explain": None,
            }

        base_total = len(filtered_base)
        first_eid = filtered_base[0].get("id") if filtered_base else None
        last_eid = filtered_base[-1].get("id") if filtered_base else None
        expr_cache_key = json.dumps(first_stage.get("expr"), sort_keys=True) if first_stage.get("command") == "search" else first_stage.get("command")
        cache_key = (
            id(event_store),
            org_id,
            expr_cache_key,
            base_total,
            first_eid,
            last_eid,
            getattr(event_store, "mutation_seq", 0),
        ) if not indexer_connected else None

        cached_agg = None
        if cache_key is not None:
            with self._agg_cache_lock:
                cached_agg = self._agg_cache.get(cache_key)

        if cached_agg is not None:
            facets, histogram = cached_agg
        else:
            facets = _compute_facets(filtered_base)
            histogram = _compute_histogram(filtered_base)
            if cache_key is not None:
                with self._agg_cache_lock:
                    if len(self._agg_cache) >= 128:
                        self._agg_cache.clear()
                    self._agg_cache[cache_key] = (facets, histogram)

        working = list(filtered_base)
        transformed_shape = False

        for stage in remaining_stages:
            cmd = stage["command"]
            if cmd in ("search", "where"):
                working = [r for r in working if eval_bool_ast(stage["expr"], r)]
            elif cmd == "fields":
                transformed_shape = True
                excl = set(stage.get("excludeFields") or [])
                incl = stage.get("fields") or []
                if incl:
                    working = [{f: _resolve_field(r, f) for f in incl if f not in excl} for r in working]
                elif excl:
                    working = [{k: v for k, v in r.items() if k not in excl} for r in working]
            elif cmd == "dedup":
                seen = set()
                deduped = []
                for r in working:
                    key = tuple(str(_resolve_field(r, f)) for f in stage["fields"])
                    if key not in seen:
                        seen.add(key)
                        deduped.append(r)
                working = deduped
            elif cmd == "rename":
                for r in working:
                    if stage["old"] in r:
                        r[stage["new"]] = r.pop(stage["old"])
            elif cmd == "eval":
                target = stage["target"]
                expr_str = stage["expr"]
                for r in working:
                    r[target] = _eval_expression(expr_str, r)
            elif cmd == "lookup":
                tbl = self._resolve_watchlist_lookup(org_id, stage["table"])
                for r in working:
                    kval = str(_resolve_field(r, stage["field"]) or "").lower()
                    if kval in tbl:
                        r.update(tbl[kval])
                    else:
                        r.setdefault("watchlist_matched", False)
            elif cmd == "stats":
                transformed_shape = True
                working = self._exec_stats(working, stage["aggregations"], stage["by"])
            elif cmd == "top":
                transformed_shape = True
                working = self._exec_top_rare(working, stage["field"], stage["limit"], rare=False)
            elif cmd == "rare":
                transformed_shape = True
                working = self._exec_top_rare(working, stage["field"], stage["limit"], rare=True)
            elif cmd == "timechart":
                transformed_shape = True
                span_sec = _parse_span_seconds(stage["span"])
                working = self._exec_timechart(working, stage["by"], span_sec)
                histogram = working
            elif cmd == "sort":
                for spec in reversed(stage["specs"]):
                    def _sort_key(r: Dict[str, Any], fld=spec["field"]):
                        val = _resolve_field(r, fld)
                        if val is None:
                            return (1, 0.0, "")
                        try:
                            return (0, float(val), "")
                        except (TypeError, ValueError):
                            return (0, 0.0, str(val))
                    working = sorted(working, key=_sort_key, reverse=spec["descending"])
            elif cmd == "head":
                working = working[: stage["limit"]]
            elif cmd == "tail":
                working = working[-stage["limit"] :]

        if not transformed_shape:
            working = [_normalize_csql_event(r) for r in working]

        total_working = len(working)
        offset = 0
        if cursor:
            try:
                decoded = json.loads(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8"))
                offset = max(0, int(decoded.get("offset", 0)))
            except Exception:
                offset = 0

        next_cursor = None
        has_more = False
        if page_size is not None and int(page_size) > 0:
            ps = min(MAX_RESULT_LIMIT, int(page_size))
            paged = working[offset : offset + ps]
            has_more = (offset + ps) < total_working
            if has_more:
                next_cursor = base64.urlsafe_b64encode(
                    json.dumps({"offset": offset + ps}).encode("utf-8")
                ).decode("ascii")
            working = paged

        if query_id:
            ACTIVE_CANCELLED_QUERIES.discard(query_id)

        exec_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "success": True,
            "grammarVersion": GRAMMAR_VERSION,
            "query": query,
            "canonicalCsql": ast.get("canonicalCsql", query),
            "count": len(working),
            "total": base_total,
            "total_hits": base_total,
            "totalRows": total_working,
            "cursor": cursor,
            "nextCursor": next_cursor,
            "hasMore": has_more,
            "pageSize": page_size,
            "took_ms": exec_ms,
            "results": working,
            "histogram": histogram,
            "timeline": histogram,
            "facets": facets,
            "field_facets": facets,
            "compiled_dsl": compiled_dsl,
            "indexer_connected": indexer_connected,
            "indexer_error": indexer_error,
            "index_pattern": target_index,
            "ast": ast,
            "explain": {
                "grammarVersion": GRAMMAR_VERSION,
                "originalQuery": query,
                "canonicalCsql": ast.get("canonicalCsql", query),
                "generatedQueryPlan": ast,
                "compiledDsl": compiled_dsl,
                "indexPattern": target_index,
                "indexerConnected": indexer_connected,
                "indexerError": indexer_error,
                "dataSourcesSearched": ["cybershark-logs-*", "cybershark-uploads-*", "CyberShark Engine Alerts", "CyberShark Engine Archives"],
                "stagesCount": len(ast["stages"]),
                "recordsExamined": records_examined,
                "totalMatchedEvents": base_total,
                "resultsReturned": len(working),
                "executionTimeMs": exec_ms,
                "limitsEnforced": {
                    "maxResultLimit": capped_scan,
                    "maxNestingDepth": MAX_NESTING_DEPTH,
                    "maxAggregations": MAX_AGGREGATIONS,
                    "timeoutSeconds": timeout_seconds,
                },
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
                    res[alias] = sum(1 for r in grp if _resolve_field(r, fld) is not None) if fld else len(grp)
                elif fn == "dc":
                    res[alias] = len({_resolve_field(r, fld) for r in grp if _resolve_field(r, fld) is not None})
                elif fn == "values":
                    vals = sorted({str(_resolve_field(r, fld)) for r in grp if _resolve_field(r, fld) is not None})
                    res[alias] = vals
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

    def _exec_top_rare(self, rows: List[Dict[str, Any]], field: str, limit: int, rare: bool = False) -> List[Dict[str, Any]]:
        counts: Counter = Counter()
        for r in rows:
            val = _resolve_field(r, field)
            if val is not None and val != "":
                counts[str(val)] += 1
        total = max(1, sum(counts.values()))
        ordered = sorted(counts.items(), key=lambda kv: kv[1], reverse=not rare)[:limit]
        return [
            {field: val, "count": cnt, "percent": round((cnt / total) * 100.0, 2)}
            for val, cnt in ordered
        ]

    def _exec_timechart(self, rows: List[Dict[str, Any]], by_field: Optional[str], span_seconds: int = 3600) -> List[Dict[str, Any]]:
        buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for r in rows:
            ts = r.get("@timestamp") or r.get("timestamp")
            try:
                dt = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=datetime.timezone.utc)
                ep = dt.timestamp()
            except Exception:
                ep = datetime.datetime.now(datetime.timezone.utc).timestamp()
            tb_ep = math.floor(ep / span_seconds) * span_seconds
            tb = datetime.datetime.fromtimestamp(tb_ep, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
            key = str(_resolve_field(r, by_field) or "all") if by_field else "count"
            buckets[tb][key] += 1
        return [{"timeBucket": tb, "timestamp": tb, **dict(counts)} for tb, counts in sorted(buckets.items())]


csql_engine = CSQLEngine()

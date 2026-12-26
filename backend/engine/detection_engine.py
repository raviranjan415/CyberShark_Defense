"""
CyberShark Defense — Central Real-Time & Scheduled Detection Engine
Executes exclusively in the backend (endpoint agents only send raw OS levels):
1. Single-event pattern/CSQL rules
2. Sliding-window Threshold/frequency rules (>= N events per entity within window)
3. Multi-step Sequence rules (>= N failed logins followed by success for same user/src_ip)
4. Watchlist / IOC rules (active tenant Watchlists & threat indicators)
Automatically computes final alert severity, creates MITRE ATT&CK mappings, pushes notifications,
and groups correlated alerts sharing host/user/src_ip into a single Incident.
"""

from collections import defaultdict
from contextvars import ContextVar
import hashlib
strict_evaluation=ContextVar("strict_evaluation",default=None)
import datetime
import ipaddress
from sqlalchemy import event as sa_event
import json
import logging
import re
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from backend.config import settings
from backend.database.models import (
    AlertModel,
    AssetModel,
    DetectionRuleModel,
    IncidentModel,
    MITREMappingModel,
    NotificationModel,
    ThreatIntelligenceModel as ThreatIndicatorModel,
    UserModel,
)
from backend.database.session import SessionLocal
from backend.api.routers.threats import THREAT_INDICATORS
from backend.engine.csql_engine import csql_engine, eval_bool_ast


logger = logging.getLogger("cybershark.detection")

_RULES_VERSION = [0]          # bumped by ORM events whenever a rule / indicator row changes
_RULE_CACHE_MAX_AGE_S = 30.0  # safety net for bulk SQL that bypasses ORM events
PRUNE_INTERVAL_S = 5.0        # global sliding-window sweep interval (was: every single event)

# ---- Tunable detection constants (documented in docs/detection-engine.md) ----
BF_THRESHOLD = 5            # failed auths per entity within 600s before a brute-force alert
SEQ_MIN_FAILS = 5           # failures that must precede a success for the compromise-sequence alert
SEQ_CRITICAL_FAILS = 10     # failures at/above which a following success is CRITICAL even from LAN
PORTSCAN_DISTINCT_PORTS = 15  # distinct dst ports on ONE destination within 60s (vertical scan)
PORTSCAN_DISTINCT_HOSTS = 30  # distinct destination hosts within 60s (horizontal sweep)
DEDUP_RETENTION_SECONDS = 86400

_PRIVATE_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128")
)


def is_internal_ip(ip: str) -> bool:
    """True only for RFC1918 / loopback / link-local / ULA. Documentation ranges are NOT internal."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in _PRIVATE_NETS)


# Event-ID matches require an EventID context so ports/PIDs/byte counts (e.g. sport=46250) never count as logons.
_EVID_4625_RE = re.compile(r"event\s*_?\s*id\W{0,3}4625\b")
_EVID_4624_RE = re.compile(r"event\s*_?\s*id\W{0,3}4624\b")
_AUTH_FAIL_TEXT = ("failed password", "authentication failure", "invalid user ", "logon failure", "an account failed to log on")
_AUTH_FAIL_TYPE_RE = re.compile(
    r"(login|logon|authentication|sign-?in)\w*[\s_-]+(failed|failure|denied)"
    r"|(failed|failure|denied)[\s_-]+(login|logon|authentication|sign-?in)"
    r"|\bssh\b.*\bfail"
)
_AUTH_OK_TYPE_RE = re.compile(
    r"(login|logon|authentication|sign-?in)\w*[\s_-]+(success|succeeded|successful)"
    r"|(success|successful)[\s_-]+(login|logon|authentication|sign-?in)"
)

# PowerShell accepts ANY prefix of -EncodedCommand (-e, -ec, -enc ...). "-Encoding" is NOT such a prefix.
_PS_ENC_PREFIXES = "|".join("encodedcommand"[:i] for i in range(14, 0, -1))
_PS_ENC_RE = re.compile(rf"(?<![\w-])-(?:{_PS_ENC_PREFIXES})(?=[\s:])\s*[\"']?[a-z0-9+/=]{{8,}}")
_IEX_RE = re.compile(r"(?<![\w-])iex[\s(]")
_MIMI_MODULE_RE = re.compile(r"\b(?:sekurlsa|lsadump|kerberos|privilege|crypto|vault)::[a-z_]+")
_SHELL_CHILDREN = {
    "powershell.exe": "T1059.001", "pwsh.exe": "T1059.001", "cmd.exe": "T1059.003",
    "wscript.exe": "T1059.005", "cscript.exe": "T1059.005", "mshta.exe": "T1218.005",
    "rundll32.exe": "T1218.011", "regsvr32.exe": "T1218.010", "certutil.exe": "T1105", "bitsadmin.exe": "T1197",
}

# Processes that legitimately open LSASS / create remote threads. Path is verified whenever the log carries one.
_TRUSTED_SYSTEM_ACCESSORS = {"msmpeng.exe", "mssense.exe", "nissrv.exe", "csrss.exe", "wininit.exe", "lsm.exe", "services.exe", "smss.exe"}
_TRUSTED_ACCESSOR_DIRS = (
    "c:\\windows\\system32\\", "c:\\programdata\\microsoft\\windows defender\\",
    "c:\\program files\\windows defender\\", "c:\\program files\\windows defender advanced threat protection\\",
)
_SENSITIVE_INJECTION_TARGETS = ("lsass.exe", "winlogon.exe", "csrss.exe", "services.exe", "explorer.exe")


def _is_trusted_system_accessor(image: str) -> bool:
    img = (image or "").lower().replace("/", "\\")
    if not img:
        return False
    base = img.rsplit("\\", 1)[-1]
    if base not in _TRUSTED_SYSTEM_ACCESSORS:
        return False
    if "\\" not in img:
        return True  # log carries a bare image name only; cannot verify path
    return img.startswith(_TRUSTED_ACCESSOR_DIRS)


def _lsass_access_is_suspicious(granted: str) -> bool:
    """Credential-dumping access masks (PROCESS_VM_READ 0x10 / full 0x1fffff). Unknown mask => suspicious."""
    g = (granted or "").strip().lower()
    if not g:
        return True
    try:
        return bool(int(g, 16) & 0x10)
    except ValueError:
        return True

def _bump_rules_version(*_args, **_kwargs) -> None:
    _RULES_VERSION[0] += 1


for _model in (DetectionRuleModel, ThreatIndicatorModel):
    for _evt in ("after_insert", "after_update", "after_delete"):
        sa_event.listen(_model, _evt, _bump_rules_version)

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
RANK_TO_SEV = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}


# Only consume explicit AI gateway decisions. Quoting prompts in routine logs is not a detection.
AI_GATEWAY_SIGNALS = {
    "prompt_injection_blocked": ("AI-001", "AI gateway blocked a suspected prompt injection", "medium"),
    "sensitive_output_blocked": ("AI-002", "AI output blocked by data loss prevention", "high"),
    "unauthorized_tool_call": ("AI-003", "Unauthorized AI tool request", "high"),
    "ai_data_exposure_confirmed": ("AI-004", "AI gateway reported data exposure", "critical"),
}


class DetectionEngine:
    def __init__(self):
        self.lock = threading.RLock()
        self._auth_failures_by_ip: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
        self._auth_failures_by_user: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
        self._port_scans: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
        self._custom_thresholds: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self._dedup_cache: Dict[str, float] = {}
        self._org_cache: Dict[str, Any] = {}
        self.dedup_window_seconds = 180
        self.incident_grouping_window_seconds = 1800  # 30 minutes
        self._suppression_filters: List[Dict[str, str]] = []
        self._eval_durations_ms: List[float] = []
        self.last_eval_duration_ms: float = 0.0

    _last_prune = 0.0

    def reset_state(self) -> None:
        """Clear all sliding-window and dedup state (tests, tenant reset, config reload)."""
        with self.lock:
            self._auth_failures_by_ip.clear()
            self._auth_failures_by_user.clear()
            self._port_scans.clear()
            self._custom_thresholds.clear()
            self._dedup_cache.clear()
            self._org_cache.clear()
            self._last_prune = 0.0
            self._suppression_filters.clear()
            self._eval_durations_ms.clear()
            self.last_eval_duration_ms = 0.0

    def get_latency_metrics(self) -> Dict[str, float]:
        with self.lock:
            avg_ms = (
                round(sum(self._eval_durations_ms) / len(self._eval_durations_ms), 2)
                if self._eval_durations_ms
                else 0.0
            )
            return {
                "lastExecutionMs": self.last_eval_duration_ms,
                "avgExecutionMs": avg_ms,
                "samples": len(self._eval_durations_ms),
            }

    def add_suppression_filter(self, rule_id: str, field: str, contains_value: str, org_id: str = "ORG-CYBERSHARK"):
        with self.lock:
            self._suppression_filters.append({
                "rule_id": rule_id,
                "field": field,
                "value": contains_value.lower(),
                "org_id": org_id,
            })

    def _is_suppressed(self, rule_id: str, event: Dict[str, Any], org_id: str, allowlist: Optional[List[Dict[str, Any]]] = None) -> bool:
        for sf in self._suppression_filters:
            if sf["rule_id"] == rule_id and sf["org_id"] == org_id:
                ev_val = str(event.get(sf["field"]) or event.get("rawLog") or event.get("raw_event") or "").lower()
                if sf["value"] in ev_val:
                    return True
        if allowlist:
            for item in allowlist:
                if isinstance(item, dict):
                    fld = str(item.get("field") or "").strip()
                    val = str(item.get("value") or "").lower()
                    if fld and val and val in str(event.get(fld) or "").lower():
                        return True
                elif isinstance(item, str) and item.lower() in json.dumps(event).lower():
                    return True
        return False

    @staticmethod
    def compute_central_severity(
        base_severity: str,
        *,
        asset_criticality: str = "unknown",
        watchlist_hits: Optional[List[str]] = None,
        win_event_id: int = 0,
    ) -> str:
        """Compute final business alert severity exclusively on the backend."""
        rank = SEV_RANK.get((base_severity or "medium").lower(), 2)
        if rank == 0:
            rank = 1  # Alerts are at least 'low'
        if watchlist_hits:
            rank = max(rank, 3)  # high+
        if (asset_criticality or "").lower() == "critical" and rank >= 2:
            rank = min(4, rank + 1)
        if win_event_id in (1102, 104, 10, 8, 25):
            rank = max(rank, 4)
        return RANK_TO_SEV[rank]

    def process_event(self, event: Dict[str, Any]):
        """Evaluate deterministic real-time rules against a single normalized event."""
        if not event or not isinstance(event, dict):
            return
        t0 = time.perf_counter()
        with self.lock:
            now_epoch = datetime.datetime.now(datetime.timezone.utc).timestamp()
            org_id = event.get("orgId") or event.get("org_id") or "ORG-CYBERSHARK"
            event_type = str(event.get("eventType") or event.get("event_type") or "").lower()
            action = str(event.get("action") or "").lower()
            outcome = str(event.get("outcome") or "").lower()
            category = str(event.get("category") or "").lower()
            source_ip = str(event.get("src_ip") or event.get("sourceIp") or event.get("source_ip") or "unknown")
            dest_ip = str(event.get("dst_ip") or event.get("destinationIp") or event.get("destination_ip") or "").lower()
            user = str(event.get("user") or "unknown")
            host = str(event.get("host") or event.get("hostname") or "unknown")
            event_id = str(event.get("event_id") or event.get("id") or "UNKNOWN")
            raw_log = str(event.get("raw_event") or event.get("rawLog") or event.get("message") or "").lower()
            asset_crit = str(event.get("asset_criticality") or "unknown")
            watchlist_hits = event.get("watchlist_hits") or []
            win_event_id = int(event.get("eventId")) if str(event.get("eventId", "")).isdigit() else 0

            if category in {"ai_security", "llm_security"} and event_type in AI_GATEWAY_SIGNALS:
                rule, title, level = AI_GATEWAY_SIGNALS[event_type]
                if not self._is_suppressed(rule, event, org_id):
                    self._trigger_alert(rule_id=rule, title=title, severity=level, category="AI Security",
                        source=str(event.get("source") or "AI Gateway")[:64], host=host,
                        evidence_ids=[event_id], description="Validate the gateway decision and downstream tool audit records.",
                        mitre_tactic="", mitre_technique="", technique_id="",
                        entity_key=f"{host}:{user}:{source_ip}", org_id=org_id, user=user, src_ip=source_ip,
                        cooldown_seconds=0)

            if now_epoch - self._last_prune >= PRUNE_INTERVAL_S:
                self._prune_state(now_epoch)
                self._last_prune = now_epoch
            # Exact window semantics for the keys this event touches (cheap: lists are tiny).
            for _store, _key, _win in (
                (self._auth_failures_by_ip, (org_id, source_ip), 600),
                (self._auth_failures_by_user, (org_id, user.lower()), 600),
                (self._port_scans, (org_id, source_ip), 60),
            ):
                _lst = _store.get(_key)
                if _lst and _lst[0]["time"] <= now_epoch - _win:
                    _store[_key] = [f for f in _lst if f["time"] > now_epoch - _win]

            # ------------------------------------------------------------------
            # 1. AUTHENTICATION: BRUTE FORCE / SPRAY / COMPROMISE SEQUENCE
            # ------------------------------------------------------------------
            is_auth_fail = (
                win_event_id == 4625
                or bool(_EVID_4625_RE.search(raw_log))
                or any(p in raw_log for p in _AUTH_FAIL_TEXT)
                or bool(_AUTH_FAIL_TYPE_RE.search(event_type))
                or (category == "authentication" and outcome == "failure")
            )
            is_auth_success = (not is_auth_fail) and (
                win_event_id == 4624
                or bool(_EVID_4624_RE.search(raw_log))
                or "accepted password" in raw_log
                or "accepted publickey" in raw_log
                or "ssh session authenticated" in event_type
                or bool(_AUTH_OK_TYPE_RE.search(event_type))
                or (category == "authentication" and outcome == "success")
            )

            if is_auth_fail:
                entry = {"time": now_epoch, "event_id": event_id, "user": user, "host": host, "src_ip": source_ip}
                ip_key = (org_id, source_ip)
                usr_key = (org_id, user.lower())
                if source_ip not in ("unknown", "", "None"):
                    if not strict_evaluation.get() or not any(x["event_id"]==event_id for x in self._auth_failures_by_ip[ip_key]):
                        self._auth_failures_by_ip[ip_key].append(entry)
                if user not in ("unknown", "", "None", "SYSTEM"):
                    if not strict_evaluation.get() or not any(x["event_id"]==event_id for x in self._auth_failures_by_user[usr_key]):
                        self._auth_failures_by_user[usr_key].append(entry)

                recent_ip = self._auth_failures_by_ip.get(ip_key, [])
                recent_usr = self._auth_failures_by_user.get(usr_key, [])
                dominant_recent = recent_usr if len(recent_usr) >= len(recent_ip) else recent_ip
                if len(dominant_recent) >= BF_THRESHOLD and not self._is_suppressed("DET-AUTH-001", event, org_id):
                    users_from_ip = {str(f["user"]).lower() for f in recent_ip if f["user"] not in ("unknown", "", "None")}
                    is_spray = len(recent_ip) >= BF_THRESHOLD and len(users_from_ip) >= 3
                    # A single user failing repeatedly from ONE internal address is overwhelmingly a lock-out / typo.
                    likely_lockout = (
                        is_internal_ip(source_ip) and len(users_from_ip) <= 1 and len(dominant_recent) < SEQ_CRITICAL_FAILS
                    )
                    base_sev = "medium" if likely_lockout else "high"
                    ent_key = f"{org_id}:{user.lower() if len(recent_usr) >= BF_THRESHOLD else source_ip}"
                    label = source_ip if source_ip != "unknown" else user
                    self._trigger_alert(
                        rule_id="DET-AUTH-001",
                        title=(
                            f"Password Spraying / Brute Force Threshold Reached ({label})"
                            if is_spray else f"Brute Force Authentication Threshold Reached ({label})"
                        ),
                        severity=self.compute_central_severity(base_sev, asset_criticality=asset_crit, watchlist_hits=watchlist_hits),
                        category="Credential Access",
                        source=event.get("source", "Windows"),
                        host=host,
                        user=user,
                        src_ip=source_ip,
                        evidence_ids=[f["event_id"] for f in dominant_recent[-50:]],
                        description=(
                            f"Observed {len(dominant_recent)} failed authentications"
                            f"{f' across {len(users_from_ip)} accounts' if is_spray else f' targeting user {user!r}'}"
                            f" from IP {source_ip} within 600 seconds."
                            f"{' Pattern is consistent with a user lock-out; severity reduced.' if likely_lockout else ''}"
                        ),
                        mitre_tactic="Credential Access",
                        mitre_technique="Brute Force: Password Spraying" if is_spray else "Brute Force: Password Guessing",
                        technique_id="T1110.003" if is_spray else "T1110.001",
                        entity_key=ent_key,
                        org_id=org_id,
                    )

            if is_auth_success:
                ip_key = (org_id, source_ip)
                usr_key = (org_id, user.lower())
                recent_usr = self._auth_failures_by_user.get(usr_key, [])
                recent_ip = self._auth_failures_by_ip.get(ip_key, [])
                seq_failures = recent_usr if len(recent_usr) >= len(recent_ip) else recent_ip
                if len(seq_failures) >= SEQ_MIN_FAILS and not self._is_suppressed("DET-AUTH-002", event, org_id):
                    evidence = [f["event_id"] for f in seq_failures] + [event_id]
                    seq_base = "critical" if (len(seq_failures) >= SEQ_CRITICAL_FAILS or not is_internal_ip(source_ip)) else "high"
                    self._trigger_alert(
                        rule_id="DET-AUTH-002",
                        title=f"Sequence Match: Successful Logon After {len(seq_failures)} Failed Attempts ({user})",
                        severity=self.compute_central_severity(seq_base, asset_criticality=asset_crit, watchlist_hits=watchlist_hits),
                        category="Initial Access",
                        source=event.get("source", "Identity/IAM"),
                        host=host,
                        user=user,
                        src_ip=source_ip,
                        evidence_ids=evidence,
                        description=f"Multi-step authentication compromise sequence: {len(seq_failures)} failed attempts followed by success for user '{user}' (src_ip={source_ip}).",
                        mitre_tactic="Initial Access",
                        mitre_technique="Valid Accounts",
                        technique_id="T1078",
                        entity_key=f"{org_id}:{user.lower() if user != 'unknown' else source_ip}",
                        org_id=org_id,
                        confidence_score=94.0,
                    )
                    self._auth_failures_by_user.pop(usr_key, None)
                    self._auth_failures_by_ip.pop(ip_key, None)

            # ------------------------------------------------------------------
            # 2. SINGLE-EVENT PROCESS, TAMPERING, PERSISTENCE & DEFENDER RULES
            # ------------------------------------------------------------------
            untrusted_parents = ["winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "mshta.exe", "wscript.exe"]
            parent_proc = str(
                event.get("parentProcess") or event.get("parent_process") or event.get("parentImage") or ""
            ).lower()
            cmd_line = str(event.get("process_cmd") or event.get("commandLine") or event.get("scriptBlockText") or "").lower()
            proc_image = str(event.get("process_name") or event.get("image") or event.get("processName") or "").lower()
            target_image = str(event.get("targetImage") or "").lower()
            source_image = str(event.get("sourceImage") or event.get("source_image") or "").lower()
            granted_access = str(event.get("grantedAccess") or event.get("granted_access") or "")
            combined_proc_text = f"{raw_log} {event_type} {cmd_line} {proc_image}"
            is_ps_ctx = "powershell" in combined_proc_text or "pwsh" in combined_proc_text

            matched_patterns: List[str] = []
            for pat in ("downloadstring", "invoke-expression", "certutil -urlcache", "vssadmin delete shadows",
                        "whoami /priv", "mimikatz", "frombase64string", "encodedcommand"):
                if pat in combined_proc_text:
                    matched_patterns.append(pat)
            if is_ps_ctx and _PS_ENC_RE.search(combined_proc_text) and "encodedcommand" not in matched_patterns:
                matched_patterns.append("-enc")
            if is_ps_ctx and _IEX_RE.search(combined_proc_text):
                matched_patterns.append("iex")
            if _MIMI_MODULE_RE.search(combined_proc_text) and "mimikatz" not in matched_patterns:
                matched_patterns.append("mimikatz")

            child_name = (proc_image.replace("/", "\\").rsplit("\\", 1)[-1]
                          or (cmd_line.split(" ")[0].replace("/", "\\").rsplit("\\", 1)[-1] if cmd_line else ""))
            office_spawn_tech = _SHELL_CHILDREN.get(child_name) if any(up in parent_proc for up in untrusted_parents) else None

            proc_risk = 0
            if is_ps_ctx:
                proc_risk += 15
            proc_risk += 45 * len(matched_patterns)
            if any(p in matched_patterns for p in ("mimikatz", "vssadmin delete shadows")):
                proc_risk += 35
            elif any(p in matched_patterns for p in ("downloadstring", "invoke-expression", "encodedcommand", "-enc", "frombase64string", "iex")):
                proc_risk += 20
            if "bypass" in combined_proc_text and matched_patterns:
                proc_risk += 20
            if any(up in parent_proc for up in untrusted_parents):
                proc_risk += 30
            if office_spawn_tech:
                proc_risk += 40  # Office/script-host spawning a shell or LOLBin is high-fidelity on its own

            if proc_risk >= 55 and not self._is_suppressed("DET-PROC-001", event, org_id):
                top_pat = matched_patterns[0] if matched_patterns else "suspicious_ancestry"
                base_sev = "critical" if (proc_risk >= 80 and matched_patterns) else "high"
                self._trigger_alert(
                    rule_id="DET-PROC-001",
                    title=f"Suspicious Process Execution ({top_pat})",
                    severity=self.compute_central_severity(base_sev, asset_criticality=asset_crit, watchlist_hits=watchlist_hits),
                    category="Execution",
                    source=event.get("source", "EDR"),
                    host=host,
                    user=user,
                    src_ip=source_ip,
                    evidence_ids=[event_id],
                    description=f"Host {host} executed suspicious command (score={proc_risk}, patterns={matched_patterns}, parent={parent_proc or 'n/a'}, user={user}).",
                    mitre_tactic="Execution",
                    mitre_technique="Command and Scripting Interpreter",
                    technique_id=(office_spawn_tech if (office_spawn_tech and not is_ps_ctx) else "T1059.001"),
                    entity_key=f"{host}:{top_pat}",
                    org_id=org_id,
                    confidence_score=min(98.0, float(proc_risk)),
                )

            src_low = str(event.get("source") or "").lower()
            if (win_event_id in (1102, 104) and ("security" in src_low or "system" in src_low or "windows" in src_low)
                    and not self._is_suppressed("DET-TAMPER-001", event, org_id)):
                self._trigger_alert(
                    rule_id="DET-TAMPER-001",
                    title=f"Windows Audit / Event Log Cleared (EventID {win_event_id}) on {host}",
                    severity="critical",
                    category="Audit",
                    source=event.get("source", "Windows/Security"),
                    host=host,
                    user=user,
                    src_ip=source_ip,
                    evidence_ids=[event_id],
                    description=f"Security or System event log was cleared on host {host} by {user}.",
                    mitre_tactic="Defense Evasion",
                    mitre_technique="Indicator Removal: Clear Windows Event Logs",
                    technique_id="T1070.001",
                    entity_key=f"{host}:{win_event_id}",
                    org_id=org_id,
                    confidence_score=96.0,
                )

            xdr_ok = False
            xdr_sev = "critical"
            if "sysmon" in src_low:
                if win_event_id == 10 and "lsass.exe" in target_image:
                    trusted = _is_trusted_system_accessor(source_image)
                    xdr_ok = (not trusted) and _lsass_access_is_suspicious(granted_access)
                elif win_event_id == 8:
                    # CreateRemoteThread is noisy (debuggers, AV, installers): only alert for untrusted sources.
                    xdr_ok = not _is_trusted_system_accessor(source_image)
                    xdr_sev = "high" if any(t in target_image for t in _SENSITIVE_INJECTION_TARGETS) else "medium"
                elif win_event_id == 25:
                    xdr_ok = True
            if xdr_ok and not self._is_suppressed("DET-XDR-001", event, org_id):
                self._trigger_alert(
                    rule_id="DET-XDR-001",
                    title=f"XDR Process Injection / Credential Access (Sysmon {win_event_id}) on {host}",
                    severity=xdr_sev,
                    category="Endpoint",
                    source=event.get("source", "Windows/Sysmon"),
                    host=host,
                    user=user,
                    src_ip=source_ip,
                    evidence_ids=[event_id],
                    description=f"Sysmon Event {win_event_id} observed on {host} targeting '{target_image or proc_image}' (source={source_image or 'n/a'}, access={granted_access or 'n/a'}, user={user}).",
                    mitre_tactic="Credential Access" if win_event_id == 10 else "Privilege Escalation",
                    mitre_technique="OS Credential Dumping: LSASS Memory" if win_event_id == 10 else "Process Injection",
                    technique_id="T1003.001" if win_event_id == 10 else "T1055",
                    entity_key=f"{host}:SYSMON-{win_event_id}:{source_image}",
                    org_id=org_id,
                    confidence_score=94.0 if xdr_sev == "critical" else 75.0,
                )

            if win_event_id in (4698, 7045, 4697, 4720, 4728, 4732, 4756):
                # OS-created scheduled tasks (SYSTEM / machine accounts) are routine, not persistence.
                actor_is_system = user.upper() in ("SYSTEM", "NT AUTHORITY\\SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE") or user.endswith("$")
                if win_event_id == 4698 and actor_is_system:
                    pass
                elif not self._is_suppressed("DET-PERSIST-001", event, org_id):
                    privileged_group = any(g in raw_log for g in ("administrators", "domain admins", "enterprise admins", "schema admins"))
                    persist_map = {
                        4698: ("T1053.005", "Scheduled Task/Job: Scheduled Task", "medium"),
                        7045: ("T1543.003", "Create or Modify System Process: Windows Service", "high"),
                        4697: ("T1543.003", "Create or Modify System Process: Windows Service", "high"),
                        4720: ("T1136.001", "Create Account: Local Account", "medium"),
                        4728: ("T1098", "Account Manipulation", "high" if privileged_group else "medium"),
                        4732: ("T1098", "Account Manipulation", "high" if privileged_group else "medium"),
                        4756: ("T1098", "Account Manipulation", "high" if privileged_group else "medium"),
                    }
                    p_tech, p_name, p_sev = persist_map[win_event_id]
                    self._trigger_alert(
                        rule_id="DET-PERSIST-001",
                        title=f"Windows Persistence / Privileged Change (EventID {win_event_id}) on {host}",
                        severity=self.compute_central_severity(p_sev, asset_criticality=asset_crit, watchlist_hits=watchlist_hits),
                        category="Persistence",
                        source=event.get("source", "Windows"),
                        host=host,
                        user=user,
                        src_ip=source_ip,
                        evidence_ids=[event_id],
                        description=f"Persistence or privilege change event {win_event_id} detected on {host} (user={user}).",
                        mitre_tactic="Persistence",
                        mitre_technique=p_name,
                        technique_id=p_tech,
                        entity_key=f"{host}:PERSIST-{win_event_id}:{user.lower()}",
                        org_id=org_id,
                        confidence_score=87.0,
                    )

            if "defender" in src_low and win_event_id in (1116, 1117, 1119) and not self._is_suppressed("DET-EDR-001", event, org_id):
                self._trigger_alert(
                    rule_id="DET-EDR-001",
                    title=f"Windows Defender Threat Detection (EventID {win_event_id}) on {host}",
                    severity="high",
                    category="Endpoint",
                    source=event.get("source", "Windows/Defender"),
                    host=host,
                    user=user,
                    src_ip=source_ip,
                    evidence_ids=[event_id],
                    description=f"Windows Defender logged threat event {win_event_id} on {host}.",
                    mitre_tactic="Execution",
                    mitre_technique="User Execution: Malicious File",
                    technique_id="T1204.002",
                    entity_key=f"{host}:DEF-{win_event_id}",
                    org_id=org_id,
                    confidence_score=92.0,
                )

            fim_path_raw = str(
                event.get("file_path")
                or event.get("file")
                or (event.get("syscheck") or {}).get("path")
                or ""
            ).lower()
            if fim_path_raw and (
                category == "file"
                or "fim" in src_low
                or "syscheck" in src_low
                or "syscheck" in event
            ):
                critical_prefixes = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/var/www/")
                critical_contains = (
                    "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh/sshd_config",
                    "/etc/cron", "/etc/ld.so", "\\windows\\system32", "/windows/system32",
                    "drivers\\etc\\hosts", "drivers/etc/hosts", "ntds.dit", "\\sam",
                )
                tamper_actions = (
                    "modified", "added", "deleted", "tampered", "file_modified",
                    "file_deleted", "file_added", "overwrite",
                )
                is_critical_fim_target = fim_path_raw.startswith(critical_prefixes) or any(m in fim_path_raw for m in critical_contains)
                is_tamper_action = (
                    action in tamper_actions
                    or "tamper" in event_type
                    or "modified" in event_type
                    or "deleted" in event_type
                    or "fim" in src_low
                ) and action not in ("read", "accessed", "verified", "scanned")
                if is_critical_fim_target and is_tamper_action and not self._is_suppressed("DET-FIM-001", event, org_id):
                    # Path-class ATT&CK mapping (replaces a single catch-all T1565.001/Defense-Evasion label).
                    if any(m in fim_path_raw for m in ("/etc/passwd", "/etc/shadow", "/etc/sudoers")):
                        f_tech, f_name, f_tac = "T1098", "Account Manipulation", "Persistence"
                    elif "/etc/cron" in fim_path_raw:
                        f_tech, f_name, f_tac = "T1053.003", "Scheduled Task/Job: Cron", "Persistence"
                    elif "/etc/ld.so" in fim_path_raw:
                        f_tech, f_name, f_tac = "T1574.006", "Hijack Execution Flow: Dynamic Linker Hijacking", "Persistence"
                    elif fim_path_raw.startswith("/var/www/"):
                        f_tech, f_name, f_tac = "T1505.003", "Server Software Component: Web Shell", "Persistence"
                    elif fim_path_raw.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")) or "system32" in fim_path_raw:
                        f_tech, f_name, f_tac = "T1554", "Compromise Host Software Binary", "Persistence"
                    elif "ntds.dit" in fim_path_raw:
                        f_tech, f_name, f_tac = "T1003.003", "OS Credential Dumping: NTDS", "Credential Access"
                    elif fim_path_raw.endswith("\\sam"):
                        f_tech, f_name, f_tac = "T1003.002", "OS Credential Dumping: Security Account Manager", "Credential Access"
                    else:
                        f_tech, f_name, f_tac = "T1565.001", "Data Manipulation: Stored Data Manipulation", "Impact"
                    self._trigger_alert(
                        rule_id="DET-FIM-001",
                        title=f"Unauthorized Critical File Integrity Tampering on {host} ({fim_path_raw})",
                        severity=self.compute_central_severity("high", asset_criticality=asset_crit, watchlist_hits=watchlist_hits),
                        category=f_tac,
                        source=event.get("source", "CyberShark FIM"),
                        host=host,
                        user=user,
                        src_ip=source_ip,
                        evidence_ids=[event_id],
                        description=f"File Integrity Monitoring detected {action or 'modification'} on critical path '{fim_path_raw}' (host={host}, user={user}).",
                        mitre_tactic=f_tac,
                        mitre_technique=f_name,
                        technique_id=f_tech,
                        entity_key=f"{org_id}:FIM:{host}:{fim_path_raw}",
                        org_id=org_id,
                        confidence_score=93.0,
                    )

            dest_port = event.get("dst_port") or event.get("destinationPort")
            if dest_port and source_ip != "unknown" and not self._is_suppressed("DET-NET-001", event, org_id):
                pkey = (org_id, source_ip)
                if not strict_evaluation.get() or not any(x["event_id"]==event_id for x in self._port_scans[pkey]):
                    self._port_scans[pkey].append({"time": now_epoch, "port": str(dest_port), "dst": dest_ip, "event_id": event_id})
                items = self._port_scans[pkey]
                ports_by_dst: Dict[str, set] = defaultdict(set)
                for it in items:
                    ports_by_dst[it["dst"]].add(it["port"])
                vertical = max(len(v) for v in ports_by_dst.values())
                horizontal = len({it["dst"] for it in items if it["dst"]})
                if vertical >= PORTSCAN_DISTINCT_PORTS or horizontal >= PORTSCAN_DISTINCT_HOSTS:
                    internal_src = is_internal_ip(source_ip)
                    self._trigger_alert(
                        rule_id="DET-NET-001",
                        title=f"Network Port Scan Sweep from {source_ip}",
                        # Internet-wide scanning of exposed assets is constant background noise; internal scanning is not.
                        severity="high" if internal_src else "medium",
                        category="Discovery" if internal_src else "Reconnaissance",
                        source=event.get("source", "Firewall/IDS"),
                        host=host,
                        user=user,
                        src_ip=source_ip,
                        evidence_ids=[item["event_id"] for item in items[-50:]],
                        description=f"Source IP {source_ip} probed {vertical} distinct ports on one destination / {horizontal} destination hosts within 60 seconds.",
                        mitre_tactic="Discovery" if internal_src else "Reconnaissance",
                        mitre_technique="Network Service Discovery" if internal_src else "Active Scanning",
                        technique_id="T1046" if internal_src else "T1595",
                        entity_key=f"{org_id}:{source_ip}",
                        org_id=org_id,
                    )
                    self._port_scans[pkey] = []

            # ------------------------------------------------------------------
            # 3. ACTIVE WATCHLIST IOC CORRELATION
            # ------------------------------------------------------------------
            if watchlist_hits and not self._is_suppressed("DET-WATCHLIST-001", event, org_id):
                first_hit = str(watchlist_hits[0])
                self._trigger_alert(
                    rule_id="DET-WATCHLIST-001",
                    title=f"Watchlist IOC Match: {first_hit}",
                    severity=self.compute_central_severity("high", asset_criticality=asset_crit, watchlist_hits=watchlist_hits),
                    category="Threat Intelligence",
                    source="Watchlist Engine",
                    host=host,
                    user=user,
                    src_ip=source_ip,
                    evidence_ids=[event_id],
                    description=f"Event {event_id} matched active organization watchlist indicator(s): {', '.join(watchlist_hits)}",
                    mitre_tactic="Command and Control",
                    mitre_technique="Application Layer Protocol",
                    technique_id="T1071",
                    entity_key=f"{org_id}:WL:{host}:{source_ip}:{first_hit}",
                    org_id=org_id,
                    confidence_score=95.0,
                )

            # ------------------------------------------------------------------
            # 4. THREAT INTEL + CUSTOM TENANT DETECTION RULES
            # ------------------------------------------------------------------
            ev_hash = str(event.get("hash_sha256") or event.get("hashSha256") or "").lower()
            ti_list = list(THREAT_INDICATORS)
            cached = self._org_cache.get(org_id)
            if not (cached and cached[0] == _RULES_VERSION[0] and (time.monotonic() - cached[1]) < _RULE_CACHE_MAX_AGE_S):
                db = SessionLocal()
                try:
                    db_tis = []
                    for d_ti in db.query(ThreatIndicatorModel).filter(ThreatIndicatorModel.org_id == org_id).all():
                        db_tis.append({
                            "type": d_ti.indicator_type,
                            "value": d_ti.indicator,
                            "name": d_ti.name,
                            "severity": d_ti.severity,
                            "threatActor": d_ti.threat_actor,
                            "confidence": d_ti.confidence,
                            "mitreTechniques": json.loads(d_ti.mitre_techniques or "[]") or ["T1071.001"],
                        })
                    rules = db.query(DetectionRuleModel).filter(
                        DetectionRuleModel.org_id == org_id, DetectionRuleModel.status == "ENABLED"
                    ).all()
                    db.expunge_all()  # detached but fully loaded: safe to reuse without a session
                    cached = (_RULES_VERSION[0], time.monotonic(), db_tis, rules)
                    self._org_cache[org_id] = cached
                except Exception:
                    logger.exception("custom detection rule / threat-intel load failed (org=%s)", org_id)
                    if strict_evaluation.get():
                        raise
                    cached = (_RULES_VERSION[0], time.monotonic(), [], [])
                finally:
                    db.close()
            ti_list.extend(cached[2])
            for cr in cached[3]:
                try:
                    self._evaluate_custom_rule_on_event(cr, event, now_epoch, asset_crit, watchlist_hits, org_id, host, user, source_ip, event_id)
                except Exception:
                    logger.exception("custom rule %s failed", getattr(cr, "id", "?"))
                    if strict_evaluation.get():
                        raise

            for ti in ti_list:
                val = str(ti.get("value", "")).lower()
                matched = False
                if ti.get("type") == "IP" and val and (val == source_ip.lower() or val == dest_ip):
                    matched = True
                elif ti.get("type") in ("HASH_SHA256", "HASH") and val and (val == ev_hash or val in raw_log):
                    matched = True
                if matched and not self._is_suppressed("DET-TI-001", event, org_id):
                    self._trigger_alert(
                        rule_id="DET-TI-001",
                        title=f"Threat Intelligence IOC Match: {ti.get('name', 'Known Malicious')} ({ti.get('value')})",
                        severity=ti.get("severity", "high"),
                        category="Threat Intelligence",
                        source="Threat Intel Feeds",
                        host=host,
                        user=user,
                        src_ip=source_ip,
                        evidence_ids=[event_id],
                        description=f"Matched verified threat indicator {ti.get('value')} attributed to {ti.get('threatActor', 'Unknown')}.",
                        mitre_tactic="Command and Control",
                        mitre_technique="Application Layer Protocol",
                        technique_id=(ti.get("mitreTechniques") or ["T1071.001"])[0],
                        entity_key=f"{org_id}:TI:{val}",
                        org_id=org_id,
                    )

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        with self.lock:
            self.last_eval_duration_ms = elapsed_ms
            self._eval_durations_ms.append(elapsed_ms)
            if len(self._eval_durations_ms) > 200:
                self._eval_durations_ms.pop(0)

    def _evaluate_custom_rule_on_event(
        self,
        rule: DetectionRuleModel,
        event: Dict[str, Any],
        now_epoch: float,
        asset_crit: str,
        watchlist_hits: List[str],
        org_id: str,
        host: str,
        user: str,
        source_ip: str,
        event_id: str,
    ):
        logic_str = (rule.logic or "").strip()
        if not logic_str or rule.id.startswith("DET-AUTH") or rule.id.startswith("DET-PROC"):
            return
        allowlist = json.loads(getattr(rule, "allowlist_json", "[]") or "[]")
        if self._is_suppressed(rule.id, event, org_id, allowlist=allowlist):
            return

        r_type = (rule.rule_type or "CSQL").upper()
        if r_type == "WATCHLIST":
            if not watchlist_hits:
                return
            matched = True
        else:
            eval_logic = logic_str
            if r_type == "SIGMA":
                try:
                    cfg_meta = json.loads(getattr(rule, "rule_config_json", "{}") or "{}")
                except Exception:
                    cfg_meta = {}
                if cfg_meta.get("compiledCsql"):
                    eval_logic = str(cfg_meta["compiledCsql"])
                elif "detection:" in logic_str or "title:" in logic_str:
                    from backend.engine.sigma_compiler import validate_and_compile_sigma
                    sig = validate_and_compile_sigma(logic_str)
                    if not sig.get("valid"):
                        return
                    eval_logic = sig["compiledCsql"]
                else:
                    from backend.api.routers.detections import _legacy_expr_to_csql
                    eval_logic = _legacy_expr_to_csql(logic_str)
            ast = csql_engine.parse(eval_logic)
            if not ast.get("valid") or not ast.get("stages"):
                return
            first_stage = ast["stages"][0]
            if first_stage["command"] not in ("search", "where"):
                return
            matched = eval_bool_ast(first_stage["expr"], event)

        if not matched:
            return

        cfg = json.loads(getattr(rule, "rule_config_json", "{}") or "{}")
        cooldown = getattr(rule, "cooldown_seconds", 180) or 180

        if r_type == "THRESHOLD":
            threshold = int(cfg.get("threshold") or 5)
            window_sec = int(cfg.get("windowSeconds") or 300)
            group_field = str(cfg.get("groupBy") or "src_ip")
            gval = str(event.get(group_field) or host)
            tkey = f"{org_id}:{rule.id}:{gval}"
            self._custom_thresholds[tkey] = [
                x for x in self._custom_thresholds[tkey] if x["time"] > now_epoch - window_sec
            ]
            if not strict_evaluation.get() or not any(x["event_id"]==event_id for x in self._custom_thresholds[tkey]):
                self._custom_thresholds[tkey].append({"time": now_epoch, "event_id": event_id})
            if len(self._custom_thresholds[tkey]) < threshold:
                return
            ev_ids = [x["event_id"] for x in self._custom_thresholds[tkey][-threshold:]]
        else:
            ev_ids = [event_id]

        tactics = json.loads(rule.mitre_tactics or '["Execution"]') or ["Execution"]
        techniques = json.loads(rule.mitre_techniques or '["Custom Rule"]') or ["Custom Rule"]
        final_sev = self.compute_central_severity(rule.severity or "medium", asset_criticality=asset_crit, watchlist_hits=watchlist_hits)
        self._trigger_alert(
            rule_id=rule.id,
            title=rule.name,
            severity=final_sev,
            category=tactics[0],
            source="Detection Rule",
            host=host,
            user=user,
            src_ip=source_ip,
            evidence_ids=ev_ids,
            description=rule.description,
            mitre_tactic=tactics[0],
            mitre_technique=techniques[0],
            technique_id=rule.technique_id or "T1059",
            entity_key=f"{org_id}:{rule.id}:{host}:{source_ip}",
            org_id=org_id,
            cooldown_seconds=cooldown,
        )

    def evaluate_scheduled_rules(self, org_id: Optional[str] = None) -> Dict[str, Any]:
        """Execute scheduled CSQL/THRESHOLD detection rules across OpenSearch / EventStore."""
        db = SessionLocal()
        fired: List[str] = []
        evaluated = 0
        try:
            q = db.query(DetectionRuleModel).filter(DetectionRuleModel.status == "ENABLED")
            if org_id:
                q = q.filter(DetectionRuleModel.org_id == org_id)
            for rule in q.all():
                if not rule.logic or "|" not in rule.logic:
                    continue
                evaluated += 1
                res = csql_engine.execute(rule.logic, org_id=rule.org_id, time_range="Last 1 Hour")
                if res.get("success") and res.get("count", 0) > 0:
                    first = res["results"][0]
                    ev_ids = [r.get("id") for r in res["results"][:10] if r.get("id")]
                    tactics = json.loads(rule.mitre_tactics or '["Execution"]') or ["Execution"]
                    techniques = json.loads(rule.mitre_techniques or '["Scheduled Rule"]') or ["Scheduled Rule"]
                    self._trigger_alert(
                        rule_id=rule.id,
                        title=f"Scheduled Detection: {rule.name}",
                        severity=self.compute_central_severity(rule.severity or "high"),
                        category=tactics[0],
                        source="Scheduled Detection",
                        host=str(first.get("host") or "multiple"),
                        user=str(first.get("user") or "unknown"),
                        src_ip=str(first.get("src_ip") or first.get("sourceIp") or "unknown"),
                        evidence_ids=ev_ids,
                        description=f"{rule.description} ({res['count']} aggregated row(s) matched)",
                        mitre_tactic=tactics[0],
                        mitre_technique=techniques[0],
                        technique_id=rule.technique_id or "T1059",
                        entity_key=f"{rule.org_id}:SCH:{rule.id}",
                        org_id=rule.org_id,
                        cooldown_seconds=getattr(rule, "cooldown_seconds", 180) or 180,
                    )
                    rule.last_run = datetime.datetime.now(datetime.timezone.utc)
                    fired.append(rule.id)
            db.commit()
        finally:
            db.close()
        return {"evaluated": evaluated, "firedRules": fired}

    evaluate_event = process_event

    def _prune_state(self, now_epoch: float):
        cutoff_600 = now_epoch - 600
        for key in list(self._auth_failures_by_ip.keys()):
            self._auth_failures_by_ip[key] = [f for f in self._auth_failures_by_ip[key] if f["time"] > cutoff_600]
            if not self._auth_failures_by_ip[key]:
                del self._auth_failures_by_ip[key]
        for key in list(self._auth_failures_by_user.keys()):
            self._auth_failures_by_user[key] = [f for f in self._auth_failures_by_user[key] if f["time"] > cutoff_600]
            if not self._auth_failures_by_user[key]:
                del self._auth_failures_by_user[key]

        for key in list(self._custom_thresholds.keys()):
            if not self._custom_thresholds[key] or self._custom_thresholds[key][-1]["time"] < now_epoch - 86400:
                del self._custom_thresholds[key]
        dedup_cutoff = now_epoch - DEDUP_RETENTION_SECONDS
        for key in [k for k, t in self._dedup_cache.items() if t < dedup_cutoff]:
            del self._dedup_cache[key]
        if len(self._dedup_cache) > 50000:
            # Drop oldest half in insertion order when synthetic floods hit hard cap
            excess = len(self._dedup_cache) - 50000
            for k in list(self._dedup_cache.keys())[:excess]:
                del self._dedup_cache[k]

        cutoff_60 = now_epoch - 60
        for key in list(self._port_scans.keys()):
            self._port_scans[key] = [p for p in self._port_scans[key] if p["time"] > cutoff_60]
            if not self._port_scans[key]:
                del self._port_scans[key]

    def _correlate_into_incident(
        self,
        db: Any,
        *,
        org_id: str,
        alert: AlertModel,
        host: str,
        user: str,
        src_ip: str,
        evidence_ids: List[str],
        technique_id: str,
        now: datetime.datetime,
    ) -> IncidentModel:
        """
        Automatically group related alerts sharing common entities (host, user, or src_ip)
        within `incident_grouping_window_seconds` into a single active IncidentModel.
        """
        window_start = now - datetime.timedelta(seconds=self.incident_grouping_window_seconds)
        open_incidents = (
            db.query(IncidentModel)
            .filter(
                IncidentModel.org_id == org_id,
                IncidentModel.status != "CLOSED",
                IncidentModel.created_at >= window_start,
            )
            .order_by(IncidentModel.created_at.desc())
            .all()
        )

        entity_tokens = {
            t.lower()
            for t in (host, user, src_ip)
            if t and t.lower() not in ("unknown", "none", "-", "multiple")
        }

        matched_inc: Optional[IncidentModel] = None
        for inc in open_incidents:
            inc_hosts = {str(h).lower() for h in json.loads(inc.affected_asset_names or "[]")}
            inc_ips = {str(ip).lower() for ip in json.loads(inc.attacker_ips or "[]")}
            inc_gkey = (inc.grouping_key or "").lower()
            inc_tokens = inc_hosts | inc_ips | ({inc_gkey} if inc_gkey else set())
            # Also match alerts mentioning the same user in grouping_key or summary
            inc_summary = (inc.summary or "").lower()
            for tok in entity_tokens:
                if tok in inc_tokens or (tok in inc_summary and re.search(rf"(?<![\w.\-]){re.escape(tok)}(?![\w.\-])", inc_summary)):
                    matched_inc = inc
                    break
            if matched_inc:
                break

        sev_low = (alert.severity or "medium").lower()
        sev_upper = sev_low.upper()

        if matched_inc:
            cur_rank = SEV_RANK.get((matched_inc.severity or "low").lower(), 1)
            new_rank = SEV_RANK.get(sev_low, 2)
            if new_rank > cur_rank:
                matched_inc.severity = sev_upper
                matched_inc.priority = "P1" if new_rank >= 4 else ("P2" if new_rank == 3 else "P3")

            cur_alerts = json.loads(matched_inc.alert_ids or "[]")
            if alert.id not in cur_alerts:
                cur_alerts.append(alert.id)
            matched_inc.alert_ids = json.dumps(cur_alerts)

            cur_ev = json.loads(matched_inc.evidence_ids or "[]")
            for eid in evidence_ids:
                if eid and eid not in cur_ev:
                    cur_ev.append(eid)
            matched_inc.evidence_ids = json.dumps(cur_ev)

            cur_techs = json.loads(matched_inc.mitre_techniques or "[]")
            if technique_id and technique_id not in cur_techs:
                cur_techs.append(technique_id)
            matched_inc.mitre_techniques = json.dumps(cur_techs)

            cur_ips = json.loads(matched_inc.attacker_ips or "[]")
            if src_ip and src_ip not in ("unknown", "None") and src_ip not in cur_ips:
                cur_ips.append(src_ip)
            matched_inc.attacker_ips = json.dumps(cur_ips)

            cur_hosts = json.loads(matched_inc.affected_asset_names or "[]")
            if host and host not in ("unknown", "None") and host not in cur_hosts:
                cur_hosts.append(host)
            matched_inc.affected_asset_names = json.dumps(cur_hosts)

            timeline = json.loads(matched_inc.timeline or "[]")
            timeline.append({
                "timestamp": now.isoformat(),
                "event": f"Grouped alert {alert.id}: {alert.title}",
                "severity": sev_low,
                "techniqueId": technique_id,
            })
            matched_inc.timeline = json.dumps(timeline)
            matched_inc.updated_at = now
            inc = matched_inc
        else:
            g_key = user.lower() if user and user not in ("unknown", "SYSTEM") else (src_ip if src_ip != "unknown" else host.lower())
            inc_id = f"INC-{uuid.uuid4().hex[:6].upper()}"
            sla_mins = 15 if sev_low == "critical" else (30 if sev_low == "high" else 120)
            inc = IncidentModel(
                id=inc_id,
                org_id=org_id,
                title=alert.title,
                severity=sev_upper,
                priority="P1" if sev_low == "critical" else ("P2" if sev_low == "high" else "P3"),
                status="NEW",
                lifecycle_phase="DETECTION",
                assigned_analyst="Unassigned",
                affected_asset_names=json.dumps([host] if host and host != "unknown" else []),
                attacker_ips=json.dumps([src_ip] if src_ip and src_ip != "unknown" else []),
                mitre_techniques=json.dumps([technique_id] if technique_id else []),
                evidence_ids=json.dumps(list(dict.fromkeys([e for e in evidence_ids if e]))),
                alert_ids=json.dumps([alert.id]),
                grouping_key=g_key,
                summary=f"{alert.description} (user={user}, host={host}, src_ip={source_ip_clean(src_ip)})",
                timeline=json.dumps([{
                    "timestamp": now.isoformat(),
                    "event": f"Initial detection alert {alert.id}: {alert.title}",
                    "severity": sev_low,
                    "techniqueId": technique_id,
                }]),
                sla_minutes=sla_mins,
                sla_due_at=now + datetime.timedelta(minutes=sla_mins),
                created_at=now,
            )
            db.add(inc)
            db.flush()

            # Notify analysts on new grouped incident creation
            recipients = db.query(UserModel).filter(UserModel.org_id == org_id, UserModel.status == "ACTIVE").limit(10).all()
            for usr in recipients:
                db.add(NotificationModel(
                    id=f"NTF-{uuid.uuid4().hex[:10].upper()}",
                    org_id=org_id,
                    recipient_id=usr.id,
                    recipient_role=usr.role,
                    event_type="INCIDENT_CREATED",
                    entity_type="INCIDENT",
                    entity_id=inc.id,
                    priority="CRITICAL" if sev_low == "critical" else "HIGH",
                    message=f"New grouped incident {inc.id}: {inc.title}",
                    deep_link=f"/incidents/{inc.id}",
                    delivery_status="PERSISTED",
                    delivered_at=now,
                ))

        # Record MITRE ATT&CK Mapping when technique exists
        if technique_id:
            existing_map = db.query(MITREMappingModel).filter(
                MITREMappingModel.org_id == org_id,
                MITREMappingModel.entity_type == "INCIDENT",
                MITREMappingModel.entity_id == inc.id,
                MITREMappingModel.technique_id == technique_id,
            ).first()
            if not existing_map:
                db.add(MITREMappingModel(
                    id=f"MAP-{uuid.uuid4().hex[:8].upper()}",
                    org_id=org_id,
                    technique_id=technique_id,
                    entity_type="INCIDENT",
                    entity_id=inc.id,
                    evidence_refs_json=json.dumps(evidence_ids),
                    mapping_rationale=f"Automatically mapped from detection rule {alert.title}",
                    confidence=alert.confidence_score or 85.0,
                    analyst_validation_status="PROPOSED",
                    validated_by="CyberShark Detection Engine",
                ))
        return inc

    def _trigger_alert(
        self,
        rule_id: str,
        title: str,
        severity: str,
        category: str,
        source: str,
        host: str,
        evidence_ids: List[str],
        description: str,
        mitre_tactic: str,
        mitre_technique: str,
        technique_id: str,
        entity_key: str,
        org_id: str = "ORG-CYBERSHARK",
        confidence_score: float = 80.0,
        user: str = "unknown",
        src_ip: str = "unknown",
        cooldown_seconds: Optional[int] = None,
    ):
        now = datetime.datetime.now(datetime.timezone.utc)
        now_epoch = now.timestamp()
        cooldown = cooldown_seconds if cooldown_seconds is not None else self.dedup_window_seconds
        dedup_key = f"{org_id}:{rule_id}:{entity_key}"
        last_fired = self._dedup_cache.get(dedup_key, 0)
        if now_epoch - last_fired < cooldown:
            return

        alert_id = f"ALT-{uuid.uuid4().hex[:8].upper()}"

        db = SessionLocal()
        try:
            if strict_evaluation.get():
                alert_id="ALT-"+hashlib.sha256(json.dumps([org_id,rule_id,entity_key,strict_evaluation.get()]).encode()).hexdigest()[:40]
                if db.get(AlertModel,alert_id):
                    return
            elif last_fired == 0 and cooldown > 0:
                cutoff = now.replace(tzinfo=None) - datetime.timedelta(seconds=cooldown)
                recent_alerts = db.query(AlertModel).filter(
                    AlertModel.org_id == org_id,
                    AlertModel.title == title,
                    AlertModel.asset_hostname == host,
                    AlertModel.timestamp >= cutoff,
                ).limit(50).all()
                ev_set = {str(x) for x in (evidence_ids or []) if x}
                for existing in recent_alerts:
                    try:
                        existing_evs = {
                            str(x)
                            for x in (json.loads(existing.evidence_ids) if existing.evidence_ids else [])
                            if x
                        }
                    except Exception:
                        existing_evs = set()
                    if (ev_set and (ev_set & existing_evs)) or (not ev_set and existing.description == description):
                        self._dedup_cache[dedup_key] = now_epoch
                        return
            self._dedup_cache[dedup_key] = now_epoch
            alert = AlertModel(
                id=alert_id,
                org_id=org_id,
                title=title,
                severity=severity,
                category=category,
                source=source,
                asset_hostname=host,
                mitre_tactic=mitre_tactic,
                mitre_technique=mitre_technique,
                technique_id=technique_id,
                status="OPEN",
                confidence_score=confidence_score,
                evidence_ids=json.dumps(evidence_ids),
                description=description,
            )
            db.add(alert)
            if host and host != "unknown":
                matching_asset = db.query(AssetModel).filter(
                    AssetModel.org_id == org_id,
                    AssetModel.hostname == host,
                ).first()
                if matching_asset:
                    delta = 25 if severity == "critical" else (15 if severity == "high" else 8)
                    matching_asset.risk_score = min(100, (matching_asset.risk_score or 0) + delta)

            db_rule = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == rule_id, DetectionRuleModel.org_id == org_id).first()
            if db_rule:
                db_rule.alert_count = (db_rule.alert_count or 0) + 1
                db_rule.last_run = now

            self._correlate_into_incident(
                db,
                org_id=org_id,
                alert=alert,
                host=host,
                user=user,
                src_ip=src_ip,
                evidence_ids=evidence_ids,
                technique_id=technique_id,
                now=now,
            )
            db.commit()
            try:
                from backend.engine.notifier import notifier
                notifier.notify_alert({
                    "id": alert_id, "title": title, "severity": severity, "host": host, "user": user, "srcIp": src_ip,
                    "techniqueId": technique_id, "mitreTactic": mitre_tactic, "ruleId": rule_id, "orgId": org_id,
                })
            except Exception:
                logger.exception("alert notification dispatch failed")
        except Exception as e:
            db.rollback()
            self._dedup_cache.pop(dedup_key,None)
            logger.exception("Error saving alert/incident: %s", e)
            if strict_evaluation.get():
                raise
        finally:
            db.close()


def source_ip_clean(src_ip: str) -> str:
    return src_ip if src_ip and src_ip != "None" else "unknown"


detection_engine = DetectionEngine()

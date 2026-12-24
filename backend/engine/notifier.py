"""
CyberShark Defense — outbound alert notifications (webhook / Slack / Teams / generic JSON, and SMTP email).

* Non-blocking: delivery runs on a small thread pool so detection throughput is never held up by a slow endpoint.
* SSRF-safe: webhook hosts that resolve to loopback / private / link-local / cloud-metadata addresses are refused
  unless CYBERSHARK_NOTIFY_ALLOW_PRIVATE=1 (needed for an on-prem Slack-compatible gateway).
* Only alerts at or above CYBERSHARK_NOTIFY_MIN_SEVERITY (default: high) are sent -> keeps analyst noise down.
* Slack/Teams incoming webhooks accept the `text` field; the full alert is included under `alert` for SOAR tools.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import logging
import os
import smtplib
import socket
import threading
import time
import urllib.request
from email.message import EmailMessage
from typing import Any, Dict, List
from urllib.parse import urlparse

from backend.engine import severity_map as sm

logger = logging.getLogger("cybershark.notifier")


def _cfg() -> Dict[str, Any]:
    env = os.environ.get
    return {
        "webhooks": [u.strip() for u in env("CYBERSHARK_NOTIFY_WEBHOOK_URLS", "").split(",") if u.strip()],
        "min_severity": sm.normalize(env("CYBERSHARK_NOTIFY_MIN_SEVERITY", "high")),
        "allow_private": env("CYBERSHARK_NOTIFY_ALLOW_PRIVATE", "0") == "1",
        "smtp_host": env("CYBERSHARK_SMTP_HOST", ""), "smtp_port": int(env("CYBERSHARK_SMTP_PORT", "587")),
        "smtp_user": env("CYBERSHARK_SMTP_USER", ""), "smtp_password": env("CYBERSHARK_SMTP_PASSWORD", ""),
        "smtp_from": env("CYBERSHARK_SMTP_FROM", ""), "smtp_to": [x.strip() for x in env("CYBERSHARK_SMTP_TO", "").split(",") if x.strip()],
        "smtp_starttls": env("CYBERSHARK_SMTP_STARTTLS", "1") == "1",
    }


def _is_blocked_address(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast or a.is_unspecified


def validate_webhook_url(url: str, allow_private: bool = False) -> None:
    """Raises ValueError for non-http(s) schemes or (unless allowed) hosts resolving to internal addresses."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("webhook must be an http(s) URL")
    if allow_private:
        return
    for info in socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80), proto=socket.IPPROTO_TCP):
        if _is_blocked_address(info[4][0]):
            raise ValueError(f"webhook host resolves to a blocked internal address ({info[4][0]})")


class Notifier:
    def __init__(self) -> None:
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="notify")
        self._lock = threading.Lock()
        self.sent = 0
        self.failed = 0
        self.skipped_low_severity = 0
        self.blocked = 0

    def status(self) -> Dict[str, Any]:
        c = _cfg()
        return {"webhooksConfigured": len(c["webhooks"]), "emailConfigured": bool(c["smtp_host"] and c["smtp_to"]),
                "minSeverity": c["min_severity"], "sent": self.sent, "failed": self.failed,
                "skippedBelowThreshold": self.skipped_low_severity, "blockedBySsrfGuard": self.blocked}

    @staticmethod
    def build_payload(alert: Dict[str, Any]) -> Dict[str, Any]:
        sev = sm.normalize(alert.get("severity"))
        text = (f"[CyberShark {sev.upper()}] {alert.get('title', 'Alert')} | host={alert.get('host') or 'n/a'} "
                f"| MITRE={alert.get('techniqueId') or 'n/a'} | id={alert.get('id')}")
        return {"text": text, "alert": {**alert, "severityMappings": sm.all_mappings(sev)}}

    def notify_alert(self, alert: Dict[str, Any]) -> bool:
        """Queue delivery; returns False when below the configured severity threshold or nothing is configured."""
        c = _cfg()
        if sm.RANK[sm.normalize(alert.get("severity"))] < sm.RANK[c["min_severity"]]:
            self.skipped_low_severity += 1
            return False
        if not c["webhooks"] and not (c["smtp_host"] and c["smtp_to"]):
            return False
        self._pool.submit(self._deliver, dict(alert), c)
        return True

    def _deliver(self, alert: Dict[str, Any], c: Dict[str, Any]) -> None:
        payload = json.dumps(self.build_payload(alert)).encode("utf-8")
        for url in c["webhooks"]:
            try:
                validate_webhook_url(url, c["allow_private"])
            except (ValueError, OSError) as exc:
                with self._lock:
                    self.blocked += 1
                logger.warning("notification webhook refused: %s", exc)
                continue
            ok = False
            for attempt in range(3):
                try:
                    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
                    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 (scheme validated above)
                        ok = 200 <= resp.status < 300
                    if ok:
                        break
                except Exception as exc:
                    logger.warning("webhook attempt %d failed: %s", attempt + 1, exc)
                time.sleep(0.5 * (2 ** attempt))
            with self._lock:
                self.sent += 1 if ok else 0
                self.failed += 0 if ok else 1
        if c["smtp_host"] and c["smtp_to"]:
            try:
                msg = EmailMessage()
                msg["Subject"] = self.build_payload(alert)["text"][:200]
                msg["From"], msg["To"] = c["smtp_from"] or c["smtp_user"], ", ".join(c["smtp_to"])
                msg.set_content(json.dumps(alert, indent=2, default=str))
                with smtplib.SMTP(c["smtp_host"], c["smtp_port"], timeout=10) as s:
                    if c["smtp_starttls"]:
                        s.starttls()
                    if c["smtp_user"]:
                        s.login(c["smtp_user"], c["smtp_password"])
                    s.send_message(msg)
                with self._lock:
                    self.sent += 1
            except Exception as exc:
                with self._lock:
                    self.failed += 1
                logger.warning("email notification failed: %s", exc)


notifier = Notifier()

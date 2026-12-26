import ctypes
from ctypes import wintypes
import datetime
import hashlib
import json
import os
import socket
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

from cybershark_forwarder.collectors.base import BaseCollector
from cybershark_forwarder.severity import RAW_OS_LEVEL_LABELS, raw_os_level_to_severity

# Windows Event Log API (wevtapi.dll) constants
EVT_QUERY_CHANNEL_PATH = 0x1
EVT_QUERY_FORWARD_DIRECTION = 0x100
EVT_QUERY_REVERSE_DIRECTION = 0x200
EVT_RENDER_EVENT_XML = 1
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_MORE_ITEMS = 259
ERROR_EVT_CHANNEL_NOT_FOUND = 15007

DEFAULT_WINDOWS_CHANNELS: List[str] = [
    "Security",
    "System",
    "Application",
    "Setup",
    "Windows PowerShell",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Windows Defender",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
]

SYSMON_EVENT_NAMES: Dict[int, str] = {
    1: "Sysmon Process Create",
    2: "Sysmon File Creation Time Changed",
    3: "Sysmon Network Connection",
    4: "Sysmon Service State Changed",
    5: "Sysmon Process Terminated",
    6: "Sysmon Driver Loaded",
    7: "Sysmon Image Loaded",
    8: "Sysmon CreateRemoteThread",
    9: "Sysmon RawAccessRead",
    10: "Sysmon ProcessAccess",
    11: "Sysmon FileCreate",
    12: "Sysmon Registry Object Added/Deleted",
    13: "Sysmon Registry Value Set",
    14: "Sysmon Registry Object Renamed",
    15: "Sysmon FileCreateStreamHash",
    16: "Sysmon Configuration Changed",
    17: "Sysmon Pipe Created",
    18: "Sysmon Pipe Connected",
    19: "Sysmon WmiEventFilter Detected",
    20: "Sysmon WmiEventConsumer Detected",
    21: "Sysmon WmiEventConsumerToFilter Detected",
    22: "Sysmon DNS Query",
    23: "Sysmon FileDelete Archived",
    24: "Sysmon ClipboardChange",
    25: "Sysmon ProcessTampering",
    26: "Sysmon FileDeleteDetected",
    27: "Sysmon FileBlockExecutable",
    28: "Sysmon FileBlockShredding",
    29: "Sysmon FileExecutableDetected",
}

SECURITY_EVENT_NAMES: Dict[int, str] = {
    104: "System Audit Log Cleared",
    1102: "Security Audit Log Cleared",
    4624: "Logon Success",
    4625: "Logon Failure",
    4634: "Account Logoff",
    4647: "User Initiated Logoff",
    4648: "Explicit Credential Logon",
    4672: "Special Privileges Assigned to New Logon",
    4688: "New Process Created",
    4689: "Process Exited",
    4697: "Service Installed in System",
    4698: "Scheduled Task Created",
    4702: "Scheduled Task Updated",
    4720: "User Account Created",
    4722: "User Account Enabled",
    4724: "Password Reset Attempted",
    4728: "Member Added to Global Security Group",
    4732: "Member Added to Local Security Group",
    4740: "User Account Locked Out",
    4756: "Member Added to Universal Security Group",
    4768: "Kerberos TGT Requested",
    4769: "Kerberos Service Ticket Requested",
    4771: "Kerberos Pre-Authentication Failed",
    4776: "NTLM Credential Validation",
    4946: "Windows Firewall Rule Added",
    4947: "Windows Firewall Rule Modified",
    4948: "Windows Firewall Rule Deleted",
    5140: "Network Share Object Accessed",
    5145: "Network Share Detailed Access Check",
    7036: "Service State Changed",
    7040: "Service Start Type Changed",
    7045: "New Service Installed",
    4103: "PowerShell Module Logging",
    4104: "PowerShell ScriptBlock Execution",
    1116: "Windows Defender Malware Detected",
    1117: "Windows Defender Malware Action Taken",
    1119: "Windows Defender Critical Action Failure",
    1149: "RDP User Authentication Succeeded",
}


class WindowsEventLogCollector(BaseCollector):
    """
    Safe, read-only Windows Event Log Collector using native Win32 APIs (wevtapi.dll)
    via ctypes. Discovers installed Windows channels (including Sysmon/Defender/PS/Task/WMI/RDP),
    maintains per-channel EventRecordID bookmarks, extracts full XML EventData/UserData fields,
    applies deterministic 5-level severity classification, and reports missing/restricted channels.
    """

    def __init__(
        self,
        channels: Optional[List[str]] = None,
        bookmark_file: str = "./forwarder_buffer/win_bookmarks.json",
        max_events_per_poll: int = 50,
        auto_discover_channels: bool = True,
        queue=None,
        initial_backfill: Optional[int] = 5,
    ):
        self.channels = list(channels) if channels else list(DEFAULT_WINDOWS_CHANNELS)
        self.bookmark_file = bookmark_file
        self.max_events_per_poll = max_events_per_poll
        self.auto_discover_channels = auto_discover_channels
        self.initial_backfill = initial_backfill
        self.hostname = socket.gethostname()
        self.queue = queue
        self.bookmarks: Dict[str, int] = self._load_bookmarks()
        if queue is not None:
            self.bookmarks = queue.checkpoint("windows:bookmarks", self.bookmarks)
        self.collection_errors: Dict[str, str] = {}
        self.unavailable_channels: Dict[str, str] = {}
        self.discovered_channels: List[str] = []
        self.active_channels: List[str] = []
        self.sysmon_installed: Optional[bool] = None
        self._last_discovery_at: float = 0.0
        self._poll_start = 0
        self._channel_retry_after: Dict[str, float] = {}
        self._wevtapi = self._init_wevtapi()

    def _init_wevtapi(self):
        if os.name != "nt":
            return None
        try:
            wevt = ctypes.WinDLL("wevtapi.dll", use_last_error=True)
            wevt.EvtQuery.argtypes = [
                wintypes.HANDLE,
                wintypes.LPCWSTR,
                wintypes.LPCWSTR,
                wintypes.DWORD,
            ]
            wevt.EvtQuery.restype = wintypes.HANDLE

            wevt.EvtNext.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.HANDLE),
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
            ]
            wevt.EvtNext.restype = wintypes.BOOL

            wevt.EvtRender.argtypes = [
                wintypes.HANDLE,
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
            ]
            wevt.EvtRender.restype = wintypes.BOOL

            wevt.EvtClose.argtypes = [wintypes.HANDLE]
            wevt.EvtClose.restype = wintypes.BOOL

            if hasattr(wevt, "EvtOpenChannelEnum") and hasattr(wevt, "EvtNextChannelPath"):
                wevt.EvtOpenChannelEnum.argtypes = [wintypes.HANDLE, wintypes.DWORD]
                wevt.EvtOpenChannelEnum.restype = wintypes.HANDLE
                wevt.EvtNextChannelPath.argtypes = [
                    wintypes.HANDLE,
                    wintypes.DWORD,
                    wintypes.LPWSTR,
                    ctypes.POINTER(wintypes.DWORD),
                ]
                wevt.EvtNextChannelPath.restype = wintypes.BOOL
            return wevt
        except Exception as exc:
            self.collection_errors["wevtapi"] = f"Failed to load wevtapi.dll: {exc}"
            return None

    def discover_available_channels(self, force: bool = False) -> List[str]:
        """Discover installed Windows Event Log channels via EvtOpenChannelEnum."""
        now = time.time()
        if not force and self.discovered_channels and (now - self._last_discovery_at) < 300.0:
            return self.discovered_channels
        if os.name != "nt" or not self._wevtapi:
            return []
        wevt = self._wevtapi
        if not hasattr(wevt, "EvtOpenChannelEnum"):
            return []

        found: List[str] = []
        h_enum = wevt.EvtOpenChannelEnum(None, 0)
        if not h_enum:
            err = ctypes.get_last_error()
            if err == ERROR_ACCESS_DENIED:
                self.collection_errors["channel_discovery"] = "Access denied enumerating Windows channels."
            return []
        try:
            buf_chars = 512
            buf = ctypes.create_unicode_buffer(buf_chars)
            used = wintypes.DWORD(0)
            while True:
                ok = wevt.EvtNextChannelPath(h_enum, buf_chars, buf, ctypes.byref(used))
                if not ok:
                    err = ctypes.get_last_error()
                    if err == ERROR_INSUFFICIENT_BUFFER and used.value > 0:
                        buf_chars = int(used.value) + 4
                        buf = ctypes.create_unicode_buffer(buf_chars)
                        ok = wevt.EvtNextChannelPath(h_enum, buf_chars, buf, ctypes.byref(used))
                        if not ok:
                            break
                    elif err == ERROR_NO_MORE_ITEMS:
                        break
                    else:
                        break
                path = buf.value.strip()
                if path:
                    found.append(path)
            self.collection_errors.pop("channel_discovery", None)
        finally:
            wevt.EvtClose(h_enum)

        self.discovered_channels = found
        self._last_discovery_at = now
        low_set = {c.lower() for c in found}
        self.sysmon_installed = "microsoft-windows-sysmon/operational" in low_set
        if not self.sysmon_installed:
            self.unavailable_channels["Microsoft-Windows-Sysmon/Operational"] = (
                "Sysmon channel not installed on this host (install Sysinternals Sysmon to collect Events 1-29)."
            )
        else:
            self.unavailable_channels.pop("Microsoft-Windows-Sysmon/Operational", None)
        return found

    def get_channel_status(self) -> Dict[str, Any]:
        return {
            "discoveredCount": len(self.discovered_channels),
            "configuredCount": len(self.channels),
            "activeChannels": list(self.active_channels),
            "unavailableChannels": dict(self.unavailable_channels),
            "permissionErrors": {k: v for k, v in self.collection_errors.items()},
            "sysmonInstalled": self.sysmon_installed,
            "sysmonGuidance": (
                None
                if self.sysmon_installed
                else "Sysmon not detected: download Sysinternals Sysmon and run 'sysmon64.exe -accepteula -i' for Events 1-29."
            ),
        }

    def _load_bookmarks(self) -> Dict[str, int]:
        if os.path.exists(self.bookmark_file):
            try:
                with open(self.bookmark_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def _save_bookmarks(self):
        try:
            parent = os.path.dirname(os.path.abspath(self.bookmark_file))
            os.makedirs(parent, exist_ok=True)
            with open(self.bookmark_file, "w", encoding="utf-8") as f:
                json.dump(self.bookmarks, f, indent=2)
            try:
                os.chmod(self.bookmark_file, 0o600)
            except OSError:
                pass
        except Exception:
            pass

    def start(self):
        if self.auto_discover_channels:
            self.discover_available_channels(force=True)

    def stop(self):
        if self.queue is None:
            self._save_bookmarks()

    def _level_to_severity(self, level: Any) -> str:
        try:
            lvl = int(level)
        except Exception:
            return "info"
        if lvl == 1:
            return "critical"
        if lvl == 2:
            return "high"
        if lvl == 3:
            return "low"
        return "info"

    def _render_event_xml(self, event_handle: wintypes.HANDLE) -> Optional[str]:
        wevt = self._wevtapi
        if not wevt:
            return None
        buf_size = wintypes.DWORD(8192)
        buf = ctypes.create_unicode_buffer(buf_size.value // 2)
        used = wintypes.DWORD(0)
        prop_count = wintypes.DWORD(0)

        ok = wevt.EvtRender(
            None,
            event_handle,
            EVT_RENDER_EVENT_XML,
            buf_size,
            buf,
            ctypes.byref(used),
            ctypes.byref(prop_count),
        )
        if not ok:
            err = ctypes.get_last_error()
            if err == ERROR_INSUFFICIENT_BUFFER and used.value > 0:
                buf_size = wintypes.DWORD(used.value)
                buf = ctypes.create_unicode_buffer((buf_size.value // 2) + 2)
                ok = wevt.EvtRender(
                    None,
                    event_handle,
                    EVT_RENDER_EVENT_XML,
                    buf_size,
                    buf,
                    ctypes.byref(used),
                    ctypes.byref(prop_count),
                )
            if not ok:
                return None
        return buf.value

    @staticmethod
    def _extract_xml_kv_fields(root: ET.Element, ns: Dict[str, str]) -> Dict[str, str]:
        fields: Dict[str, str] = {}
        ev_data = root.find("e:EventData", ns)
        if ev_data is None:
            ev_data = root.find("EventData")
        if ev_data is not None:
            idx = 0
            for d in ev_data:
                name = d.attrib.get("Name") or f"Data{idx}"
                val = (d.text or "").strip()
                if val and val != "-":
                    fields[name] = val
                idx += 1

        user_data = root.find("e:UserData", ns)
        if user_data is None:
            user_data = root.find("UserData")
        if user_data is not None:
            for elem in user_data.iter():
                tag = elem.tag.split("}", 1)[-1]
                val = (elem.text or "").strip()
                if val and val != "-" and tag not in ("UserData", "EventXML"):
                    fields.setdefault(tag, val)
        return fields

    @staticmethod
    def _categorize_event(channel: str, event_id: int) -> str:
        low = channel.lower()
        if "sysmon" in low:
            if event_id in (3, 22):
                return "network"
            if event_id in (12, 13, 14, 19, 20, 21):
                return "persistence"
            return "sysmon"
        if "defender" in low:
            return "defender"
        if "powershell" in low:
            return "powershell"
        if "firewall" in low or event_id in (4946, 4947, 4948, 5140, 5145):
            return "network"
        if event_id in (4624, 4625, 4634, 4647, 4648, 4672, 4740, 4768, 4769, 4771, 4776, 1149):
            return "authentication"
        if event_id in (4688, 4689):
            return "process"
        if event_id in (4697, 4698, 4702, 4720, 4728, 4732, 4756, 7045):
            return "persistence"
        return "system"

    @staticmethod
    def _map_structured_fields(ev_id: int, raw_kv: Dict[str, str], sys_user_sid: str) -> Dict[str, Any]:
        def _pick(*keys: str) -> Optional[str]:
            for k in keys:
                val = raw_kv.get(k)
                if val and val != "-":
                    return val
            return None

        user = _pick("TargetUserName", "SubjectUserName", "User", "AccountName", "Param1")
        domain = _pick("TargetDomainName", "SubjectDomainName")
        full_user = f"{domain}\\{user}" if (user and domain and "\\" not in user and domain != "-") else user

        structured: Dict[str, Any] = {}
        if full_user:
            structured["user"] = full_user
        elif sys_user_sid:
            structured["userSid"] = sys_user_sid

        src_ip = _pick("SourceIp", "IpAddress", "ClientAddress", "SourceAddress", "Param3")
        if src_ip:
            structured["sourceIp"] = src_ip
        dst_ip = _pick("DestinationIp", "DestAddress")
        if dst_ip:
            structured["destinationIp"] = dst_ip
        dst_port = _pick("DestinationPort", "DestPort")
        if dst_port and dst_port.isdigit():
            structured["destinationPort"] = int(dst_port)
        src_port = _pick("SourcePort")
        if src_port and src_port.isdigit():
            structured["sourcePort"] = int(src_port)
        proto = _pick("Protocol")
        if proto:
            structured["protocol"] = proto

        image = _pick("Image", "NewProcessName", "ProcessName", "Application")
        if image:
            structured["image"] = image
            structured["processName"] = os.path.basename(image)
        parent_img = _pick("ParentImage", "ParentProcessName")
        if parent_img:
            structured["parentImage"] = parent_img
        target_img = _pick("TargetImage")
        if target_img:
            structured["targetImage"] = target_img

        if ev_id == 4688:
            pid = _pick("NewProcessId")
            ppid = _pick("ProcessId")
        else:
            pid = _pick("ProcessId")
            ppid = _pick("ParentProcessId")
        if pid:
            structured["processId"] = pid
        if ppid:
            structured["parentProcessId"] = ppid

        for src_k, dst_k in (
            ("CommandLine", "commandLine"),
            ("ParentCommandLine", "parentCommandLine"),
            ("QueryName", "queryName"),
            ("QueryResults", "queryResults"),
            ("TargetFilename", "targetFilename"),
            ("TargetObject", "targetObject"),
            ("Hashes", "hashes"),
            ("LogonType", "logonType"),
            ("ServiceName", "serviceName"),
            ("TaskName", "taskName"),
            ("ScriptBlockText", "scriptBlockText"),
            ("Status", "status"),
            ("SubStatus", "subStatus"),
            ("SeverityName", "severityName"),
            ("ThreatName", "threatName"),
        ):
            val = raw_kv.get(src_k)
            if val:
                structured[dst_k] = val[:800] if dst_k == "scriptBlockText" else val

        return structured

    def _parse_event_xml(self, xml_str: str, channel: str) -> Optional[Dict[str, Any]]:
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError:
            return None

        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        sys_node = root.find("e:System", ns)
        if sys_node is None:
            sys_node = root.find("System")
        if sys_node is None:
            return None

        def _text(tag: str, default: str = "") -> str:
            el = sys_node.find(f"e:{tag}", ns)
            if el is None:
                el = sys_node.find(tag)
            return el.text.strip() if el is not None and el.text else default

        rec_id_str = _text("EventRecordID", "0")
        ev_id_str = _text("EventID", "0")
        level_str = _text("Level", "4")
        resolved_channel = _text("Channel", channel) or channel

        provider_el = sys_node.find("e:Provider", ns)
        if provider_el is None:
            provider_el = sys_node.find("Provider")
        provider = provider_el.attrib.get("Name", resolved_channel) if provider_el is not None else resolved_channel

        time_el = sys_node.find("e:TimeCreated", ns)
        if time_el is None:
            time_el = sys_node.find("TimeCreated")
        if time_el is not None and time_el.attrib.get("SystemTime"):
            ts = time_el.attrib["SystemTime"]
            if not ts.endswith("Z") and "+" not in ts:
                ts += "Z"
        else:
            ts = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        computer = _text("Computer", self.hostname)

        sec_el = sys_node.find("e:Security", ns)
        if sec_el is None:
            sec_el = sys_node.find("Security")
        sys_user_sid = sec_el.attrib.get("UserID", "") if sec_el is not None else ""

        rec_id = int(rec_id_str) if rec_id_str.isdigit() else 0
        ev_id = int(ev_id_str) if ev_id_str.isdigit() else 0
        win_level = int(level_str) if level_str.isdigit() else 4

        raw_kv = self._extract_xml_kv_fields(root, ns)
        structured = self._map_structured_fields(ev_id, raw_kv, sys_user_sid)
        data_parts = [f"{k}={v}" for k, v in raw_kv.items()]
        summary_data = " ".join(data_parts)[:900]

        if "sysmon" in resolved_channel.lower() and ev_id in SYSMON_EVENT_NAMES:
            ev_label = f"{SYSMON_EVENT_NAMES[ev_id]} (Sysmon {ev_id})"
        elif ev_id in SECURITY_EVENT_NAMES:
            ev_label = f"{SECURITY_EVENT_NAMES[ev_id]} ({ev_id})"
        else:
            ev_label = f"WinEvent {ev_id} ({provider})"

        raw_sev = raw_os_level_to_severity(win_level=win_level)
        raw_label = RAW_OS_LEVEL_LABELS.get(raw_sev, "INFORMATIONAL")

        # Collision-free per-channel ID hash (prevents Microsoft-Windows-* collisions)
        chan_tag = hashlib.sha256((computer + "|" + resolved_channel + "|" + ts + "|" + xml_str).encode()).hexdigest()

        event_payload: Dict[str, Any] = {
            "id": f"EVT-WIN-{chan_tag}-{rec_id}",
            "timestamp": ts,
            "source": f"Windows/{resolved_channel}",
            "telemetryKind": "event",
            "eventCategory": self._categorize_event(resolved_channel, ev_id),
            "eventType": ev_label,
            "severity_raw": raw_sev,
            "severity": raw_sev,
            "severityLabel": raw_label,
            "win32Level": win_level,
            "host": computer or self.hostname,
            "channel": resolved_channel,
            "provider": provider,
            "eventId": ev_id,
            "recordId": rec_id,
            "eventData": raw_kv,
            "raw_event": xml_str,
            "rawLog": f"[{resolved_channel}] EventID={ev_id} Provider={provider} RecordId={rec_id} {summary_data}".strip(),
        }
        event_payload.update(structured)
        return event_payload

    def _get_latest_record_id(self, channel: str) -> Optional[int]:
        """Probe latest EventRecordID on channel to detect log clears/rotations cleanly."""
        wevt = self._wevtapi
        if not wevt:
            return None
        h_q = wevt.EvtQuery(None, channel, "*", EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION)
        if not h_q:
            return None
        try:
            handle = (wintypes.HANDLE * 1)()
            returned = wintypes.DWORD(0)
            if not wevt.EvtNext(h_q, 1, handle, 500, 0, ctypes.byref(returned)) or returned.value < 1:
                return None
            try:
                xml_str = self._render_event_xml(handle[0])
                if not xml_str:
                    return None
                parsed = self._parse_event_xml(xml_str, channel)
                return int(parsed["recordId"]) if parsed else None
            finally:
                wevt.EvtClose(handle[0])
        finally:
            wevt.EvtClose(h_q)

    def collect(self) -> List[Dict[str, Any]]:
        if os.name != "nt":
            self.collection_errors["platform"] = "WindowsEventLogCollector is only supported on Windows hosts."
            return []
        if not self._wevtapi:
            return []

        if self.auto_discover_channels:
            discovered = self.discover_available_channels()
            discovered_low = {c.lower(): c for c in discovered} if discovered else {}
        else:
            discovered_low = {}

        wevt = self._wevtapi
        collected: List[Dict[str, Any]] = []
        active_now: List[str] = []
        before = dict(self.bookmarks)
        capacity = self.queue.available() if self.queue is not None else 100000
        now = time.time()

        channels = self.channels[self._poll_start:] + self.channels[:self._poll_start]
        self._poll_start = (self._poll_start + 1) % max(1,len(self.channels))
        for channel in channels:
            if len(collected) >= capacity:
                break
            retry_at = self._channel_retry_after.get(channel, 0.0)
            if retry_at > now:
                continue

            if discovered_low and channel.lower() not in discovered_low:
                self.unavailable_channels[channel] = f"Channel '{channel}' is not registered on this Windows host."
                self._channel_retry_after[channel] = now + 300.0
                continue

            canonical_channel = discovered_low.get(channel.lower(), channel)
            last_rec_id = int(self.bookmarks.get(canonical_channel, self.bookmarks.get(channel, 0)))

            latest_id = self._get_latest_record_id(canonical_channel)
            if last_rec_id > 0:
                if latest_id is not None and latest_id < last_rec_id:
                    # Event log cleared or wrapped: reset stale bookmark so collection resumes immediately
                    last_rec_id = 0
                    self.bookmarks[canonical_channel] = 0
                    if self.queue is None:
                        self._save_bookmarks()
            elif self.initial_backfill is not None and self.initial_backfill >= 0 and latest_id is not None:
                # Fresh install without bookmark: tail near current end instead of flooding historical backlog
                last_rec_id = max(0, latest_id - int(self.initial_backfill))
                if last_rec_id > 0:
                    self.bookmarks[canonical_channel] = last_rec_id
                    if self.queue is None:
                        self._save_bookmarks()

            if last_rec_id > 0:
                xpath = f"*[System[(EventRecordID>{last_rec_id})]]"
                flags = EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION
            else:
                xpath = "*"
                flags = EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION

            h_query = wevt.EvtQuery(None, canonical_channel, xpath, flags)
            if not h_query:
                err = ctypes.get_last_error()
                if err == ERROR_ACCESS_DENIED:
                    self.collection_errors[canonical_channel] = (
                        f"Access denied reading '{canonical_channel}'. Run forwarder with Event Log Readers / Administrator privilege."
                    )
                    self._channel_retry_after[channel] = now + 60.0
                elif err in (ERROR_FILE_NOT_FOUND, ERROR_EVT_CHANNEL_NOT_FOUND):
                    self.unavailable_channels[canonical_channel] = (
                        f"Channel '{canonical_channel}' is not available on this Windows host (Win32 error {err})."
                    )
                    self._channel_retry_after[channel] = now + 300.0
                else:
                    self.collection_errors[canonical_channel] = (
                        f"EvtQuery failed for '{canonical_channel}' (Win32 error {err})."
                    )
                    self._channel_retry_after[channel] = now + 30.0
                continue

            active_now.append(canonical_channel)
            self.unavailable_channels.pop(canonical_channel, None)
            try:
                batch_limit = max(1, min(self.max_events_per_poll, 100, capacity - len(collected)))
                handles = (wintypes.HANDLE * batch_limit)()
                returned = wintypes.DWORD(0)

                ok = wevt.EvtNext(h_query, batch_limit, handles, 1000, 0, ctypes.byref(returned))
                if not ok:
                    err = ctypes.get_last_error()
                    if err != ERROR_NO_MORE_ITEMS:
                        self.collection_errors[canonical_channel] = (
                            f"EvtNext failed for '{canonical_channel}' (Win32 error {err})."
                        )
                    else:
                        self.collection_errors.pop(canonical_channel, None)
                    continue

                channel_events: List[Dict[str, Any]] = []
                max_seen = last_rec_id
                failed_channel = False
                for i in range(returned.value):
                    ev_handle = handles[i]
                    try:
                        xml_str = self._render_event_xml(ev_handle)
                        if xml_str:
                            parsed = self._parse_event_xml(xml_str, canonical_channel)
                            if parsed and parsed["recordId"] > last_rec_id:
                                channel_events.append(parsed)
                                max_seen = max(max_seen, parsed["recordId"])
                            elif not parsed:
                                failed_channel = True
                        else:
                            failed_channel = True
                    finally:
                        wevt.EvtClose(ev_handle)

                if failed_channel:
                    self.collection_errors[canonical_channel] = "Event XML rendering/parsing failed; checkpoint retained"
                    self.bookmarks[canonical_channel] = before.get(canonical_channel, last_rec_id)
                    continue
                channel_events.sort(key=lambda e: e["recordId"])
                collected.extend(channel_events)
                if max_seen > last_rec_id:
                    self.bookmarks[canonical_channel] = max_seen
                self.collection_errors.pop(canonical_channel, None)
            finally:
                wevt.EvtClose(h_query)

        self.active_channels = active_now
        if self.queue is not None:
            try:
                if not self.queue.enqueue_checkpoint(collected, "windows:bookmarks", self.bookmarks):
                    self.bookmarks = before
                    return []
            except Exception:
                self.bookmarks = before
                raise
        elif collected:
            self._save_bookmarks()
        return collected

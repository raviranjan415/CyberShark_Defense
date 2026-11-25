import ctypes
from ctypes import wintypes
import datetime
import json
import os
import socket
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

from cybershark_forwarder.collectors.base import BaseCollector

# Windows Event Log API (wevtapi.dll) constants
EVT_QUERY_CHANNEL_PATH = 0x1
EVT_QUERY_FORWARD_DIRECTION = 0x100
EVT_QUERY_REVERSE_DIRECTION = 0x200
EVT_RENDER_EVENT_XML = 1
ERROR_NO_MORE_ITEMS = 259
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_ACCESS_DENIED = 5


class WindowsEventLogCollector(BaseCollector):
    """
    Safe, read-only Windows Event Log Collector using native Win32 APIs (wevtapi.dll)
    via ctypes. Never invokes PowerShell, cmd.exe, or any external subprocess.
    Maintains per-channel EventRecordID bookmarks to prevent event loss and duplication.
    Reports channel permission errors honestly instead of fabricating telemetry.
    """

    def __init__(
        self,
        channels: Optional[List[str]] = None,
        bookmark_file: str = "./forwarder_buffer/win_bookmarks.json",
        max_events_per_poll: int = 50,
    ):
        self.channels = channels or ["System", "Application", "Security"]
        self.bookmark_file = bookmark_file
        self.max_events_per_poll = max_events_per_poll
        self.hostname = socket.gethostname()
        self.bookmarks: Dict[str, int] = self._load_bookmarks()
        self.collection_errors: Dict[str, str] = {}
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
            return wevt
        except Exception as exc:
            self.collection_errors["wevtapi"] = f"Failed to load wevtapi.dll: {exc}"
            return None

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
        pass

    def stop(self):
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
            return "medium"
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

        provider_el = sys_node.find("e:Provider", ns)
        if provider_el is None:
            provider_el = sys_node.find("Provider")
        provider = provider_el.attrib.get("Name", channel) if provider_el is not None else channel

        time_el = sys_node.find("e:TimeCreated", ns)
        if time_el is None:
            time_el = sys_node.find("TimeCreated")
        ts = (
            time_el.attrib.get("SystemTime")
            if time_el is not None and time_el.attrib.get("SystemTime")
            else datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z"
        )
        computer = _text("Computer", self.hostname)

        data_parts: List[str] = []
        ev_data = root.find("e:EventData", ns)
        if ev_data is None:
            ev_data = root.find("EventData")
        if ev_data is not None:
            for d in ev_data:
                name = d.attrib.get("Name", "")
                val = (d.text or "").strip()
                if val:
                    data_parts.append(f"{name}={val}" if name else val)

        rec_id = int(rec_id_str) if rec_id_str.isdigit() else 0
        ev_id = int(ev_id_str) if ev_id_str.isdigit() else 0
        summary_data = " ".join(data_parts)[:600]

        return {
            "id": f"EVT-WIN-{channel[:3].upper()}-{rec_id}",
            "timestamp": ts,
            "source": f"Windows/{channel}",
            "eventType": f"WinEvent {ev_id} ({provider})",
            "severity": self._level_to_severity(level_str),
            "host": computer or self.hostname,
            "eventId": ev_id,
            "recordId": rec_id,
            "rawLog": f"[{channel}] EventID={ev_id} Provider={provider} RecordId={rec_id} {summary_data}".strip(),
        }

    def collect(self) -> List[Dict[str, Any]]:
        if os.name != "nt":
            self.collection_errors["platform"] = "WindowsEventLogCollector is only supported on Windows hosts."
            return []
        if not self._wevtapi:
            return []

        wevt = self._wevtapi
        collected: List[Dict[str, Any]] = []

        for channel in self.channels:
            last_rec_id = int(self.bookmarks.get(channel, 0))
            if last_rec_id > 0:
                xpath = f"*[System[(EventRecordID>{last_rec_id})]]"
                flags = EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION
            else:
                # On first run without a bookmark, read most recent events cleanly
                xpath = "*"
                flags = EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION

            h_query = wevt.EvtQuery(None, channel, xpath, flags)
            if not h_query:
                err = ctypes.get_last_error()
                if err == ERROR_ACCESS_DENIED:
                    self.collection_errors[channel] = (
                        f"Access denied reading '{channel}'. Run forwarder with Event Log Readers / Administrator privilege."
                    )
                else:
                    self.collection_errors[channel] = f"EvtQuery failed for '{channel}' (Win32 error {err})."
                continue

            try:
                batch_limit = max(1, min(self.max_events_per_poll, 100))
                handles = (wintypes.HANDLE * batch_limit)()
                returned = wintypes.DWORD(0)

                ok = wevt.EvtNext(h_query, batch_limit, handles, 1000, 0, ctypes.byref(returned))
                if not ok:
                    err = ctypes.get_last_error()
                    if err != ERROR_NO_MORE_ITEMS:
                        self.collection_errors[channel] = f"EvtNext failed for '{channel}' (Win32 error {err})."
                    else:
                        self.collection_errors.pop(channel, None)
                    continue

                channel_events: List[Dict[str, Any]] = []
                max_seen = last_rec_id
                for i in range(returned.value):
                    ev_handle = handles[i]
                    try:
                        xml_str = self._render_event_xml(ev_handle)
                        if xml_str:
                            parsed = self._parse_event_xml(xml_str, channel)
                            if parsed and parsed["recordId"] > last_rec_id:
                                channel_events.append(parsed)
                                max_seen = max(max_seen, parsed["recordId"])
                    finally:
                        wevt.EvtClose(ev_handle)

                # Keep chronological order if reverse direction was used on initial poll
                channel_events.sort(key=lambda e: e["recordId"])
                collected.extend(channel_events)
                if max_seen > last_rec_id:
                    self.bookmarks[channel] = max_seen
                self.collection_errors.pop(channel, None)
            finally:
                wevt.EvtClose(h_query)

        if collected:
            self._save_bookmarks()
        return collected

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<msg>.+)$"
)

MONTH_FMT = "%b %d %H:%M:%S"


class NormalizationError(Exception):
    """Raised when a line cannot be normalized."""


@dataclass(slots=True)
class ParsedSyslog:
    pri: Optional[int]
    timestamp: str
    host: str
    message: str


class LogNormalizer:
    def detect_format(self, raw_line: str) -> str:
        line = raw_line.lstrip()
        if line.startswith("{"):
            return "json"
        return "syslog"

    def normalize_line(self, raw_line: str) -> dict[str, Any]:
        line = raw_line.strip()
        if not line:
            raise NormalizationError("empty line")

        fmt = self.detect_format(line)
        if fmt == "json":
            return self._normalize_json(line)
        return self._normalize_syslog(line)

    def _normalize_json(self, line: str) -> dict[str, Any]:
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise NormalizationError(f"invalid JSON: {exc.msg}") from exc

        system = payload.get("System", {})
        event_data = payload.get("EventData", {})
        rendering = payload.get("RenderingInfo", {})
        openwec = payload.get("OpenWEC", {})

        event_id = self._to_int(system.get("EventID"))

        record = {
            "@timestamp": self._format_utc(self._parse_datetime(system.get("TimeCreated"))),
            "event.type": self._json_event_type(event_id),
            "event.category": self._json_event_category(event_id),
            "event.outcome": self._json_event_outcome(rendering.get("Keywords")),
            "message": self._pick_message(rendering.get("Message"), f"Windows event {event_id or 'unknown'}"),
        }

        source_ip = self._clean_optional(event_data.get("IpAddress")) or self._clean_optional(openwec.get("IpAddress"))
        user_name = self._clean_optional(event_data.get("TargetUserName")) or self._clean_optional(event_data.get("SubjectUserName"))
        host_name = self._clean_optional(system.get("Computer"))
        log_level = self._clean_optional(self._normalize_level(rendering.get("Level")))

        self._set_optional(record, "source.ip", source_ip)
        self._set_optional(record, "user.name", user_name)
        self._set_optional(record, "host.name", host_name)
        self._set_optional(record, "log.level", log_level)
        return record

    def _normalize_syslog(self, line: str) -> dict[str, Any]:
        parsed = self._parse_syslog_line(line)
        pri_level = self._pri_to_level(parsed.pri)
        cef = self._parse_cef(parsed.message)

        message_text = parsed.message
        extensions: dict[str, str] = {}
        cef_name = ""
        cef_signature = ""
        cef_severity: Optional[str] = None

        if cef is not None:
            message_text = cef.get("extensions", {}).get("msg") or cef.get("name") or parsed.message
            extensions = cef.get("extensions", {})
            cef_name = " ".join(filter(None, [cef.get("signature"), cef.get("name")])).strip()
            cef_signature = cef.get("signature", "")
            cef_severity = self._cef_to_level(cef.get("severity"))

        text_for_rules = " ".join(filter(None, [message_text, cef_name, cef_signature])).lower()
        act = (extensions.get("act") or "").strip().lower()

        record = {
            "@timestamp": self._format_utc(self._parse_syslog_timestamp(parsed.timestamp)),
            "event.type": self._syslog_event_type(act, text_for_rules),
            "event.category": self._syslog_event_category(text_for_rules),
            "event.outcome": self._syslog_event_outcome(act, text_for_rules),
            "message": message_text,
        }

        self._set_optional(record, "source.ip", self._clean_optional(extensions.get("src")))
        self._set_optional(record, "user.name", self._clean_optional(extensions.get("suser")))
        self._set_optional(record, "host.name", self._clean_optional(parsed.host))
        self._set_optional(record, "log.level", cef_severity or pri_level)
        return record

    def _parse_syslog_line(self, line: str) -> ParsedSyslog:
        match = SYSLOG_RE.match(line)
        if not match:
            raise NormalizationError("invalid RFC3164 syslog line")

        pri_text = match.group("pri")
        pri = int(pri_text) if pri_text is not None else None
        return ParsedSyslog(
            pri=pri,
            timestamp=match.group("ts"),
            host=match.group("host"),
            message=match.group("msg"),
        )

    def _parse_cef(self, message: str) -> Optional[dict[str, Any]]:
        if not message.startswith("CEF:"):
            return None

        parts = self._split_cef(message)
        if len(parts) < 8:
            return None

        return {
            "version": parts[0].split(":", 1)[1],
            "device_vendor": parts[1],
            "device_product": parts[2],
            "device_version": parts[3],
            "signature": parts[4],
            "name": parts[5],
            "severity": parts[6],
            "extensions": self._parse_cef_extensions(parts[7]),
        }

    def _split_cef(self, message: str) -> list[str]:
        parts: list[str] = []
        current: list[str] = []
        escaped = False
        for char in message:
            if escaped:
                current.append(char)
                escaped = False
                continue
            if char == "\\":
                escaped = True
                current.append(char)
                continue
            if char == "|":
                parts.append("".join(current))
                current = []
                continue
            current.append(char)
        parts.append("".join(current))
        return parts

    def _parse_cef_extensions(self, extension_str: str) -> dict[str, str]:
        if not extension_str:
            return {}

        matches = list(re.finditer(r"(?P<key>[A-Za-z0-9_.-]+)=", extension_str))
        if not matches:
            return {}

        parsed: dict[str, str] = {}
        for index, match in enumerate(matches):
            key = match.group("key")
            value_start = match.end()
            value_end = matches[index + 1].start() if index + 1 < len(matches) else len(extension_str)
            value = extension_str[value_start:value_end].strip()
            parsed[key] = value
        return parsed

    def _json_event_type(self, event_id: Optional[int]) -> str:
        if event_id in {4624, 4648, 4625, 4688}:
            return "start"
        if event_id in {4634, 4647, 4689}:
            return "end"
        if event_id is not None and 4720 <= event_id <= 4767:
            return "info"
        return "info"

    def _json_event_category(self, event_id: Optional[int]) -> str:
        if event_id in {4624, 4625, 4634, 4647, 4648}:
            return "authentication"
        if event_id in {4688, 4689}:
            return "process"
        if event_id is not None and 4720 <= event_id <= 4767:
            return "host"
        return "host"

    def _json_event_outcome(self, keywords: Any) -> str:
        joined = " ".join(keywords) if isinstance(keywords, list) else str(keywords or "")
        lowered = joined.lower()
        if "audit success" in lowered:
            return "success"
        if "audit failure" in lowered:
            return "failure"
        return "unknown"

    def _syslog_event_type(self, act: str, text: str) -> str:
        if act in {"allow", "allowed", "accept", "accepted"}:
            return "allowed"
        if act in {"deny", "denied", "blocked", "block"}:
            return "denied"
        if any(token in text for token in ["logoff", "logout", "signed out"]):
            return "end"
        if any(token in text for token in ["logon", "login", "logged on", "auth", "authentication"]):
            return "start"
        return "info"

    def _syslog_event_category(self, text: str) -> str:
        if any(token in text for token in ["authentication", "auth", "logon", "login", "logged on", "logoff", "logout"]):
            return "authentication"
        if any(token in text for token in ["traffic", "connection", "session", "network"]):
            return "network"
        if any(token in text for token in ["process", "execution", "started process", "process creation"]):
            return "process"
        return "host"

    def _syslog_event_outcome(self, act: str, text: str) -> str:
        if act in {"allow", "allowed", "accept", "accepted"} or any(token in text for token in ["success", "allowed", "audit success"]):
            return "success"
        if act in {"deny", "denied", "blocked", "block"} or any(token in text for token in ["failure", "failed", "denied", "audit failure"]):
            return "failure"
        return "unknown"

    def _parse_syslog_timestamp(self, ts: str) -> datetime:
        now = datetime.now(timezone.utc)
        try:
            parsed = datetime.strptime(f"{now.year} {ts}", f"%Y {MONTH_FMT}").replace(tzinfo=timezone.utc)
        except ValueError:
            return now

        if parsed > now and (parsed - now).days >= 1:
            parsed = parsed.replace(year=parsed.year - 1)
        return parsed

    def _parse_datetime(self, value: Any) -> datetime:
        if isinstance(value, dict):
            candidate = value.get("SystemTime")
        else:
            candidate = value

        if not candidate:
            return datetime.now(timezone.utc)

        text = str(candidate).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"

        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return datetime.now(timezone.utc)

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    def _format_utc(self, dt: datetime) -> str:
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def _normalize_level(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        lowered = str(value).strip().lower()
        mapping = {
            "information": "info",
            "informational": "info",
            "warning": "warning",
            "error": "error",
            "critical": "critical",
            "debug": "debug",
            "notice": "notice",
        }
        return mapping.get(lowered, lowered or None)

    def _pri_to_level(self, pri: Optional[int]) -> Optional[str]:
        if pri is None:
            return None
        severity = pri % 8
        mapping = {
            0: "critical",
            1: "critical",
            2: "critical",
            3: "error",
            4: "warning",
            5: "notice",
            6: "info",
            7: "debug",
        }
        return mapping.get(severity)

    def _cef_to_level(self, severity: Any) -> Optional[str]:
        if severity is None:
            return None
        try:
            numeric = int(str(severity).strip())
        except ValueError:
            return self._normalize_level(severity)

        if numeric >= 8:
            return "error"
        if numeric >= 5:
            return "warning"
        return "info"

    def _to_int(self, value: Any) -> Optional[int]:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _pick_message(self, value: Any, fallback: str) -> str:
        text = str(value or "").strip()
        return text or fallback

    def _clean_optional(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        text = str(value).strip()
        if not text or text == "-" or text == "S-1-0-0":
            return None
        return text

    def _set_optional(self, record: Dict[str, Any], key: str, value: Optional[str]) -> None:
        if value is not None:
            record[key] = value

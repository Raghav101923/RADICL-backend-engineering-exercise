from __future__ import annotations

import json
from pathlib import Path

from log_normalizer.normalizer import LogNormalizer

ROOT = Path(__file__).resolve().parent.parent


def test_windows_event_mapping() -> None:
    normalizer = LogNormalizer()
    payload = (ROOT / "fixtures" / "sample-4688.json").read_text(encoding="utf-8")
    record = normalizer.normalize_line(payload)

    assert record["event.type"] == "start"
    assert record["event.category"] == "process"
    assert record["event.outcome"] == "success"
    assert record["source.ip"] == "192.168.1.10"
    assert record["user.name"] == "DC01$"
    assert record["host.name"] == "dc01.contoso.local"
    assert record["log.level"] == "info"


def test_syslog_cef_mapping() -> None:
    normalizer = LogNormalizer()
    payload = (ROOT / "fixtures" / "sample-traffic.log").read_text(encoding="utf-8").strip()
    record = normalizer.normalize_line(payload)

    assert record["event.type"] == "allowed"
    assert record["event.category"] == "network"
    assert record["event.outcome"] == "success"
    assert record["source.ip"] == "192.168.1.100"
    assert record["user.name"] == "jdoe"
    assert record["host.name"] == "192.168.1.1"
    assert record["log.level"] == "info"


def test_invalid_json_raises() -> None:
    normalizer = LogNormalizer()
    try:
        normalizer.normalize_line('{"broken": }')
    except Exception as exc:
        assert "invalid JSON" in str(exc)
    else:
        raise AssertionError("expected an exception")

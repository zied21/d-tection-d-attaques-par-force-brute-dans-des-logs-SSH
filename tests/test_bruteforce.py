"""Tests for brute-force detection."""

from __future__ import annotations

from datetime import datetime, timedelta

from src.detectors import BruteForceDetector, Severity
from src.models import EventType, LogEntry


def make_entry(minute: int, ip: str = "1.1.1.1", user: str = "root", event_type: EventType = EventType.FAILED_PASSWORD) -> LogEntry:
    return LogEntry(
        timestamp=datetime(2025, 1, 1, 0, minute, 0),
        ip=ip,
        username=user,
        event_type=event_type,
    )


def test_bruteforce_positive() -> None:
    entries = [make_entry(i) for i in range(5)]
    detector = BruteForceDetector(threshold=5, window_minutes=10)
    alerts = detector.detect(entries)
    assert len(alerts) == 1
    assert alerts[0].rule_type == "Brute Force"
    assert alerts[0].ip == "1.1.1.1"
    assert alerts[0].event_count == 5
    assert alerts[0].severity in {Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL}


def test_bruteforce_negative() -> None:
    entries = [make_entry(i) for i in range(4)]
    detector = BruteForceDetector(threshold=5, window_minutes=10)
    alerts = detector.detect(entries)
    assert alerts == []


def test_bruteforce_boundary() -> None:
    entries = [make_entry(i) for i in range(4)]
    detector = BruteForceDetector(threshold=5, window_minutes=10)
    assert detector.detect(entries) == []
    entries.append(make_entry(4))
    alerts = detector.detect(entries)
    assert len(alerts) == 1
    assert alerts[0].event_count == 5


def test_bruteforce_sliding_window_expires() -> None:
    entries = [
        make_entry(0),
        make_entry(1),
        make_entry(2),
        make_entry(20),  # old events should have expired
        make_entry(21),
    ]
    detector = BruteForceDetector(threshold=4, window_minutes=10)
    alerts = detector.detect(entries)
    assert alerts == []


def test_bruteforce_ignores_success() -> None:
    entries = [make_entry(i) for i in range(4)]
    entries.append(make_entry(4, event_type=EventType.ACCEPTED_PASSWORD))
    detector = BruteForceDetector(threshold=5, window_minutes=10)
    assert detector.detect(entries) == []

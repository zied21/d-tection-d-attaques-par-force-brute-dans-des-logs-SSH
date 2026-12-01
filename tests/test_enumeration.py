"""Tests for user enumeration detection."""

from __future__ import annotations

from datetime import datetime

from src.detectors import Severity, UserEnumerationDetector
from src.models import EventType, LogEntry


def make_entry(minute: int, user: str, ip: str = "2.2.2.2", event_type: EventType = EventType.INVALID_USER) -> LogEntry:
    return LogEntry(
        timestamp=datetime(2025, 1, 1, 0, minute, 0),
        ip=ip,
        username=user,
        event_type=event_type,
    )


def test_enumeration_positive() -> None:
    entries = [make_entry(i, user=f"user{i}") for i in range(5)]
    detector = UserEnumerationDetector(user_threshold=5, window_minutes=10)
    alerts = detector.detect(entries)
    assert len(alerts) == 1
    assert alerts[0].rule_type == "User Enumeration"
    assert alerts[0].event_count == 5
    assert alerts[0].severity in {Severity.MEDIUM, Severity.HIGH}


def test_enumeration_negative() -> None:
    entries = [make_entry(i, user=f"user{i}") for i in range(4)]
    detector = UserEnumerationDetector(user_threshold=5, window_minutes=10)
    assert detector.detect(entries) == []


def test_enumeration_boundary_distinct_users() -> None:
    entries = [make_entry(0, "u1"), make_entry(1, "u2"), make_entry(2, "u3"), make_entry(3, "u4")]
    detector = UserEnumerationDetector(user_threshold=5, window_minutes=10)
    assert detector.detect(entries) == []
    entries.append(make_entry(4, "u5"))
    alerts = detector.detect(entries)
    assert len(alerts) == 1
    assert alerts[0].event_count == 5


def test_enumeration_repeated_same_user_not_distinct() -> None:
    entries = [make_entry(i, user="root") for i in range(10)]
    detector = UserEnumerationDetector(user_threshold=5, window_minutes=10)
    assert detector.detect(entries) == []


def test_enumeration_sliding_window_expires() -> None:
    entries = [
        make_entry(0, "u1"),
        make_entry(1, "u2"),
        make_entry(2, "u3"),
        make_entry(20, "u4"),  # u1-u3 expired
        make_entry(21, "u5"),
    ]
    detector = UserEnumerationDetector(user_threshold=4, window_minutes=10)
    assert detector.detect(entries) == []

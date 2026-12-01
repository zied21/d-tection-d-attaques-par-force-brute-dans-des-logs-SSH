"""Tests for compromise detection."""

from __future__ import annotations

from datetime import datetime

from src.detectors import CompromiseDetector, Severity
from src.models import EventType, LogEntry


def failure(minute: int, ip: str = "3.3.3.3", user: str = "root") -> LogEntry:
    return LogEntry(datetime(2025, 1, 1, 0, minute, 0), ip, user, EventType.FAILED_PASSWORD)


def success(minute: int, ip: str = "3.3.3.3", user: str = "root") -> LogEntry:
    return LogEntry(datetime(2025, 1, 1, 0, minute, 0), ip, user, EventType.ACCEPTED_PASSWORD)


def test_compromise_positive() -> None:
    entries = [failure(0), failure(1), failure(2), success(3)]
    detector = CompromiseDetector(failure_threshold=3, window_minutes=10)
    alerts = detector.detect(entries)
    assert len(alerts) == 1
    assert alerts[0].severity == Severity.CRITICAL
    assert alerts[0].rule_type == "Suspected Compromise"
    assert alerts[0].ip == "3.3.3.3"


def test_compromise_negative_no_success() -> None:
    entries = [failure(0), failure(1), failure(2), failure(3)]
    detector = CompromiseDetector(failure_threshold=3, window_minutes=10)
    assert detector.detect(entries) == []


def test_compromise_boundary() -> None:
    entries = [failure(0), failure(1), success(2)]
    detector = CompromiseDetector(failure_threshold=3, window_minutes=10)
    assert detector.detect(entries) == []
    entries = [failure(0), failure(1), failure(2), success(3)]
    assert len(detector.detect(entries)) == 1


def test_compromise_only_before_success_and_same_ip() -> None:
    entries = [
        failure(0, ip="1.1.1.1"),
        failure(1, ip="1.1.1.1"),
        failure(2, ip="1.1.1.1"),
        success(3, ip="2.2.2.2"),  # different IP
        failure(4, ip="1.1.1.1"),  # after success for ip1
    ]
    detector = CompromiseDetector(failure_threshold=3, window_minutes=10)
    assert detector.detect(entries) == []


def test_compromise_window_expires() -> None:
    entries = [failure(0), failure(1), failure(2), success(30)]
    detector = CompromiseDetector(failure_threshold=3, window_minutes=10)
    assert detector.detect(entries) == []

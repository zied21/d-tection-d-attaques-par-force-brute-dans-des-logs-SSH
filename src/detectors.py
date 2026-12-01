"""Detection rules for suspicious SSH authentication activity."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import IntEnum

from .models import EventType, LogEntry


class Severity(IntEnum):
    """Alert severity ordered from least to most critical."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


@dataclass
class Alert:
    """Alert raised by a detector."""

    severity: Severity
    rule_type: str
    ip: str
    event_count: int
    start: datetime
    end: datetime
    description: str

    def to_dict(self) -> dict[str, str | int]:
        """Convert alert to a serializable dictionary."""
        return {
            "severity": str(self.severity),
            "rule_type": self.rule_type,
            "ip": self.ip,
            "event_count": self.event_count,
            "start": self.start.isoformat(sep=" "),
            "end": self.end.isoformat(sep=" "),
            "description": self.description,
        }


class Detector(ABC):
    """Abstract base class for all detectors."""

    @abstractmethod
    def detect(self, entries: list[LogEntry]) -> list[Alert]:
        """Detect suspicious activity and return alerts."""


class BruteForceDetector(Detector):
    """Detect many failed authentications from one IP in a sliding window.

    Algorithm: for each IP, keep failures in a deque ordered by time. For each
    new failure, append it and pop left while the oldest event is outside the
    window T. If the deque size reaches N, emit an alert. A cooldown prevents
    duplicate alerts for the same IP while the window remains above threshold.

    Complexity: O(E) total for E events per run, because each event is pushed
    and popped at most once from its IP deque.
    """

    def __init__(self, threshold: int = 5, window_minutes: int = 10) -> None:
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        if window_minutes < 1:
            raise ValueError("window_minutes must be >= 1")
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def detect(self, entries: list[LogEntry]) -> list[Alert]:
        alerts: list[Alert] = []
        windows: dict[str, deque[LogEntry]] = defaultdict(deque)
        active_alert_until: dict[str, datetime] = {}

        in_episode: dict[str, bool] = defaultdict(bool)

        for entry in sorted(entries, key=lambda e: e.timestamp):
            if not entry.is_failure:
                continue
            window = windows[entry.ip]
            window.append(entry)
            self._trim(window, entry.timestamp)

            if len(window) >= self.threshold:
                if in_episode[entry.ip]:
                    continue
                start = window[0].timestamp
                end = window[-1].timestamp
                severity = self._severity(len(window))
                alerts.append(
                    Alert(
                        severity=severity,
                        rule_type="Brute Force",
                        ip=entry.ip,
                        event_count=len(window),
                        start=start,
                        end=end,
                        description=(
                            f"{entry.ip} generated {len(window)} failed authentication "
                            f"attempts within {int(self.window.total_seconds() // 60)} minutes."
                        ),
                    )
                )
                in_episode[entry.ip] = True
            else:
                in_episode[entry.ip] = False

        return alerts

    def _trim(self, window: deque[LogEntry], now: datetime) -> None:
        limit = now - self.window
        while window and window[0].timestamp < limit:
            window.popleft()

    @staticmethod
    def _severity(count: int) -> Severity:
        if count >= 20:
            return Severity.CRITICAL
        if count >= 10:
            return Severity.HIGH
        if count >= 5:
            return Severity.MEDIUM
        return Severity.LOW


class UserEnumerationDetector(Detector):
    """Detect attempts against many distinct usernames from one IP.

    Uses a per-IP deque of events and a username counter. Expired events are
    removed before evaluation. Distinct usernames are counted, so repeating the
    same username does not inflate the count.

    Complexity: O(E) amortized for E relevant events.
    """

    def __init__(self, user_threshold: int = 5, window_minutes: int = 10) -> None:
        if user_threshold < 1:
            raise ValueError("user_threshold must be >= 1")
        if window_minutes < 1:
            raise ValueError("window_minutes must be >= 1")
        self.user_threshold = user_threshold
        self.window = timedelta(minutes=window_minutes)

    def detect(self, entries: list[LogEntry]) -> list[Alert]:
        alerts: list[Alert] = []
        windows: dict[str, deque[LogEntry]] = defaultdict(deque)
        user_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        active_alert_until: dict[str, datetime] = {}

        relevant = {
            EventType.FAILED_PASSWORD,
            EventType.INVALID_USER,
            EventType.ACCEPTED_PASSWORD,
        }

        in_episode: dict[str, bool] = defaultdict(bool)

        for entry in sorted(entries, key=lambda e: e.timestamp):
            if entry.event_type not in relevant:
                continue

            window = windows[entry.ip]
            counts = user_counts[entry.ip]
            window.append(entry)
            counts[entry.username] += 1
            self._trim(window, counts, entry.timestamp)

            distinct_users = len(counts)
            if distinct_users >= self.user_threshold:
                if in_episode[entry.ip]:
                    continue
                start = window[0].timestamp if window else entry.timestamp
                end = window[-1].timestamp if window else entry.timestamp
                alerts.append(
                    Alert(
                        severity=Severity.HIGH if distinct_users >= 10 else Severity.MEDIUM,
                        rule_type="User Enumeration",
                        ip=entry.ip,
                        event_count=distinct_users,
                        start=start,
                        end=end,
                        description=(
                            f"{entry.ip} attempted authentication with {distinct_users} distinct "
                            f"usernames within {int(self.window.total_seconds() // 60)} minutes."
                        ),
                    )
                )
                in_episode[entry.ip] = True
            else:
                in_episode[entry.ip] = False

        return alerts

    def _trim(self, window: deque[LogEntry], counts: dict[str, int], now: datetime) -> None:
        limit = now - self.window
        while window and window[0].timestamp < limit:
            old = window.popleft()
            counts[old.username] -= 1
            if counts[old.username] <= 0:
                del counts[old.username]


class CompromiseDetector(Detector):
    """Detect a successful login after prior failures from the same IP.

    For the same IP, failures are kept in a sliding window. When a successful
    login occurs, only failures strictly before the success and inside the
    configured previous window are considered. If there are at least
    failure_threshold failures, emit a CRITICAL alert.

    Complexity: O(E) amortized.
    """

    def __init__(self, failure_threshold: int = 3, window_minutes: int = 10) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if window_minutes < 1:
            raise ValueError("window_minutes must be >= 1")
        self.failure_threshold = failure_threshold
        self.window = timedelta(minutes=window_minutes)

    def detect(self, entries: list[LogEntry]) -> list[Alert]:
        alerts: list[Alert] = []
        failures: dict[str, deque[LogEntry]] = defaultdict(deque)

        for entry in sorted(entries, key=lambda e: e.timestamp):
            ip_failures = failures[entry.ip]
            self._trim(ip_failures, entry.timestamp)

            if entry.is_failure:
                ip_failures.append(entry)
                continue

            if entry.event_type == EventType.ACCEPTED_PASSWORD:
                previous_failures = [f for f in ip_failures if f.timestamp < entry.timestamp]
                if len(previous_failures) >= self.failure_threshold:
                    start = previous_failures[0].timestamp
                    alerts.append(
                        Alert(
                            severity=Severity.CRITICAL,
                            rule_type="Suspected Compromise",
                            ip=entry.ip,
                            event_count=len(previous_failures),
                            start=start,
                            end=entry.timestamp,
                            description=(
                                f"Successful login for '{entry.username}' from {entry.ip} after "
                                f"{len(previous_failures)} failed attempts within "
                                f"{int(self.window.total_seconds() // 60)} minutes."
                            ),
                        )
                    )
                    # Avoid repeated compromise alerts from the same stale failure burst.
                    ip_failures.clear()

        return alerts

    def _trim(self, window: deque[LogEntry], now: datetime) -> None:
        limit = now - self.window
        while window and window[0].timestamp < limit:
            window.popleft()

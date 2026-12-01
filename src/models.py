"""Data models for SSH log analysis."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


# The SSH logs from Loghub do not include a year. We use an explicit year
# for all parsed timestamps and document this choice in the README/report.
LOG_YEAR = 2025


class EventType(str, Enum):
    """Authentication-related SSH event types."""

    FAILED_PASSWORD = "failed_password"  # nosec B105
    INVALID_USER = "invalid_user"
    ACCEPTED_PASSWORD = "accepted_password"  # nosec B105
    DISCONNECTED_AUTH = "disconnected_auth"
    CONNECTION_CLOSED = "connection_closed"
    OTHER = "other"


@dataclass(frozen=True)
class LogEntry:
    """Immutable representation of a parsed SSH log entry."""

    timestamp: datetime
    ip: str
    username: str
    event_type: EventType

    @property
    def is_failure(self) -> bool:
        """Return True when the event is an authentication failure."""
        return self.event_type in {EventType.FAILED_PASSWORD, EventType.INVALID_USER}

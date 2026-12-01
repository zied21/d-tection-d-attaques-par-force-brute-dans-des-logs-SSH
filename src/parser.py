"""SSH log parsing utilities."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from .models import LOG_YEAR, EventType, LogEntry

# Example:
# Dec 10 06:55:46 LabSZ-server sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2
LOG_PATTERN = re.compile(
    r"^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>[A-Za-z0-9_\-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

FAILED_INVALID_RE = re.compile(
    r"Failed password for invalid user\s+(?P<user>\S+)\s+from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
FAILED_VALID_RE = re.compile(
    r"Failed password for\s+(?P<user>\S+)\s+from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED_RE = re.compile(
    r"Accepted password for\s+(?P<user>\S+)\s+from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
DISCONNECTED_AUTH_RE = re.compile(
    r"(?:Received disconnect|Disconnected) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}).*?(?:preauth|authenticating)"
    r"|Disconnected from authenticating user (?P<user>\S+) (?P<ip2>\d{1,3}(?:\.\d{1,3}){3})"
)
CONNECTION_CLOSED_RE = re.compile(
    r"Connection closed by(?: authenticating user (?P<user>\S+))? (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


class LogParser:
    """Parse SSH log files line by line into LogEntry objects."""

    def __init__(self, log_path: str | Path, year: int = LOG_YEAR) -> None:
        self.log_path = Path(log_path)
        self.year = year
        self.total_lines = 0
        self.parsed_lines = 0
        self.ignored_lines = 0

    def parse(self) -> Iterator[LogEntry]:
        """Yield parsed LogEntry objects from the log file.

        The file is read line by line with a generator to avoid loading the
        whole file into memory. Malformed or irrelevant lines are ignored and
        counted, but they never stop parsing.
        """
        self.total_lines = 0
        self.parsed_lines = 0
        self.ignored_lines = 0

        if not self.log_path.exists():
            raise FileNotFoundError(f"Log file not found: {self.log_path}")
        if not self.log_path.is_file():
            raise ValueError(f"Log path is not a file: {self.log_path}")

        with self.log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                self.total_lines += 1
                entry = self._parse_line(raw_line.rstrip("\n"))
                if entry is None:
                    self.ignored_lines += 1
                    continue
                self.parsed_lines += 1
                yield entry

    def _parse_line(self, line: str) -> LogEntry | None:
        """Parse a single log line. Return None when irrelevant or malformed."""
        if not line.strip():
            return None

        match = LOG_PATTERN.match(line)
        if not match:
            return None

        timestamp = self._parse_timestamp(
            match.group("month"), match.group("day"), match.group("time")
        )
        if timestamp is None:
            return None

        message = match.group("message")
        event = self._classify_message(message)
        if event is None:
            return None

        event_type, username, ip = event
        if not ip or not username:
            return None

        return LogEntry(
            timestamp=timestamp,
            ip=ip,
            username=username,
            event_type=event_type,
        )

    def _parse_timestamp(self, month: str, day: str, time_str: str) -> datetime | None:
        """Build a datetime using the configured explicit year."""
        try:
            dt = datetime.strptime(
                f"{self.year} {month} {day} {time_str}",
                "%Y %b %d %H:%M:%S",
            )
            return dt
        except ValueError:
            return None

    def _classify_message(self, message: str) -> tuple[EventType, str, str] | None:
        """Classify an SSH message and extract username/IP when relevant."""
        match = FAILED_INVALID_RE.search(message)
        if match:
            return EventType.INVALID_USER, match.group("user"), match.group("ip")

        match = FAILED_VALID_RE.search(message)
        if match:
            return EventType.FAILED_PASSWORD, match.group("user"), match.group("ip")

        match = ACCEPTED_RE.search(message)
        if match:
            return EventType.ACCEPTED_PASSWORD, match.group("user"), match.group("ip")

        match = DISCONNECTED_AUTH_RE.search(message)
        if match:
            ip = match.group("ip") or match.group("ip2")
            user = match.group("user") or "unknown"
            return EventType.DISCONNECTED_AUTH, user, ip

        match = CONNECTION_CLOSED_RE.search(message)
        if match:
            user = match.group("user") or "unknown"
            return EventType.CONNECTION_CLOSED, user, match.group("ip")

        return None

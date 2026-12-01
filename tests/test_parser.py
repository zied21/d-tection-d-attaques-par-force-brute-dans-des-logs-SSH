"""Tests for SSH log parsing."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.models import EventType
from src.parser import LogParser


def write_log(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "sample.log"
    path.write_text(content, encoding="utf-8")
    return path


def test_parse_failed_password_existing_user(tmp_path: Path) -> None:
    path = write_log(
        tmp_path,
        "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 1.2.3.4 port 38926 ssh2\n",
    )
    parser = LogParser(path, year=2025)
    entries = list(parser.parse())
    assert len(entries) == 1
    assert entries[0].event_type == EventType.FAILED_PASSWORD
    assert entries[0].ip == "1.2.3.4"
    assert entries[0].username == "root"
    assert entries[0].timestamp.year == 2025


def test_parse_failed_password_invalid_user(tmp_path: Path) -> None:
    path = write_log(
        tmp_path,
        "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2\n",
    )
    parser = LogParser(path, year=2025)
    entries = list(parser.parse())
    assert entries[0].event_type == EventType.INVALID_USER
    assert entries[0].username == "webmaster"


def test_parse_accepted_password(tmp_path: Path) -> None:
    path = write_log(
        tmp_path,
        "Dec 10 07:08:28 LabSZ sshd[24208]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2\n",
    )
    parser = LogParser(path, year=2025)
    entries = list(parser.parse())
    assert entries[0].event_type == EventType.ACCEPTED_PASSWORD
    assert entries[0].username == "fztu"


def test_malformed_lines_are_ignored(tmp_path: Path) -> None:
    path = write_log(
        tmp_path,
        "\n"
        "not a syslog line\n"
        "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 1.2.3.4 port 38926 ssh2\n"
        "Dec 10 99:99:99 LabSZ sshd[24200]: Failed password for root from 1.2.3.4 port 38926 ssh2\n",
    )
    parser = LogParser(path, year=2025)
    entries = list(parser.parse())
    assert len(entries) == 1
    assert parser.total_lines == 4
    assert parser.parsed_lines == 1
    assert parser.ignored_lines == 3


def test_parser_counters(tmp_path: Path) -> None:
    path = write_log(
        tmp_path,
        "Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "Dec 10 06:55:47 LabSZ sshd[1]: pam_unix(sshd:session): session opened for user root by (uid=0)\n"
        "Dec 10 06:55:48 LabSZ sshd[1]: Accepted password for admin from 5.6.7.8 port 22 ssh2\n",
    )
    parser = LogParser(path, year=2025)
    entries = list(parser.parse())
    assert parser.total_lines == 3
    assert parser.parsed_lines == 2
    assert parser.ignored_lines == 1
    assert len(entries) == 2


def test_missing_file_raises(tmp_path: Path) -> None:
    parser = LogParser(tmp_path / "missing.log")
    with pytest.raises(FileNotFoundError):
        list(parser.parse())


def test_timestamp_and_missing_info(tmp_path: Path) -> None:
    path = write_log(
        tmp_path,
        "Dec 10 07:08:28 LabSZ sshd[24208]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2\n"
        "Dec 10 07:08:29 LabSZ sshd[24208]: Failed password for invalid user  from 119.137.62.142 port 49116 ssh2\n",
    )
    parser = LogParser(path, year=2024)
    entries = list(parser.parse())
    assert len(entries) == 1
    assert entries[0].timestamp.year == 2024
    assert entries[0].timestamp.month == 12
    assert entries[0].timestamp.day == 10
    assert entries[0].timestamp.hour == 7

"""Detection engine orchestration."""

from __future__ import annotations

from .detectors import Alert, Detector
from .models import LogEntry


class DetectionEngine:
    """Execute detectors and aggregate alerts."""

    def __init__(self, detectors: list[Detector] | None = None) -> None:
        self.detectors: list[Detector] = list(detectors or [])

    def add_detector(self, detector: Detector) -> None:
        """Register a detector."""
        self.detectors.append(detector)

    def run(self, entries: list[LogEntry]) -> list[Alert]:
        """Run all detectors and return alerts sorted by severity then date."""
        alerts: list[Alert] = []
        for detector in self.detectors:
            alerts.extend(detector.detect(entries))
        alerts.sort(key=lambda alert: (-int(alert.severity), alert.start, alert.end, alert.ip))
        return alerts

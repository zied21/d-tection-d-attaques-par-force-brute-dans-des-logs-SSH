"""Main entry point for SSH brute-force detection project."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from src.detectors import BruteForceDetector, CompromiseDetector, UserEnumerationDetector
from src.engine import DetectionEngine
from src.parser import LogParser
from src.report import ReportGenerator
from src.statistics import StatsAnalyzer


def positive_int(value: str) -> int:
    """Argparse type for positive integers."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer value: {value!r}") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("value must be >= 1")
    return parsed


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse and validate command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Analyze SSH logs and detect brute-force related suspicious activity."
    )
    parser.add_argument("logfile", help="Path to the SSH log file to analyze")
    parser.add_argument(
        "--threshold",
        type=positive_int,
        default=5,
        help="Number of failed attempts for brute-force detection (default: 5)",
    )
    parser.add_argument(
        "--window",
        type=positive_int,
        default=10,
        help="Sliding window size in minutes (default: 10)",
    )
    parser.add_argument(
        "--users",
        type=positive_int,
        default=5,
        help="Distinct username threshold for enumeration detection (default: 5)",
    )
    parser.add_argument(
        "--output",
        default="reports/report.md",
        help="Output report path (default: reports/report.md)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the full analysis pipeline."""
    args = parse_args(argv)
    log_path = Path(args.logfile)
    report_path = Path(args.output)
    figures_dir = report_path.parent / "figures"

    try:
        parser = LogParser(log_path)
        # Parse line by line via generator; materialize entries for detection/stats.
        # The parser itself never loads the whole file into memory at once.
        entries = list(parser.parse())

        detectors = [
            BruteForceDetector(threshold=args.threshold, window_minutes=args.window),
            UserEnumerationDetector(user_threshold=args.users, window_minutes=args.window),
            CompromiseDetector(failure_threshold=max(2, args.threshold // 2), window_minutes=args.window),
        ]
        engine = DetectionEngine(detectors)
        alerts = engine.run(entries)

        analyzer = StatsAnalyzer(entries)
        chart_paths = analyzer.generate_charts(figures_dir)

        analysis_datetime = datetime.now().astimezone()
        generator = ReportGenerator(report_path)
        generated_report = generator.generate(
            log_path=log_path,
            parser=parser,
            analyzer=analyzer,
            alerts=alerts,
            chart_paths=chart_paths,
            analysis_datetime=analysis_datetime,
        )

        severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for alert in alerts:
            severity_counts[str(alert.severity)] += 1

        print("=== SSH Brute-Force Detector ===")
        print(f"Log file: {log_path}")
        print(f"Lines read: {parser.total_lines}")
        print(f"Lines parsed: {parser.parsed_lines}")
        print(f"Lines ignored: {parser.ignored_lines}")
        print(f"Events analyzed: {len(entries)}")
        print(f"Alerts generated: {len(alerts)}")
        for sev, count in severity_counts.items():
            print(f"  - {sev}: {count}")
        print(f"Charts: {len(chart_paths)} generated in {figures_dir}")
        print(f"Report: {generated_report}")
        return 0

    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"File system error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted by user.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

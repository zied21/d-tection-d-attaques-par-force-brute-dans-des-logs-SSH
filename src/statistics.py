"""Statistical analysis and chart generation for SSH logs."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

from .models import EventType, LogEntry


class StatsAnalyzer:
    """Compute pandas statistics and matplotlib charts from log entries."""

    def __init__(self, entries: list[LogEntry]) -> None:
        self.entries = entries
        self.df = self._build_dataframe(entries)

    @staticmethod
    def _build_dataframe(entries: list[LogEntry]) -> pd.DataFrame:
        rows = [
            {
                "timestamp": e.timestamp,
                "ip": e.ip,
                "username": e.username,
                "event_type": e.event_type.value,
                "is_failure": e.is_failure,
                "is_invalid_user": e.event_type == EventType.INVALID_USER,
            }
            for e in entries
        ]
        df = pd.DataFrame(rows)
        if df.empty:
            df = pd.DataFrame(
                columns=[
                    "timestamp",
                    "ip",
                    "username",
                    "event_type",
                    "is_failure",
                    "is_invalid_user",
                ]
            )
        else:
            df["timestamp"] = pd.to_datetime(df["timestamp"])
        return df

    def top_failed_ips(self, top_n: int = 10) -> pd.DataFrame:
        """Return top N IPs by authentication failures."""
        failures = self.df[self.df["is_failure"]]
        if failures.empty:
            return pd.DataFrame(columns=["ip", "failures"])
        return (
            failures.groupby("ip")
            .size()
            .reset_index(name="failures")
            .sort_values(["failures", "ip"], ascending=[False, True])
            .head(top_n)
            .reset_index(drop=True)
        )

    def hourly_distribution(self) -> pd.DataFrame:
        """Return hourly distribution of authentication attempts."""
        hours = pd.DataFrame({"hour": range(24)})
        if self.df.empty:
            hours["attempts"] = 0
            return hours
        counts = (
            self.df.assign(hour=self.df["timestamp"].dt.hour)
            .groupby("hour")
            .size()
            .reset_index(name="attempts")
        )
        return hours.merge(counts, on="hour", how="left").fillna(0).astype({"attempts": int})

    def top_targeted_usernames(self, top_n: int = 10) -> pd.DataFrame:
        """Return most targeted usernames across authentication events."""
        if self.df.empty:
            return pd.DataFrame(columns=["username", "attempts"])
        return (
            self.df.groupby("username")
            .size()
            .reset_index(name="attempts")
            .sort_values(["attempts", "username"], ascending=[False, True])
            .head(top_n)
            .reset_index(drop=True)
        )

    def invalid_user_failure_proportion(self) -> float:
        """Return proportion of failures caused by invalid users."""
        failures = self.df[self.df["is_failure"]]
        if failures.empty:
            return 0.0
        return float(failures["is_invalid_user"].mean())

    def generate_charts(self, output_dir: str | Path) -> list[Path]:
        """Generate required charts and return their paths."""
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        charts = [
            self._plot_top_ips(output_dir / "top_ips_failures.png"),
            self._plot_hourly(output_dir / "hourly_attempts.png"),
        ]
        return charts

    def _plot_top_ips(self, path: Path) -> Path:
        data = self.top_failed_ips(10)
        fig, ax = plt.subplots(figsize=(10, 6))
        if data.empty:
            ax.text(0.5, 0.5, "No authentication failures", ha="center", va="center")
            ax.set_axis_off()
        else:
            ax.barh(data["ip"][::-1], data["failures"][::-1], color="#c0392b")
            ax.set_xlabel("Number of failed authentication attempts")
            ax.set_ylabel("Source IP address")
            ax.grid(axis="x", alpha=0.3)
        ax.set_title("Top 10 IP addresses by failed authentication attempts")
        fig.tight_layout()
        fig.savefig(path, dpi=150)
        plt.close(fig)
        return path

    def _plot_hourly(self, path: Path) -> Path:
        data = self.hourly_distribution()
        fig, ax = plt.subplots(figsize=(10, 5))
        ax.bar(data["hour"], data["attempts"], color="#2980b9")
        ax.set_xlabel("Hour of day (0-23)")
        ax.set_ylabel("Number of authentication attempts")
        ax.set_title("Hourly distribution of SSH authentication attempts")
        ax.set_xticks(range(24))
        ax.grid(axis="y", alpha=0.3)
        fig.tight_layout()
        fig.savefig(path, dpi=150)
        plt.close(fig)
        return path

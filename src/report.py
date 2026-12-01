"""Report generation utilities."""

from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path

import pandas as pd

from .detectors import Alert
from .models import LOG_YEAR
from .parser import LogParser
from .statistics import StatsAnalyzer


def sha256_file(path: str | Path, chunk_size: int = 8192) -> str:
    """Calculate SHA-256 hash of a file by reading it in blocks."""
    file_path = Path(path)
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _df_to_markdown(df: pd.DataFrame) -> str:
    if df.empty:
        return "_Aucune donnée disponible._"
    try:
        return df.to_markdown(index=False)
    except Exception:
        # Fallback to avoid hard dependency on optional tabulate.
        headers = list(df.columns)
        lines = [
            "| " + " | ".join(headers) + " |",
            "| " + " | ".join(["---"] * len(headers)) + " |",
        ]
        for _, row in df.iterrows():
            values = [str(row[h]) for h in headers]
            lines.append("| " + " | ".join(values) + " |")
        return "\n".join(lines)


def _alerts_table(alerts: list[Alert]) -> str:
    if not alerts:
        return "_Aucune alerte détectée._"
    rows = [a.to_dict() for a in alerts]
    df = pd.DataFrame(rows)
    return _df_to_markdown(df)


class ReportGenerator:
    """Generate an analysis report in Markdown."""

    def __init__(self, report_path: str | Path) -> None:
        self.report_path = Path(report_path)
        self.report_path.parent.mkdir(parents=True, exist_ok=True)

    def generate(
        self,
        *,
        log_path: Path,
        parser: LogParser,
        analyzer: StatsAnalyzer,
        alerts: list[Alert],
        chart_paths: list[Path],
        analysis_datetime: datetime,
    ) -> Path:
        """Write the Markdown report and return its path."""
        sha256 = sha256_file(log_path)
        total_events = len(analyzer.df)
        failure_count = int(analyzer.df["is_failure"].sum()) if not analyzer.df.empty else 0
        success_count = (
            int((analyzer.df["event_type"] == "accepted_password").sum())
            if not analyzer.df.empty
            else 0
        )
        invalid_prop = analyzer.invalid_user_failure_proportion()

        severity_counts = {s: 0 for s in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]}
        for alert in alerts:
            severity_counts[str(alert.severity)] += 1

        top_ips = analyzer.top_failed_ips(10)
        hourly = analyzer.hourly_distribution()
        top_users = analyzer.top_targeted_usernames(10)

        chart_lines = []
        for chart in chart_paths:
            rel = chart.relative_to(self.report_path.parent)
            chart_lines.append(f"![{chart.stem}]({rel.as_posix()})")

        content = f"""# Rapport d'analyse SSH - Détection d'attaques par force brute

## 1. Résumé numérique

- **Fichier analysé** : `{log_path.as_posix()}`
- **Date et heure d'analyse** : {analysis_datetime.isoformat(sep=' ', timespec='seconds')}
- **Empreinte SHA-256** : `{sha256}`
- **Année utilisée pour les horodatages** : {LOG_YEAR} (les logs Loghub ne contiennent pas l'année ; choix explicite documenté)
- **Lignes lues** : {parser.total_lines}
- **Lignes reconnues** : {parser.parsed_lines}
- **Lignes ignorées** : {parser.ignored_lines}
- **Événements d'authentification analysés** : {total_events}
- **Échecs d'authentification** : {failure_count}
- **Connexions acceptées** : {success_count}
- **Proportion d'échecs sur utilisateurs invalides** : {invalid_prop:.2%}

## 2. Alertes par gravité

- LOW : {severity_counts['LOW']}
- MEDIUM : {severity_counts['MEDIUM']}
- HIGH : {severity_counts['HIGH']}
- CRITICAL : {severity_counts['CRITICAL']}

### Détail des alertes

{_alerts_table(alerts)}

## 3. Analyse statistique

### Top 10 des adresses IP avec le plus d'échecs

{_df_to_markdown(top_ips)}

### Distribution horaire des tentatives d'authentification

{_df_to_markdown(hourly)}

### Utilisateurs les plus ciblés

{_df_to_markdown(top_users)}

## 4. Graphiques

{chr(10).join(chart_lines) if chart_lines else '_Aucun graphique généré._'}

## 5. Recommandations de remédiation

1. **Authentification SSH par clés plutôt que par mot de passe** : les clés cryptographiques sont beaucoup plus résistantes aux attaques par force brute et au credential stuffing que les mots de passe, surtout lorsqu'ils sont faibles ou réutilisés.
2. **Désactiver la connexion directe de l'utilisateur root** : interdire l'accès SSH direct à `root` réduit la surface d'attaque en obligeant l'attaquant à deviner un nom d'utilisateur valide avant de tenter une élévation de privilèges contrôlée.
3. **Bloquer automatiquement les adresses IP répétitivement suspectes** : des mécanismes comme Fail2ban ou des règles firewall temporaires limitent la vitesse des attaques, réduisent le bruit dans les logs et rendent les campagnes de force brute beaucoup moins efficaces.

## 6. Limites

Cette analyse repose sur un fichier statique. Les seuils peuvent produire des faux positifs (par exemple NAT partagé) ou des faux négatifs (attaques lentes/distribuées). Voir `analyse_critique.md` pour la discussion détaillée.
"""

        self.report_path.write_text(content, encoding="utf-8")
        return self.report_path

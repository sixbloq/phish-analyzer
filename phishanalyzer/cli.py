"""Command-line interface for the phishing analyzer."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import (
    SEVERITY_LABELS,
    SEVERITY_RANK,
    Report,
    analyze_file,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishanalyzer",
        description="Analizador de phishing para correos .eml, 100% offline.",
        epilog=(
            "Ejemplos:\n"
            "  python -m phishanalyzer correo.eml\n"
            "  python -m phishanalyzer *.eml --min-severity medium\n"
            "  python -m phishanalyzer sospechoso.eml --json reporte.json\n\n"
            "Analiza solo correos que te hayan llegado a ti o sobre los que "
            "tengas permiso."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("files", nargs="+", metavar="ARCHIVO", help="archivos .eml a analizar")
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high", "critical"],
        default="low",
        help="ocultar hallazgos por debajo de este nivel (por defecto: low)",
    )
    parser.add_argument(
        "--json",
        metavar="ARCHIVO",
        help="guardar los informes en un archivo JSON",
    )
    return parser


def print_report(report: Report, min_severity: str = "low") -> None:
    sender = (
        f"{report.from_display} <{report.from_address}>"
        if report.from_display
        else report.from_address or "(desconocido)"
    )
    print()
    print(f"=== {report.path} ===")
    print(f"Asunto:     {report.subject or '(sin asunto)'}")
    print(f"De:         {sender}")
    print(f"Enlaces:    {len(report.urls)} | Adjuntos: {len(report.attachments)}")
    print(
        f"Veredicto:  {SEVERITY_LABELS[report.verdict]} "
        f"(puntuación: {report.score})"
    )

    threshold = SEVERITY_RANK[min_severity]
    visible = [f for f in report.findings if SEVERITY_RANK[f.severity] >= threshold]
    if visible:
        print()
        print("Hallazgos:")
        for finding in visible:
            evidence = f"  -> {finding.evidence}" if finding.evidence else ""
            label = SEVERITY_LABELS[finding.severity]
            print(f"  [{label:<9}] {finding.category:<11} {finding.message}{evidence}")
    else:
        print()
        print("Sin hallazgos por encima del umbral.")

    if report.urls:
        print()
        print("Enlaces:")
        for url in report.urls[:20]:
            print(f"  - {url}")
        if len(report.urls) > 20:
            print(f"  ... y {len(report.urls) - 20} más")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    reports: list[Report] = []
    exit_code = 0
    for filename in args.files:
        try:
            report = analyze_file(Path(filename))
        except OSError as exc:
            print(f"error: no se pudo leer {filename}: {exc}", file=sys.stderr)
            exit_code = 2
            continue
        reports.append(report)
        print_report(report, args.min_severity)
        if report.verdict in {"high", "critical"}:
            exit_code = max(exit_code, 1)

    if args.json:
        Path(args.json).write_text(
            json.dumps([report.as_dict() for report in reports], indent=2, ensure_ascii=False)
            + "\n",
            encoding="utf-8",
        )
        print()
        print(f"Informes guardados en {args.json}")

    return exit_code
